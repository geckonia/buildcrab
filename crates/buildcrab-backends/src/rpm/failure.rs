//! Structured classification of `rpmbuild` output.
//!
//! The engine reports a verdict, not a log dump: a zero exit
//! status is success, whatever the recipe printed; a failed run
//! classifies from the `error:` lines `rpmbuild` itself emits
//! into a typed failure. Signatures anchor on those error lines.

/// Kind of an `rpmbuild` failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// `error: Failed build dependencies:` — the root was not
    /// prepared with everything the spec requires.
    MissingBuildDependencies,
    /// Spec parse errors (`Unknown tag`, `Failed to read spec`).
    SpecError,
    /// Macro expansion errors.
    MacroError,
    /// A declared source or patch file is absent (`Bad source:`).
    MissingSource,
    /// A patch did not apply in `%prep`.
    PatchFailed,
    /// `Installed (but unpackaged) file(s) found:`.
    UnpackagedFiles,
    /// `%files` entries that do not exist in the buildroot.
    MissingFiles,
    /// The target architecture is excluded by the spec.
    ArchExcluded,
    /// A build script section exited non-zero.
    BuildScriptFailed,
    /// Non-zero exit with no recognised signature.
    Unknown,
    /// Exit 11 with dynamic build-requires: rpmbuild generated
    /// requirements the root does not satisfy. Stock obs-build
    /// maps this to undocumented exit 9; the verdict carries it
    /// as a typed kind instead.
    GeneratedBuildRequires,
    /// The genbuildreqs probe broke its own contract (exit 11
    /// with no buildreqs package, an unreadable probe package,
    /// a failed probe-owned stage): the tooling failed, not
    /// the recipe.
    ToolContract,
}

impl FailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FailureKind::MissingBuildDependencies => "missing-build-dependencies",
            FailureKind::SpecError => "spec-error",
            FailureKind::MacroError => "macro-error",
            FailureKind::MissingSource => "missing-source",
            FailureKind::PatchFailed => "patch-failed",
            FailureKind::UnpackagedFiles => "unpackaged-files",
            FailureKind::MissingFiles => "missing-files",
            FailureKind::ArchExcluded => "arch-excluded",
            FailureKind::BuildScriptFailed => "build-script-failed",
            FailureKind::Unknown => "unknown",
            FailureKind::GeneratedBuildRequires => "generated-build-requires",
            FailureKind::ToolContract => "tool-contract",
        }
    }
}

/// One classified `rpmbuild` failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmbuildFailure {
    pub kind: FailureKind,
    /// Build script section that failed (`prep`, `build`, …),
    /// when the output names one.
    pub section: Option<String>,
    /// Exit code; `None` when the process was killed by a signal.
    pub exit_code: Option<i32>,
    /// The `error:` lines identifying the failure.
    pub details: Vec<String>,
}

/// Outcome of one `rpmbuild` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpmbuildOutcome {
    Success,
    Failed(RpmbuildFailure),
}

const SECTIONS: &[&str] = &[
    "prep",
    "conf",
    "build",
    "install",
    "check",
    "clean",
    "generate_buildrequires",
];

fn error_lines(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("error:"))
        })
        .map(str::to_owned)
        .collect()
}

fn error_body(line: &str) -> &str {
    line.get(6..).unwrap_or_default().trim_start()
}

/// The text after an anchored `line N:` spec-error prefix,
/// when the body carries that exact shape.
fn spec_line_rest(body: &str) -> Option<&str> {
    let rest = body.strip_prefix("line ")?;
    let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    if digits == 0 {
        return None;
    }
    rest[digits..].strip_prefix(": ")
}

/// A macro-expansion error body: `macro`/`Macro` leading
/// the body (or the spec line naming one), never a macro
/// merely mentioned in another diagnostic.
fn is_macro_error(body: &str) -> bool {
    let body = spec_line_rest(body).unwrap_or(body);
    if body.starts_with("unterminated macro") || body.starts_with("Unterminated macro") {
        return true;
    }
    ["macro", "Macro"].iter().any(|word| {
        body.strip_prefix(word)
            .is_some_and(|rest| rest.starts_with([' ', '%']))
    })
}

/// A spec parse error body, anchored on rpmbuild's shapes.
fn is_spec_error(body: &str) -> bool {
    body.starts_with("Unknown tag")
        || body.starts_with("Failed to read spec")
        || spec_line_rest(body).is_some()
}

/// One line of patch-tool output naming a failed patch:
/// the stock patch macro's verdict, GNU patch's hunk
/// verdicts, or git-apply's refusal. Recipe text merely
/// mentioning a patch or an application is not one.
fn patch_failure_line(line: &str) -> bool {
    let line = line.trim();
    if line == "Patch failed! Please fix."
        || line.ends_with("patch does not apply")
        || line.contains("does not apply (enforce with -f)")
    {
        return true;
    }
    let digits_then = |text: &str, tail: &str| {
        let digits = text.len() - text.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        digits > 0 && text[digits..].starts_with(tail)
    };
    if let Some(rest) = line.strip_prefix("Hunk #") {
        return digits_then(rest, " FAILED");
    }
    // GNU patch summary: `1 out of 1 hunk FAILED ...`.
    let Some((failed, rest)) = line.split_once(" out of ") else {
        return false;
    };
    !failed.is_empty()
        && failed.bytes().all(|b| b.is_ascii_digit())
        && (digits_then(rest, " hunk FAILED") || digits_then(rest, " hunks FAILED"))
}

/// Only the anchored `error: Bad exit status from ... (%section)`
/// line names the failing section.
fn failing_section(errors: &[String]) -> Option<String> {
    for line in errors {
        let body = error_body(line);
        if body.starts_with("Bad exit status from ") {
            for section in SECTIONS {
                if body.ends_with(&format!("(%{section})")) {
                    return Some((*section).to_owned());
                }
            }
        }
    }
    None
}

/// Classify one `rpmbuild` run from its exit code and combined
/// output. The exit status is authoritative: a zero exit is
/// success even when a recipe script printed `error:`-prefixed
/// lines, because script output and tool diagnostics share the
/// log and only the status separates them. A non-zero exit (or a
/// signal) is a typed failure. A section that exited non-zero
/// outranks signatures elsewhere in the log, except a patch
/// failure inside `%prep`, which is the more specific verdict.
pub fn classify_rpmbuild(exit_code: Option<i32>, output: &str) -> RpmbuildOutcome {
    if exit_code == Some(0) {
        return RpmbuildOutcome::Success;
    }
    let errors = error_lines(output);
    let section = failing_section(&errors);
    let has = |marker: &str| {
        errors
            .iter()
            .any(|line| error_body(line).starts_with(marker))
    };
    let patch_failed = output.lines().any(patch_failure_line);
    // The probe ends a tool-contract failure with its own
    // diagnostic after replaying the captured logs, so it
    // anchors as the final error line and outranks every
    // signature in the replay. The line must equal one of
    // the probe's finite known messages exactly: a copy
    // printed by the recipe is followed by rpmbuild's own
    // error line — glued onto an unterminated copy or on
    // its own line — and neither form equals a known
    // message, so neither claims the engine verdict.
    let probe_contract = errors.last().is_some_and(|line| {
        super::genbuildreqs::PROBE_CONTRACT_MESSAGES
            .iter()
            .any(|message| {
                error_body(line)
                    == format!("{} {message}", super::genbuildreqs::PROBE_CONTRACT_PREFIX)
            })
    });
    let kind = if probe_contract {
        FailureKind::ToolContract
    } else if section.as_deref() == Some("prep") && patch_failed {
        FailureKind::PatchFailed
    } else if section.is_some() {
        FailureKind::BuildScriptFailed
    } else if exit_code == Some(11)
        && has("Failed build dependencies")
        && output
            .lines()
            .any(|line| line.starts_with("Wrote: ") && line.ends_with(".buildreqs.nosrc.rpm"))
    {
        // rpmbuild exits 11 for any missing build dependency;
        // the buildreqs nosrc package marks the dynamic case,
        // where re-resolution with the generated set can help.
        FailureKind::GeneratedBuildRequires
    } else if has("Failed build dependencies") {
        FailureKind::MissingBuildDependencies
    } else if has("Bad source") || has("Bad patch") {
        FailureKind::MissingSource
    } else if has("Installed (but unpackaged) file(s) found") {
        FailureKind::UnpackagedFiles
    } else if has("File not found") || has("No such file") {
        FailureKind::MissingFiles
    } else if has("Architecture is not included")
        || errors
            .iter()
            .any(|line| error_body(line).ends_with("is not included in this architecture"))
    {
        FailureKind::ArchExcluded
    } else if errors.iter().any(|line| is_macro_error(error_body(line))) {
        // Before the spec shape: a macro error on a spec
        // line carries both, and the macro is the verdict.
        FailureKind::MacroError
    } else if errors.iter().any(|line| is_spec_error(error_body(line))) {
        FailureKind::SpecError
    } else {
        FailureKind::Unknown
    };
    RpmbuildOutcome::Failed(RpmbuildFailure {
        kind,
        section,
        exit_code,
        details: errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(exit_code: Option<i32>, output: &str) -> FailureKind {
        match classify_rpmbuild(exit_code, output) {
            RpmbuildOutcome::Failed(failure) => failure.kind,
            RpmbuildOutcome::Success => panic!("expected failure for {output:?}"),
        }
    }

    #[test]
    fn classification() {
        assert_eq!(
            classify_rpmbuild(Some(0), "Wrote: demo.rpm\n"),
            RpmbuildOutcome::Success
        );
        assert_eq!(
            kind(
                Some(1),
                "error: Failed build dependencies:\n\tgcc is needed\n"
            ),
            FailureKind::MissingBuildDependencies
        );
        assert_eq!(
            kind(Some(1), "error: Bad source: /topdir/SOURCES/demo.tar.gz\n"),
            FailureKind::MissingSource
        );
        assert_eq!(
            kind(
                Some(1),
                "Patch failed! Please fix.\nerror: Bad exit status from /var/tmp/rpm-tmp (%prep)\n"
            ),
            FailureKind::PatchFailed
        );
        assert_eq!(
            kind(
                Some(1),
                "error: Bad exit status from /var/tmp/rpm-tmp (%build)\n"
            ),
            FailureKind::BuildScriptFailed
        );
        // A recipe script can print error-prefixed lines and
        // still succeed; the zero exit is authoritative.
        assert_eq!(
            classify_rpmbuild(Some(0), "error: expected test diagnostic\n"),
            RpmbuildOutcome::Success
        );
        assert_eq!(
            kind(
                Some(11),
                "error: Failed build dependencies:\n\tfoo >= 2 is needed\nWrote: /topdir/SRPMS/demo-1-1.buildreqs.nosrc.rpm\n"
            ),
            FailureKind::GeneratedBuildRequires
        );
        // Static missing dependencies also exit 11, without the
        // buildreqs package: not a re-resolution signal.
        assert_eq!(
            kind(
                Some(11),
                "error: Failed build dependencies:\n\tfoo is needed\n"
            ),
            FailureKind::MissingBuildDependencies
        );
        // The buildreqs marker is the whole Wrote line: a
        // Wrote line naming another package, or the buildreqs
        // name without the Wrote prefix, is not the dynamic
        // case.
        for wrote in [
            "Wrote: /topdir/SRPMS/demo-1-1.src.rpm\n",
            "/topdir/SRPMS/demo-1-1.buildreqs.nosrc.rpm\n",
        ] {
            assert_eq!(
                kind(
                    Some(11),
                    &format!("error: Failed build dependencies:\n\tfoo is needed\n{wrote}")
                ),
                FailureKind::MissingBuildDependencies,
                "{wrote:?}"
            );
        }
        assert_eq!(kind(None, ""), FailureKind::Unknown);
        // A probe contract failure ends the replayed
        // diagnostics with its own final error line.
        assert_eq!(
            kind(
                Some(1),
                "error: Failed build dependencies:\nerror: buildcrab genbuildreqs probe contract failure: rpmbuild -br exited 11 without writing a buildreqs.nosrc.rpm\n"
            ),
            FailureKind::ToolContract
        );
        // A recipe-printed copy is followed by rpmbuild's
        // own error line: the section failure stands.
        assert_eq!(
            kind(
                Some(1),
                "error: buildcrab genbuildreqs probe contract failure: spoof\nerror: Bad exit status from /var/tmp/rpm-tmp (%build)\n"
            ),
            FailureKind::BuildScriptFailed
        );
        // An unterminated copy glues rpmbuild's error line
        // onto the spoof: the glued line equals no known
        // contract message and does not claim the engine.
        assert_eq!(
            kind(
                Some(1),
                "error: buildcrab genbuildreqs probe contract failure: spooferror: Bad exit status from /var/tmp/rpm-tmp (%build)\n"
            ),
            FailureKind::Unknown
        );
        // Nor does a final line carrying the prefix with a
        // message the probe never emits.
        assert_eq!(
            kind(
                Some(1),
                "error: buildcrab genbuildreqs probe contract failure: invented\n"
            ),
            FailureKind::Unknown
        );
    }

    #[test]
    fn failure_kind_names_are_stable() {
        for (kind, name) in [
            (
                FailureKind::MissingBuildDependencies,
                "missing-build-dependencies",
            ),
            (FailureKind::SpecError, "spec-error"),
            (FailureKind::MacroError, "macro-error"),
            (FailureKind::MissingSource, "missing-source"),
            (FailureKind::PatchFailed, "patch-failed"),
            (FailureKind::UnpackagedFiles, "unpackaged-files"),
            (FailureKind::MissingFiles, "missing-files"),
            (FailureKind::ArchExcluded, "arch-excluded"),
            (FailureKind::BuildScriptFailed, "build-script-failed"),
            (FailureKind::Unknown, "unknown"),
            (
                FailureKind::GeneratedBuildRequires,
                "generated-build-requires",
            ),
            (FailureKind::ToolContract, "tool-contract"),
        ] {
            assert_eq!(kind.as_str(), name);
        }
    }

    #[test]
    fn every_signature_classifies_on_its_own() {
        // Each marker alone: a signature that only fires when a
        // sibling marker is also present is a misclassification.
        for (output, expected) in [
            (
                "error: Failed build dependencies:\n",
                FailureKind::MissingBuildDependencies,
            ),
            ("error: Unknown tag: Frobnicate\n", FailureKind::SpecError),
            ("error: Failed to read spec file\n", FailureKind::SpecError),
            ("error: line 12: bad preamble\n", FailureKind::SpecError),
            ("error: macro expansion failed\n", FailureKind::MacroError),
            ("error: Macro expansion failed\n", FailureKind::MacroError),
            (
                "error: unterminated macro in demo.spec\n",
                FailureKind::MacroError,
            ),
            (
                "error: Unterminated macro in demo.spec\n",
                FailureKind::MacroError,
            ),
            (
                "error: Bad source: demo.tar.gz\n",
                FailureKind::MissingSource,
            ),
            ("error: Bad patch: fix.patch\n", FailureKind::MissingSource),
            (
                "error: Installed (but unpackaged) file(s) found:\n",
                FailureKind::UnpackagedFiles,
            ),
            (
                "error: File not found: /usr/bin/demo\n",
                FailureKind::MissingFiles,
            ),
            (
                "error: No such file or directory\n",
                FailureKind::MissingFiles,
            ),
            (
                "error: Architecture is not included: demo\n",
                FailureKind::ArchExcluded,
            ),
            (
                "error: demo is not included in this architecture\n",
                FailureKind::ArchExcluded,
            ),
            ("error: something else entirely\n", FailureKind::Unknown),
        ] {
            assert_eq!(kind(Some(1), output), expected, "{output:?}");
        }
        for section in SECTIONS {
            let output = format!("error: Bad exit status from /var/tmp/rpm-tmp (%{section})\n");
            match classify_rpmbuild(Some(1), &output) {
                RpmbuildOutcome::Failed(failure) => {
                    assert_eq!(failure.kind, FailureKind::BuildScriptFailed, "{section}");
                    assert_eq!(failure.section.as_deref(), Some(*section));
                }
                RpmbuildOutcome::Success => panic!("expected failure for {section}"),
            }
        }
    }

    #[test]
    fn patch_failure_needs_prep_and_a_patch_marker() {
        // Either half alone is not a patch failure.
        assert_eq!(
            kind(Some(1), "Patch failed! Please fix.\n"),
            FailureKind::Unknown
        );
        assert_eq!(
            kind(
                Some(1),
                "error: Bad exit status from /var/tmp/rpm-tmp (%prep)\n"
            ),
            FailureKind::BuildScriptFailed
        );
        // A patch marker outside %prep stays a script failure,
        // and a section outranks signatures elsewhere.
        assert_eq!(
            kind(
                Some(1),
                "error: demo.c: patch does not apply\nerror: Bad exit status from /var/tmp/rpm-tmp (%build)\n"
            ),
            FailureKind::BuildScriptFailed
        );
        assert_eq!(
            kind(
                Some(1),
                "error: Failed build dependencies:\nerror: Bad exit status from /var/tmp/rpm-tmp (%install)\n"
            ),
            FailureKind::BuildScriptFailed
        );
        assert_eq!(
            kind(
                Some(1),
                "error: demo.c: patch does not apply\nerror: Bad exit status from /var/tmp/rpm-tmp (%prep)\n"
            ),
            FailureKind::PatchFailed
        );
        // The patch tool's own shapes classify in %prep.
        for marker in [
            "Hunk #2 FAILED at 10.\n",
            "Hunk #12 FAILED at 10.\n",
            "1 out of 1 hunk FAILED -- saving rejects to file demo.c.rej\n",
            "2 out of 3 hunks FAILED -- saving rejects to file demo.c.rej\n",
            "12 out of 34 hunks FAILED -- saving rejects to file demo.c.rej\n",
            "demo.c: patch does not apply (enforce with -f)\n",
        ] {
            assert_eq!(
                kind(
                    Some(1),
                    &format!("{marker}error: Bad exit status from /var/tmp/rpm-tmp (%prep)\n")
                ),
                FailureKind::PatchFailed,
                "{marker:?}"
            );
        }
        // Recipe text mentioning the phrases is not the
        // patch tool failing.
        for marker in [
            "the patch failed to impress\n",
            "Patch failed, retrying with the fallback\n",
            "this does not apply to us\n",
            "Hunk #2 failed at 10.\n",
            "Hunk # FAILED at 10.\n",
            "x out of 1 hunk FAILED -- saving rejects to file demo.c.rej\n",
            "1 out of 1 hunk succeeded\n",
        ] {
            assert_eq!(
                kind(
                    Some(1),
                    &format!("{marker}error: Bad exit status from /var/tmp/rpm-tmp (%prep)\n")
                ),
                FailureKind::BuildScriptFailed,
                "{marker:?}"
            );
        }
    }

    #[test]
    fn signatures_anchor_on_rpmbuild_shapes() {
        // A line mentioning a line, a colon, or a macro is
        // not a spec or macro error.
        for output in [
            "error: command line : unknown flag\n",
            "error: deadline 12: exceeded\n",
            "error: line twelve: bad preamble\n",
            "error: something about a macro here\n",
            "error: note: File not found in the log\n",
            "error: note: Installed (but unpackaged) file(s) found: demo\n",
        ] {
            assert_eq!(kind(Some(1), output), FailureKind::Unknown, "{output:?}");
        }
        // A macro error on a spec line is a macro error,
        // not the generic spec-line shape.
        assert_eq!(
            kind(Some(1), "error: line 12: macro expansion failed\n"),
            FailureKind::MacroError
        );
        assert_eq!(
            kind(Some(1), "error: Macro %demo has empty body\n"),
            FailureKind::MacroError
        );
        // The spec-read failure names its errno; it is a
        // spec error, not a missing %files entry.
        assert_eq!(
            kind(
                Some(1),
                "error: Failed to read spec file demo.spec: No such file or directory\n"
            ),
            FailureKind::SpecError
        );
    }

    #[test]
    fn failure_details_are_the_anchored_error_lines() {
        let output = "noise\n  ERROR: Bad source: demo.tar.gz  \n\
                      prefixed error: Bad patch: fix.patch\nerror: second line\n";
        match classify_rpmbuild(Some(2), output) {
            RpmbuildOutcome::Failed(failure) => {
                assert_eq!(failure.kind, FailureKind::MissingSource);
                assert_eq!(failure.section, None);
                assert_eq!(failure.exit_code, Some(2));
                assert_eq!(
                    failure.details,
                    ["ERROR: Bad source: demo.tar.gz", "error: second line"]
                );
            }
            RpmbuildOutcome::Success => panic!("expected failure"),
        }
        // Only the anchored Bad-exit-status error line names a
        // section; lookalikes do not.
        for output in [
            "error: something failed (%build)\n",
            "error: Bad exit status from /var/tmp/rpm-tmp (%frobnicate)\n",
            "Bad exit status from /var/tmp/rpm-tmp (%build)\n",
        ] {
            match classify_rpmbuild(None, output) {
                RpmbuildOutcome::Failed(failure) => {
                    assert_eq!(failure.kind, FailureKind::Unknown, "{output:?}");
                    assert_eq!(failure.section, None, "{output:?}");
                    assert_eq!(failure.exit_code, None);
                }
                RpmbuildOutcome::Success => panic!("expected failure for {output:?}"),
            }
        }
    }
}
