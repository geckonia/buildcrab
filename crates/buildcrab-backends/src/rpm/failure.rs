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
    let contains = |marker: &str| errors.iter().any(|line| line.contains(marker));
    let patch_failed = output.lines().any(|line| {
        let line = line.trim();
        line.contains("Patch failed") || line.contains("does not apply")
    });
    let kind = if section.as_deref() == Some("prep") && patch_failed {
        FailureKind::PatchFailed
    } else if section.is_some() {
        FailureKind::BuildScriptFailed
    } else if has("Failed build dependencies") {
        FailureKind::MissingBuildDependencies
    } else if has("Bad source") || has("Bad patch") {
        FailureKind::MissingSource
    } else if contains("Installed (but unpackaged) file(s) found") {
        FailureKind::UnpackagedFiles
    } else if contains("File not found") || contains("No such file") {
        FailureKind::MissingFiles
    } else if contains("Architecture is not included")
        || contains("is not included in this architecture")
    {
        FailureKind::ArchExcluded
    } else if contains("Unknown tag")
        || contains("Failed to read spec")
        || contains("line ") && contains(": ")
    {
        FailureKind::SpecError
    } else if contains("macro") || contains("Macro") {
        FailureKind::MacroError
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
        assert_eq!(kind(None, ""), FailureKind::Unknown);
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
                "hunk does not apply\nerror: Bad exit status from /var/tmp/rpm-tmp (%build)\n"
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
                "hunk does not apply\nerror: Bad exit status from /var/tmp/rpm-tmp (%prep)\n"
            ),
            FailureKind::PatchFailed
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
