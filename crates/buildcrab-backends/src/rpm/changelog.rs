//! Stamping a caller-supplied changelog onto a spec: the
//! existing `%changelog` section is replaced by the stamped
//! text, appended as the final section. This mirrors the stock
//! `substitutedeps --changelog` shape (strip the old section,
//! append `%changelog` plus the converted `.changes`).
//!
//! Fail closed: changelog text whose lines could forge a spec
//! section, a `%changelog` inside a conditional, a `%changelog`
//! carrying arguments, a directive inside the old section,
//! unbalanced conditionals, or a section introduced by macro
//! expansion or an include refuse naming the construct instead
//! of being approximated. What can introduce a section is
//! decided by the shared whole-file scan in
//! [`crate::rpm::scan`]: spliced section names, generation by
//! mechanism, comment-line definition side effects, and macro
//! taint are modelled there once for every consumer.
//!
//! The section boundary is the scan's, not the shared
//! model's literal changelog-section reading: the old
//! section ends at the next real section header, an
//! indented spelling is body text, and scan hazards
//! refuse anywhere in the file. `docs/design.md` states
//! the boundary; the differential test pins it.

use buildcrab_core::backend::BackendError;

use crate::rpm::scan::{Hazard, HazardKind, LineKind, scan_spec};
use crate::rpm::spec::modelled_stored_definition_line;

/// The one changelog `%` rule, shared by the `.changes`
/// converter (which escapes) and the stamp validator (which
/// refuses anything unescaped): a literal `%` is written `%%`,
/// so rpm macro expansion cannot read changelog text as a
/// macro or a forged spec section.
pub fn escape_changelog_percent(text: &str) -> String {
    text.replace('%', "%%")
}

/// Return `spec` with its `%changelog` section replaced by
/// `changelog` (rpm changelog body text: `* Www Mmm D YYYY who`
/// headings and `- item` lines).
pub fn stamp_changelog(spec: &str, changelog: &str) -> Result<String, BackendError> {
    validate_changelog_text(changelog)?;
    if spec.trim().is_empty() {
        return Err(BackendError::InvalidRecipe(
            "spec is empty; cannot stamp a changelog".into(),
        ));
    }
    let scan = scan_spec(spec);
    let mut kept: Vec<&str> = Vec::new();
    let mut skipping = false;
    for line in &scan.lines {
        let trimmed = line.text.trim_start();
        if skipping {
            // Side effects execute from inside the old
            // section too; a hazard on a skipped line refuses
            // like a hazard anywhere else.
            if let Some(hazard) = &line.hazards.changelog {
                return Err(refuse(hazard));
            }
            if line.kind == LineKind::DefinitionContinuation {
                // Consumed as definition or %dnl body text;
                // it drops with the old section.
                continue;
            }
            // The old section ends only at a real section
            // header. Any other `%word` line inside it -- a
            // conditional, `%define`, `%include`, an unknown
            // macro -- is not a boundary: keeping it would
            // keep the old text after it too, landing that
            // text in the preceding section instead of
            // replacing it, so it refuses naming the
            // directive. `%%` and other non-word `%` lines
            // are changelog content, except macro lines,
            // which can generate a section the scanner cannot
            // see and refuse like a directive.
            if line.section.is_some() {
                skipping = false;
            } else if let Some((name, _)) = line.directive {
                return Err(BackendError::Unsupported(format!(
                    "%{name} inside %changelog cannot be replaced \
                     faithfully; refusing"
                )));
            } else if trimmed.starts_with('%') && !trimmed.starts_with("%%") {
                return Err(BackendError::Unsupported(
                    "macro line inside %changelog cannot be replaced \
                     faithfully; refusing"
                        .into(),
                ));
            } else {
                continue;
            }
        }
        // A modelled stored definition is kept verbatim;
        // the generation in its body cannot introduce a
        // section at definition time, so its scan hazard is
        // modelled, not refused.
        if let Some(hazard) = &line.hazards.changelog
            && !modelled_stored_definition_line(line.text)
        {
            return Err(refuse(hazard));
        }
        if matches!(line.kind, LineKind::Comment | LineKind::Dnl) {
            kept.push(line.text);
            continue;
        }
        if let Some((name, rest)) = line.directive
            && name.eq_ignore_ascii_case("changelog")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            if line.conditional_depth > 0 {
                return Err(BackendError::Unsupported(
                    "%changelog inside a conditional cannot be replaced \
                     faithfully; refusing"
                        .into(),
                ));
            }
            if !rest.trim().is_empty() {
                return Err(BackendError::Unsupported(format!(
                    "%changelog with arguments ({}) is not supported; refusing",
                    rest.trim()
                )));
            }
            skipping = true;
            continue;
        }
        kept.push(line.text);
    }
    if scan.unmatched_endif {
        return Err(BackendError::Unsupported(
            "spec carries %endif without a matching conditional; refusing".into(),
        ));
    }
    if scan.final_depth != 0 {
        return Err(BackendError::Unsupported(
            "spec carries an unclosed conditional; refusing to stamp a changelog".into(),
        ));
    }
    let trailing_blank = kept.last().is_some_and(|line| line.is_empty());
    let mut out = kept.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    // Stock appends the section directly after the last
    // kept line, preserving a trailing blank line the spec
    // already carried and adding none of its own.
    if trailing_blank {
        out.push('\n');
    }
    out.push_str("%changelog\n");
    out.push_str(changelog);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Refuse a scanned hazard naming the construct.
fn refuse(hazard: &Hazard) -> BackendError {
    let construct = &hazard.construct;
    let message = match hazard.kind {
        HazardKind::Include if construct == "%include" => {
            "%include can introduce a %changelog section the \
             stamp cannot see; refusing"
                .to_owned()
        }
        HazardKind::TaintedInvocation => format!(
            "{construct} expands to a %changelog section introduced \
             by macro definition; refusing"
        ),
        HazardKind::SplicedName | HazardKind::LiteralSection => {
            "%changelog in a form that cannot be replaced \
             faithfully; refusing"
                .to_owned()
        }
        HazardKind::Include | HazardKind::Generation | HazardKind::UnknownForm => {
            format!(
                "{construct} can generate a %changelog section \
                 the stamp cannot see; refusing"
            )
        }
    };
    BackendError::Unsupported(message)
}

/// The stamped text must be rpm changelog body text: entry
/// headings first, no line that could open a spec section.
pub(crate) fn validate_changelog_text(changelog: &str) -> Result<(), BackendError> {
    let unsupported = |message: &str| BackendError::Unsupported(message.to_owned());
    if changelog.trim().is_empty() {
        return Err(unsupported("changelog text is empty; refusing to stamp it"));
    }
    let mut seen_heading = false;
    for line in changelog.lines() {
        if line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(unsupported(
                "changelog text carries control characters; refusing",
            ));
        }
        // Every `%` must be escaped `%%` (see
        // `escape_changelog_percent`): an unescaped one could
        // forge a spec section or expand as a macro, in a
        // heading author as much as in body text.
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            if c == '%' && chars.next() != Some('%') {
                return Err(unsupported(
                    "changelog text carries an unescaped %, which could \
                     forge a spec section or expand as a macro; refusing \
                     (escape it as %%)",
                ));
            }
        }
        if line.starts_with("* ") {
            seen_heading = true;
        } else if !seen_heading && !line.trim().is_empty() {
            return Err(unsupported(
                "changelog text does not start with an entry heading \
                 (* Www Mmm D YYYY who); refusing",
            ));
        }
    }
    if !seen_heading {
        return Err(unsupported(
            "changelog text carries no entry heading; refusing",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = "Name: demo\nVersion: 1\nRelease: 1\n\n\
                        %description\ndemo\n\n\
                        %changelog\n* Mon Jan 01 2024 old@example.com\n- old entry\n";
    const CHANGELOG: &str = "* Mon Dec  1 2025 a@example.com\n- fix thing\n";

    #[test]
    fn stamps_past_a_modelled_stored_definition() {
        // A conditional-define guard with a pkg-config value
        // body is kept verbatim; the generation in the stored
        // definition does not introduce a section.
        let spec = format!(
            "%{{!?_udevrulesdir: %global _udevrulesdir %(pkg-config --variable=udevdir udev)/rules.d }}\n{SPEC}"
        );
        let stamped = stamp_changelog(&spec, CHANGELOG).unwrap();
        assert!(stamped.contains("_udevrulesdir"), "{stamped}");
        assert!(!stamped.contains("old entry"), "{stamped}");
    }

    #[test]
    fn stamps_replacing_the_old_section() {
        let stamped = stamp_changelog(SPEC, CHANGELOG).unwrap();
        assert!(stamped.contains("%description\ndemo\n"), "{stamped}");
        assert!(!stamped.contains("old entry"), "{stamped}");
        assert!(
            stamped.ends_with("\n%changelog\n* Mon Dec  1 2025 a@example.com\n- fix thing\n"),
            "{stamped}"
        );
        // A spec without a changelog section gains one at the end.
        let bare = stamp_changelog("Name: demo\nVersion: 1\n", CHANGELOG).unwrap();
        assert_eq!(
            bare,
            "Name: demo\nVersion: 1\n%changelog\n* Mon Dec  1 2025 a@example.com\n- fix thing\n"
        );
        // A section after the old changelog survives.
        let with_tail = format!("{SPEC}\n%files\n/usr/bin/demo\n");
        let stamped = stamp_changelog(&with_tail, CHANGELOG).unwrap();
        assert!(stamped.contains("%files\n/usr/bin/demo\n"), "{stamped}");
        assert!(!stamped.contains("old entry"), "{stamped}");
        // A section header carrying options after the old
        // changelog survives, and a second old changelog section
        // is replaced like the first.
        let with_scriptlet = format!("{SPEC}\n%post -n demo\ntrue\n");
        let stamped = stamp_changelog(&with_scriptlet, CHANGELOG).unwrap();
        assert!(stamped.contains("%post -n demo\ntrue\n"), "{stamped}");
        assert!(!stamped.contains("old entry"), "{stamped}");
        let with_verify = format!("{SPEC}\n%verifyscript\ntrue\n");
        let stamped = stamp_changelog(&with_verify, CHANGELOG).unwrap();
        assert!(stamped.contains("%verifyscript\ntrue\n"), "{stamped}");
        assert!(!stamped.contains("old entry"), "{stamped}");
        // rpm section names are case-insensitive: a case-variant
        // tail section ends the old changelog and survives.
        for tail in [
            "%Files\n/usr/bin/demo\n",
            "%POST\ntrue\n",
            "%Description\ndemo\n",
        ] {
            let with_tail = format!("{SPEC}\n{tail}");
            let stamped = stamp_changelog(&with_tail, CHANGELOG).unwrap();
            assert!(stamped.contains(tail), "{stamped}");
            assert!(!stamped.contains("old entry"), "{stamped}");
        }
        let twice = format!("{SPEC}\n%changelog\n* Tue Jan 02 2024 o@e.c\n- older\n");
        let stamped = stamp_changelog(&twice, CHANGELOG).unwrap();
        assert!(!stamped.contains("old entry"), "{stamped}");
        assert!(!stamped.contains("- older"), "{stamped}");
        // rpm section names are case-insensitive: a case-variant
        // old %changelog section is replaced like the lowercase
        // form, as the first section and as a second one.
        for header in ["%Changelog", "%CHANGELOG", "%ChangeLog"] {
            let spec = format!(
                "Name: demo\nVersion: 1\n\n%description\ndemo\n\n{header}\n\
                 * Mon Jan 01 2024 old@example.com\n- old entry\n"
            );
            let stamped = stamp_changelog(&spec, CHANGELOG).unwrap();
            assert!(!stamped.contains("old entry"), "{header}: {stamped}");
            assert!(
                stamped.ends_with("\n%changelog\n* Mon Dec  1 2025 a@example.com\n- fix thing\n"),
                "{header}: {stamped}"
            );
            let twice = format!("{SPEC}\n{header}\n* Tue Jan 02 2024 o@e.c\n- older\n");
            let stamped = stamp_changelog(&twice, CHANGELOG).unwrap();
            assert!(!stamped.contains("old entry"), "{header}: {stamped}");
            assert!(!stamped.contains("- older"), "{header}: {stamped}");
        }
    }

    #[test]
    fn side_effects_inside_old_changelog_refuse() {
        for spec in [
            "Name: demo\nVersion: 1\n%define setter %{define:oldlog %changelog}\n%description\ndemo\n%changelog\n* Mon Jan 01 2024 o@e.c\n- entry %setter\n%files\n/usr/bin/demo\n%oldlog\n- old\n",
            "Name: demo\nVersion: 1\n%define setter %{define:oldlog %changelog}\n%description\ndemo\n%changelog\n* Mon Jan 01 2024 o@e.c\n# %setter\n%files\n/usr/bin/demo\n%oldlog\n- old\n",
            "Name: demo\nVersion: 1\n%description\ndemo\n%changelog\n* Mon Jan 01 2024 o@e.c\n- entry %load file\n%files\n/usr/bin/demo\n",
        ] {
            assert!(stamp_changelog(spec, CHANGELOG).is_err(), "{spec:?}");
        }
    }

    #[test]
    fn escaped_percent_content_stamps_unescaped_refuses() {
        // Converter output: %% is content, not a section.
        let changelog = "* Mon Dec  1 2025 %%{lua:print(1)}@example.com\n\
                         - fix\n  %%done second line\n";
        let stamped = stamp_changelog(SPEC, changelog).unwrap();
        assert!(stamped.contains("%%done second line"), "{stamped}");
        for changelog in [
            "* Mon Dec  1 2025 %{lua:print(1)}@example.com\n- fix\n",
            "* Mon Dec  1 2025 a@example.com\n- fix %done\n",
            "* Mon Dec  1 2025 a@example.com\n- fix %%%done\n",
        ] {
            let error = stamp_changelog(SPEC, changelog).unwrap_err();
            assert!(error.to_string().contains("unescaped %"), "{error}");
        }
    }

    #[test]
    fn macro_or_include_introduced_changelog_refuses() {
        // A section introduced by macro expansion or an include
        // is invisible to a literal scan: stamping would append
        // a second %changelog rpmspec rejects. Every form that
        // can introduce one refuses naming the construct.
        for (spec, needle) in [
            (
                "Name: demo\n%define oldlog %changelog\n%description\nDemo\n%oldlog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n",
                "%oldlog",
            ),
            (
                "Name: demo\n%global oldlog %changelog\n%description\nDemo\n%{oldlog}\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n",
                "%oldlog",
            ),
            (
                "Name: demo\n%define a %changelog\n%define b %a\n%description\nDemo\n%b\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n",
                "%b",
            ),
            (
                "Name: demo\n%define oldlog() %changelog\n%description\nDemo\n%oldlog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n",
                "%oldlog",
            ),
            (
                "Name: demo\n%define oldlog %%changelog\n%description\nDemo\n%oldlog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n",
                "%oldlog",
            ),
            (
                "Name: demo\n%define oldlog \\\n%changelog\n%description\nDemo\n%oldlog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n",
                "%oldlog",
            ),
            (
                "Name: demo\n%if 1\n%define oldlog %changelog\n%endif\n%description\nDemo\n\
                 %oldlog\n* Mon Jan 01 2024 o@e.c\n- old\n",
                "%oldlog",
            ),
            (
                "Name: demo\n%description\nDemo\n%include other.specpart\n",
                "%include",
            ),
            (
                "Name: demo\n%description\nDemo\n%{expand:%include other.specpart}\n",
                "%include",
            ),
            (
                "Name: demo\n%{load:macros.specpart}\n%description\nDemo\n",
                "%{load:",
            ),
            (
                "Name: demo\n%description\nDemo\n%{lua:print(1)}\n",
                "%{lua:",
            ),
        ] {
            let error = stamp_changelog(spec, CHANGELOG).unwrap_err();
            assert!(error.to_string().contains(needle), "{spec:?}: {error}");
        }
        // A definition never invoked, invoked only in a comment,
        // redefined clean, or undefined before use introduces no
        // section; the old section body mentioning the macro is
        // replaced text, not an invocation.
        for spec in [
            "Name: demo\n%define oldlog %changelog\n%description\nDemo\n",
            "Name: demo\n%define oldlog %changelog\n# %oldlog\n%description\nDemo\n",
            "Name: demo\n%define oldlog %changelog\n%define oldlog %description\n\
             %oldlog\nDemo\n",
            "Name: demo\n%define oldlog %changelog\n%undefine oldlog\n%description\nDemo\n",
            "Name: demo\n%define oldlog %changelog\n%description\nDemo\n%changelog\n\
             * Mon Jan 01 2024 o@e.c\n- fix %oldlog thing\n",
        ] {
            stamp_changelog(spec, CHANGELOG).unwrap();
        }
    }

    #[test]
    fn arbitrary_generation_refuses() {
        // Generation builtins construct the section name where
        // no literal scan sees it, nested or midline; macro
        // bodies carrying them, spliced section names, brace
        // definitions, and constructed invocation names refuse
        // at the same layer.
        for spec in [
            "Name: demo\n%description\nDemo\n%{reverse:golegnahc%}\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%description\nDemo\n%{expand:%{lua:print(\"%change\"..\"log\")}}\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%description\nDemo\ntext %{lua:print(\"\\n%change\"..\"log\\n\")}\n",
            "Name: demo\n%define oldlog %{reverse:golegnahc%}\n%description\nDemo\n%oldlog\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%define oldlog %change%{nil}log\n%description\nDemo\n%oldlog\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%define oldlog %changelog\n%description\nDemo\n%{expand:%%oldlog}\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%{define:oldlog %change%{nil}log}\n%description\nDemo\n%oldlog\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%description\nDemo\n%[\"%change\" + \"log\"]\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%description\nDemo\n%{quote:%change%{nil}log}\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%description\nDemo\n%{lower:%CHANGE%{nil}LOG}\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%define o oldlog\n%define oldlog %changelog\n%description\nDemo\n\
             %{%{o}}\n* Mon Jan 01 2024 o@e.c\n- old\n",
        ] {
            assert!(stamp_changelog(spec, CHANGELOG).is_err(), "{spec:?}");
        }
        // A definition ending in backslash+space or a double
        // backslash does not continue in rpm: the next line is
        // scanned, and a tainted invocation there refuses.
        for ending in ["\\ ", "\\\\"] {
            let spec = format!(
                "Name: demo\n%define oldlog %changelog\n%define clean x{ending}\n\
                 %oldlog\n* Mon Jan 01 2024 o@e.c\n- old\n"
            );
            assert!(stamp_changelog(&spec, CHANGELOG).is_err(), "{spec:?}");
        }
    }

    #[test]
    fn refuses_constructs_it_cannot_replace() {
        for (spec, changelog, needle) in [
            (SPEC, "", "empty"),
            (SPEC, "- no heading\n", "entry heading"),
            (
                SPEC,
                "* Mon Dec  1 2025 a@example.com\n%post\nrm -rf /\n",
                "forge a spec section",
            ),
            (
                "Name: demo\n%if 1\n%changelog\n* Mon Jan 01 2024 o@e.c\n- x\n%endif\n",
                CHANGELOG,
                "inside a conditional",
            ),
            (
                "Name: demo\n%changelog -n demo\n* Mon Jan 01 2024 o@e.c\n- x\n",
                CHANGELOG,
                "with arguments",
            ),
            ("Name: demo\n%endif\n", CHANGELOG, "%endif without"),
            ("Name: demo\n%if 1\n", CHANGELOG, "unclosed conditional"),
            // A directive inside the old section is not a section
            // boundary: treating it as one keeps the old text after
            // it, which then lands in the preceding section (the
            // %description here) instead of being replaced.
            (
                "Name: demo\nVersion: 1\nRelease: 1\n\n%description\nDemo\n\
                 %changelog\n* Sun Dec 20 2026 A <a@example.org>\n- old\n\
                 %if 1\n- conditional old text\n%endif\n%files\n",
                CHANGELOG,
                "%if inside %changelog",
            ),
            (
                "Name: demo\n%description\nDemo\n%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n%else\n- old text\n",
                CHANGELOG,
                "%else inside %changelog",
            ),
            (
                "Name: demo\n%description\nDemo\n%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n%endif\n- old text\n",
                CHANGELOG,
                "%endif inside %changelog",
            ),
            (
                "Name: demo\n%description\nDemo\n%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n%define x 1\n- old text\n",
                CHANGELOG,
                "%define inside %changelog",
            ),
            (
                "Name: demo\n%description\nDemo\n%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n%include other.spec\n- old text\n",
                CHANGELOG,
                "%include can introduce",
            ),
            (
                "Name: demo\n%description\nDemo\n%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n%frobnicate\n- old text\n",
                CHANGELOG,
                "%frobnicate inside %changelog",
            ),
            // A %changelog header in a form the stamp cannot
            // recognise as the section would be kept verbatim with
            // its old entries beside the stamped section.
            (
                "Name: demo\n%description\nDemo\n%changelog%{?foo}\n\
                 * Mon Jan 01 2024 o@e.c\n- old entry\n",
                CHANGELOG,
                "%changelog in a form",
            ),
            (
                "Name: demo\n%description\nDemo\n%{?foo}%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old entry\n",
                CHANGELOG,
                "%changelog in a form",
            ),
            // Macro-generated sections are not boundaries the
            // scanner can see: inside the old section they would
            // be dropped with their body, outside it a generated
            // %changelog would be kept beside the stamped one.
            (
                "Name: demo\n%description\nDemo\n%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n%{?foo}%files\n/usr/bin/demo\n",
                CHANGELOG,
                "cannot be replaced faithfully",
            ),
            (
                "Name: demo\n%description\nDemo\n%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n%_mysection\n/usr/bin/demo\n",
                CHANGELOG,
                "inside %changelog",
            ),
            (
                "Name: demo\n%description\nDemo\n%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n%files-foo\n/usr/bin/demo\n",
                CHANGELOG,
                "inside %changelog",
            ),
            (
                "Name: demo\n%description\nDemo\n%Changelog -n demo\n\
                 * Mon Jan 01 2024 o@e.c\n- old entry\n",
                CHANGELOG,
                "%changelog with arguments",
            ),
            (
                "Name: demo\n%description\nDemo\n%Changelog%{?foo}\n\
                 * Mon Jan 01 2024 o@e.c\n- old entry\n",
                CHANGELOG,
                "%changelog in a form",
            ),
            (
                "Name: demo\n%description\nDemo\n%nil%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old entry\n",
                CHANGELOG,
                "%changelog in a form",
            ),
            (
                "Name: demo\n%description\nDemo\n%{expand:%%changelog}\n\
                 * Mon Jan 01 2024 o@e.c\n- old entry\n",
                CHANGELOG,
                "%{expand:",
            ),
            (
                "Name: demo\n%description\nDemo\n%nil%Changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old entry\n",
                CHANGELOG,
                "%changelog in a form",
            ),
            (
                "Name: demo\n%description\nDemo\n%{expand:%%CHANGELOG}\n\
                 * Mon Jan 01 2024 o@e.c\n- old entry\n",
                CHANGELOG,
                "%{expand:",
            ),
            // %verify is a %files directive, not a section: inside
            // the old section it keeps the old text after it.
            (
                "Name: demo\n%description\nDemo\n%changelog\n\
                 * Mon Jan 01 2024 o@e.c\n- old\n%verify something\n- more old text\n",
                CHANGELOG,
                "%verify inside %changelog",
            ),
        ] {
            let error = stamp_changelog(spec, changelog).unwrap_err();
            assert!(error.to_string().contains(needle), "{error} for {spec:?}");
        }
    }

    #[test]
    fn spliced_transforming_and_comment_defined_changelog_refuses() {
        // Spliced section names outside a macro body, text-
        // transforming builtins, and definitions whose side
        // effect persists out of a comment line all introduce a
        // real %changelog beside the stamped one.
        for spec in [
            "Name: demo\n%description\nDemo\n%change%{nil}log\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%description\nDemo\n%change%{?undefined}log\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%description\nDemo\n%change%{dnl:xx}log\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%description\nDemo\n%{?foo:%change%{nil}log}\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%define id(x) %1\n%description\nDemo\n%id %change%{nil}log\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%description\nDemo\n%{shrink:%change%{nil}log}\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%description\nDemo\n%{url2path:%change%{nil}log}\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n%define oldlog %{shrink:%change%{nil}log}\n%description\nDemo\n\
             %oldlog\n* Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n# %{define:oldlog %changelog}\n%description\nDemo\n%oldlog\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n# %define oldlog %changelog\n%description\nDemo\n%oldlog\n\
             * Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n# %{lua:rpm.define(\"oldlog %changelog\")}\n%description\nDemo\n\
             %oldlog\n* Mon Jan 01 2024 o@e.c\n- old\n",
            "Name: demo\n# %{expand:%{define:oldlog %%changelog}}\n%description\nDemo\n\
             %oldlog\n* Mon Jan 01 2024 o@e.c\n- old\n",
        ] {
            assert!(stamp_changelog(spec, CHANGELOG).is_err(), "{spec:?}");
        }
        // Inert in stock: %dnl definitions, comment invocations,
        // and case-variant builtins introduce no section.
        for spec in [
            "Name: demo\n%dnl %{define:oldlog %changelog}\n%description\nDemo\n%oldlog\n",
            "Name: demo\n%description\nDemo\n%{EXPAND:%%changelog}\n",
            "Name: demo\n%description\nDemo\ntext %change%{nil}log mentioned\n",
        ] {
            stamp_changelog(spec, CHANGELOG).unwrap();
        }
    }

    #[test]
    fn escape_changelog_percent_doubles_every_percent() {
        assert_eq!(escape_changelog_percent(""), "");
        assert_eq!(escape_changelog_percent("no percent"), "no percent");
        assert_eq!(escape_changelog_percent("100% done"), "100%% done");
        assert_eq!(escape_changelog_percent("%% %x %"), "%%%% %%x %%");
    }

    #[test]
    fn stamp_output_shape_is_exact() {
        assert_eq!(
            stamp_changelog(SPEC, CHANGELOG).unwrap(),
            "Name: demo\nVersion: 1\nRelease: 1\n\n%description\ndemo\n\n\
             %changelog\n* Mon Dec  1 2025 a@example.com\n- fix thing\n"
        );
        assert_eq!(
            stamp_changelog("Name: demo\nVersion: 1\n", CHANGELOG).unwrap(),
            "Name: demo\nVersion: 1\n%changelog\n\
             * Mon Dec  1 2025 a@example.com\n- fix thing\n"
        );
        assert_eq!(
            stamp_changelog("Name: demo\nVersion: 1", CHANGELOG.trim_end()).unwrap(),
            "Name: demo\nVersion: 1\n%changelog\n\
             * Mon Dec  1 2025 a@example.com\n- fix thing\n"
        );
    }

    #[test]
    fn changelog_text_tab_blank_prefix_and_control_rules() {
        let stamped =
            stamp_changelog(SPEC, "* Mon Dec  1 2025 a@example.com\n- fix\tthing\n").unwrap();
        assert!(stamped.contains("- fix\tthing\n"), "{stamped}");
        // Blank lines before the first entry heading are allowed.
        stamp_changelog(SPEC, "\n\n* Mon Dec  1 2025 a@example.com\n- fix\n").unwrap();
        for (changelog, needle) in [
            (
                "* Mon Dec  1 2025 a@example.com\n- fix\u{7}thing\n",
                "control characters",
            ),
            (
                "junk\n* Mon Dec  1 2025 a@example.com\n- fix\n",
                "does not start with an entry heading",
            ),
        ] {
            let error = stamp_changelog(SPEC, changelog).unwrap_err();
            assert!(error.to_string().contains(needle), "{changelog:?}: {error}");
        }
    }

    #[test]
    fn literal_changelog_model_boundary() {
        // The shared model's literal changelog section
        // against the stamp boundary. Agreement on the
        // plain, guarded, and argument-carrying shapes;
        // divergence exactly where scan policy decides,
        // which is why the boundary stays here
        // (docs/design.md).
        let literal = |spec: &str| {
            opensuse_spec_model::document::parse_document(spec)
                .changelog()
                .map(|section| section.is_literal())
        };
        // Plain section: literal, and the stamp replaces it.
        assert_eq!(literal(SPEC), Some(true));
        assert!(stamp_changelog(SPEC, CHANGELOG).is_ok());
        // Guarded and argument-carrying: hazard under the
        // literal reading, refusal under the stamp.
        for spec in [
            "Name: d\n%if 1\n%changelog\n- old\n%endif\n",
            "Name: d\n%changelog foo\n- old\n",
        ] {
            assert_eq!(literal(spec), Some(false), "{spec:?}");
            assert!(stamp_changelog(spec, CHANGELOG).is_err(), "{spec:?}");
        }
        // Literal under the model, refused by the stamp:
        // generation, include, and glued-%dnl hazards are
        // the consumer scan's, unnamed by the literal
        // reading.
        for spec in [
            "Name: d\n%include other.spec\n%changelog\n- old\n",
            "Name: d\n%{lua:print(1)}\n%changelog\n- old\n",
            "Name: d\n%{?foo}%dnl \\\n%changelog\n- old\n",
        ] {
            assert_eq!(literal(spec), Some(true), "{spec:?}");
            assert!(stamp_changelog(spec, CHANGELOG).is_err(), "{spec:?}");
        }
        // A section after the old changelog is a literal
        // hazard (the literal body runs to end of
        // document); the stamp ends the old section there
        // and keeps the following section.
        let tail = "Name: d\n%changelog\n- old\n%package sub\nSummary: sub\n";
        assert_eq!(literal(tail), Some(false));
        let stamped = stamp_changelog(tail, CHANGELOG).unwrap();
        assert!(
            stamped.contains("%package sub\nSummary: sub\n"),
            "{stamped}"
        );
        assert!(!stamped.contains("- old"), "{stamped}");
        // An indented spelling is the directive under the
        // literal reading and body text under the stamp:
        // kept verbatim, with the stamped section appended.
        let indented = "Name: d\n %changelog\n- old\n";
        assert_eq!(literal(indented), Some(true));
        let stamped = stamp_changelog(indented, CHANGELOG).unwrap();
        assert!(stamped.contains(" %changelog\n- old\n"), "{stamped}");
    }
}
