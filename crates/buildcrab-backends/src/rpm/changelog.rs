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
//! of being approximated. Macro definitions in the spec are
//! tracked in order: a definition whose body can introduce
//! `%changelog` (directly, through another tracked macro, an
//! include, or arbitrary generation) taints its name, and
//! invoking a tainted name refuses, because appending the
//! stamped section beside the generated one would leave a
//! second `%changelog` rpmspec rejects.

use std::collections::HashMap;

use buildcrab_core::backend::BackendError;

use crate::rpm::spec::{invoked_macro_names, macro_definition_continues};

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
    let lines: Vec<&str> = spec.lines().collect();
    let mut kept: Vec<&str> = Vec::new();
    let mut depth: i32 = 0;
    let mut skipping = false;
    // Macro names defined in the spec whose body can introduce
    // a `%changelog` section, in definition order.
    let mut tainted: HashMap<String, bool> = HashMap::new();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        index += 1;
        let trimmed = line.trim_start();
        if skipping {
            // The old section ends only at a real section header.
            // Any other `%word` line inside it -- a conditional
            // (`%if`/`%else`/`%endif`), `%define`, `%include`, an
            // unknown macro -- is not a boundary: keeping it would
            // keep the old text after it too, landing that text in
            // the preceding section instead of replacing it, so it
            // refuses naming the directive. `%%` and other
            // non-word `%` lines are changelog content.
            match directive_name(trimmed) {
                Some((name, rest)) if is_section_header(name, rest) => {
                    skipping = false;
                }
                Some((name, _)) => {
                    return Err(BackendError::Unsupported(format!(
                        "%{name} inside %changelog cannot be replaced \
                         faithfully; refusing"
                    )));
                }
                // A macro line (`%{...}`, `%_name`, `%(...)`) can
                // generate a section the scanner cannot see;
                // dropping it would drop that section's body with
                // the old entries, so it refuses like a directive.
                // Only `%%` content is plain changelog text.
                None if trimmed.starts_with('%') && !trimmed.starts_with("%%") => {
                    return Err(BackendError::Unsupported(
                        "macro line inside %changelog cannot be replaced \
                         faithfully; refusing"
                            .into(),
                    ));
                }
                None => continue,
            }
        }
        // Comments introduce no section: macro expansion in a
        // comment is consumed with the comment.
        if trimmed.starts_with('#') || matches!(directive_name(trimmed), Some(("dnl", _))) {
            kept.push(line);
            continue;
        }
        if let Some((name, body)) = macro_definition(trimmed) {
            // The body can continue on following lines; those
            // lines are definition text, kept verbatim and never
            // scanned as sections or invocations.
            let mut logical = body.to_owned();
            let mut physical = vec![line];
            while physical
                .last()
                .is_some_and(|last| macro_definition_continues(last))
                && index < lines.len()
            {
                logical.push('\n');
                logical.push_str(lines[index]);
                physical.push(lines[index]);
                index += 1;
            }
            let body_tainted = macro_body_tainted(&logical, &tainted);
            if depth > 0 {
                // A conditional definition may or may not take
                // effect; taint from either branch stands.
                *tainted.entry(name).or_insert(false) |= body_tainted;
            } else {
                tainted.insert(name, body_tainted);
            }
            kept.extend(physical);
            continue;
        }
        if let Some(name) = macro_undefinition(trimmed) {
            if depth == 0 {
                tainted.remove(&name);
            }
            kept.push(line);
            continue;
        }
        for (name, body) in brace_definitions(trimmed) {
            let body_tainted = macro_body_tainted(&body, &tainted);
            if depth > 0 {
                *tainted.entry(name).or_insert(false) |= body_tainted;
            } else {
                tainted.insert(name, body_tainted);
            }
        }
        check_generated_section(trimmed, &tainted)?;
        if is_unrecognised_changelog_header(trimmed) {
            return Err(BackendError::Unsupported(
                "%changelog in a form that cannot be replaced \
                 faithfully; refusing"
                    .into(),
            ));
        }
        if let Some(rest) = changelog_section_args(trimmed) {
            if depth > 0 {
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
        if is_conditional_open(trimmed) {
            depth += 1;
        } else if trimmed.starts_with("%endif")
            && trimmed[6..]
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace())
        {
            depth -= 1;
            if depth < 0 {
                return Err(BackendError::Unsupported(
                    "spec carries %endif without a matching conditional; refusing".into(),
                ));
            }
        }
        kept.push(line);
    }
    if depth != 0 {
        return Err(BackendError::Unsupported(
            "spec carries an unclosed conditional; refusing to stamp a changelog".into(),
        ));
    }
    let mut out = kept.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("\n%changelog\n");
    out.push_str(changelog);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// A `%define` / `%global` line: the macro name and its body.
/// Parametric forms (`%define name(args) body`) carry the body
/// after the parameter list.
fn macro_definition(trimmed: &str) -> Option<(String, &str)> {
    let rest = ["%define", "%global"].iter().find_map(|keyword| {
        trimmed
            .strip_prefix(keyword)
            .filter(|rest| rest.starts_with(char::is_whitespace))
    })?;
    let rest = rest.trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return None;
    }
    let body = if let Some(params) = tail.strip_prefix('(') {
        let close = params.find(')')?;
        params[close + 1..].trim_start()
    } else {
        tail.trim_start()
    };
    Some((name.to_owned(), body))
}

/// A `%undefine name` line.
fn macro_undefinition(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("%undefine")
        .filter(|rest| rest.starts_with(char::is_whitespace))?;
    let rest = rest.trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let name = &rest[..end];
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        .then(|| name.to_owned())
}

/// Builtins that construct text: their output can carry a
/// section name no literal scan sees, nested or midline where
/// a generated newline starts the section.
const GENERATION_BUILTINS: &[&str] = &[
    "expand", "lua", "gsub", "rep", "sub", "reverse", "quote", "lower", "upper", "expr", "load",
    "basename", "dirname", "suffix", "getenv",
];

/// Whether a line carries arbitrary generation: a generation
/// builtin, a shell macro, an expression, or a constructed
/// invocation name (`%{%{o}}`).
fn carries_generation(text: &str) -> Option<String> {
    if text.contains("%[") || text.contains("%(") {
        return Some("%[".to_owned());
    }
    if text.contains("%{%") || text.contains("%{?%") || text.contains("%{!%") {
        return Some("%{".to_owned());
    }
    invoked_macro_names(text)
        .into_iter()
        .find(|name| GENERATION_BUILTINS.contains(&name.as_str()))
}

/// A macro body with invocation spans removed, so a section
/// name spliced around an invocation (`%change%{nil}log`)
/// reads as the section it expands to.
fn spliced_body(body: &str) -> String {
    let bytes = body.as_bytes();
    let mut out = String::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && bytes.get(index + 1) == Some(&b'{') {
            index += 1;
            let mut depth = 0usize;
            while index < bytes.len() {
                match bytes[index] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            index += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                index += 1;
            }
            continue;
        }
        if body[index..].starts_with("%nil")
            && !body[index + 4..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        {
            index += 4;
            continue;
        }
        out.push(bytes[index] as char);
        index += 1;
    }
    out
}

/// Whether a macro body can introduce a `%changelog` section
/// when invoked: the section name itself (`%%changelog` in a
/// body expands to the section, as stock reads it), a spliced
/// section name, an include, a tainted macro, or arbitrary
/// generation whose output cannot be ruled out.
fn macro_body_tainted(body: &str, tainted: &HashMap<String, bool>) -> bool {
    if body.to_ascii_lowercase().contains("%changelog")
        || spliced_body(body)
            .to_ascii_lowercase()
            .contains("%changelog")
        || carries_generation(body).is_some()
    {
        return true;
    }
    invoked_macro_names(body)
        .iter()
        .any(|name| name == "include" || tainted.get(name).copied().unwrap_or(false))
}

/// Brace definitions (`%{define:name body}` /
/// `%{global:name body}`) anywhere in a line: name and body
/// pairs to register like `%define` lines.
fn brace_definitions(trimmed: &str) -> Vec<(String, String)> {
    let mut definitions = Vec::new();
    for keyword in ["%{define:", "%{global:"] {
        let mut rest = trimmed;
        while let Some(found) = rest.find(keyword) {
            let after = &rest[found + keyword.len()..];
            let after = after.trim_start();
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let (name, body) = after.split_at(end);
            if name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
                definitions.push((
                    name.to_owned(),
                    body.trim_end_matches('}').trim().to_owned(),
                ));
            }
            rest = after;
        }
    }
    definitions
}

/// Refuse a line that can introduce a `%changelog` section the
/// literal scan cannot see: an include (the included text is
/// not in the spec), arbitrary generation, or invocation of a
/// macro defined in the spec with a tainted body.
fn check_generated_section(
    trimmed: &str,
    tainted: &HashMap<String, bool>,
) -> Result<(), BackendError> {
    if invoked_macro_names(trimmed)
        .iter()
        .any(|name| name == "include")
    {
        return Err(BackendError::Unsupported(
            "%include can introduce a %changelog section the \
             stamp cannot see; refusing"
                .into(),
        ));
    }
    if let Some(builtin) = carries_generation(trimmed) {
        return Err(BackendError::Unsupported(format!(
            "%{{{builtin}:...}} can generate a %changelog section \
             the stamp cannot see; refusing"
        )));
    }
    for name in invoked_macro_names(trimmed) {
        if name == "include" {
            return Err(BackendError::Unsupported(
                "%include can introduce a %changelog section the \
                 stamp cannot see; refusing"
                    .into(),
            ));
        }
        if tainted.get(&name).copied().unwrap_or(false) {
            return Err(BackendError::Unsupported(format!(
                "%{name} expands to a %changelog section introduced \
                 by macro definition; refusing"
            )));
        }
    }
    Ok(())
}

/// The stamped text must be rpm changelog body text: entry
/// headings first, no line that could open a spec section.
fn validate_changelog_text(changelog: &str) -> Result<(), BackendError> {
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

/// The `%word` a line opens with, and what follows the word.
/// `%%` content and other non-word `%` lines (`%{...}`, `%_x`)
/// are not directives and return `None`.
fn directive_name(trimmed: &str) -> Option<(&str, &str)> {
    let rest = trimmed.strip_prefix('%')?;
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    if name.starts_with(|c: char| c.is_ascii_alphabetic()) {
        Some((name, tail))
    } else {
        None
    }
}

/// Section headers that end the old `%changelog` section:
/// the section names rpm itself treats as boundaries, matched
/// case-insensitively as rpm matches them (`%Files`, `%POST`),
/// (`%verify` is a `%files` directive, not a section;
/// `%verifyscript` and the legacy trigger forms are).
/// A header name must be followed by whitespace (options are
/// spaced: `%post -n`, `%files -f`) or the end of the line; a
/// glued dash (`%files-foo`) is changelog text to rpm, not a
/// header.
fn is_section_header(name: &str, rest: &str) -> bool {
    const SECTION_HEADERS: &[&str] = &[
        "description",
        "package",
        "prep",
        "conf",
        "build",
        "install",
        "check",
        "clean",
        "generate_buildrequires",
        "files",
        "changelog",
        "sourcelist",
        "patchlist",
        "verifyscript",
        "sepolicy",
        "pre",
        "post",
        "preun",
        "postun",
        "pretrans",
        "posttrans",
        "preuntrans",
        "postuntrans",
        "trigger",
        "triggerprein",
        "triggerin",
        "triggerun",
        "triggerpostun",
        "filetrigger",
        "filetriggerin",
        "filetriggerun",
        "filetriggerpostun",
        "transfiletrigger",
        "transfiletriggerin",
        "transfiletriggerun",
        "transfiletriggerpostun",
    ];
    SECTION_HEADERS
        .iter()
        .any(|header| header.eq_ignore_ascii_case(name))
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
}

/// `Some(rest)` when the line is a `%changelog` section line,
/// with whatever follows the section name. rpm section names
/// are case-insensitive, so `%Changelog` is the section too.
fn changelog_section_args(trimmed: &str) -> Option<&str> {
    let (name, rest) = directive_name(trimmed)?;
    if name.eq_ignore_ascii_case("changelog")
        && (rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace()))
    {
        Some(rest)
    } else {
        None
    }
}

/// A `%changelog` header the stamp cannot recognise as the
/// section: glued to a macro (`%changelog%{?foo}`) or behind
/// one (`%{?foo}%changelog`). Keeping it would retain the old
/// entries beside the stamped section, so it refuses. Plain
/// mentions (`%define x %changelog`, `%%changelog` content,
/// body text) are not headers.
fn is_unrecognised_changelog_header(trimmed: &str) -> bool {
    // A recognised section line (any case) is replaced by the
    // caller; only a glued form (`%changelog%{?foo}`,
    // `%Changelog-foo`) is unreplaceable.
    if changelog_section_args(trimmed).is_some() {
        return false;
    }
    if let Some((name, _)) = directive_name(trimmed)
        && name.eq_ignore_ascii_case("changelog")
    {
        return true;
    }
    // A macro line naming `%changelog` (`%nil%changelog`,
    // `%{expand:%%changelog}`, `%{?foo:%changelog}`) can
    // generate the section; macro definitions and comments
    // merely mentioning it cannot.
    let lowered = trimmed.to_ascii_lowercase();
    trimmed.starts_with('%')
        && !trimmed.starts_with("%%")
        && (lowered.contains("%changelog") || lowered.contains("%%changelog"))
        && !matches!(
            directive_name(trimmed).map(|(name, _)| name),
            Some("define" | "global" | "undefine" | "dnl")
        )
}

fn is_conditional_open(trimmed: &str) -> bool {
    ["%ifarch", "%ifnarch", "%ifos", "%ifnos", "%if"]
        .iter()
        .any(|name| {
            trimmed
                .strip_prefix(name)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = "Name: demo\nVersion: 1\nRelease: 1\n\n\
                        %description\ndemo\n\n\
                        %changelog\n* Mon Jan 01 2024 old@example.com\n- old entry\n";
    const CHANGELOG: &str = "* Mon Dec  1 2025 a@example.com\n- fix thing\n";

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
        assert!(bare.ends_with("%changelog\n* Mon Dec  1 2025 a@example.com\n- fix thing\n"));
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
                "%include inside %changelog",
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
                "inside %changelog",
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
            assert!(error.to_string().contains(needle), "{error}");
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

}
