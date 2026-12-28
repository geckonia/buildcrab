//! Buildconfig (prjconf-style) parsing as typed data.
//!
//! A buildconfig carries the distro environment for a build:
//! macro definitions plus solver and root-preparation hints.
//! Unknown directives fail closed as
//! [`BackendError::Unsupported`] naming the directive, never
//! silently dropped. Token-level validity is the solver's and
//! `rpmbuild`'s call; this parser checks directive shape only.

use buildcrab_core::backend::BackendError;
use opensuse_spec_model::spec::{is_macro_name, is_rpm_whitespace};

use crate::rpm::config::{MacroSet, RpmConfig};

/// `Substitute: package replacement…` — replace one package with
/// others when solving build dependencies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Substitute {
    pub package: String,
    pub replacements: Vec<String>,
}

/// Parsed buildconfig.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildConfig {
    pub macros: MacroSet,
    pub substitutes: Vec<Substitute>,
    pub prefer: Vec<String>,
    /// Each entry is one `Conflict:` group of packages that must
    /// not be installed together.
    pub conflicts: Vec<Vec<String>>,
    pub support: Vec<String>,
    pub ignore: Vec<String>,
    pub vm_install: Vec<String>,
    pub preinstall: Vec<String>,
    pub runscripts: Vec<String>,
    pub expand_flags: Vec<String>,
    pub keep: Vec<String>,
    pub release: Option<String>,
    pub pattern_type: Option<String>,
    pub required_for_build: Vec<String>,
    /// `FileProvides: path package` pairs.
    pub file_provides: Vec<(String, String)>,
    pub export_filter: Vec<String>,
    pub publish_flags: Vec<String>,
    /// Each entry is one `Order:` group: packages in build order.
    pub order: Vec<Vec<String>>,
    /// `Binarytype:` value, e.g. `rpm`.
    pub binary_type: Option<String>,
    /// Each entry is one `Constraint:` token group.
    pub constraints: Vec<Vec<String>>,
    /// `Type:` build recipe type, e.g. `spec`.
    pub recipe_type: Option<String>,
    /// `BuildFlags:` tokens, `FLAG` or `FLAG:VALUE`.
    pub build_flags: Vec<String>,
    /// `Optflags: <arch> <flags>` pairs in order; `*` is the
    /// all-arch entry.
    pub optflags: Vec<(String, String)>,
    /// `Target:` rpm target triple for the selected arch.
    pub target: Option<String>,
    /// `Required:` packages the solver must include.
    pub required: Vec<String>,
    /// `RepoType:` repository type token.
    pub repo_type: Option<String>,
    /// `RepoURL:` repository URLs in order.
    pub repo_urls: Vec<String>,
    /// `RegistryURL:` container registry URL.
    pub registry_url: Option<String>,
}

/// Solver/root hints a buildconfig contributes, separated from
/// the macro environment that merges into [`RpmConfig`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SolverHints {
    pub substitutes: Vec<Substitute>,
    pub prefer: Vec<String>,
    pub conflicts: Vec<Vec<String>>,
    pub support: Vec<String>,
    pub ignore: Vec<String>,
    pub vm_install: Vec<String>,
    pub preinstall: Vec<String>,
    pub runscripts: Vec<String>,
    pub expand_flags: Vec<String>,
    pub keep: Vec<String>,
    pub release: Option<String>,
    pub pattern_type: Option<String>,
    pub required_for_build: Vec<String>,
    pub file_provides: Vec<(String, String)>,
    pub export_filter: Vec<String>,
    pub publish_flags: Vec<String>,
    pub order: Vec<Vec<String>>,
    pub binary_type: Option<String>,
    pub constraints: Vec<Vec<String>>,
    pub recipe_type: Option<String>,
    pub build_flags: Vec<String>,
    pub optflags: Vec<(String, String)>,
    pub target: Option<String>,
    pub required: Vec<String>,
    pub repo_type: Option<String>,
    pub repo_urls: Vec<String>,
    pub registry_url: Option<String>,
}

fn tokens(directive: &str, value: &str, line_number: usize) -> Result<Vec<String>, BackendError> {
    let tokens: Vec<String> = value
        .split(is_rpm_whitespace)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect();
    if tokens.is_empty() {
        return Err(BackendError::InvalidRecipe(format!(
            "buildconfig line {line_number}: {directive}: needs at least one value"
        )));
    }
    Ok(tokens)
}

struct Conditional {
    parent_active: bool,
    active: bool,
    /// A branch of this conditional already selected, so
    /// later %elif/%else branches stay inactive.
    taken: bool,
    seen_else: bool,
}

/// The conditional directive a `%`-line carries, if any: the
/// directive name and the rest of the line. Every conditional
/// form is recognised here — tab separators included — so an
/// unmodelled sibling can never be skipped as a macro line
/// and silently drop its branch or corrupt the nesting.
fn conditional_directive(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix('%')?;
    let name_len = rest
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(rest.len());
    let (name, rest) = rest.split_at(name_len);
    // The boundary after a conditional name is ASCII
    // whitespace or end of line; a glued non-ASCII
    // separator is not a conditional rpm recognises, and
    // treating it as one lets negation invent a branch.
    if !rest.is_empty() && !rest.starts_with(|c: char| is_rpm_whitespace(c)) {
        return None;
    }
    match name {
        "if" | "ifarch" | "ifnarch" | "ifos" | "ifnos" | "elif" | "elifarch" | "elifnarch"
        | "elifos" | "elifnos" | "else" | "endif" => {
            Some((name, rest.trim_matches(is_rpm_whitespace)))
        }
        _ => None,
    }
}

/// `%else`/`%endif` take no argument; a trailing comment is
/// the same directive, trailing junk refuses.
fn check_no_argument(name: &str, rest: &str, line_number: usize) -> Result<(), BackendError> {
    if rest.is_empty() || rest.starts_with('#') {
        return Ok(());
    }
    Err(BackendError::InvalidRecipe(format!(
        "buildconfig line {line_number}: %{name} takes no argument"
    )))
}

fn eval_ifos(list: &str, line_number: usize) -> Result<bool, BackendError> {
    // The engine builds on Linux only; %ifos selects on that.
    let mut seen = false;
    for token in list.split(is_rpm_whitespace).filter(|t| !t.is_empty()) {
        seen = true;
        if token.starts_with('%') {
            return Err(BackendError::Unsupported(format!(
                "buildconfig line {line_number}: unmodelled %ifos macro; refusing"
            )));
        }
        if token == "linux" {
            return Ok(true);
        }
    }
    if !seen {
        return Err(BackendError::InvalidRecipe(format!(
            "buildconfig line {line_number}: %ifos needs an OS list"
        )));
    }
    Ok(false)
}

fn expand_condition_operand(
    operand: &str,
    macros: &MacroSet,
    line_number: usize,
) -> Result<String, BackendError> {
    let unsupported = || {
        BackendError::Unsupported(format!(
            "buildconfig line {line_number}: unmodelled %if expression; refusing"
        ))
    };
    let Some(inner) = operand
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return Err(unsupported());
    };
    if let Some(rest) = inner.strip_prefix("%{sub ") {
        let Some(rest) = rest.strip_suffix('}') else {
            return Err(unsupported());
        };
        let fields: Vec<&str> = rest
            .split(is_rpm_whitespace)
            .filter(|t| !t.is_empty())
            .collect();
        let [name, start, len] = fields.as_slice() else {
            return Err(unsupported());
        };
        let Some(name) = name.strip_prefix('%') else {
            return Err(unsupported());
        };
        let (Ok(start), Ok(len)) = (start.parse::<usize>(), len.parse::<usize>()) else {
            return Err(unsupported());
        };
        if start == 0 {
            return Err(unsupported());
        }
        let value = macros.get(name).ok_or_else(unsupported)?;
        return Ok(value.chars().skip(start - 1).take(len).collect::<String>());
    }
    if let Some(name) = inner
        .strip_prefix("%{")
        .and_then(|rest| rest.strip_suffix('}'))
        .or_else(|| inner.strip_prefix('%'))
    {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(unsupported());
        }
        return macros.get(name).map(str::to_owned).ok_or_else(unsupported);
    }
    if inner.contains('%') {
        return Err(unsupported());
    }
    Ok(inner.to_owned())
}

fn eval_if(expression: &str, macros: &MacroSet, line_number: usize) -> Result<bool, BackendError> {
    let unsupported = || {
        BackendError::Unsupported(format!(
            "buildconfig line {line_number}: unmodelled %if expression; refusing"
        ))
    };
    // The definedness shape prjconf writes for project
    // identity macros: `0%{?name}` expands to 0 when the
    // macro is undefined and to 0<value> when it is defined,
    // so a numeric value selects the branch. A non-numeric
    // value is not this shape and refuses.
    if let Some(name) = expression
        .strip_prefix("0%{?")
        .and_then(|rest| rest.strip_suffix('}'))
    {
        if !is_macro_name(name) {
            return Err(unsupported());
        }
        // A defined macro whose value is not modelled
        // (continued definition) refuses instead of
        // reading as undefined.
        let value = match macros.get(name) {
            Some(value) => value,
            None if macros.is_defined(name) => {
                return Err(unsupported());
            }
            None => "",
        };
        return format!("0{value}")
            .parse::<i64>()
            .map(|number| number != 0)
            .map_err(|_| unsupported());
    }
    // The prjconf conditional shape: quoted comparisons joined
    // by || or &&. Anything else refuses instead of guessing.
    for or_part in expression.split("||") {
        let mut all = true;
        for comparison in or_part.split("&&") {
            let comparison = comparison.trim_matches(is_rpm_whitespace);
            let (lhs, rhs, equal) = if let Some((lhs, rhs)) = comparison.split_once("==") {
                (
                    lhs.trim_matches(is_rpm_whitespace),
                    rhs.trim_matches(is_rpm_whitespace),
                    true,
                )
            } else if let Some((lhs, rhs)) = comparison.split_once("!=") {
                (
                    lhs.trim_matches(is_rpm_whitespace),
                    rhs.trim_matches(is_rpm_whitespace),
                    false,
                )
            } else {
                return Err(unsupported());
            };
            let lhs = expand_condition_operand(lhs, macros, line_number)?;
            let rhs = expand_condition_operand(rhs, macros, line_number)?;
            if (lhs == rhs) != equal {
                all = false;
            }
        }
        if all {
            return Ok(true);
        }
    }
    Ok(false)
}

fn eval_ifarch(list: &str, arch: &str, line_number: usize) -> Result<bool, BackendError> {
    if !list.split(is_rpm_whitespace).any(|t| !t.is_empty()) {
        return Err(BackendError::InvalidRecipe(format!(
            "buildconfig line {line_number}: arch conditional needs an arch list"
        )));
    }
    for token in list.split(is_rpm_whitespace).filter(|t| !t.is_empty()) {
        let matches = match token {
            "%ix86" => matches!(arch, "i386" | "i486" | "i586" | "i686"),
            "%arm" => matches!(arch, "armv6l" | "armv6hl" | "armv7l" | "armv7hl"),
            _ if token.starts_with('%') => {
                return Err(BackendError::Unsupported(format!(
                    "buildconfig line {line_number}: unmodelled %ifarch macro; refusing"
                )));
            }
            _ => token == arch,
        };
        if matches {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Parse buildconfig text without a target architecture.
/// Directive names are case-insensitive; the `Macros:` …
/// `:Macros` block is macro-file content. Arch conditionals
/// refuse: selecting a branch arch-blind would silently drop
/// the other branch's directives.
pub fn parse_buildconfig(text: &str) -> Result<BuildConfig, BackendError> {
    parse_buildconfig_for_arch(text, "")
}

/// Parse buildconfig text for one target architecture:
/// `%if`/`%elif`/`%else`/`%endif`, the arch forms
/// (`%ifarch`/`%ifnarch`/`%elifarch`), and the OS forms
/// (`%ifos`/`%ifnos`/`%elifos`, selecting on Linux) select
/// the active directives and macro blocks, evaluating only
/// the quoted-comparison shape prjconf carries. Every
/// conditional directive is recognised in every branch, so
/// an unmodelled form refuses instead of guessing which
/// branch the solver took or dropping the selected one.
pub fn parse_buildconfig_for_arch(text: &str, arch: &str) -> Result<BuildConfig, BackendError> {
    let mut config = BuildConfig::default();
    let mut conditionals: Vec<Conditional> = Vec::new();
    let mut lines = text.lines().enumerate().peekable();
    while let Some((index, raw_line)) = lines.next() {
        let line_number = index + 1;
        let line = raw_line.trim_matches(is_rpm_whitespace);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let active = conditionals.iter().all(|cond| cond.active);
        if let Some((name, rest)) = conditional_directive(line) {
            let arch_conditional = matches!(name, "ifarch" | "ifnarch" | "elifarch" | "elifnarch");
            if arch.is_empty() && arch_conditional {
                return Err(BackendError::Unsupported(format!(
                    "buildconfig line {line_number}: arch conditional without a target \
                     architecture; refusing to select a branch arch-blind"
                )));
            }
            // Whether this directive's own condition holds.
            // Evaluated only when the branch can still select:
            // a taken or parent-inactive branch cannot, and
            // rpm does not evaluate its condition either.
            let evaluate = |can_select: bool, macros: &MacroSet| -> Result<bool, BackendError> {
                if !can_select {
                    return Ok(false);
                }
                match name {
                    "if" | "elif" => {
                        if rest.is_empty() {
                            return Err(BackendError::InvalidRecipe(format!(
                                "buildconfig line {line_number}: %{name} needs an expression"
                            )));
                        }
                        eval_if(rest, macros, line_number)
                    }
                    "ifarch" | "elifarch" => eval_ifarch(rest, arch, line_number),
                    "ifnarch" | "elifnarch" => Ok(!eval_ifarch(rest, arch, line_number)?),
                    "ifos" | "elifos" => eval_ifos(rest, line_number),
                    "ifnos" | "elifnos" => Ok(!eval_ifos(rest, line_number)?),
                    _ => unreachable!("else/endif carry no condition"),
                }
            };
            match name {
                "if" | "ifarch" | "ifnarch" | "ifos" | "ifnos" => {
                    let selected = evaluate(active, &config.macros)?;
                    conditionals.push(Conditional {
                        parent_active: active,
                        active: active && selected,
                        taken: active && selected,
                        seen_else: false,
                    });
                }
                "elif" | "elifarch" | "elifnarch" | "elifos" | "elifnos" => {
                    let Some(cond) = conditionals.last() else {
                        return Err(BackendError::InvalidRecipe(format!(
                            "buildconfig line {line_number}: %{name} without %if"
                        )));
                    };
                    if cond.seen_else {
                        return Err(BackendError::InvalidRecipe(format!(
                            "buildconfig line {line_number}: %{name} after %else"
                        )));
                    }
                    let can_select = cond.parent_active && !cond.taken;
                    let selected = evaluate(can_select, &config.macros)?;
                    let cond = conditionals.last_mut().expect("checked above");
                    cond.active = can_select && selected;
                    cond.taken = cond.taken || cond.active;
                }
                "else" => {
                    check_no_argument(name, rest, line_number)?;
                    let Some(cond) = conditionals.last_mut() else {
                        return Err(BackendError::InvalidRecipe(format!(
                            "buildconfig line {line_number}: %else without %if"
                        )));
                    };
                    if cond.seen_else {
                        return Err(BackendError::InvalidRecipe(format!(
                            "buildconfig line {line_number}: duplicate %else"
                        )));
                    }
                    cond.seen_else = true;
                    cond.active = cond.parent_active && !cond.taken;
                    cond.taken = cond.taken || cond.active;
                }
                "endif" => {
                    check_no_argument(name, rest, line_number)?;
                    if conditionals.pop().is_none() {
                        return Err(BackendError::InvalidRecipe(format!(
                            "buildconfig line {line_number}: %endif without %if"
                        )));
                    }
                }
                _ => unreachable!("conditional_directive names are matched above"),
            }
            continue;
        }
        if line.starts_with('%') {
            if !active {
                continue;
            }
            // %define/%global/%undefine outside a Macros block
            // are macro environment, in order.
            let macros = MacroSet::parse_rpmmacros(line).map_err(|error| {
                BackendError::InvalidRecipe(format!("buildconfig line {line_number}: {error}"))
            })?;
            config.macros.merge(&macros);
            continue;
        }
        if line.eq_ignore_ascii_case("Macros:") {
            let mut block = String::new();
            for (_, block_line) in lines.by_ref() {
                if block_line
                    .trim_matches(is_rpm_whitespace)
                    .eq_ignore_ascii_case(":Macros")
                {
                    break;
                }
                block.push_str(block_line);
                block.push('\n');
            }
            // An unclosed block at end of file is the shape
            // the scheduler generates: concatconfigs appends
            // the final Macros: block without :Macros, and
            // obs-build reads it to EOF.
            let macros = MacroSet::parse_rpmmacros(&block).map_err(|error| {
                BackendError::InvalidRecipe(format!(
                    "buildconfig Macros: block at line {line_number}: {error}"
                ))
            })?;
            if active {
                config.macros.merge(&macros);
            }
            continue;
        }
        if !active {
            continue;
        }
        let Some((directive, value)) = line.split_once(':') else {
            return Err(BackendError::InvalidRecipe(format!(
                "buildconfig line {line_number}: not a directive"
            )));
        };
        let value = value.trim_matches(is_rpm_whitespace);
        match directive.to_ascii_lowercase().as_str() {
            "substitute" => {
                let tokens = tokens(directive, value, line_number)?;
                // One token substitutes the package with
                // nothing (removes it from the build set).
                if tokens.is_empty() {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: Substitute: needs a package"
                    )));
                }
                config.substitutes.push(Substitute {
                    package: tokens[0].clone(),
                    replacements: tokens[1..].to_vec(),
                });
            }
            "prefer" => config.prefer.extend(tokens(directive, value, line_number)?),
            "support" => config
                .support
                .extend(tokens(directive, value, line_number)?),
            "ignore" => config.ignore.extend(tokens(directive, value, line_number)?),
            "vminstall" => config
                .vm_install
                .extend(tokens(directive, value, line_number)?),
            "preinstall" => config
                .preinstall
                .extend(tokens(directive, value, line_number)?),
            "runscripts" => config
                .runscripts
                .extend(tokens(directive, value, line_number)?),
            "requiredforbuild" => {
                config
                    .required_for_build
                    .extend(tokens(directive, value, line_number)?)
            }
            "expandflags" => config
                .expand_flags
                .extend(tokens(directive, value, line_number)?),
            "publishflags" => config
                .publish_flags
                .extend(tokens(directive, value, line_number)?),
            "buildflags" => config
                .build_flags
                .extend(tokens(directive, value, line_number)?),
            "keep" => config.keep.extend(tokens(directive, value, line_number)?),
            "exportfilter" => config
                .export_filter
                .extend(tokens(directive, value, line_number)?),
            "conflict" | "order" | "constraint" => {
                let mut tokens = tokens(directive, value, line_number)?;
                // Conflict:/Order: also carry the pair
                // colon-joined in one token (Order:
                // user-setup:base-files is the stock Debian
                // prjconf spelling). Constraint: takes a
                // colon-separated selector plus a string, so a
                // single token there stays one value and fails
                // the two-value guard below.
                if (directive.eq_ignore_ascii_case("conflict")
                    || directive.eq_ignore_ascii_case("order"))
                    && tokens.len() == 1
                    && let Some((left, right)) = tokens[0].split_once(':')
                    && !left.is_empty()
                    && !right.is_empty()
                {
                    tokens = vec![left.to_owned(), right.to_owned()];
                }
                if tokens.len() < 2 {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: {directive}: needs at least two values"
                    )));
                }
                match directive.to_ascii_lowercase().as_str() {
                    "conflict" => config.conflicts.push(tokens),
                    "order" => config.order.push(tokens),
                    _ => config.constraints.push(tokens),
                }
            }
            "release" | "binarytype" | "type" => {
                let tokens = tokens(directive, value, line_number)?;
                // Release also carries the spec: qualifier
                // Leap writes beside the template
                // (`Release: <CI_CNT>.<B_CNT> spec:lp160...`);
                // the pair is stored joined so render and
                // settings keep both. Any other second token
                // refuses.
                // Both halves are release templates: counter
                // placeholders, digits, dots and a distro
                // prefix; anything else (empty spec: part,
                // path shapes) refuses.
                let template = |part: &str| {
                    !part.is_empty()
                        && part.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '.' | '<' | '>' | '_' | '-')
                        })
                };
                let release_pair = directive.eq_ignore_ascii_case("release")
                    && tokens.len() == 2
                    && template(&tokens[0])
                    && tokens[1].strip_prefix("spec:").is_some_and(template);
                if tokens.len() != 1 && !release_pair {
                    // Release alone admits the optional
                    // spec: qualifier beside the template;
                    // name that form instead of the
                    // single-value message Type/Binarytype
                    // keep.
                    if directive.eq_ignore_ascii_case("release") {
                        return Err(BackendError::InvalidRecipe(format!(
                            "buildconfig line {line_number}: {directive}: takes one value, optionally followed by a spec:<template> qualifier"
                        )));
                    }
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: {directive}: takes one value"
                    )));
                }
                let slot = match directive.to_ascii_lowercase().as_str() {
                    "release" => &mut config.release,
                    "type" => &mut config.recipe_type,
                    _ => &mut config.binary_type,
                };
                if slot.is_some() {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: duplicate {directive}: directive"
                    )));
                }
                *slot = Some(tokens.join(" "));
            }
            "patterntype" => {
                if config.pattern_type.is_some() {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: duplicate {directive}: directive"
                    )));
                }
                config.pattern_type = Some(tokens(directive, value, line_number)?.join(" "));
            }
            "fileprovides" => {
                let tokens = tokens(directive, value, line_number)?;
                if tokens.len() < 2 || !tokens[0].starts_with('/') {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: FileProvides: takes an absolute path and packages"
                    )));
                }
                for package in &tokens[1..] {
                    config
                        .file_provides
                        .push((tokens[0].clone(), package.clone()));
                }
            }
            "optflags" => {
                let (arch, flags) = match value.split_once(is_rpm_whitespace) {
                    Some((arch, flags)) => (arch, flags.trim_matches(is_rpm_whitespace)),
                    None => (value, ""),
                };
                if arch.is_empty() {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: Optflags: needs an arch"
                    )));
                }
                config.optflags.push((arch.to_owned(), flags.to_owned()));
            }
            "required" => config
                .required
                .extend(tokens(directive, value, line_number)?),
            "repourl" => {
                let tokens = tokens(directive, value, line_number)?;
                if tokens.len() != 1 {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: RepoURL: takes one value"
                    )));
                }
                config.repo_urls.extend(tokens);
            }
            "target" | "repotype" | "registryurl" => {
                let tokens = tokens(directive, value, line_number)?;
                if tokens.len() != 1 {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: {directive}: takes one value"
                    )));
                }
                let slot = match directive.to_ascii_lowercase().as_str() {
                    "target" => &mut config.target,
                    "repotype" => &mut config.repo_type,
                    _ => &mut config.registry_url,
                };
                if slot.is_some() {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: duplicate {directive}: directive"
                    )));
                }
                *slot = tokens.into_iter().next();
            }
            _ => {
                return Err(BackendError::Unsupported(format!(
                    "buildconfig line {line_number}: unknown directive; refusing to drop it"
                )));
            }
        }
    }
    if !conditionals.is_empty() {
        return Err(BackendError::InvalidRecipe(
            "buildconfig conditional is not closed by %endif".to_owned(),
        ));
    }
    Ok(config)
}

impl BuildConfig {
    /// Canonical rendering; parsing it returns the same config.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let mut list = |directive: &str, values: &[String]| {
            if !values.is_empty() {
                out.push_str(directive);
                out.push_str(": ");
                out.push_str(&values.join(" "));
                out.push('\n');
            }
        };
        for substitute in &self.substitutes {
            let mut values = vec![substitute.package.clone()];
            values.extend(substitute.replacements.iter().cloned());
            list("Substitute", &values);
        }
        list("Prefer", &self.prefer);
        for group in &self.conflicts {
            list("Conflict", group);
        }
        list("Support", &self.support);
        list("Ignore", &self.ignore);
        list("VMinstall", &self.vm_install);
        list("Preinstall", &self.preinstall);
        list("Runscripts", &self.runscripts);
        list("ExpandFlags", &self.expand_flags);
        list("Keep", &self.keep);
        if let Some(release) = &self.release {
            list("Release", std::slice::from_ref(release));
        }
        if let Some(pattern_type) = &self.pattern_type {
            list("Patterntype", std::slice::from_ref(pattern_type));
        }
        list("Requiredforbuild", &self.required_for_build);
        for (path, package) in &self.file_provides {
            list("FileProvides", &[path.clone(), package.clone()]);
        }
        list("ExportFilter", &self.export_filter);
        list("PublishFlags", &self.publish_flags);
        for group in &self.order {
            list("Order", group);
        }
        if let Some(binary_type) = &self.binary_type {
            list("Binarytype", std::slice::from_ref(binary_type));
        }
        for group in &self.constraints {
            list("Constraint", group);
        }
        if let Some(recipe_type) = &self.recipe_type {
            list("Type", std::slice::from_ref(recipe_type));
        }
        list("BuildFlags", &self.build_flags);
        for (arch, flags) in &self.optflags {
            if flags.is_empty() {
                list("Optflags", std::slice::from_ref(arch));
            } else {
                list("Optflags", &[arch.clone(), flags.clone()]);
            }
        }
        if let Some(target) = &self.target {
            list("Target", std::slice::from_ref(target));
        }
        list("Required", &self.required);
        if let Some(repo_type) = &self.repo_type {
            list("RepoType", std::slice::from_ref(repo_type));
        }
        for url in &self.repo_urls {
            list("RepoURL", std::slice::from_ref(url));
        }
        if let Some(url) = &self.registry_url {
            list("RegistryURL", std::slice::from_ref(url));
        }
        if !self.macros.is_empty() {
            out.push_str("Macros:\n");
            out.push_str(&self.macros.render_macro_lines());
            out.push_str(":Macros\n");
        }
        out
    }

    /// The solver/root hints, without the macro environment.
    pub fn solver_hints(&self) -> SolverHints {
        SolverHints {
            substitutes: self.substitutes.clone(),
            prefer: self.prefer.clone(),
            conflicts: self.conflicts.clone(),
            support: self.support.clone(),
            ignore: self.ignore.clone(),
            vm_install: self.vm_install.clone(),
            preinstall: self.preinstall.clone(),
            runscripts: self.runscripts.clone(),
            expand_flags: self.expand_flags.clone(),
            keep: self.keep.clone(),
            release: self.release.clone(),
            pattern_type: self.pattern_type.clone(),
            required_for_build: self.required_for_build.clone(),
            file_provides: self.file_provides.clone(),
            export_filter: self.export_filter.clone(),
            publish_flags: self.publish_flags.clone(),
            order: self.order.clone(),
            binary_type: self.binary_type.clone(),
            constraints: self.constraints.clone(),
            recipe_type: self.recipe_type.clone(),
            build_flags: self.build_flags.clone(),
            optflags: self.optflags.clone(),
            target: self.target.clone(),
            required: self.required.clone(),
            repo_type: self.repo_type.clone(),
            repo_urls: self.repo_urls.clone(),
            registry_url: self.registry_url.clone(),
        }
    }
}

/// Merge a buildconfig's macros into the backend config and
/// return its solver/root hints for the caller.
pub fn apply_buildconfig(config: &mut RpmConfig, buildconfig: &BuildConfig) -> SolverHints {
    config.macros_mut().merge(&buildconfig.macros);
    buildconfig.solver_hints()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "\
# distro environment
Substitute: gcc gcc13
Prefer: perl-DBI
Support: rpm-build
Preinstall: filesystem
Runscripts: glibc
Release: 1.<CI_CNT>
Binarytype: rpm
Type: spec
BuildFlags: --with docs
Macros:
%dist .example
%global flavor plain
:Macros
";

    #[test]
    fn parses_and_round_trips() {
        let config = parse_buildconfig(CONFIG).unwrap();
        assert_eq!(config.substitutes[0].package, "gcc");
        assert_eq!(config.macros.get("dist"), Some(".example"));
        assert_eq!(config.release.as_deref(), Some("1.<CI_CNT>"));
        // Macros render normalized to macro-file syntax;
        // the rendered config round-trips exactly.
        let rendered = config.render();
        let reparsed = parse_buildconfig(&rendered).unwrap();
        assert_eq!(reparsed.render(), rendered);
    }

    #[test]
    fn parses_worker_buildconfig_conditionals_and_directives() {
        // The shape bs_worker writes to .build.config: project
        // and repository defines, conditional solver directives
        // and macro blocks, arch conditionals, and the
        // repository/optflags directives a real prjconf carries.
        let text = "\
%define _project buildcrab:stage2\n\
%define _repository standard\n\
%if \"%_project\" == \"openSUSE:Factory\"\n\
Macros:\n\
%distribution openSUSE Tumbleweed\n\
:Macros\n\
%else\n\
Macros:\n\
%distribution buildcrab:stage2\n\
:Macros\n\
%endif\n\
%if \"%_repository\" != \"ports\"\n\
Prefer: dummy-release\n\
%endif\n\
%ifarch x86_64\n\
Optflags: x86_64 -fcf-protection\n\
%endif\n\
%ifarch aarch64\n\
Target: aarch64-suse-linux\n\
%endif\n\
Optflags: * -O2 -Wall\n\
Required: rpm-build\n\
RepoType: rpm-md:sha512:filelists-ext\n\
RepoURL: https://download.opensuse.org/tumbleweed/repo/oss\n\
RegistryURL: https://registry.opensuse.org\n\
%define suse_version 1699\n\
%define is_opensuse 1\n\
%global qemu_tools %nil\n\
%undefine _with_ruby34\n";
        let config = parse_buildconfig_for_arch(text, "x86_64").unwrap();
        assert_eq!(config.macros.get("_project"), Some("buildcrab:stage2"));
        assert_eq!(config.macros.get("distribution"), Some("buildcrab:stage2"));
        assert_eq!(config.macros.get("suse_version"), Some("1699"));
        assert_eq!(config.prefer, ["dummy-release"]);
        assert_eq!(
            config.optflags,
            [
                ("x86_64".to_owned(), "-fcf-protection".to_owned()),
                ("*".to_owned(), "-O2 -Wall".to_owned()),
            ]
        );
        assert_eq!(config.target, None);
        assert_eq!(config.required, ["rpm-build"]);
        assert_eq!(
            config.repo_type.as_deref(),
            Some("rpm-md:sha512:filelists-ext")
        );
        assert_eq!(
            config.repo_urls,
            ["https://download.opensuse.org/tumbleweed/repo/oss"]
        );
        assert_eq!(
            config.registry_url.as_deref(),
            Some("https://registry.opensuse.org")
        );
        // The definedness shape selects on the identity
        // macro the worker spelling defines, and the Leap
        // Release pair keeps its spec: qualifier.
        let leap = parse_buildconfig_for_arch(
            "%define _is_in_project 1\n\
             %if 0%{?is_stage_project}\n\
             Release: <CI_CNT>.<B_CNT> spec:lp160.999999.<CI_CNT>.<B_CNT>\n\
             %else\n\
             Release: <CI_CNT>.<B_CNT> spec:lp160.<CI_CNT>.<B_CNT>\n\
             %endif\n\
             %if 0%{?_is_in_project}\n\
             Prefer: dummy-release\n\
             %endif\n",
            "x86_64",
        )
        .unwrap();
        assert_eq!(
            leap.release.as_deref(),
            Some("<CI_CNT>.<B_CNT> spec:lp160.<CI_CNT>.<B_CNT>")
        );
        assert_eq!(leap.prefer, ["dummy-release"]);
        assert!(
            leap.render()
                .contains("Release: <CI_CNT>.<B_CNT> spec:lp160.<CI_CNT>.<B_CNT>")
        );
        // A non-numeric definedness value and a second
        // Release token without the qualifier refuse.
        assert!(
            parse_buildconfig_for_arch(
                "%define stage yes\n%if 0%{?stage}\nPrefer: x\n%endif\n",
                "x86_64"
            )
            .is_err()
        );
        assert!(parse_buildconfig_for_arch("Release: 1.<CI_CNT> extra\n", "x86_64").is_err());
        // Malformed Release pairs name the optional spec:
        // form; Type/Binarytype keep the single-value
        // message.
        for text in [
            "Release: 1.<CI_CNT> extra\n",
            "Release: 1.<CI_CNT> spec:\n",
            "Release: 1.<CI_CNT> spec:lp160.<CI_CNT> extra\n",
            "Release: a/b spec:lp160.1\n",
        ] {
            let error = parse_buildconfig_for_arch(text, "x86_64")
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("spec:<template> qualifier"),
                "{text:?}: {error}"
            );
        }
        for text in ["Type: rpm extra\n", "Binarytype: rpm extra\n"] {
            let error = parse_buildconfig_for_arch(text, "x86_64")
                .unwrap_err()
                .to_string();
            assert!(error.contains("takes one value"), "{text:?}: {error}");
            assert!(!error.contains("spec:"), "{text:?}: {error}");
        }
        // An unmodelled conditional refuses instead of guessing.
        assert!(parse_buildconfig_for_arch("%if 1 > 0\nPrefer: x\n%endif\n", "x86_64").is_err());
        assert!(parse_buildconfig_for_arch("%ifarch x86_64\nPrefer: x\n", "x86_64").is_err());
    }

    #[test]
    fn conditional_siblings_select_or_refuse() {
        // %elif/%elifarch/%elifos select their branch; tab
        // separators and trailing comments are the same
        // directives; trailing junk and unmodelled forms
        // refuse instead of silently dropping the branch.
        let prefer =
            |text: &str| parse_buildconfig_for_arch(text, "x86_64").map(|config| config.prefer);
        assert_eq!(
            prefer("%if \"a\" == \"b\"\nPrefer: a\n%elif \"a\" == \"a\"\nPrefer: b\n%else\nPrefer: c\n%endif\n").unwrap(),
            ["b"]
        );
        assert_eq!(
            prefer("%ifarch aarch64\nPrefer: a\n%elifarch x86_64\nPrefer: b\n%else\nPrefer: c\n%endif\n").unwrap(),
            ["b"]
        );
        assert_eq!(
            prefer("%ifos darwin\nPrefer: a\n%elifos linux\nPrefer: b\n%endif\n").unwrap(),
            ["b"]
        );
        assert_eq!(
            prefer("%ifnos linux\nPrefer: a\n%else\nPrefer: b\n%endif\n").unwrap(),
            ["b"]
        );
        assert_eq!(
            prefer("%ifarch\taarch64\nPrefer: a\n%else # other arches\nPrefer: b\n%endif # done\n")
                .unwrap(),
            ["b"]
        );
        // A taken branch stays taken through %elif/%else.
        assert_eq!(
            prefer("%if \"a\" == \"a\"\nPrefer: a\n%elif \"a\" == \"a\"\nPrefer: b\n%else\nPrefer: c\n%endif\n").unwrap(),
            ["a"]
        );
        // Nested conditionals inside an inactive branch keep
        // the nesting balanced.
        assert_eq!(
            prefer("%ifarch aarch64\n%ifos linux\nPrefer: a\n%endif\n%else\nPrefer: b\n%endif\n")
                .unwrap(),
            ["b"]
        );
        for text in [
            "%ifarch aarch64\nPrefer: a\n%else junk\nPrefer: b\n%endif\n",
            "%ifarch aarch64\nPrefer: a\n%else\nPrefer: b\n%endif junk\n",
            "%ifarch aarch64\nPrefer: a\n%elifarch\nPrefer: b\n%endif\n",
            "%elif \"a\" == \"a\"\nPrefer: b\n%endif\n",
            "%ifarch aarch64\nPrefer: a\n%else\nPrefer: b\n%elifarch x86_64\nPrefer: c\n%endif\n",
            "%ifos linux\nPrefer: a\n",
        ] {
            assert!(prefer(text).is_err(), "{text}");
        }
        // Arch conditionals refuse arch-blind in every form.
        assert!(parse_buildconfig("%ifarch\tx86_64\nPrefer: x\n%endif\n").is_err());
        assert!(
            parse_buildconfig(
                "%if \"a\" == \"b\"\nPrefer: a\n%elifarch x86_64\nPrefer: b\n%endif\n"
            )
            .is_err()
        );
    }

    #[test]
    fn ifarch_macro_families_select_and_unknown_refuses() {
        // %ix86/%arm are arch families, not literal arch
        // names: every member selects, non-members take the
        // else branch, and the negated form inverts.
        let prefer = |text: &str, arch: &str| {
            parse_buildconfig_for_arch(text, arch).map(|config| config.prefer)
        };
        for arch in ["i386", "i486", "i586", "i686"] {
            assert_eq!(
                prefer("%ifarch %ix86\nPrefer: a\n%else\nPrefer: b\n%endif\n", arch).unwrap(),
                ["a"],
                "%ix86 {arch}"
            );
            assert_eq!(
                prefer(
                    "%ifnarch %ix86\nPrefer: a\n%else\nPrefer: b\n%endif\n",
                    arch
                )
                .unwrap(),
                ["b"],
                "%ifnarch %ix86 {arch}"
            );
        }
        for arch in ["armv6l", "armv6hl", "armv7l", "armv7hl"] {
            assert_eq!(
                prefer("%ifarch %arm\nPrefer: a\n%else\nPrefer: b\n%endif\n", arch).unwrap(),
                ["a"],
                "%arm {arch}"
            );
            assert_eq!(
                prefer("%ifnarch %arm\nPrefer: a\n%else\nPrefer: b\n%endif\n", arch).unwrap(),
                ["b"],
                "%ifnarch %arm {arch}"
            );
        }
        for (text, arch, expected) in [
            (
                "%ifarch %ix86\nPrefer: a\n%else\nPrefer: b\n%endif\n",
                "x86_64",
                "b",
            ),
            (
                "%ifarch %arm\nPrefer: a\n%else\nPrefer: b\n%endif\n",
                "aarch64",
                "b",
            ),
            // A family token in a longer list still selects.
            (
                "%ifarch aarch64 %ix86\nPrefer: a\n%else\nPrefer: b\n%endif\n",
                "i686",
                "a",
            ),
            (
                "%ifarch %arm x86_64\nPrefer: a\n%else\nPrefer: b\n%endif\n",
                "armv7hl",
                "a",
            ),
            (
                "%ifarch aarch64\nPrefer: a\n%elifarch %ix86\nPrefer: b\n%else\nPrefer: c\n%endif\n",
                "i586",
                "b",
            ),
        ] {
            assert_eq!(prefer(text, arch).unwrap(), [expected], "{arch} {text:?}");
        }
        // An unmodelled %macro token refuses in every arch
        // conditional form instead of reading as a literal
        // arch name that never matches; the OS form is the
        // same.
        for text in [
            "%ifarch %unknown\nPrefer: a\n%endif\n",
            "%ifnarch %unknown\nPrefer: a\n%endif\n",
            "%ifarch aarch64\nPrefer: a\n%elifarch %unknown\nPrefer: b\n%endif\n",
            "%ifos %unknown\nPrefer: a\n%endif\n",
        ] {
            let error = prefer(text, "x86_64").unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{text:?}: {error}"
            );
        }
    }

    #[test]
    fn errors_never_echo_the_line() {
        for text in ["s3cr3tvalue\n", "S3cr3tvalue: x\n"] {
            let error = parse_buildconfig(text).unwrap_err();
            assert!(!error.to_string().contains("s3cr3tvalue"), "{error}");
            assert!(!error.to_string().contains("S3cr3tvalue"), "{error}");
            assert!(error.to_string().contains("line 1"), "{error}");
        }
    }

    #[test]
    fn unknown_directive_fails_closed() {
        // Arch-less parsing refuses arch conditionals instead
        // of silently selecting the %ifnarch branch.
        for text in [
            "%ifarch x86_64\nPrefer: x\n%endif\n",
            "%ifnarch x86_64\nPrefer: x\n%endif\n",
        ] {
            assert!(parse_buildconfig(text).is_err(), "{text}");
            assert!(parse_buildconfig_for_arch(text, "").is_err(), "{text}");
        }
        let error = parse_buildconfig("Frobnicate: yes\n").unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
        // Scheduler-generated buildconfig ends with an
        // unclosed Macros: block; EOF closes it.
        let eof_macros = parse_buildconfig("Macros:\n%dist .example\n").unwrap();
        assert_eq!(eof_macros.macros.get("dist"), Some(".example"));
        assert!(parse_buildconfig("Release: 1\nRelease: 2\n").is_err());
    }

    #[test]
    fn apply_merges_macros_and_returns_hints() {
        let buildconfig = parse_buildconfig(CONFIG).unwrap();
        let mut config = RpmConfig::default();
        let hints = apply_buildconfig(&mut config, &buildconfig);
        assert_eq!(config.macros().get("dist"), Some(".example"));
        assert_eq!(hints.prefer, ["perl-DBI"]);
    }

    const FULL: &str = "\
Substitute: gcc gcc13 gcc14
Prefer: perl-DBI
Conflict: a b
Support: rpm-build
Ignore: demo-ignore
VMinstall: filesystem
Preinstall: glibc
Runscripts: coreutils
ExpandFlags: expand-one
Keep: keep-one
Release: 1.<CI_CNT>
Patterntype: pattern-one
Requiredforbuild: required-one
FileProvides: /usr/bin/demo demo
ExportFilter: export-one
PublishFlags: publish-one
Order: first second
Binarytype: rpm
Constraint: constraint-one constraint-two
Type: spec
BuildFlags: --with docs
Macros:
%dist .example
:Macros
";

    #[test]
    fn every_directive_parses_into_its_own_field() {
        let config = parse_buildconfig(FULL).unwrap();
        assert_eq!(config.substitutes.len(), 1);
        assert_eq!(config.substitutes[0].package, "gcc");
        assert_eq!(config.substitutes[0].replacements, ["gcc13", "gcc14"]);
        assert_eq!(config.prefer, ["perl-DBI"]);
        assert_eq!(config.conflicts, [["a", "b"]]);
        assert_eq!(config.support, ["rpm-build"]);
        assert_eq!(config.ignore, ["demo-ignore"]);
        assert_eq!(config.vm_install, ["filesystem"]);
        assert_eq!(config.preinstall, ["glibc"]);
        assert_eq!(config.runscripts, ["coreutils"]);
        assert_eq!(config.expand_flags, ["expand-one"]);
        assert_eq!(config.keep, ["keep-one"]);
        assert_eq!(config.release.as_deref(), Some("1.<CI_CNT>"));
        assert_eq!(config.pattern_type.as_deref(), Some("pattern-one"));
        assert_eq!(config.required_for_build, ["required-one"]);
        assert_eq!(
            config.file_provides,
            [("/usr/bin/demo".to_owned(), "demo".to_owned())]
        );
        assert_eq!(config.export_filter, ["export-one"]);
        assert_eq!(config.publish_flags, ["publish-one"]);
        assert_eq!(config.order, [["first", "second"]]);
        assert_eq!(config.binary_type.as_deref(), Some("rpm"));
        assert_eq!(config.constraints, [["constraint-one", "constraint-two"]]);
        assert_eq!(config.recipe_type.as_deref(), Some("spec"));
        assert_eq!(config.build_flags, ["--with", "docs"]);
        assert_eq!(config.macros.get("dist"), Some(".example"));
        // Rendering carries every field back through the parser.
        assert_eq!(parse_buildconfig(&config.render()).unwrap(), config);
        // Solver hints carry the same fields, macros aside.
        let hints = config.solver_hints();
        assert_eq!(hints.substitutes, config.substitutes);
        assert_eq!(hints.prefer, config.prefer);
        assert_eq!(hints.conflicts, config.conflicts);
        assert_eq!(hints.support, config.support);
        assert_eq!(hints.ignore, config.ignore);
        assert_eq!(hints.vm_install, config.vm_install);
        assert_eq!(hints.preinstall, config.preinstall);
        assert_eq!(hints.runscripts, config.runscripts);
        assert_eq!(hints.expand_flags, config.expand_flags);
        assert_eq!(hints.keep, config.keep);
        assert_eq!(hints.release, config.release);
        assert_eq!(hints.pattern_type, config.pattern_type);
        assert_eq!(hints.required_for_build, config.required_for_build);
        assert_eq!(hints.file_provides, config.file_provides);
        assert_eq!(hints.export_filter, config.export_filter);
        assert_eq!(hints.publish_flags, config.publish_flags);
        assert_eq!(hints.order, config.order);
        assert_eq!(hints.binary_type, config.binary_type);
        assert_eq!(hints.constraints, config.constraints);
        assert_eq!(hints.recipe_type, config.recipe_type);
        assert_eq!(hints.build_flags, config.build_flags);
        // Directive names are case-insensitive.
        let lower = parse_buildconfig("prefer: x\nVMINSTALL: y\nfileprovides: /bin/x x\n").unwrap();
        assert_eq!(lower.prefer, ["x"]);
        assert_eq!(lower.vm_install, ["y"]);
        assert_eq!(lower.file_provides, [("/bin/x".to_owned(), "x".to_owned())]);
    }

    #[test]
    fn directive_shapes_fail_closed() {
        // One-token Substitute removes the package.
        let config = parse_buildconfig("Substitute: gcc\n").unwrap();
        assert_eq!(config.substitutes.len(), 1);
        assert!(config.substitutes[0].replacements.is_empty());
        // Conflict: carries the pair colon-joined in one token.
        let config = parse_buildconfig("Conflict: pkg:other\n").unwrap();
        assert_eq!(config.conflicts, [["pkg", "other"]]);
        // Patterntype joins its tokens; FileProvides maps
        // one path to several packages.
        let config =
            parse_buildconfig("Patterntype: a b\nFileProvides: /usr/bin/demo demo extra\n")
                .unwrap();
        assert_eq!(config.pattern_type.as_deref(), Some("a b"));
        assert_eq!(config.file_provides.len(), 2);
        for text in [
            // Group directives need at least two values.
            "Conflict: only\n",
            "Order: only\n",
            "Constraint: only\n",
            // The colon-pair exception covers Conflict: and
            // Order: (stock Debian prjconf writes
            // `Order: user-setup:base-files`); a single
            // colon-joined Constraint: token is one value
            // and fails the two-value guard.
            "Constraint: pkg:arch\n",
            // Singleton directives take exactly one value, once.
            "Release: 1 2\n",
            "Binarytype: a b\n",
            "Type: a b\n",
            "Patterntype: a\nPatterntype: b\n",
            "Binarytype: a\nBinarytype: b\n",
            "Type: a\nType: b\n",
            // FileProvides is an absolute path plus a package.
            "FileProvides: /usr/bin/demo\n",
            "FileProvides: relative/demo demo\n",
            // No directive accepts an empty value.
            "Prefer:\n",
            "Substitute:\n",
            "FileProvides:\n",
        ] {
            assert!(parse_buildconfig(text).is_err(), "{text:?}");
        }
    }
}
