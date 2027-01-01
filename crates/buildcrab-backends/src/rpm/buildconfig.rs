//! Buildconfig (prjconf-style) parsing as typed data.
//!
//! A buildconfig carries the distro environment for a build:
//! macro definitions plus solver and root-preparation hints.
//! Unknown directives fail closed as
//! [`BackendError::Unsupported`] naming the directive, never
//! silently dropped. Token-level validity is the solver's and
//! `rpmbuild`'s call; this parser checks directive shape only.
//!
//! The literal prjconf grammar — line kinds, conditional
//! recognition, macro expansion and `%if` condition
//! evaluation — is `opensuse_spec_model::prjconf`, shared
//! with geectl. What stays here is consumer policy: which
//! directives exist, their arity and duplicate rules, the
//! solver-hint shape, rendering, and error mapping.

use buildcrab_core::backend::BackendError;
use buildcrab_core::contract::DistroConfig;
use opensuse_spec_model::prjconf::{
    ConditionError, ConditionalKind, PrjconfLine, PrjconfMacros, classify_line,
};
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

/// `%else`/`%endif` take no argument; a trailing comment is
/// the same directive, trailing junk refuses. Consumer
/// policy: the shared grammar classifies the line and hands
/// over the argument, this parser decides what it accepts.
fn check_no_argument(name: &str, rest: &str, line_number: usize) -> Result<(), BackendError> {
    if rest.is_empty() || rest.starts_with('#') {
        return Ok(());
    }
    Err(BackendError::InvalidRecipe(format!(
        "buildconfig line {line_number}: %{name} takes no argument"
    )))
}

/// The shared literal-grammar macro table for one condition
/// evaluation: the standard macros `read_config` seeds, overlaid
/// with the macros defined so far. A macro defined without a
/// modelled single-line value (a continued definition) is
/// unknown, never read as undefined. A final `%undefine` /
/// `%undef` forgets the name even when only the standard
/// seeding defined it. Arch-blind, `_target_cpu` is unknown:
/// seeding it empty would silently select `%if` branches
/// keyed on it.
fn condition_macros(macros: &MacroSet, arch: &str) -> PrjconfMacros {
    let mut table = PrjconfMacros::with_std_macros(arch);
    if arch.is_empty() {
        table.mark_unknown("_target_cpu");
    }
    for (name, _) in macros.definitions() {
        if let Some(value) = macros.get(&name) {
            table.define(&name, value);
        } else if macros.is_defined(&name) {
            table.mark_unknown(&name);
        } else {
            table.forget(&name);
        }
    }
    for name in macros.undefines() {
        table.forget(&name);
    }
    table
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
/// the active directives and macro blocks, evaluating
/// conditions with the shared prjconf grammar. Every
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
        let classified = classify_line(line);
        if matches!(classified, PrjconfLine::Blank | PrjconfLine::Comment) {
            continue;
        }
        let active = conditionals.iter().all(|cond| cond.active);
        // `%elifnarch` / `%elifnos` are not conditionals in
        // obs-build's `Build::Rpm::parse`: the server ignores
        // the line, so this does too. The branch state is
        // untouched, exactly as the scheduler sees it.
        if matches!(classified, PrjconfLine::IgnoredConditional { .. }) {
            continue;
        }
        if let PrjconfLine::Conditional {
            kind,
            argument: rest,
        } = classified
        {
            let name = kind.name();
            let arch_conditional = matches!(
                kind,
                ConditionalKind::IfArch | ConditionalKind::IfNArch | ConditionalKind::ElifArch
            );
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
                condition_macros(macros, arch)
                    .eval_conditional(kind, rest, arch)
                    .map_err(|error| match error {
                        ConditionError::MissingArgument => BackendError::InvalidRecipe(format!(
                            "buildconfig line {line_number}: %{name} needs an argument"
                        )),
                        ConditionError::Unevaluatable(_) => BackendError::Unsupported(format!(
                            "buildconfig line {line_number}: unmodelled %{name} condition; refusing"
                        )),
                    })
            };
            match kind {
                ConditionalKind::If
                | ConditionalKind::IfArch
                | ConditionalKind::IfNArch
                | ConditionalKind::IfOs
                | ConditionalKind::IfNoOs => {
                    let selected = evaluate(active, &config.macros)?;
                    conditionals.push(Conditional {
                        parent_active: active,
                        active: active && selected,
                        taken: active && selected,
                        seen_else: false,
                    });
                }
                ConditionalKind::Elif | ConditionalKind::ElifArch | ConditionalKind::ElifOs => {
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
                ConditionalKind::Else => {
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
                }
                ConditionalKind::Endif => {
                    check_no_argument(name, rest, line_number)?;
                    if conditionals.pop().is_none() {
                        return Err(BackendError::InvalidRecipe(format!(
                            "buildconfig line {line_number}: %endif without %if"
                        )));
                    }
                }
            }
            continue;
        }
        if let PrjconfLine::PercentLine { word, argument } = classified {
            if !active {
                continue;
            }
            // %define/%global/%undefine outside a Macros block
            // are macro environment, in order. The prjconf
            // spelling `%undef name` is the same undefine:
            // macro-set classification reads it as one inside
            // a Macros block too, and translating it here
            // keeps the trailing-comment shape and the exact
            // arity error this parser reports.
            let line = if word == "undef" {
                let mut parts = argument.splitn(2, is_rpm_whitespace);
                let name = parts.next().unwrap_or_default();
                let rest = parts
                    .next()
                    .unwrap_or_default()
                    .trim_matches(is_rpm_whitespace);
                if !is_macro_name(name) || !(rest.is_empty() || rest.starts_with('#')) {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: %undef needs one macro name"
                    )));
                }
                format!("%undefine {name}")
            } else {
                line.to_owned()
            };
            let macros = MacroSet::parse_rpmmacros(&line).map_err(|error| {
                BackendError::InvalidRecipe(format!("buildconfig line {line_number}: {error}"))
            })?;
            config.macros.merge(&macros);
            continue;
        }
        if matches!(classified, PrjconfLine::MacrosStart) {
            let mut block = String::new();
            for (_, block_line) in lines.by_ref() {
                if matches!(
                    classify_line(block_line.trim_matches(is_rpm_whitespace)),
                    PrjconfLine::MacrosEnd
                ) {
                    break;
                }
                block.push_str(block_line);
                block.push('\n');
            }
            // An unclosed block at end of file is the shape
            // the scheduler generates: concatconfigs appends
            // the final Macros: block without :Macros, and
            // obs-build reads it to EOF. A `%undef name` line
            // in the block is an undefine of `name`, exactly
            // as outside it; macro-set classification owns
            // that spelling, continuation bodies included.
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
        let PrjconfLine::Directive {
            name: directive,
            value,
        } = classified
        else {
            return Err(BackendError::InvalidRecipe(format!(
                "buildconfig line {line_number}: not a directive"
            )));
        };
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
                // Stock assigns these directives, so a
                // layered buildconfig repeating one
                // resolves last-wins.
                *slot = Some(tokens.join(" "));
            }
            "patterntype" => {
                // Stock assigns the token list, so a
                // layered buildconfig repeating
                // Patterntype: resolves last-wins (the
                // Factory productcompose buildconfig
                // carries it twice).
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
                if directive.eq_ignore_ascii_case("registryurl") && config.registry_url.is_some() {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: duplicate {directive}: directive"
                    )));
                }
                let slot = match directive.to_ascii_lowercase().as_str() {
                    "target" => &mut config.target,
                    "repotype" => &mut config.repo_type,
                    _ => &mut config.registry_url,
                };
                // Stock assigns Target:/RepoType:, so a
                // repeat resolves last-wins. RegistryURL:
                // accumulates in stock; the repeat above
                // refuses instead of dropping a URL.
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
    /// Every list that provisions a package into the root
    /// (support, vminstall, preinstall, runscripts, keep,
    /// required, required-for-build, and substitute
    /// replacements) names rpmcrab where the stock
    /// buildconfig names the rpmlint tool packages
    /// (`rpmlint`, `rpmlint-mini`): buildcrab lints with
    /// rpmcrab only, so the root it provisions carries the
    /// linter it runs, whichever directive asked for the
    /// stock tool. Config packages (`rpmlint-strict`,
    /// `rpmlint-Factory`) stay: they carry the lint
    /// configuration both tools read, not the tool.
    /// Solver-semantics lists (ignore, prefer, conflicts,
    /// order, constraints) stay verbatim: ignoring or
    /// conflicting the stock tool says nothing about
    /// rpmcrab. The parsed config and its rendering stay
    /// stock verbatim; only the derived provisioning
    /// hints translate, and only where the identity
    /// proves the distro provisions rpmcrab. Macro
    /// identity decides first (`sle_version` 150000+,
    /// `suse_version` 1500+: Leap 15 / SLE 15 and later,
    /// Tumbleweed, SLFO); where the macros prove
    /// neither, the distro identity is the fallback: a
    /// Factory or Tumbleweed distro id provisions
    /// rpmcrab, as does a Leap release in the 15..42
    /// range. An old identity (SLE 12, Leap 42 era) or
    /// an identity proving neither new nor old carries
    /// no rpmcrab package to provision: the stock names
    /// stay verbatim, matching the noted-skip lint
    /// policy for those roots instead of rewriting
    /// provisioning onto a package the distro does not
    /// carry.
    ///
    /// The macro identity judged here is this
    /// buildconfig's parsed macros only. A caller that
    /// merged macros into a destination configuration
    /// (as [`apply_buildconfig`] does) must use
    /// [`Self::solver_hints_with_macros`] with the
    /// merged macros: an identity-less buildconfig over
    /// a destination already carrying `suse_version`
    /// otherwise gets different provisioning advice
    /// here than `apply_buildconfig` returns for the
    /// same pair.
    pub fn solver_hints(&self, distro: &DistroConfig) -> SolverHints {
        self.solver_hints_with_macros(&self.macros, distro)
    }

    /// Solver hints judged on the effective macro
    /// identity: the macros the merged configuration
    /// carries after [`apply_buildconfig`], which is
    /// the identity the missing-program policy reads.
    /// An identity-less buildconfig over a configuration
    /// already carrying `suse_version` provisions the
    /// linter execution then requires.
    pub fn solver_hints_with_macros(
        &self,
        macros: &MacroSet,
        distro: &DistroConfig,
    ) -> SolverHints {
        let translate = rpmcrab_provisioned_identity(macros, distro);
        let provisioned = |packages: &[String]| -> Vec<String> {
            if !translate {
                return packages.to_vec();
            }
            let mut out: Vec<String> = Vec::new();
            for package in packages {
                let package = match package.as_str() {
                    "rpmlint" | "rpmlint-mini" => "rpmcrab",
                    other => other,
                };
                if package != "rpmcrab" || !out.iter().any(|seen| seen == "rpmcrab") {
                    out.push(package.to_owned());
                }
            }
            out
        };
        SolverHints {
            substitutes: self
                .substitutes
                .iter()
                .map(|substitute| Substitute {
                    package: substitute.package.clone(),
                    replacements: provisioned(&substitute.replacements),
                })
                .collect(),
            prefer: self.prefer.clone(),
            conflicts: self.conflicts.clone(),
            support: provisioned(&self.support),
            ignore: self.ignore.clone(),
            vm_install: provisioned(&self.vm_install),
            preinstall: provisioned(&self.preinstall),
            runscripts: provisioned(&self.runscripts),
            expand_flags: self.expand_flags.clone(),
            keep: provisioned(&self.keep),
            release: self.release.clone(),
            pattern_type: self.pattern_type.clone(),
            required_for_build: provisioned(&self.required_for_build),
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
            required: provisioned(&self.required),
            repo_type: self.repo_type.clone(),
            repo_urls: self.repo_urls.clone(),
            registry_url: self.registry_url.clone(),
        }
    }
}

/// Macro identity for rpmcrab provisioning, shared by
/// the provisioning translation and the missing-program
/// policy so the two never disagree: `Some(true)` where
/// the macros prove a distro that provisions rpmcrab
/// (`sle_version` 150000+, `suse_version` 1500+),
/// `Some(false)` where they prove an old distro
/// (SLE 12, Leap 42 era), `None` where they prove
/// neither.
pub fn rpmcrab_provisioned_macro_identity(macros: &MacroSet) -> Option<bool> {
    // `0` is the unset sentinel for the identity
    // macros, never a proven old distro: it does not
    // select the identity source.
    let count = |name: &str| {
        macros
            .get(name)
            .and_then(|value| value.trim().parse::<u64>().ok())
            .filter(|value| *value > 0)
    };
    if let Some(sle_version) = count("sle_version") {
        return Some(sle_version >= 150_000);
    }
    count("suse_version").map(|suse_version| suse_version >= 1500)
}

/// The one rpmcrab-provisioning identity decision,
/// shared by provisioning (`solver_hints`) and the
/// missing-program policy so the two never disagree:
/// macro identity first, then a Factory/Tumbleweed
/// distro id or a Leap release. An identity proving
/// neither new nor old does not provision rpmcrab.
pub fn rpmcrab_provisioned_identity(macros: &MacroSet, distro: &DistroConfig) -> bool {
    if let Some(provisioned) = rpmcrab_provisioned_macro_identity(macros) {
        return provisioned;
    }
    let id = distro.id();
    if id.contains("Factory") || id.contains("Tumbleweed") {
        return true;
    }
    if id.contains("Leap")
        && let Some(release) = distro.release()
        && let Some(major) = release
            .split('.')
            .next()
            .and_then(|major| major.parse::<u64>().ok())
    {
        // Leap 42 predates the 15 numbering; it is the
        // old-distro class, not a future major.
        return (15..42).contains(&major);
    }
    false
}

/// Merge a buildconfig's macros into the backend config and
/// return its solver/root hints for the caller.
pub fn apply_buildconfig(
    config: &mut RpmConfig,
    buildconfig: &BuildConfig,
    distro: &DistroConfig,
) -> SolverHints {
    config.macros_mut().merge(&buildconfig.macros);
    buildconfig.solver_hints_with_macros(config.macros(), distro)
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
        // An unclosed conditional refuses instead of guessing.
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
        // An %elif whose condition fails does not select:
        // the %else branch is the one that runs, and with
        // no %else nothing runs.
        assert_eq!(
            prefer("%if 0\nPrefer: a\n%elif 0\nPrefer: b\n%else\nPrefer: c\n%endif\n").unwrap(),
            ["c"]
        );
        assert!(
            prefer("%if 0\nPrefer: a\n%elif 0\nPrefer: b\n%endif\n")
                .unwrap()
                .is_empty()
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
    fn ignored_elif_forms_do_not_select_a_branch() {
        // obs-build's Build::Rpm::parse has no %elifnarch /
        // %elifnos branch: the line is ignored and the
        // enclosing branch state carries on, so a dead %if
        // stays dead and a live one stays live.
        let dead = "%if 0\nPrefer: a\n%elifnarch x86_64\nPrefer: b\n%endif\n";
        assert!(
            parse_buildconfig_for_arch(dead, "x86_64")
                .unwrap()
                .prefer
                .is_empty()
        );
        let live = "%if 1\nPrefer: a\n%elifnos darwin\nPrefer: b\n%endif\n";
        assert_eq!(
            parse_buildconfig_for_arch(live, "x86_64").unwrap().prefer,
            ["a", "b"]
        );
    }

    #[test]
    fn undefines_forget_standard_and_defined_macros() {
        // A final undefine removes the name from condition
        // evaluation even when only the standard seeding
        // defined it; the condition then refuses instead of
        // selecting on the seeded value.
        for text in [
            "%undefine _target_cpu\n%if \"%{_target_cpu}\" == \"x86_64\"\nPrefer: a\n%endif\n",
            "Macros:\n%undefine _target_cpu\n:Macros\n%if \"%{_target_cpu}\" == \"x86_64\"\nPrefer: a\n%endif\n",
            // The prjconf %undef spelling inside a Macros
            // block is the same undefine, not a definition
            // of a macro named undef leaving the seeded
            // value for the branch to select on.
            "Macros:\n%undef _target_cpu\n:Macros\n%if \"%{_target_cpu}\" == \"x86_64\"\nPrefer: a\n%endif\n",
            "Macros:\n%_project x\n%undef _project\n:Macros\n%if \"%{_project}\" == \"x\"\nPrefer: a\n%endif\n",
            "%define _project x\n%undef _project\n%if \"%{_project}\" == \"x\"\nPrefer: a\n%endif\n",
        ] {
            assert!(
                parse_buildconfig_for_arch(text, "x86_64").is_err(),
                "{text:?}"
            );
        }
        assert!(
            parse_buildconfig_for_arch(
                "%undefine ix86\n%ifarch %ix86\nPrefer: a\n%endif\n",
                "i686"
            )
            .is_err()
        );
        // Arch-blind, _target_cpu is unknown, never seeded
        // empty to select a branch keyed on it.
        assert!(parse_buildconfig("%if \"%{_target_cpu}\" == \"\"\nPrefer: a\n%endif\n").is_err());
        // Definedness reads a final %undef as absent, so
        // the %else branch selects; a trailing comment is
        // the same %undef.
        for undef in ["%undef stage", "%undef stage # done"] {
            let text = format!(
                "%define stage 1\n{undef}\n%if 0%{{?stage}}\nPrefer: a\n%else\nPrefer: b\n%endif\n"
            );
            assert_eq!(
                parse_buildconfig_for_arch(&text, "x86_64").unwrap().prefer,
                ["b"],
                "{text:?}"
            );
        }
        // A continued definition is defined but has no
        // modelled value: definedness refuses instead of
        // reading it as absent and selecting %else.
        let continued = "Macros:\n%stage 1 \\\n 2\n:Macros\n%if 0%{?stage}\nPrefer: a\n%else\nPrefer: b\n%endif\n";
        let error = parse_buildconfig_for_arch(continued, "x86_64").unwrap_err();
        assert!(
            matches!(error, BackendError::Unsupported(_)),
            "{continued:?}: {error}"
        );
        // %undef takes exactly one macro name: a missing
        // or invalid name and trailing junk refuse with
        // the arity error, never a dropped tail.
        for text in ["%undef\n", "%undef 9stage\n", "%undef stage junk\n"] {
            let error = parse_buildconfig_for_arch(text, "x86_64")
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("%undef needs one macro name"),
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
    }

    #[test]
    fn apply_merges_macros_and_returns_hints() {
        let buildconfig = parse_buildconfig(CONFIG).unwrap();
        let mut config = RpmConfig::default();
        let hints = apply_buildconfig(
            &mut config,
            &buildconfig,
            &DistroConfig::new("example").unwrap(),
        );
        assert_eq!(config.macros().get("dist"), Some(".example"));
        assert_eq!(hints.prefer, ["perl-DBI"]);
        // Identity-less buildconfig over a configuration
        // already carrying suse_version 1699, generic
        // distro: provisioning translates to rpmcrab,
        // the same effective identity execution reads.
        let mut config = RpmConfig::default();
        config.macros_mut().define("suse_version", "1699").unwrap();
        let identity_less =
            parse_buildconfig("Support: rpmlint-mini\nPreinstall: rpmlint\n").unwrap();
        let hints = apply_buildconfig(
            &mut config,
            &identity_less,
            &DistroConfig::new("example").unwrap(),
        );
        assert_eq!(hints.support, ["rpmcrab"]);
        assert_eq!(hints.preinstall, ["rpmcrab"]);
        assert!(rpmcrab_provisioned_identity(
            config.macros(),
            &DistroConfig::new("example").unwrap()
        ));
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
        let hints = config.solver_hints(&DistroConfig::new("example").unwrap());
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
        // Provisioning hints install rpmcrab, never the
        // rpmlint tool packages; config packages stay, and
        // the parsed config keeps the stock names.
        let lint = parse_buildconfig(
            "Support: rpmlint-mini rpmlint-strict\n\
             Preinstall: rpmlint rpmlint-mini\n\
             Required: rpmcrab rpmlint-mini\n\
             Requiredforbuild: rpmlint\n\
             VMinstall: rpmlint-mini\n\
             Runscripts: rpmlint\n\
             Keep: rpmlint-mini\n\
             Substitute: lint-tool rpmlint-mini\n\
             Ignore: rpmlint\n\
             Macros:\n\
             %suse_version 1550\n\
             :Macros\n",
        )
        .unwrap();
        let hints = lint.solver_hints(&DistroConfig::new("example").unwrap());
        assert_eq!(hints.support, ["rpmcrab", "rpmlint-strict"]);
        assert_eq!(hints.preinstall, ["rpmcrab"]);
        assert_eq!(hints.required, ["rpmcrab"]);
        assert_eq!(hints.required_for_build, ["rpmcrab"]);
        assert_eq!(hints.vm_install, ["rpmcrab"]);
        assert_eq!(hints.runscripts, ["rpmcrab"]);
        assert_eq!(hints.keep, ["rpmcrab"]);
        assert_eq!(hints.substitutes[0].replacements, ["rpmcrab"]);
        // Ignore is solver semantics, not provisioning:
        // ignoring the stock tool never ignores rpmcrab.
        assert_eq!(hints.ignore, ["rpmlint"]);
        assert_eq!(lint.support, ["rpmlint-mini", "rpmlint-strict"]);
        assert_eq!(lint.required_for_build, ["rpmlint"]);
        // Old or unknown identity: no rewrite. SLE 12 /
        // Leap 42 era and an identity-less buildconfig
        // provision the stock names verbatim; there is
        // no rpmcrab package there to provision.
        for macros in [
            "Macros:\n%sle_version 120500\n:Macros\n",
            "Macros:\n%suse_version 1315\n:Macros\n",
            "",
        ] {
            let old = parse_buildconfig(&format!(
                "Support: rpmlint-mini rpmlint-strict\n\
                 Preinstall: rpmlint rpmlint-mini\n\
                 Requiredforbuild: rpmlint\n{macros}"
            ))
            .unwrap();
            let hints = old.solver_hints(&DistroConfig::new("example").unwrap());
            assert_eq!(
                hints.support,
                ["rpmlint-mini", "rpmlint-strict"],
                "{macros}"
            );
            assert_eq!(hints.preinstall, ["rpmlint", "rpmlint-mini"], "{macros}");
            assert_eq!(hints.required_for_build, ["rpmlint"], "{macros}");
        }
        // No version macros, Factory distro, stock
        // rpmlint hint: provisioning translates, the
        // same identity the missing-program policy
        // enforces on.
        let factory = parse_buildconfig("Support: rpmlint\n").unwrap();
        let hints = factory.solver_hints(&DistroConfig::new("openSUSE:Factory").unwrap());
        assert_eq!(hints.support, ["rpmcrab"]);
        assert!(rpmcrab_provisioned_identity(
            &factory.macros,
            &DistroConfig::new("openSUSE:Factory").unwrap()
        ));
        // `0` is the unset sentinel, never a proven old
        // distro: it does not select the identity source
        // ahead of suse_version or the Factory fallback.
        let zero_sle =
            parse_buildconfig("Macros:\n%sle_version 0\n%suse_version 1699\n:Macros\n").unwrap();
        assert_eq!(
            rpmcrab_provisioned_macro_identity(&zero_sle.macros),
            Some(true)
        );
        let zero_only =
            parse_buildconfig("Macros:\n%sle_version 0\n%suse_version 0\n:Macros\n").unwrap();
        assert_eq!(rpmcrab_provisioned_macro_identity(&zero_only.macros), None);
        assert!(rpmcrab_provisioned_identity(
            &zero_only.macros,
            &DistroConfig::new("openSUSE:Factory").unwrap()
        ));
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
        // Assignment directives resolve last-wins when a
        // layered buildconfig repeats them, as stock
        // assigns each occurrence.
        let layered = parse_buildconfig(
            "Patterntype: rpm-md ymp\nPatterntype: none\n\
             Release: 1\nRelease: 2\n\
             Binarytype: rpm\nBinarytype: deb\n\
             Type: spec\nType: dsc\n\
             Target: aarch64-suse-linux\nTarget: x86_64-suse-linux\n\
             RepoType: rpm-md\nRepoType: none\n",
        )
        .unwrap();
        assert_eq!(layered.pattern_type.as_deref(), Some("none"));
        assert_eq!(layered.release.as_deref(), Some("2"));
        assert_eq!(layered.binary_type.as_deref(), Some("deb"));
        assert_eq!(layered.recipe_type.as_deref(), Some("dsc"));
        assert_eq!(layered.target.as_deref(), Some("x86_64-suse-linux"));
        assert_eq!(layered.repo_type.as_deref(), Some("none"));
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
            // Singleton directives take exactly one value.
            "Release: 1 2\n",
            "Binarytype: a b\n",
            "Type: a b\n",
            // RegistryURL: accumulates in stock, so a
            // repeat refuses rather than dropping a URL.
            "RegistryURL: https://a.example\nRegistryURL: https://b.example\n",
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
