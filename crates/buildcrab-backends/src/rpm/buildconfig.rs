//! Buildconfig (prjconf-style) parsing as typed data.
//!
//! A buildconfig carries the distro environment for a build:
//! macro definitions plus solver and root-preparation hints.
//! Unknown directives fail closed as
//! [`BackendError::Unsupported`] naming the directive, never
//! silently dropped. Token-level validity is the solver's and
//! `rpmbuild`'s call; this parser checks directive shape only.

use buildcrab_core::backend::BackendError;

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
}

fn tokens(directive: &str, value: &str, line_number: usize) -> Result<Vec<String>, BackendError> {
    let tokens: Vec<String> = value.split_whitespace().map(str::to_owned).collect();
    if tokens.is_empty() {
        return Err(BackendError::InvalidRecipe(format!(
            "buildconfig line {line_number}: {directive}: needs at least one value"
        )));
    }
    Ok(tokens)
}

/// Parse buildconfig text. Directive names are case-insensitive;
/// the `Macros:` … `:Macros` block is macro-file content.
pub fn parse_buildconfig(text: &str) -> Result<BuildConfig, BackendError> {
    let mut config = BuildConfig::default();
    let mut lines = text.lines().enumerate().peekable();
    while let Some((index, raw_line)) = lines.next() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.eq_ignore_ascii_case("Macros:") {
            let mut block = String::new();
            let mut closed = false;
            for (_, block_line) in lines.by_ref() {
                if block_line.trim().eq_ignore_ascii_case(":Macros") {
                    closed = true;
                    break;
                }
                block.push_str(block_line);
                block.push('\n');
            }
            if !closed {
                return Err(BackendError::InvalidRecipe(format!(
                    "buildconfig line {line_number}: Macros: block is not closed by :Macros"
                )));
            }
            let macros = MacroSet::parse_rpmmacros(&block).map_err(|error| {
                BackendError::InvalidRecipe(format!(
                    "buildconfig Macros: block at line {line_number}: {error}"
                ))
            })?;
            config.macros.merge(&macros);
            continue;
        }
        let Some((directive, value)) = line.split_once(':') else {
            return Err(BackendError::InvalidRecipe(format!(
                "buildconfig line {line_number}: not a directive"
            )));
        };
        let value = value.trim();
        match directive.to_ascii_lowercase().as_str() {
            "substitute" => {
                let tokens = tokens(directive, value, line_number)?;
                if tokens.len() < 2 {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: Substitute: needs a package and at least one replacement"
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
                let tokens = tokens(directive, value, line_number)?;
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
            "release" | "patterntype" | "binarytype" | "type" => {
                let tokens = tokens(directive, value, line_number)?;
                if tokens.len() != 1 {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: {directive}: takes one value"
                    )));
                }
                let slot = match directive.to_ascii_lowercase().as_str() {
                    "release" => &mut config.release,
                    "patterntype" => &mut config.pattern_type,
                    "type" => &mut config.recipe_type,
                    _ => &mut config.binary_type,
                };
                if slot.is_some() {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: duplicate {directive}: directive"
                    )));
                }
                *slot = tokens.into_iter().next();
            }
            "fileprovides" => {
                let tokens = tokens(directive, value, line_number)?;
                if tokens.len() != 2 || !tokens[0].starts_with('/') {
                    return Err(BackendError::InvalidRecipe(format!(
                        "buildconfig line {line_number}: FileProvides: takes an absolute path and a package"
                    )));
                }
                config
                    .file_provides
                    .push((tokens[0].clone(), tokens[1].clone()));
            }
            _ => {
                return Err(BackendError::Unsupported(format!(
                    "buildconfig line {line_number}: unknown directive; refusing to drop it"
                )));
            }
        }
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
        if !self.macros.is_empty() {
            out.push_str("Macros:\n");
            out.push_str(&self.macros.render_rpmmacros());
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
        assert_eq!(parse_buildconfig(&config.render()).unwrap(), config);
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
        let error = parse_buildconfig("Frobnicate: yes\n").unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
        assert!(parse_buildconfig("Macros:\n%dist .example\n").is_err());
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
        for text in [
            // Substitute needs a replacement, not just a package.
            "Substitute: gcc\n",
            // Group directives need at least two values.
            "Conflict: only\n",
            "Order: only\n",
            "Constraint: only\n",
            // Singleton directives take exactly one value, once.
            "Release: 1 2\n",
            "Patterntype: a b\n",
            "Binarytype: a b\n",
            "Type: a b\n",
            "Patterntype: a\nPatterntype: b\n",
            "Binarytype: a\nBinarytype: b\n",
            "Type: a\nType: b\n",
            // FileProvides is an absolute path plus a package.
            "FileProvides: /usr/bin/demo\n",
            "FileProvides: /usr/bin/demo demo extra\n",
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
