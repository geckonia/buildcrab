//! Backend configuration: macro environment as data.
//!
//! Distro differences arrive as macro data supplied by the caller
//! (buildconfig `Macros:` lines verbatim plus named defines); no
//! code path is keyed by distro or release name. Macros are never
//! evaluated here — `rpmbuild` expands them.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use buildcrab_core::backend::BackendError;

fn validate_macro_name(name: &str) -> Result<(), BackendError> {
    let mut chars = name.chars();
    let valid = matches!(chars.next(), Some(first) if first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if valid {
        Ok(())
    } else {
        Err(BackendError::InvalidRecipe("invalid macro name".into()))
    }
}

fn validate_single_line(what: &str, value: &str) -> Result<(), BackendError> {
    if value.chars().any(|c| c.is_control()) {
        // The value is never echoed: a macro value can carry
        // credentials.
        Err(BackendError::InvalidRecipe(format!(
            "{what} must be a single line"
        )))
    } else {
        Ok(())
    }
}

/// One `%name value` macro define.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroDefine {
    name: String,
    value: String,
    eager: bool,
}

impl MacroDefine {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Result<Self, BackendError> {
        let name = name.into();
        let value = value.into();
        validate_macro_name(&name)?;
        validate_single_line("macro value", &value)?;
        Ok(Self {
            name,
            value: value.trim().to_owned(),
            eager: false,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    /// `%global` semantics: the body expands when the macro is
    /// defined, not when it is used.
    pub fn eager(&self) -> bool {
        self.eager
    }

    fn render(&self) -> String {
        if self.value.is_empty() {
            format!("{} %{{nil}}", self.name)
        } else {
            format!("{} {}", self.name, self.value)
        }
    }
}

/// One entry in a macro environment, in declaration order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MacroEntry {
    Define(MacroDefine),
    /// A `.rpmmacros` line kept as written: comment, blank,
    /// parametric definition, or `%undefine`.
    Verbatim(String),
}

/// What one verbatim line means, for override and argv purposes.
enum VerbatimKind {
    Comment,
    Define {
        name: String,
        /// Rendered `--define` value: `name value` or
        /// `name(opts) body`.
        rendered: String,
        value: String,
        eager: bool,
    },
    Undefine(String),
    Other,
}

fn classify_verbatim(line: &str) -> VerbatimKind {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return VerbatimKind::Comment;
    }
    let Some(rest) = trimmed.strip_prefix('%') else {
        return VerbatimKind::Other;
    };
    let (head, tail) = match rest.split_once(|c: char| c.is_whitespace()) {
        Some((head, tail)) => (head, tail.trim()),
        None => (rest, ""),
    };
    let define = |name_opts: &str, value: &str, eager: bool| {
        let name = name_opts
            .split_once('(')
            .map_or(name_opts, |(name, _opts)| name);
        // A parametric name carries a closed option list;
        // `rpmbuild` rejects an unterminated one.
        if validate_macro_name(name).is_err()
            || (name_opts.contains('(') && !name_opts.ends_with(')'))
        {
            return VerbatimKind::Other;
        }
        let value = if value == "%{nil}" { "" } else { value };
        let rendered = if value.is_empty() {
            format!("{name_opts} %{{nil}}")
        } else {
            format!("{name_opts} {value}")
        };
        VerbatimKind::Define {
            name: name.to_owned(),
            rendered,
            value: value.to_owned(),
            eager,
        }
    };
    match head {
        // `%dnl` comments out the rest of the line in a macro
        // file; it is not a definition of a macro named `dnl`.
        "dnl" => VerbatimKind::Comment,
        "define" | "global" => {
            let (name_opts, value) = match tail.split_once(|c: char| c.is_whitespace()) {
                Some((name_opts, value)) => (name_opts, value.trim()),
                None => (tail, ""),
            };
            if name_opts.is_empty() {
                VerbatimKind::Other
            } else {
                define(name_opts, value, head == "global")
            }
        }
        "undefine" => {
            if validate_macro_name(tail).is_ok() {
                VerbatimKind::Undefine(tail.to_owned())
            } else {
                VerbatimKind::Other
            }
        }
        // Macro-file directives are not definitions; argv cannot
        // reproduce them.
        "if" | "ifarch" | "ifnarch" | "ifos" | "ifnos" | "else" | "endif" | "include" | "load" => {
            VerbatimKind::Other
        }
        _ => define(head, tail, false),
    }
}

/// Ordered macro environment. Entries apply top to bottom, as
/// `rpmbuild` reads a macro file: a later entry overrides an
/// earlier one of the same name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacroSet {
    entries: Vec<MacroEntry>,
}

impl MacroSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build from `(name, value)` data pairs, in order.
    pub fn from_pairs<'a>(
        pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, BackendError> {
        let mut set = Self::new();
        for (name, value) in pairs {
            set.define(name, value)?;
        }
        Ok(set)
    }

    /// Define a macro, overriding every earlier entry of the
    /// same name.
    pub fn define(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<&mut Self, BackendError> {
        self.entries
            .push(MacroEntry::Define(MacroDefine::new(name, value)?));
        Ok(self)
    }

    /// Add one verbatim `.rpmmacros` line (buildconfig `Macros:`
    /// content, comments and blank lines included). Lines argv
    /// cannot reproduce fail in [`MacroSet::define_args`], not
    /// silently inside the build root.
    pub fn verbatim_line(&mut self, line: impl Into<String>) -> Result<&mut Self, BackendError> {
        let line = line.into();
        validate_single_line("verbatim macro line", &line)?;
        self.entries.push(MacroEntry::Verbatim(line));
        Ok(self)
    }

    pub fn verbatim_lines<'a>(
        &mut self,
        lines: impl IntoIterator<Item = &'a str>,
    ) -> Result<&mut Self, BackendError> {
        for line in lines {
            self.verbatim_line(line)?;
        }
        Ok(self)
    }

    /// Effective value of a macro: the last entry defining it,
    /// unless a later `%undefine` removed it. Verbatim
    /// directives (`%include`, conditionals) are not evaluated
    /// here: they stay in the rendered macro file for `rpmbuild`
    /// and are refused by [`MacroSet::define_args`], so a value
    /// only they define is not reported.
    pub fn get(&self, name: &str) -> Option<&str> {
        let mut value = None;
        for entry in &self.entries {
            match entry {
                MacroEntry::Define(define) if define.name == name => {
                    value = Some(define.value.as_str());
                }
                MacroEntry::Verbatim(line) => match classify_verbatim(line) {
                    VerbatimKind::Define { name: defined, .. } if defined == name => {
                        value = Some(verbatim_value(line));
                    }
                    VerbatimKind::Undefine(undefined) if undefined == name => {
                        value = None;
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        value
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Remove every entry defining or undefining `name`,
    /// returning whether any was present.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| match entry {
            MacroEntry::Define(define) => define.name != name,
            MacroEntry::Verbatim(line) => {
                !matches!(
                    classify_verbatim(line),
                    VerbatimKind::Define { name: defined, .. } if defined == name
                ) && !matches!(
                    classify_verbatim(line),
                    VerbatimKind::Undefine(undefined) if undefined == name
                )
            }
        });
        self.entries.len() != before
    }

    /// Merge another macro set into this one: its entries append
    /// in order, so they override earlier entries of the same
    /// name, verbatim lines included.
    pub fn merge(&mut self, other: &MacroSet) {
        self.entries.extend(other.entries.iter().cloned());
    }

    /// Parse `.rpmmacros` content into a macro set. Definitions
    /// become defines; comments, blank lines, parametric
    /// definitions, and `%undefine` stay verbatim in position.
    /// Anything else is an error with its line number.
    pub fn parse_rpmmacros(text: &str) -> Result<Self, BackendError> {
        let mut set = Self::new();
        // Join backslash-continued lines first. A standalone
        // comment does not continue: rpm reads the next line as
        // its own entry even when the comment ends in a
        // backslash.
        let mut logical: Vec<(usize, String)> = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if let Some((_, previous)) = logical.last_mut()
                && previous.ends_with('\\')
                && !previous.trim_start().starts_with('#')
            {
                previous.pop();
                previous.push_str(line.trim_start());
            } else {
                logical.push((index + 1, line.to_owned()));
            }
        }
        for (line_number, line) in logical {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                set.verbatim_line(line)?;
                continue;
            }
            match classify_verbatim(&line) {
                VerbatimKind::Define {
                    name, value, eager, ..
                } if !line.contains('(') => {
                    let mut define = MacroDefine::new(name, value).map_err(|_| {
                        BackendError::InvalidRecipe(format!(
                            "rpmmacros line {line_number}: invalid macro definition"
                        ))
                    })?;
                    define.eager = eager;
                    set.entries.push(MacroEntry::Define(define));
                }
                VerbatimKind::Define { .. } | VerbatimKind::Undefine(_) | VerbatimKind::Comment => {
                    set.verbatim_line(line)?;
                }
                VerbatimKind::Other => {
                    // Line number only: the line itself can carry
                    // a credential-bearing macro value.
                    return Err(BackendError::InvalidRecipe(format!(
                        "rpmmacros line {line_number}: not a macro definition"
                    )));
                }
            }
        }
        Ok(set)
    }

    /// Render `.rpmmacros` content in entry order.
    pub fn render_rpmmacros(&self) -> String {
        let mut rendered = String::new();
        for entry in &self.entries {
            match entry {
                MacroEntry::Verbatim(line) => {
                    rendered.push_str(line);
                    rendered.push('\n');
                }
                MacroEntry::Define(define) if define.eager => {
                    rendered.push_str("%global ");
                    rendered.push_str(&define.render());
                    rendered.push('\n');
                }
                MacroEntry::Define(define) => {
                    rendered.push('%');
                    rendered.push_str(&define.render());
                    rendered.push('\n');
                }
            }
        }
        rendered
    }

    /// Render `--define`/`--undefine` argument pairs for an argv
    /// vector, in final-state form per name. Entries argv cannot
    /// reproduce — conditionals and other directives, and a final
    /// `%global` body carrying macro references (eager
    /// expansion) — are errors, never silently dropped.
    pub fn define_args(&self) -> Result<Vec<String>, BackendError> {
        enum Pending {
            Define { rendered: String, eager_macro: bool },
            Undefine,
        }
        let mut pending: Vec<(String, Pending)> = Vec::new();
        let mut put = |name: String, state: Pending| match pending
            .iter_mut()
            .find(|(existing, _)| *existing == name)
        {
            Some((_, slot)) => *slot = state,
            None => pending.push((name, state)),
        };
        for entry in &self.entries {
            match entry {
                MacroEntry::Define(define) => put(
                    define.name.clone(),
                    Pending::Define {
                        rendered: define.render(),
                        eager_macro: define.eager && define.value.contains('%'),
                    },
                ),
                MacroEntry::Verbatim(line) => match classify_verbatim(line) {
                    VerbatimKind::Comment => {}
                    VerbatimKind::Define {
                        name,
                        rendered,
                        value,
                        eager,
                    } => put(
                        name,
                        Pending::Define {
                            rendered,
                            eager_macro: eager && value.contains('%'),
                        },
                    ),
                    VerbatimKind::Undefine(name) => put(name, Pending::Undefine),
                    VerbatimKind::Other => {
                        return Err(BackendError::Unsupported(
                            "verbatim macro line cannot be passed to rpmbuild as --define".into(),
                        ));
                    }
                },
            }
        }
        let mut args = Vec::with_capacity(pending.len() * 2);
        for (name, state) in pending {
            match state {
                Pending::Define {
                    eager_macro: true, ..
                } => {
                    return Err(BackendError::Unsupported(format!(
                        "%global {name} carries macro references; eager expansion cannot be reproduced with --define"
                    )));
                }
                Pending::Define { rendered, .. } => {
                    args.push("--define".to_owned());
                    args.push(rendered);
                }
                Pending::Undefine => args.push(format!("--undefine={name}")),
            }
        }
        Ok(args)
    }
}

/// Body of a verbatim definition line, as a slice of the line.
fn verbatim_value(line: &str) -> &str {
    let trimmed = line.trim();
    // Only called for a definition line, which starts with `%`;
    // anything else has no definition body.
    let Some(rest) = trimmed.strip_prefix('%') else {
        return "";
    };
    let (head, tail) = match rest.split_once(|c: char| c.is_whitespace()) {
        Some((head, tail)) => (head, tail.trim()),
        None => (rest, ""),
    };
    let value = if matches!(head, "define" | "global") {
        match tail.split_once(|c: char| c.is_whitespace()) {
            Some((_, value)) => value.trim(),
            None => "",
        }
    } else {
        tail
    };
    if value == "%{nil}" { "" } else { value }
}

/// Which `rpmbuild` package stage to run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BuildMode {
    /// `-ba`: binary and source packages.
    #[default]
    All,
    /// `-bb`: binary packages only.
    Binary,
    /// `-bs`: source package only.
    Source,
}

impl BuildMode {
    pub fn flag(self) -> &'static str {
        match self {
            BuildMode::All => "-ba",
            BuildMode::Binary => "-bb",
            BuildMode::Source => "-bs",
        }
    }

    pub fn stage(self) -> Stage {
        match self {
            BuildMode::All => Stage::All,
            BuildMode::Binary => Stage::Binary,
            BuildMode::Source => Stage::Source,
        }
    }
}

/// One `rpmbuild` stage, as typed data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// `-bp`: unpack sources and apply patches (`%prep`).
    Prep,
    /// `-bc`: `%prep`, `%conf`, and `%build`.
    Compile,
    /// `-bi`: through `%install`.
    Install,
    /// `-ba`: binary and source packages.
    All,
    /// `-bb`: binary packages only.
    Binary,
    /// `-bs`: source package only.
    Source,
    /// `-br`: run `%generate_buildrequires` and print the
    /// generated build-requires. A successful run also writes
    /// the source package.
    BuildRequires,
    /// `-bd`: check build dependencies only.
    CheckDependencies,
}

impl Stage {
    pub fn flag(self) -> &'static str {
        match self {
            Stage::Prep => "-bp",
            Stage::Compile => "-bc",
            Stage::Install => "-bi",
            Stage::All => "-ba",
            Stage::Binary => "-bb",
            Stage::Source => "-bs",
            Stage::BuildRequires => "-br",
            Stage::CheckDependencies => "-bd",
        }
    }

    /// Stable stage name for metrics and reports.
    pub fn name(self) -> &'static str {
        match self {
            Stage::Prep => "prep",
            Stage::Compile => "compile",
            Stage::Install => "install",
            Stage::All => "all",
            Stage::Binary => "binary",
            Stage::Source => "source",
            Stage::BuildRequires => "build-requires",
            Stage::CheckDependencies => "check-dependencies",
        }
    }

    pub fn produces_binary(self) -> bool {
        matches!(self, Stage::All | Stage::Binary)
    }

    pub fn produces_source(self) -> bool {
        matches!(self, Stage::All | Stage::Source | Stage::BuildRequires)
    }
}

/// `rpmbuild` output verbosity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Verbosity {
    #[default]
    Normal,
    /// `--quiet`.
    Quiet,
    /// `--verbose`.
    Verbose,
}

impl Verbosity {
    pub fn flag(self) -> Option<&'static str> {
        match self {
            Verbosity::Normal => None,
            Verbosity::Quiet => Some("--quiet"),
            Verbosity::Verbose => Some("--verbose"),
        }
    }
}

fn validate_path(what: &str, path: &Path) -> Result<(), BackendError> {
    let Some(text) = path.to_str() else {
        return Err(BackendError::InvalidRecipe(format!(
            "{what} is not valid UTF-8"
        )));
    };
    if text.is_empty() || text.starts_with('-') || text.chars().any(|c| c.is_control()) {
        return Err(BackendError::InvalidRecipe(format!("invalid {what}")));
    }
    Ok(())
}

/// RPM backend configuration for one build environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmConfig {
    topdir: PathBuf,
    macros: MacroSet,
    with: Vec<String>,
    without: Vec<String>,
    jobs: Option<NonZeroU32>,
    mode: BuildMode,
    stage: Option<Stage>,
    nodeps: bool,
    nocheck: bool,
    buildroot: Option<PathBuf>,
    verbosity: Verbosity,
}

impl Default for RpmConfig {
    fn default() -> Self {
        Self {
            topdir: PathBuf::from("topdir"),
            macros: MacroSet::new(),
            with: Vec::new(),
            without: Vec::new(),
            jobs: None,
            mode: BuildMode::default(),
            stage: None,
            nodeps: false,
            nocheck: false,
            buildroot: None,
            verbosity: Verbosity::default(),
        }
    }
}

impl RpmConfig {
    /// Config with the engine topdir (`TOPDIR/{SOURCES,RPMS,…}`
    /// layout root inside the prepared build root). The topdir
    /// is an executor-namespace path: a leading `/` is absolute
    /// inside the root on every host, a relative spelling is
    /// root-relative, and host-shaped spellings (drive, UNC,
    /// backslash-rooted) refuse at command construction.
    pub fn new(topdir: impl Into<PathBuf>) -> Result<Self, BackendError> {
        let topdir = topdir.into();
        validate_path("topdir", &topdir)?;
        Ok(Self {
            topdir,
            ..Self::default()
        })
    }

    pub fn topdir(&self) -> &Path {
        &self.topdir
    }

    /// Set the executor-namespace topdir; see [`RpmConfig::new`]
    /// for the spelling contract.
    pub fn set_topdir(&mut self, topdir: impl Into<PathBuf>) -> Result<&mut Self, BackendError> {
        let topdir = topdir.into();
        validate_path("topdir", &topdir)?;
        self.topdir = topdir;
        Ok(self)
    }

    pub fn macros(&self) -> &MacroSet {
        &self.macros
    }

    pub fn macros_mut(&mut self) -> &mut MacroSet {
        &mut self.macros
    }

    pub fn with(&self) -> &[String] {
        &self.with
    }

    pub fn without(&self) -> &[String] {
        &self.without
    }

    pub fn jobs(&self) -> Option<NonZeroU32> {
        self.jobs
    }

    pub fn set_jobs(&mut self, jobs: Option<NonZeroU32>) -> &mut Self {
        self.jobs = jobs;
        self
    }

    pub fn mode(&self) -> BuildMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: BuildMode) -> &mut Self {
        self.mode = mode;
        self
    }

    /// Enable a `%bcond` toggle (`--with name`).
    pub fn with_feature(&mut self, name: impl Into<String>) -> Result<&mut Self, BackendError> {
        let name = name.into();
        validate_macro_name(&name)?;
        if self.without.contains(&name) {
            return Err(BackendError::Unsupported(format!(
                "build condition {name:?} is both --with and --without"
            )));
        }
        if !self.with.contains(&name) {
            self.with.push(name);
        }
        Ok(self)
    }

    /// Disable a `%bcond` toggle (`--without name`).
    pub fn without_feature(&mut self, name: impl Into<String>) -> Result<&mut Self, BackendError> {
        let name = name.into();
        validate_macro_name(&name)?;
        if self.with.contains(&name) {
            return Err(BackendError::Unsupported(format!(
                "build condition {name:?} is both --with and --without"
            )));
        }
        if !self.without.contains(&name) {
            self.without.push(name);
        }
        Ok(self)
    }

    /// Stage override; `None` runs the stage for [`RpmConfig::mode`].
    pub fn stage(&self) -> Option<Stage> {
        self.stage
    }

    pub fn set_stage(&mut self, stage: Option<Stage>) -> &mut Self {
        self.stage = stage;
        self
    }

    /// Stage the build command runs.
    pub fn effective_stage(&self) -> Stage {
        self.stage.unwrap_or_else(|| self.mode.stage())
    }

    pub fn nodeps(&self) -> bool {
        self.nodeps
    }

    pub fn set_nodeps(&mut self, nodeps: bool) -> &mut Self {
        self.nodeps = nodeps;
        self
    }

    pub fn nocheck(&self) -> bool {
        self.nocheck
    }

    pub fn set_nocheck(&mut self, nocheck: bool) -> &mut Self {
        self.nocheck = nocheck;
        self
    }

    pub fn buildroot(&self) -> Option<&Path> {
        self.buildroot.as_deref()
    }

    /// Set the executor-namespace buildroot: a leading `/` is
    /// absolute inside the root on every host, and host-shaped
    /// spellings refuse at command construction.
    pub fn set_buildroot(&mut self, buildroot: Option<PathBuf>) -> Result<&mut Self, BackendError> {
        if let Some(buildroot) = &buildroot {
            validate_path("buildroot", buildroot)?;
        }
        self.buildroot = buildroot;
        Ok(self)
    }

    pub fn verbosity(&self) -> Verbosity {
        self.verbosity
    }

    pub fn set_verbosity(&mut self, verbosity: Verbosity) -> &mut Self {
        self.verbosity = verbosity;
        self
    }

    /// Macro environment for argv: caller macros plus the engine
    /// `_topdir` define, which the caller must not also set.
    pub fn effective_macros(&self) -> Result<MacroSet, BackendError> {
        if self.macros.get("_topdir").is_some() {
            return Err(BackendError::Unsupported(
                "caller _topdir macro conflicts with the engine topdir; refusing to override either"
                    .into(),
            ));
        }
        let mut macros = self.macros.clone();
        // `validate_path` already holds the topdir to UTF-8;
        // fail closed rather than lossy-rewriting it here.
        let topdir = self
            .topdir
            .to_str()
            .ok_or_else(|| BackendError::InvalidRecipe("topdir is not valid UTF-8".into()))?;
        macros.define("_topdir", topdir)?;
        Ok(macros)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macro_set_final_state_reaches_argv() {
        let mut set = MacroSet::from_pairs([("dist", ".example"), ("flavor", "plain")]).unwrap();
        set.define("flavor", "extra").unwrap();
        set.verbatim_line("%undefine dist").unwrap();
        set.verbatim_line("# comment").unwrap();
        assert_eq!(set.get("flavor"), Some("extra"));
        assert_eq!(set.get("dist"), None);
        assert_eq!(
            set.define_args().unwrap(),
            ["--undefine=dist", "--define", "flavor extra"]
        );
    }

    #[test]
    fn rpmmacros_round_trip() {
        let set = MacroSet::parse_rpmmacros(
            "# distro macros\n%dist .example\n%global flavor plain\n%undefine old\n%helper(x) %{x}\n",
        )
        .unwrap();
        assert_eq!(set.get("dist"), Some(".example"));
        assert_eq!(set.get("flavor"), Some("plain"));
        let rendered = set.render_rpmmacros();
        assert_eq!(MacroSet::parse_rpmmacros(&rendered).unwrap(), set);
        assert!(MacroSet::parse_rpmmacros("not a macro\n").is_err());
        assert!(MacroSet::parse_rpmmacros("%define good(x v\n").is_err());
    }

    #[test]
    fn macro_errors_never_echo_values() {
        for error in [
            MacroDefine::new("good", "s3cr3tvalue\nsecond").unwrap_err(),
            MacroDefine::new("s3cr3tvalue!", "x").unwrap_err(),
            MacroSet::parse_rpmmacros("s3cr3tvalue line\n").unwrap_err(),
            MacroSet::parse_rpmmacros("%define good(x s3cr3tvalue\n").unwrap_err(),
            RpmConfig::new("-s3cr3tvalue").unwrap_err(),
        ] {
            assert!(!error.to_string().contains("s3cr3tvalue"), "{error}");
        }
        let error = MacroSet::parse_rpmmacros("s3cr3tvalue line\n").unwrap_err();
        assert!(error.to_string().contains("line 1"), "{error}");
        let mut set = MacroSet::new();
        set.verbatim_line("%ifarch s3cr3tvalue").unwrap();
        let error = set.define_args().unwrap_err();
        assert!(!error.to_string().contains("s3cr3tvalue"), "{error}");
    }

    #[test]
    fn dnl_is_a_comment_not_a_define() {
        let set =
            MacroSet::parse_rpmmacros("%dnl %define flavor secret\n%flavor plain\n%dnl trailing\n")
                .unwrap();
        assert_eq!(set.get("flavor"), Some("plain"));
        assert_eq!(set.get("dnl"), None);
        assert_eq!(set.define_args().unwrap(), ["--define", "flavor plain"]);
        let rendered = set.render_rpmmacros();
        assert_eq!(MacroSet::parse_rpmmacros(&rendered).unwrap(), set);
    }

    #[test]
    fn unreproducible_macro_lines_fail_closed() {
        let mut set = MacroSet::new();
        set.verbatim_line("%ifarch x86_64").unwrap();
        assert!(set.define_args().is_err());
        let set = MacroSet::parse_rpmmacros("%global flavor %{other}\n").unwrap();
        assert!(set.define_args().is_err());
    }
}
