//! Backend configuration: macro environment as data.
//!
//! Distro differences arrive as macro data supplied by the caller
//! (buildconfig `Macros:` lines verbatim plus named defines); no
//! code path is keyed by distro or release name. Macros are never
//! evaluated here — `rpmbuild` expands them.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use buildcrab_core::backend::BackendError;
use opensuse_spec_model::spec::{ProvidedMacroKind, ProvidedMacroOrigin, is_macro_name};

/// Whether an eager (`%global`) body carries a macro
/// reference whose expansion depends on when it runs.
/// Constant forms expand identically eagerly or lazily:
/// `%%` is a literal percent and `%nil`/`%{nil}` are
/// always empty, so a body built only from those stages
/// faithfully as a lazy definition. The Factory prjconf
/// `%global qemu_tools %nil` else-branch (taken on
/// riscv64, where the `%ifarch` list names `riscv`) is
/// that shape.
fn eager_body_has_refs(value: &str) -> bool {
    let mut rest = value;
    while let Some(at) = rest.find('%') {
        rest = &rest[at + 1..];
        if let Some(tail) = rest.strip_prefix('%') {
            rest = tail;
        } else if let Some(tail) = rest.strip_prefix("{nil}") {
            rest = tail;
        } else if let Some(tail) = rest.strip_prefix("nil")
            && name_boundary(tail)
        {
            rest = tail;
        } else {
            return true;
        }
    }
    false
}

fn validate_macro_name(name: &str) -> Result<(), BackendError> {
    if is_macro_name(name) {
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
            value: value.trim_ascii().to_owned(),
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
    /// parametric definition, or `%undefine`/`%undef`.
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

/// Continuation state over physical macro lines, matching
/// rpm: a standalone comment or %dnl line does not continue
/// whatever it ends with, but inside a continued body every
/// line continues physically on a trailing backslash,
/// comments included. %dnl needs a word boundary: %dnlfoo
/// is a macro named dnlfoo.
/// Macro-name boundary: the next character is not a name
/// character. Whitespace-only boundaries let %dnl\\ and
/// %define-foo spellings past every check while rpm still
/// reads the built-in/directive head.
fn name_boundary(rest: &str) -> bool {
    rest.chars()
        .next()
        .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
}

/// Whether `name` is an rpm built-in macro function:
/// defining or undefining one in a macro file errors in
/// rpm and silently leaves it unset. The shared model's
/// origin fact is the classification; the macro-file
/// kinds (nil, defined, with, ...) are definable
/// lookalikes and answer false.
fn rpm_builtin(name: &str) -> bool {
    ProvidedMacroKind::classify_name(name)
        .is_some_and(|kind| kind.origin() == ProvidedMacroOrigin::Builtin)
}

fn is_dnl_line(trimmed: &str) -> bool {
    trimmed.strip_prefix("%dnl").is_some_and(name_boundary)
}

#[derive(Default)]
struct Continuation {
    in_body: bool,
}

impl Continuation {
    /// Feed one physical line; returns whether it is body
    /// text of a continued definition (not a top-level
    /// entry).
    fn advance(&mut self, line: &str) -> bool {
        let was_body = self.in_body;
        self.in_body = if was_body {
            line.ends_with('\\')
        } else {
            let trimmed = line.trim_ascii_start();
            let comment = trimmed.starts_with('#') || is_dnl_line(trimmed);
            line.ends_with('\\') && !comment
        };
        was_body
    }

    fn dangling(&self) -> bool {
        self.in_body
    }
}

fn line_continues(line: &str) -> bool {
    let mut state = Continuation::default();
    state.advance(line);
    state.dangling()
}

/// The directive head and tail of a verbatim line:
/// `%endif # done` is `("endif", "# done")`. `None` for
/// comments, blanks, and non-directive lines.
fn verbatim_head(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_ascii();
    let rest = trimmed.strip_prefix('%')?;
    Some(match rest.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((head, tail)) => (head, tail.trim_ascii()),
        None => (rest, ""),
    })
}

/// Macro-file directive heads that define no macro:
/// conditionals, include/load, and the `dnl` comment.
/// One classification for the config parser and the OBS
/// conversion gate, so a directive added here is
/// recognised by both.
pub(crate) fn is_verbatim_directive(head: &str) -> bool {
    matches!(
        head,
        "dnl"
            | "if"
            | "ifarch"
            | "ifnarch"
            | "ifos"
            | "ifnos"
            | "elif"
            | "elifarch"
            | "elifnarch"
            | "elifos"
            | "elifnos"
            | "else"
            | "endif"
            | "include"
            | "load"
    )
}

fn classify_verbatim(line: &str) -> VerbatimKind {
    let trimmed = line.trim_ascii();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return VerbatimKind::Comment;
    }
    let Some(rest) = trimmed.strip_prefix('%') else {
        return VerbatimKind::Other;
    };
    let (head, tail) = match rest.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((head, tail)) => (head, tail.trim_ascii()),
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
            let (name_opts, value) = match tail.split_once(|c: char| c.is_ascii_whitespace()) {
                Some((name_opts, value)) => (name_opts, value.trim_ascii()),
                None => (tail, ""),
            };
            if name_opts.is_empty() {
                VerbatimKind::Other
            } else {
                define(name_opts, value, head == "global")
            }
        }
        // The prjconf spelling `%undef name` is the same
        // undefine, inside a Macros: block as much as
        // outside one; reading it as a definition of a
        // macro named `undef` would leave the seeded or
        // earlier value in place for conditionals and
        // staging. A malformed tail is Other, refusing
        // in parse/validate instead of defining `undef`.
        "undefine" | "undef" => {
            if validate_macro_name(tail).is_ok() {
                VerbatimKind::Undefine(tail.to_owned())
            } else {
                VerbatimKind::Other
            }
        }
        // Macro-file directives are not definitions; argv cannot
        // reproduce them.
        head if is_verbatim_directive(head) => VerbatimKind::Other,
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
        let mut continuation = Continuation::default();
        for entry in &self.entries {
            if let MacroEntry::Verbatim(line) = entry {
                let was_body = continuation.advance(line);
                if was_body {
                    continue;
                }
                if continuation.dangling()
                    && matches!(
                        classify_verbatim(line),
                        VerbatimKind::Define { name: defined, .. } if defined == name
                    )
                {
                    // Continued head: the first-line fragment
                    // is not the macro value.
                    value = None;
                    continue;
                }
            }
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

    /// Whether the final entry for `name` defines it, even
    /// when no single-line value is available (a continued
    /// definition): definedness is tracked independently of
    /// [`MacroSet::get`], so presence checks never read a
    /// continued definition as absent. A final `%undefine`
    /// is not defined.
    pub fn is_defined(&self, name: &str) -> bool {
        let mut defined = false;
        let mut continuation = Continuation::default();
        for entry in &self.entries {
            if let MacroEntry::Verbatim(line) = entry
                && continuation.advance(line)
            {
                continue;
            }
            match entry {
                MacroEntry::Define(define) if define.name == name => defined = true,
                MacroEntry::Verbatim(line) => match classify_verbatim(line) {
                    VerbatimKind::Define {
                        name: defined_name, ..
                    } if defined_name == name => {
                        defined = true;
                    }
                    VerbatimKind::Undefine(undefined) if undefined == name => defined = false,
                    _ => {}
                },
                _ => {}
            }
        }
        defined
    }

    /// Whether the final entry for `name` is `%undefine`.
    pub fn is_undefined(&self, name: &str) -> bool {
        self.undefines().iter().any(|undefined| undefined == name)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every definition in entry order as `(name, value)`,
    /// continued verbatim definitions joined across their
    /// body lines. Comments, undefines, and directives are
    /// not definitions and carry no value here. A caller
    /// judging definition values (for example refusing a
    /// native-CPU flag under any macro name, so an expansion
    /// into a judged macro cannot smuggle it) walks this
    /// instead of probing names one by one.
    pub fn definitions(&self) -> Vec<(String, String)> {
        let mut definitions = Vec::new();
        let mut pending: Option<(String, String)> = None;
        for entry in &self.entries {
            if let Some((name, mut value)) = pending.take() {
                match entry {
                    MacroEntry::Verbatim(line) => {
                        value.push(' ');
                        value.push_str(line.trim_ascii().trim_end_matches('\\').trim_ascii());
                        if line.ends_with('\\') {
                            pending = Some((name, value));
                        } else {
                            definitions.push((name, value));
                        }
                        continue;
                    }
                    MacroEntry::Define(_) => {
                        // A dangling continuation before a
                        // define entry refuses in staging
                        // validation; the fragment still
                        // judges here.
                        definitions.push((name, value));
                    }
                }
            }
            match entry {
                MacroEntry::Define(define) => {
                    definitions.push((define.name.clone(), define.value.clone()));
                }
                MacroEntry::Verbatim(line) => {
                    if let VerbatimKind::Define { name, value, .. } = classify_verbatim(line) {
                        if line_continues(line) {
                            pending = Some((
                                name,
                                value
                                    .trim_ascii()
                                    .trim_end_matches('\\')
                                    .trim_ascii()
                                    .to_owned(),
                            ));
                        } else {
                            definitions.push((name, value));
                        }
                    }
                }
            }
        }
        if let Some(definition) = pending {
            definitions.push(definition);
        }
        definitions
    }

    /// Remove every entry defining or undefining `name`,
    /// returning whether any was present.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.entries.len();
        let mut continuation = Continuation::default();
        let mut removing_body = false;
        self.entries.retain(|entry| match entry {
            MacroEntry::Define(define) => define.name != name,
            MacroEntry::Verbatim(line) => {
                let was_body = continuation.advance(line);
                if was_body {
                    // Body text is never a top-level entry;
                    // it goes only with its removed head.
                    return !removing_body;
                }
                removing_body = false;
                let matches_name = matches!(
                    classify_verbatim(line),
                    VerbatimKind::Define { name: defined, .. } if defined == name
                ) || matches!(
                    classify_verbatim(line),
                    VerbatimKind::Undefine(undefined) if undefined == name
                );
                if matches_name && continuation.dangling() {
                    removing_body = true;
                }
                !matches_name
            }
        });
        self.entries.len() != before
    }

    /// Merge another macro set into this one: its entries append
    /// in order, so they override earlier entries of the same
    /// name, verbatim lines included.
    pub fn merge(&mut self, other: &MacroSet) {
        // A dangling continued body at the boundary would
        // swallow the first merged entry as body text; a
        // blank terminator keeps the sets separate, as rpm
        // reads separate macro files.
        let mut continuation = Continuation::default();
        for entry in &self.entries {
            if let MacroEntry::Verbatim(line) = entry {
                continuation.advance(line);
            }
        }
        if continuation.dangling() && !other.entries.is_empty() {
            self.entries.push(MacroEntry::Verbatim(String::new()));
        }
        self.entries.extend(other.entries.iter().cloned());
    }

    /// Parse `.rpmmacros` content into a macro set. Definitions
    /// become defines; comments, blank lines, parametric
    /// definitions, and `%undefine`/`%undef` stay verbatim in
    /// position.
    /// Anything else is an error with its line number.
    pub fn parse_rpmmacros(text: &str) -> Result<Self, BackendError> {
        let mut set = Self::new();
        // Backslash-continued definitions stay as physical
        // verbatim lines: joining them to single-line form
        // changes expansion (a %global in the body consumes
        // the rest of a single line; the stock debuginfo
        // insertion only declares its subpackages continued).
        // A standalone comment does not continue.
        let mut continuation = Continuation::default();
        for (index, line) in text.lines().enumerate() {
            let line_number = index + 1;
            let line = line.to_owned();
            if continuation.advance(&line) || continuation.dangling() {
                set.verbatim_line(line)?;
                continue;
            }
            let trimmed = line.trim_ascii();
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
        if continuation.dangling() {
            return Err(BackendError::InvalidRecipe(
                "rpmmacros: dangling macro continuation at end of input".into(),
            ));
        }
        Ok(set)
    }

    /// Render `.rpmmacros` content in entry order.
    ///
    /// Macro-file syntax is `%name value` only: `%global`,
    /// `%define`, and `%undefine` are spec directives and
    /// rpm rejects them in a macro file ("Macro %global is
    /// a built-in"), so verbatim spec-style lines normalize
    /// to the macro-file form. An undefine is omitted here
    /// and transported as `--undefine` argv instead
    /// ([`MacroSet::undefines`]): a nil definition flips
    /// conditional presence (`%{?name:...}` sees it set),
    /// the opposite of the undefine intent. An eager body
    /// carrying macro references renders in `%global` form
    /// so downstream validation still refuses it after a
    /// render/reparse round trip; it is never staged.
    /// Conditional directives pass through verbatim.
    pub fn render_rpmmacros(&self) -> String {
        self.render_macro_lines_inner(false)
    }

    /// Render for line transport (distro setting values):
    /// like [`MacroSet::render_rpmmacros`] but `%undefine`
    /// lines stay, so the receiving plan can transport them
    /// as `--undefine` argv. Staging this text as a macro
    /// file would be wrong; the plan reparses it.
    pub fn render_macro_lines(&self) -> String {
        self.render_macro_lines_inner(true)
    }

    fn render_macro_lines_inner(&self, keep_undefines: bool) -> String {
        let mut rendered = String::new();
        let mut continuation = Continuation::default();
        for entry in &self.entries {
            // A backslash-continued definition renders
            // verbatim, first line and continuations alike:
            // normalizing a continuation line (%global ...)
            // would break the definition it continues, and
            // the stock debuginfo insertion only declares
            // its subpackages in the continued form.
            if let MacroEntry::Verbatim(line) = entry {
                let was_body = continuation.advance(line);
                if was_body || continuation.dangling() {
                    rendered.push_str(line);
                    rendered.push('\n');
                    continue;
                }
            }
            match entry {
                MacroEntry::Verbatim(line) => match classify_verbatim(line) {
                    VerbatimKind::Define {
                        rendered: define,
                        value,
                        eager,
                        ..
                    } => {
                        // Eager verbatim keeps %global so a
                        // render/reparse round trip still
                        // refuses macro-reference bodies.
                        if eager && eager_body_has_refs(&value) {
                            rendered.push_str("%global ");
                            rendered.push_str(&define);
                        } else {
                            rendered.push('%');
                            rendered.push_str(&define);
                        }
                        rendered.push('\n');
                    }
                    VerbatimKind::Undefine(name) => {
                        if keep_undefines {
                            rendered.push_str(&format!("%undefine {name}\n"));
                        }
                    }
                    VerbatimKind::Comment | VerbatimKind::Other => {
                        rendered.push_str(line);
                        rendered.push('\n');
                    }
                },
                MacroEntry::Define(define)
                    if define.eager && eager_body_has_refs(&define.value) =>
                {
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

    /// Names whose final operation is `%undefine`, for
    /// `--undefine` argv transport: rpm applies argv
    /// undefines after the macro files, so a name defined
    /// again after its undefine is not listed, and a name
    /// undefined last is removed even when the platform
    /// macros define it.
    pub fn undefines(&self) -> Vec<String> {
        let mut state: Vec<(String, bool)> = Vec::new();
        let mut continuation = Continuation::default();
        for entry in &self.entries {
            if let MacroEntry::Verbatim(line) = entry
                && continuation.advance(line)
            {
                continue;
            }
            match entry {
                MacroEntry::Define(define) => {
                    state.retain(|(name, _)| name != &define.name);
                    state.push((define.name.clone(), false));
                }
                MacroEntry::Verbatim(line) => {
                    if continuation.dangling() {
                        if let VerbatimKind::Define { name, .. } = classify_verbatim(line) {
                            state.retain(|(n, _)| n != &name);
                            state.push((name, false));
                        }
                        continue;
                    }
                    match classify_verbatim(line) {
                        VerbatimKind::Define { name, .. } => {
                            state.retain(|(n, _)| n != &name);
                            state.push((name, false));
                        }
                        VerbatimKind::Undefine(name) => {
                            state.retain(|(n, _)| n != &name);
                            state.push((name, true));
                        }
                        _ => {}
                    }
                }
            }
        }
        state
            .into_iter()
            .filter(|(_, undefined)| *undefined)
            .map(|(name, _)| name)
            .collect()
    }

    /// Refuse entries a macro file cannot reproduce: an
    /// eager (`%global`) body carrying macro references
    /// expands at definition time in a spec, but a macro
    /// file definition is lazy, so staging it would change
    /// what rpmbuild expands. A dangling continuation would
    /// swallow the next staged line into its body. A macro
    /// rpmbuild reloads from the platform macros for
    /// `--target` (optflags, _target_cpu) staged in
    /// rpmmacros is silently overwritten, so it refuses
    /// instead of pretending to apply.
    pub fn validate_rpmmacros(&self) -> Result<(), BackendError> {
        let mut continuation = Continuation::default();
        let mut conditional_depth = 0usize;
        for entry in &self.entries {
            if continuation.dangling() {
                match entry {
                    MacroEntry::Verbatim(line) => {
                        continuation.advance(line);
                        continue;
                    }
                    MacroEntry::Define(_) => {
                        return Err(BackendError::Unsupported(
                            "dangling macro continuation would swallow the next definition; refusing"
                                .into(),
                        ));
                    }
                }
            }
            // Conditional scope: %else/%endif take no
            // operand, blocks must balance, and a
            // conditional %undefine refuses — rendering
            // omits undefines and argv transport would make
            // it unconditional, so its scope cannot be
            // preserved.
            if let MacroEntry::Verbatim(line) = entry
                && !continuation.dangling()
            {
                match verbatim_head(line) {
                    Some(("if" | "ifarch" | "ifnarch" | "ifos" | "ifnos", _)) => {
                        conditional_depth += 1;
                    }
                    Some((
                        "elif" | "elifarch" | "elifnarch" | "elifos" | "elifnos" | "else",
                        _,
                    )) if conditional_depth == 0 => {
                        return Err(BackendError::Unsupported(
                            "unbalanced macro conditional cannot be staged in rpmmacros faithfully; refusing"
                                .into(),
                        ));
                    }
                    Some(("endif", _)) => {
                        if conditional_depth == 0 {
                            return Err(BackendError::Unsupported(
                                "unbalanced macro conditional cannot be staged in rpmmacros faithfully; refusing"
                                    .into(),
                            ));
                        }
                        conditional_depth -= 1;
                    }
                    _ => {}
                }
                if conditional_depth > 0
                    && matches!(classify_verbatim(line), VerbatimKind::Undefine(_))
                {
                    return Err(BackendError::Unsupported(
                        "conditional %undefine cannot be staged in rpmmacros faithfully; refusing"
                            .into(),
                    ));
                }
            }
            if let MacroEntry::Define(define) = entry
                && define.value.ends_with('\\')
            {
                return Err(BackendError::Unsupported(
                    "macro value ends in a continuation that would swallow the next definition; refusing"
                        .into(),
                ));
            }
            let (eager_macro, defined_name) = match entry {
                MacroEntry::Define(define) => (
                    define.eager && eager_body_has_refs(&define.value),
                    Some(define.name.clone()),
                ),
                MacroEntry::Verbatim(line) => {
                    let continued_line = line_continues(line);
                    if continued_line {
                        continuation.advance(line);
                        // A continued %define/%global/%undefine/
                        // %undef directive staged verbatim is
                        // rejected by rpm in a macro file and the macro
                        // silently ends up unset. Refuse; the
                        // single-line forms normalize or travel
                        // as argv instead.
                        let head: String = line
                            .trim_ascii_start()
                            .strip_prefix('%')
                            .unwrap_or_default()
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if matches!(
                            head.as_str(),
                            "define" | "global" | "undefine" | "undef" | "dnl"
                        ) || matches!(classify_verbatim(line), VerbatimKind::Other)
                        {
                            return Err(BackendError::Unsupported(
                                "continued macro directive cannot be staged in rpmmacros faithfully; refusing"
                                    .into(),
                            ));
                        }
                    }
                    match classify_verbatim(line) {
                        VerbatimKind::Define {
                            name, value, eager, ..
                        } => (eager && eager_body_has_refs(&value), Some(name)),
                        _ => (false, None),
                    }
                }
            };
            if eager_macro {
                return Err(BackendError::Unsupported(
                    "eager macro definition cannot be staged in rpmmacros faithfully; refusing"
                        .into(),
                ));
            }
            if let MacroEntry::Verbatim(line) = entry
                && is_dnl_line(line.trim_ascii_start())
            {
                return Err(BackendError::Unsupported(
                    "%dnl is not a macro-file comment and would swallow the next definition; refusing"
                        .into(),
                ));
            }
            if defined_name.as_deref().is_some_and(rpm_builtin) {
                return Err(BackendError::Unsupported(
                    "rpm built-in macro cannot be defined or undefined; refusing".into(),
                ));
            }
            if let MacroEntry::Verbatim(line) = entry {
                match classify_verbatim(line) {
                    VerbatimKind::Undefine(name) if rpm_builtin(&name) => {
                        return Err(BackendError::Unsupported(
                            "rpm built-in macro cannot be defined or undefined; refusing".into(),
                        ));
                    }
                    VerbatimKind::Other => {
                        let head: String = line
                            .trim_ascii_start()
                            .strip_prefix('%')
                            .unwrap_or_default()
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        // %else/%endif take no operand: a
                        // tail comment cannot change whether
                        // the block is accepted. Every other
                        // directive needs its operand.
                        let exact = line
                            .trim_ascii_start()
                            .strip_prefix('%')
                            .is_some_and(|rest| {
                                rest.strip_prefix(head.as_str()).is_some_and(|tail| {
                                    if matches!(head.as_str(), "else" | "endif") {
                                        tail.trim_ascii().is_empty()
                                    } else {
                                        tail.starts_with(|c: char| c.is_ascii_whitespace())
                                            && !tail.trim_ascii().is_empty()
                                    }
                                })
                            });
                        if !exact
                            || !matches!(
                                head.as_str(),
                                "if" | "else"
                                    | "endif"
                                    | "include"
                                    | "ifarch"
                                    | "ifnarch"
                                    | "elif"
                                    | "elifarch"
                                    | "elifnarch"
                                    | "ifos"
                                    | "ifnos"
                                    | "elifos"
                                    | "elifnos"
                            )
                        {
                            return Err(BackendError::Unsupported(
                                "illegal macro head cannot be staged in rpmmacros faithfully; refusing"
                                    .into(),
                            ));
                        }
                    }
                    _ => {}
                }
            }
            if let MacroEntry::Verbatim(line) = entry
                && !continuation.dangling()
                && let VerbatimKind::Define { value, .. } = classify_verbatim(line)
                && value.trim_ascii_end().ends_with('\\')
            {
                return Err(BackendError::Unsupported(
                    "macro value ends in a continuation that would swallow the next definition; refusing"
                        .into(),
                ));
            }
            if let MacroEntry::Verbatim(line) = entry
                && let VerbatimKind::Undefine(name) = classify_verbatim(line)
                && matches!(
                    name.as_str(),
                    "optflags" | "_target_cpu" | "_target_os" | "_target"
                )
            {
                return Err(BackendError::Unsupported(format!(
                    "undefine of platform macro {name} is overwritten by the target reload; refusing"
                )));
            }
            if let Some(name) = defined_name
                .as_deref()
                .filter(|n| matches!(*n, "optflags" | "_target_cpu" | "_target_os" | "_target"))
            {
                return Err(BackendError::Unsupported(format!(
                    "macro {name} is reloaded from the platform macros and cannot be staged in rpmmacros; refusing"
                )));
            }
        }
        if continuation.dangling() {
            return Err(BackendError::Unsupported(
                "dangling macro continuation at end of macro set; refusing".into(),
            ));
        }
        if conditional_depth != 0 {
            return Err(BackendError::Unsupported(
                "unbalanced macro conditional cannot be staged in rpmmacros faithfully; refusing"
                    .into(),
            ));
        }
        Ok(())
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
        let mut continuation = Continuation::default();
        for entry in &self.entries {
            let builtin = match entry {
                MacroEntry::Define(define) => rpm_builtin(&define.name),
                MacroEntry::Verbatim(line) => match classify_verbatim(line) {
                    VerbatimKind::Define { name, .. } | VerbatimKind::Undefine(name) => {
                        rpm_builtin(&name)
                    }
                    _ => false,
                },
            };
            if builtin {
                return Err(BackendError::Unsupported(
                    "rpm built-in macro cannot be defined or undefined; refusing".into(),
                ));
            }
            if let MacroEntry::Verbatim(line) = entry
                && let VerbatimKind::Define { value, .. } = classify_verbatim(line)
                && value.trim_ascii_end().ends_with('\\')
            {
                return Err(BackendError::Unsupported(
                    "macro value ends in a continuation that argv cannot reproduce; refusing"
                        .into(),
                ));
            }
            if let MacroEntry::Verbatim(line) = entry {
                let was_body = continuation.advance(line);
                if was_body || continuation.dangling() {
                    return Err(BackendError::Unsupported(
                        "backslash-continued macro definition cannot be passed to rpmbuild as --define"
                            .into(),
                    ));
                }
            }
            match entry {
                MacroEntry::Define(define) => put(
                    define.name.clone(),
                    Pending::Define {
                        rendered: define.render(),
                        eager_macro: define.eager && eager_body_has_refs(&define.value),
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
                            eager_macro: eager && eager_body_has_refs(&value),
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
    let trimmed = line.trim_ascii();
    // Only called for a definition line, which starts with `%`;
    // anything else has no definition body.
    let Some(rest) = trimmed.strip_prefix('%') else {
        return "";
    };
    let (head, tail) = match rest.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((head, tail)) => (head, tail.trim_ascii()),
        None => (rest, ""),
    };
    let value = if matches!(head, "define" | "global") {
        match tail.split_once(|c: char| c.is_ascii_whitespace()) {
            Some((_, value)) => value.trim_ascii(),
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

    /// Macro set staged for the build: caller macros plus the
    /// jobs defines (`_smp_mflags` and `_smp_build_ncpus`,
    /// the two spellings rpm consumers read: make flags and
    /// find-debuginfo parallelism). Both staged outputs (the
    /// `.rpmmacros` file and the `--undefine` argv) derive
    /// from this one final set, so a final `%undefine` of
    /// either beside jobs refuses instead of silently losing
    /// the jobs setting when rpm applies the argv undefine
    /// after the macro file. A caller definition (continued
    /// included) beside jobs refuses the same way.
    pub fn staged_macros(&self) -> Result<MacroSet, BackendError> {
        let mut macros = self.macros.clone();
        if let Some(jobs) = self.jobs {
            for name in ["_smp_mflags", "_smp_build_ncpus"] {
                if macros.is_defined(name) {
                    return Err(BackendError::Unsupported(format!(
                        "jobs and a caller {name} macro are both set; refusing to override either"
                    )));
                }
                if macros.is_undefined(name) {
                    return Err(BackendError::Unsupported(format!(
                        "jobs and a final %undefine {name} are both set; refusing to override either"
                    )));
                }
            }
            macros.define("_smp_mflags", format!("-j{jobs}"))?;
            macros.define("_smp_build_ncpus", jobs.to_string())?;
        }
        Ok(macros)
    }

    /// Macro environment for argv: staged macros plus the
    /// engine `_topdir` define, which the caller must not
    /// also define (continued included) or finally undefine.
    pub fn effective_macros(&self) -> Result<MacroSet, BackendError> {
        if self.macros.is_defined("_topdir") || self.macros.is_undefined("_topdir") {
            return Err(BackendError::Unsupported(
                "caller _topdir macro conflicts with the engine topdir; refusing to override either"
                    .into(),
            ));
        }
        let mut macros = self.staged_macros()?;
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
        // Rendering normalizes spec directives to macro-file
        // syntax (%global/%undefine are rejected in a macro
        // file); the normalized form round-trips exactly.
        let rendered = set.render_rpmmacros();
        assert!(rendered.contains("%flavor plain"), "{rendered}");
        assert!(!rendered.contains("old"), "{rendered}");
        assert_eq!(set.undefines(), ["old"]);
        let reparsed = MacroSet::parse_rpmmacros(&rendered).unwrap();
        assert_eq!(reparsed.render_rpmmacros(), rendered);
        assert!(MacroSet::parse_rpmmacros("not a macro\n").is_err());
        assert!(MacroSet::parse_rpmmacros("%define good(x v\n").is_err());
    }

    #[test]
    fn undefine_transports_as_argv_not_nil() {
        // A nil definition flips conditional presence; the
        // undefine must travel as --undefine argv instead.
        let set = MacroSet::parse_rpmmacros(
            "%foo bar\n%undefine foo\n%undefine _enable_debug_packages\n",
        )
        .unwrap();
        assert_eq!(set.undefines(), ["foo", "_enable_debug_packages"]);
        assert!(!set.render_rpmmacros().contains("undefine"));
        assert!(set.render_macro_lines().contains("%undefine foo"));
        // Redefined after undefine: no argv undefine.
        let set = MacroSet::parse_rpmmacros("%undefine foo\n%foo bar\n").unwrap();
        assert!(set.undefines().is_empty());
        // The prjconf %undef spelling (a Macros: block line)
        // is the same undefine, never a definition of a
        // macro named undef: it forgets the earlier value,
        // travels as --undefine argv, and renders in the
        // %undefine spelling for line transport.
        let set = MacroSet::parse_rpmmacros("%foo bar\n%undef foo\n").unwrap();
        assert_eq!(set.undefines(), ["foo"]);
        assert_eq!(set.get("foo"), None);
        assert!(!set.is_defined("foo"));
        assert!(!set.is_defined("undef"));
        assert!(!set.render_rpmmacros().contains("undef"));
        assert!(set.render_macro_lines().contains("%undefine foo"));
        // Malformed %undef refuses instead of defining undef.
        for text in ["%undef\n", "%undef foo bar\n", "%undef 1\n"] {
            assert!(MacroSet::parse_rpmmacros(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn eager_and_continued_forms_survive_transport_or_refuse() {
        // Eager body with references: render/reparse must
        // still refuse, not silently become lazy.
        let set = MacroSet::parse_rpmmacros("%global foo %{bar}\n").unwrap();
        assert!(set.validate_rpmmacros().is_err());
        let reparsed = MacroSet::parse_rpmmacros(&set.render_macro_lines()).unwrap();
        assert!(reparsed.validate_rpmmacros().is_err());
        // Constant eager bodies stage faithfully: %nil and
        // %% expand identically whenever they run.
        for text in [
            "%global qemu_tools %nil\n",
            "%global foo %{nil}\n",
            "%global foo 100%%\n",
            "%global foo a%nil b\n",
        ] {
            let set = MacroSet::parse_rpmmacros(text).unwrap();
            assert!(set.validate_rpmmacros().is_ok(), "{text}");
            let reparsed = MacroSet::parse_rpmmacros(&set.render_macro_lines()).unwrap();
            assert!(reparsed.validate_rpmmacros().is_ok(), "{text}");
        }
        // %nilx is a different macro, not the constant.
        let set = MacroSet::parse_rpmmacros("%global foo %nilx\n").unwrap();
        assert!(set.validate_rpmmacros().is_err());
        // Continued definition stays continued, byte for byte.
        let text = "%foo first \\\n%global bar 1 \\\nsecond\n";
        let set = MacroSet::parse_rpmmacros(text).unwrap();
        assert_eq!(set.render_rpmmacros(), text);
        assert!(set.validate_rpmmacros().is_ok());
        // Dangling continuation refuses at parse, so a merge
        // boundary cannot swallow the next entry as its body.
        assert!(MacroSet::parse_rpmmacros("%foo dangling\\\n").is_err());
        // Platform-reloaded macros refuse.
        for text in [
            "%optflags -O1\n",
            "%_target_cpu custom\n",
            "%_target_os custom\n",
            "%_target custom\n",
        ] {
            let set = MacroSet::parse_rpmmacros(text).unwrap();
            assert!(set.validate_rpmmacros().is_err(), "{text}");
        }
    }

    #[test]
    fn continued_directives_refuse() {
        // rpm rejects %define/%global/%undefine/%undef in a
        // macro file and the macro silently ends up unset.
        for text in [
            "%global foo \\\n%{bar}\n",
            "%define foo first \\\nsecond\n",
            "%undefine foo \\\nbar\n",
            "%undef foo \\\nbar\n",
        ] {
            let set = MacroSet::parse_rpmmacros(text).unwrap();
            assert!(set.validate_rpmmacros().is_err(), "{text}");
        }
    }

    #[test]
    fn continuation_model_matches_rpm() {
        // Comment inside a continued body continues
        // physically; the undefine is body text, not argv.
        let set = MacroSet::parse_rpmmacros("%foo first \\\n# comment \\\n%undefine foo\n%bar x\n")
            .unwrap();
        assert!(set.validate_rpmmacros().is_ok());
        assert!(set.undefines().is_empty());
        assert!(set.render_rpmmacros().contains("%undefine foo"));
        assert_eq!(set.get("bar"), Some("x"));
        // The %undef spelling in a continued body is body
        // text the same way, never an undefine.
        let set = MacroSet::parse_rpmmacros("%foo first \\\n%undef foo\n%bar x\n").unwrap();
        assert!(set.validate_rpmmacros().is_ok());
        assert!(set.undefines().is_empty());
        assert!(set.render_rpmmacros().contains("%undef foo"));
        assert_eq!(set.get("bar"), Some("x"));
        // Standalone %dnl does not continue: platform
        // undefine after it still refuses.
        let set = MacroSet::parse_rpmmacros("%dnl c \\\n%undefine optflags\n").unwrap();
        assert!(set.validate_rpmmacros().is_err());
        // %dnlfoo is a macro named dnlfoo and continues.
        let set = MacroSet::parse_rpmmacros("%dnlfoo \\\n%undefine foo\n%bar x\n").unwrap();
        assert!(set.undefines().is_empty());
        assert_eq!(set.get("bar"), Some("x"));
        // Parametric verbatim trailing backslash-space
        // would swallow the next definition on render.
        let set = MacroSet::parse_rpmmacros("%foo(x) bar\\ \n%baz x\n").unwrap();
        assert!(set.validate_rpmmacros().is_err());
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
        assert!(
            set.render_rpmmacros()
                .contains("%dnl %define flavor secret")
        );
    }

    #[test]
    fn continued_definition_is_defined_without_a_value() {
        // Presence checks must not read a continued
        // definition as absent: get has no single-line
        // value, is_defined still reports it, and a final
        // undefine clears both.
        let set = MacroSet::parse_rpmmacros("%_topdir /first \\\n/second\n").unwrap();
        assert_eq!(set.get("_topdir"), None);
        assert!(set.is_defined("_topdir"));
        assert!(!set.is_undefined("_topdir"));
        let mut set = set;
        set.verbatim_line("%undefine _topdir").unwrap();
        assert!(!set.is_defined("_topdir"));
        assert!(set.is_undefined("_topdir"));
    }

    #[test]
    fn continued_conflicts_and_jobs_undefine_refuse() {
        use std::num::NonZeroU32;
        // Continued caller _topdir conflicts with the engine
        // topdir exactly like a single-line one; a final
        // caller undefine of it refuses too.
        for text in ["%_topdir /first \\\n/second\n", "%undefine _topdir\n"] {
            let mut config = RpmConfig::default();
            *config.macros_mut() = MacroSet::parse_rpmmacros(text).unwrap();
            assert!(config.effective_macros().is_err(), "{text}");
        }
        // Jobs beside a continued _smp_mflags definition, or
        // beside a final %undefine _smp_mflags, refuses:
        // neither output may silently lose the other.
        for text in [
            "%_smp_mflags -j2 \\\n-j3\n",
            "%_smp_mflags -j2\n%undefine _smp_mflags\n",
            "%undefine _smp_mflags\n",
            "%_smp_build_ncpus 2\n",
            "%undefine _smp_build_ncpus\n",
        ] {
            let mut config = RpmConfig::default();
            *config.macros_mut() = MacroSet::parse_rpmmacros(text).unwrap();
            config.set_jobs(NonZeroU32::new(4));
            assert!(config.staged_macros().is_err(), "{text}");
            assert!(config.effective_macros().is_err(), "{text}");
        }
        // Jobs alone stages -jN in the one final set, with
        // no _smp_mflags undefine left for argv.
        let mut config = RpmConfig::default();
        config.set_jobs(NonZeroU32::new(4));
        let staged = config.staged_macros().unwrap();
        assert_eq!(staged.get("_smp_mflags"), Some("-j4"));
        assert_eq!(staged.get("_smp_build_ncpus"), Some("4"));
        assert!(staged.undefines().is_empty());
        assert!(staged.render_rpmmacros().contains("%_smp_mflags -j4"));
        assert!(staged.render_rpmmacros().contains("%_smp_build_ncpus 4"));
    }

    #[test]
    fn conditional_undefine_and_directive_tails_refuse() {
        // Conditional lines enter verbatim (buildconfig
        // Macros: content), not through parse_rpmmacros.
        let verbatim = |text: &str| {
            let mut set = MacroSet::new();
            set.verbatim_lines(text.lines()).unwrap();
            set
        };
        // Bare %else/%endif are the modelled conditional
        // shape; a tail comment cannot change acceptance,
        // and operand directives still need their operand.
        let set = verbatim("%if 1\n%foo bar\n%else\n%foo baz\n%endif\n");
        assert!(set.validate_rpmmacros().is_ok());
        for text in [
            "%if 1\n%foo bar\n%endif # done\n",
            "%if 1\n%foo bar\n%else # done\n%foo baz\n%endif\n",
            "%if\n%foo bar\n%endif\n",
            "%include\n",
            // Unbalanced conditionals refuse: a lone %endif
            // and an unclosed %if are not staged verbatim.
            "%endif\n",
            "%if 1\n%foo bar\n",
            // A conditional %undefine disappears from the
            // rendered file and would become unconditional
            // argv; its scope cannot be preserved, so it
            // refuses instead.
            "%if 0\n%undefine foo\n%endif\n",
            "%if 1\n%else\n%undefine foo\n%endif\n",
            "%if 0\n%undef foo\n%endif\n",
        ] {
            let set = verbatim(text);
            assert!(set.validate_rpmmacros().is_err(), "{text}");
        }
        // An unconditional undefine still transports, in
        // either spelling.
        let set = verbatim("%if 1\n%foo bar\n%endif\n%undefine foo\n");
        assert!(set.validate_rpmmacros().is_ok());
        let set = verbatim("%if 1\n%foo bar\n%endif\n%undef foo\n");
        assert!(set.validate_rpmmacros().is_ok());
        assert_eq!(set.undefines(), ["foo"]);
    }

    #[test]
    fn unreproducible_macro_lines_fail_closed() {
        let mut set = MacroSet::new();
        set.verbatim_line("%ifarch x86_64").unwrap();
        assert!(set.define_args().is_err());
        let set = MacroSet::parse_rpmmacros("%global flavor %{other}\n").unwrap();
        assert!(set.define_args().is_err());
    }

    #[test]
    fn sle_and_slfo_identity_macros_are_data() {
        // The SLE/SLFO corpus identity fixtures carry the
        // macro identity as data: no code path is keyed by
        // distro name, the set parses, validates for
        // rpmmacros staging, and transports as --define
        // argv exactly. SLE 15 carries sle_version; the
        // 1600 identity does not.
        let corpus =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/obs-harness/corpus");
        for (dir, suse_version, sle_version) in
            [("sle", "1500", Some("150700")), ("slfo", "1600", None)]
        {
            let identity =
                std::fs::read_to_string(corpus.join(dir).join("identity.macros")).unwrap();
            let set = MacroSet::parse_rpmmacros(&identity).unwrap();
            assert_eq!(set.get("suse_version"), Some(suse_version), "{dir}");
            assert_eq!(set.get("sle_version"), sle_version, "{dir}");
            assert_eq!(set.get("is_opensuse"), Some("0"), "{dir}");
            set.validate_rpmmacros().unwrap();
            let args = set.define_args().unwrap();
            assert!(
                args.windows(2).any(|pair| {
                    pair[0] == "--define" && pair[1] == format!("suse_version {suse_version}")
                }),
                "{dir}: {args:?}"
            );
            let reparsed = MacroSet::parse_rpmmacros(&set.render_rpmmacros()).unwrap();
            assert_eq!(reparsed.get("suse_version"), Some(suse_version), "{dir}");
            assert_eq!(reparsed.get("sle_version"), sle_version, "{dir}");
        }
    }
}
