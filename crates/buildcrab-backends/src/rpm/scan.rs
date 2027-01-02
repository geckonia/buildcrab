//! One whole-file generation/splice/taint scan of a spec,
//! shared by every consumer that must know what the literal
//! text cannot show: the changelog stamp, the declaration
//! summary, expected artifacts, and baselibs validation.
//!
//! The model is by mechanism, not by spelling. A construct
//! that can produce or transform text where a section header
//! could form is generation and refuses fail-closed wherever
//! a consumer cannot represent it:
//!
//! - Header position is the start of a line, the value of a
//!   conditional macro there, and the argument of a parametric
//!   invocation there: macro expansion is rescanned as spec
//!   structure in every section, shell bodies included.
//! - Midline, only constructs that can generate a newline
//!   (Lua, shell, expression, environment, load) can start a
//!   header; a transforming builtin whose argument carries a
//!   literal or spliced section name refuses as well, because
//!   its output is that text transformed. Side effects are
//!   separate from section text: a definition performed by an
//!   expansion executes at every invocation position, comment
//!   and midline included, so side-effect taint counts
//!   wherever the macro is invoked.
//! - A section or directive name composed across glued
//!   fragments and expansions (`%cha%{nil}nge%{nil}log`,
//!   `%{?foo:%change}log`, `%{echo:}%changelog`) is judged by
//!   the fragments it can compose, across any number of
//!   junctions; a composition the model cannot rule out
//!   refuses rather than enumerating spellings. A literal
//!   directive name (`%if`, `%else`, `%endif`, ...) where
//!   only expansion can put one is a hazard like a section
//!   name: generated conditionals have no literal depth.
//! - rpm whitespace includes VT and FF, and section
//!   headers are column-0 only: an indented `%changelog`
//!   is body text, while indented definitions, directives,
//!   and includes still take effect. A definition's
//!   backslash continuation consumes the next line as body,
//!   in a comment as on a definition line, and a body
//!   carrying a newline before section content puts that
//!   section at a line start wherever it is invoked.
//! - Plain `%define`/`%global` execute wherever expansion
//!   reaches them, mid-comment and mid-text included, like
//!   brace definitions, and consume their backslash
//!   continuation lines at every position; a `%global`
//!   body expands at definition time in a comment as on a
//!   definition line. Plain `%load` loads wherever
//!   expansion reaches it, like `%{load:...}`. An escaped
//!   `%%` glued to a section or directive name at header
//!   position is that name in unrepresented form, since
//!   rpm rescans the expansion.
//! - Macro definitions are tracked in order, brace and
//!   comment-line definitions included: rpm expands macros in
//!   comments and definition side effects persist, while
//!   invocations in comments and everything after `%dnl` are
//!   inert. A body that can introduce a section, an include,
//!   or generation taints its name for that target; invoking
//!   a tainted name in header position refuses. Conditional
//!   definitions OR their taint, redefinition replaces it,
//!   and `%global` bodies expand at definition time.
//! - Builtin names are case-sensitive: a case-variant of a
//!   known builtin is inert literal text in rpm. An unknown
//!   brace form with an argument is unmodelled and refuses
//!   rather than being read as literal. The non-text-producing
//!   builtins (`nil`, `dnl`, `verbose`, `defined`,
//!   `undefined`, `echo`, `warn`, `error`) are modelled by
//!   what they return; every other brace form with an
//!   argument is generation, so a transforming builtin this
//!   scan has never heard of refuses instead of slipping a
//!   spelling past an enumeration.
//!
//! Line formation here is the final shape, not a stage
//! toward the shared model's document continuation
//! reading: that reading is literal, records no glued
//! `%dnl` continuation, evaluates no branch, and
//! registers no body, while formation here is that
//! expansion judgement integrated with taint
//! registration and consumed-line side effects.
//! `docs/design.md` states the boundary; the
//! differential tests pin agreement and divergence.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};

use opensuse_spec_model::document::{
    MacroConstructKind, MacroKind, first_macro_span, macro_spans, parse_macro_construct,
};
use opensuse_spec_model::spec::{
    ConditionalKind, ParserDirectiveKind, ProvidedMacroExpansion, ProvidedMacroKind,
    ProvidedMacroOrigin, SectionKind, is_macro_name, is_rpm_whitespace, parse_macro_definition,
    parse_macro_definition_argument, parse_macro_undefinition, skip_define_options,
    source_patch_macro_name,
};

/// Whether a literal `%package` header stands for the
/// judged target: every guard certainly taken, some guard
/// certainly not taken, or a guard the scan cannot judge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackagePresence {
    Present,
    Conditional,
    Absent,
}

/// One conditional frame: the current branch certainty
/// and whether an earlier branch was certainly taken or
/// of unknown certainty, so `%elif`/`%else` certainty
/// follows.
#[derive(Debug, Clone, Copy)]
struct BranchFrame {
    current: Option<bool>,
    seen_taken: bool,
    seen_unknown: bool,
}

impl BranchFrame {
    fn new(current: Option<bool>) -> Self {
        Self {
            current,
            seen_taken: current == Some(true),
            seen_unknown: current.is_none(),
        }
    }

    fn advance(&mut self, condition: Option<bool>) {
        // A later branch runs only when every earlier one
        // did not: certainly dead after a taken branch,
        // the condition itself when all earlier branches
        // certainly did not run, unknown otherwise.
        self.current = if self.seen_taken {
            Some(false)
        } else if self.seen_unknown {
            None
        } else {
            condition
        };
        self.seen_taken |= self.current == Some(true);
        self.seen_unknown |= self.current.is_none();
    }
}

/// One complete macro definition directive in a line:
/// `%define`/`%global`/`%undefine`, the braced colon
/// spellings (`%{global:name value}`), and the braced
/// whitespace spellings (`%{global name value}`), wherever
/// in the line it stands -- rpm expands macros in comment
/// lines, so a definition there executes, and several
/// braced definitions on one line each execute. The
/// keyword must end at a delimiter: `%globalize` is an
/// ordinary macro invocation, never a definition, and
/// scanning continues past it to a real directive later in
/// the line. This is the one directive recognition the
/// reproducible-profile scan and the defined-macro shadow
/// list share, so the spellings they judge cannot drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DefinitionDirective {
    pub directive: &'static str,
    pub name: String,
    pub value: String,
}

/// A plain `%dnl` at `rest`, starting at its `%`: the
/// keyword ends at a delimiter, so `%dnlfoo` is an
/// ordinary macro invocation and discards nothing.
fn is_plain_dnl(rest: &str) -> bool {
    rest.strip_prefix("%dnl").is_some_and(|after| {
        !after
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Brace and shell/expression capture nesting in a line,
/// shared by every scanner that judges whether a
/// construct stands at the top level of the line:
/// definition recognition, continuation kind, and
/// whether a definition may consume a continuation. One
/// tracker, so the judgement cannot drift between them:
/// a `%dnl` inside `%{...}`, `%(...)`, or `%[...]` is
/// stored text in every scanner, never a discarded tail,
/// and a definition after such a capture still counts.
/// A brace inside a shell/expression capture is capture
/// text and moves no brace level.
#[derive(Default)]
struct CaptureNesting {
    brace_depth: usize,
    capture: Vec<u8>,
}

impl CaptureNesting {
    fn is_top_level(&self) -> bool {
        self.brace_depth == 0 && self.capture.is_empty()
    }

    fn in_brace(&self) -> bool {
        self.brace_depth > 0
    }

    /// Feed a byte that does not start a construct. A
    /// brace inside a shell/expression capture is capture
    /// text: it neither opens nor closes a brace level.
    fn observe(&mut self, byte: u8) {
        match byte {
            b'{' if self.capture.is_empty() => self.brace_depth += 1,
            b'}' if self.capture.is_empty() => {
                self.brace_depth = self.brace_depth.saturating_sub(1);
            }
            _ => self.observe_capture(byte),
        }
    }

    /// Feed a byte's shell/expression nesting alone: a
    /// plain `(`/`[` inside a capture nests, its matching
    /// close pops, and a mismatched close is text.
    fn observe_capture(&mut self, byte: u8) {
        match byte {
            b')' | b']' if self.capture.last() == Some(&byte) => {
                self.capture.pop();
            }
            b'(' if !self.capture.is_empty() => self.capture.push(b')'),
            b'[' if !self.capture.is_empty() => self.capture.push(b']'),
            _ => {}
        }
    }

    /// Open the capture a `%(` or `%[` at the current
    /// percent starts; whether one opened.
    fn open_capture(&mut self, next: Option<&u8>) -> bool {
        match next {
            Some(b'(') => self.capture.push(b')'),
            Some(b'[') => self.capture.push(b']'),
            _ => return false,
        }
        true
    }
}

/// Offset of the `}` matching the brace a braced
/// directive's `argument` stands inside, or `None` when
/// it does not close on the line. Nested braces count;
/// a brace inside a shell/expression capture in the
/// argument is capture text and neither opens nor
/// closes the directive.
fn braced_argument_end(argument: &str) -> Option<usize> {
    let mut nesting = CaptureNesting {
        brace_depth: 1,
        capture: Vec::new(),
    };
    let mut index = 0;
    while index < argument.len() {
        let byte = argument.as_bytes()[index];
        if byte == b'%' {
            if argument.as_bytes().get(index + 1) == Some(&b'%') {
                index += 2;
                continue;
            }
            if nesting.open_capture(argument.as_bytes().get(index + 1)) {
                index += 2;
                continue;
            }
            index += 1;
            continue;
        }
        nesting.observe(byte);
        if nesting.brace_depth == 0 {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// Every complete definition directive in `line`, in
/// order. A braced directive's value ends at its matching
/// closing brace; an unbraced directive's value is the
/// rest of the line. Option flags (`-e`/`-g`) and a
/// parametric name's option specification are not part of
/// the name or value. A plain `%dnl` discards the rest of
/// the line: no directive in its tail executes, unless a
/// plain definition body captured the tail first, where
/// the stored body may still execute it on invocation.
pub(crate) fn definition_directives(line: &str) -> Vec<DefinitionDirective> {
    let mut directives = Vec::new();
    let mut index = 0;
    let mut nesting = CaptureNesting::default();
    let mut plain_capture = false;
    while index < line.len() {
        let byte = line.as_bytes()[index];
        if byte != b'%' {
            nesting.observe(byte);
            index += 1;
            continue;
        }
        // `%%` is an escaped percent: consume the pair so
        // the second percent never starts a directive
        // (`%%global` defines nothing in rpm).
        if line.as_bytes().get(index + 1) == Some(&b'%') {
            index += 2;
            continue;
        }
        // A top-level plain %dnl discards its tail. One
        // inside a brace, shell, or expression argument
        // is stored text, and one in a plain definition
        // body is captured with it: directives after
        // either still count, fail-closed.
        if nesting.is_top_level() && !plain_capture && is_plain_dnl(&line[index..]) {
            break;
        }
        if nesting.open_capture(line.as_bytes().get(index + 1)) {
            index += 2;
            continue;
        }
        let rest = &line[index + 1..];
        index += 1;
        let (braced, inner) = match rest.strip_prefix('{') {
            Some(inner) => (true, inner),
            None => (false, rest),
        };
        for keyword in ["define", "global", "undefine"] {
            let Some(after) = inner.strip_prefix(keyword) else {
                continue;
            };
            let argument = if braced {
                if let Some(argument) = after.strip_prefix(':') {
                    argument
                } else if after.starts_with([' ', '\t', '-']) {
                    // Whitespace-delimited, and the
                    // glued-option spelling
                    // (`%{global-eg name value}`): the
                    // option run is part of the argument
                    // and `skip_define_options` judges it.
                    after
                } else {
                    continue;
                }
            } else {
                if after
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    continue;
                }
                after
            };
            // A braced value ends at the matching close, so
            // a second directive after it judges on its own
            // value; an unclosed brace takes the rest of
            // the line, fail-closed.
            let argument = if braced {
                let end = braced_argument_end(argument).unwrap_or(argument.len());
                &argument[..end]
            } else {
                argument
            };
            let tail = skip_define_options(argument).rest.trim_ascii_start();
            let name_len = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(tail.len());
            if name_len == 0 {
                continue;
            }
            let mut value = &tail[name_len..];
            if let Some(parametric) = value.strip_prefix('(')
                && let Some(close) = parametric.find(')')
            {
                value = &parametric[close + 1..];
            }
            if !braced && keyword != "undefine" && nesting.is_top_level() {
                plain_capture = true;
            }
            directives.push(DefinitionDirective {
                directive: keyword,
                name: tail[..name_len].to_owned(),
                value: value.trim_ascii().to_owned(),
            });
        }
    }
    directives
}

/// How a line's trailing backslash joins the next line
/// for directive recognition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContinuationKind {
    /// A definition body or split directive: every
    /// continuation line joins while it ends in a
    /// backslash.
    Chain,
}

/// Whether `line` joins its backslash continuation for
/// directive recognition, and how: a definition keyword
/// at a delimiter, complete or split before its name
/// (`%global \` with the name on the next line), chains.
/// A top-level `%dnl` discards only its own line's tail:
/// a definition on the continuation line still executes
/// in rpm (mid-text, indented, and comment forms alike),
/// so the `%dnl` line joins nothing and the next line
/// judges on its own, while a definition in the same
/// line's discarded tail stays discarded. One byte scan
/// judges complete and incomplete forms alike; no owned
/// directive is built for the test. A glued name
/// (`%globalize`) carries no definition.
fn definition_continuation_kind(line: &str) -> Option<ContinuationKind> {
    let mut index = 0;
    let mut nesting = CaptureNesting::default();
    let mut saw_definition = false;
    while index < line.len() {
        let byte = line.as_bytes()[index];
        if byte != b'%' {
            nesting.observe(byte);
            index += 1;
            continue;
        }
        // `%%` is an escaped percent, literal text where
        // it stands; the second percent starts nothing.
        if line.as_bytes().get(index + 1) == Some(&b'%') {
            index += 2;
            continue;
        }
        if nesting.is_top_level() && is_plain_dnl(&line[index..]) {
            // A plain definition body captures the tail
            // and chains: it returns Chain below before
            // any %dnl in its body is reached.
            return None;
        }
        if nesting.open_capture(line.as_bytes().get(index + 1)) {
            index += 2;
            continue;
        }
        let rest = &line[index + 1..];
        let (braced, inner) = match rest.strip_prefix('{') {
            Some(inner) => (true, inner),
            None => (false, rest),
        };
        for keyword in ["define", "global", "undefine"] {
            let Some(after) = inner.strip_prefix(keyword) else {
                continue;
            };
            if after
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                continue;
            }
            if !braced && keyword != "undefine" && nesting.is_top_level() {
                return Some(ContinuationKind::Chain);
            }
            saw_definition = true;
        }
        index += 1;
    }
    saw_definition.then_some(ContinuationKind::Chain)
}

/// The source's logical lines for directive recognition:
/// backslash continuations join as
/// `definition_continuation_kind` judges, so a directive
/// split before or inside its name judges as the one
/// directive rpm reads, and a `%dnl` line joins nothing:
/// its discarded tail is its own line only, and a
/// definition on the continuation line judges on its
/// own. Only an odd number
/// of backslashes at exact end of line continues; a
/// standalone comment or other non-definition line does
/// not continue whatever it ends with, so joining never
/// swallows the next definition into a line the scan
/// skips. Inside a continued definition every line joins
/// physically.
pub(crate) fn definition_logical_lines(source: &str) -> Vec<String> {
    let mut logical_lines: Vec<String> = Vec::new();
    let mut pending: Option<(String, ContinuationKind)> = None;
    // Physical lines keep a trailing CR, matching the
    // main scan: `lines()` would drop it and read a
    // backslash-CR ending as a continuation rpm does
    // not perform.
    let mut physical: Vec<&str> = source.split('\n').collect();
    if source.ends_with('\n') {
        physical.pop();
    }
    for line in physical {
        let trailing = line.bytes().rev().take_while(|b| *b == b'\\').count();
        let head = (trailing % 2 == 1).then(|| &line[..line.len() - 1]);
        match pending.take() {
            Some((mut logical, ContinuationKind::Chain)) => {
                logical.push_str(head.unwrap_or(line));
                if head.is_some() {
                    pending = Some((logical, ContinuationKind::Chain));
                } else {
                    logical_lines.push(logical);
                }
            }
            None => match (definition_continuation_kind(line), head) {
                (Some(kind), Some(head)) => pending = Some((head.to_owned(), kind)),
                _ => logical_lines.push(line.to_owned()),
            },
        }
    }
    if let Some((logical, _)) = pending {
        logical_lines.push(logical);
    }
    logical_lines
}

/// Whether a line's definition may consume a backslash
/// continuation line in the scan: a plain
/// `%define`/`%global` body continues, and an incomplete
/// directive split before its name (`%undefine \\`,
/// `%{global \\`) or closing brace takes the next line
/// as its completion. A complete braced directive
/// consumes nothing: the following line is real text.
fn definition_may_continue(line: &str) -> bool {
    if has_plain_definition(line) {
        return true;
    }
    let mut nesting = CaptureNesting::default();
    let mut index = 0;
    while index < line.len() {
        let byte = line.as_bytes()[index];
        if byte != b'%' {
            nesting.observe(byte);
            index += 1;
            continue;
        }
        // `%%` is an escaped percent: the second percent
        // starts no directive, so an escaped incomplete
        // directive consumes no continuation and the next
        // line stays visible.
        if line.as_bytes().get(index + 1) == Some(&b'%') {
            index += 2;
            continue;
        }
        // A top-level %dnl discarded tail consumes no
        // chain: an incomplete directive there is inert.
        // A %dnl inside a brace, shell, or expression
        // capture is stored text and discards nothing, so
        // a multiline definition after the capture still
        // consumes its continuation. A plain definition
        // before the %dnl returned above; the caller
        // guards the continuation line as text, never as
        // a definition chain.
        if nesting.is_top_level() && is_plain_dnl(&line[index..]) {
            return false;
        }
        if nesting.open_capture(line.as_bytes().get(index + 1)) {
            index += 2;
            continue;
        }
        let rest = &line[index + 1..];
        let (braced, inner) = match rest.strip_prefix('{') {
            Some(inner) => (true, inner),
            None => (false, rest),
        };
        for keyword in ["define", "global", "undefine"] {
            let Some(after) = inner.strip_prefix(keyword) else {
                continue;
            };
            if after
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                continue;
            }
            if braced {
                // Complete only with a name and the
                // matching closing brace on this line: a
                // nested brace pair or a brace inside a
                // capture in the argument does not close
                // it.
                let argument = after.strip_prefix(':').unwrap_or(after);
                let tail = skip_define_options(argument).rest.trim_ascii_start();
                let named = tail
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                if !named || braced_argument_end(argument).is_none() {
                    return true;
                }
            } else if !nesting.in_brace() && keyword == "undefine" {
                let tail = skip_define_options(after).rest.trim_ascii_start();
                if !tail
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return true;
                }
            }
        }
        index += 1;
    }
    false
}

/// Which unrepresentable declaration a hazard threatens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    Changelog,
    Package,
}

/// How a hazard introduces its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HazardKind {
    /// `%include` or `%{load:...}`: included text is not in
    /// the spec.
    Include,
    /// A construct that generates or transforms text.
    Generation,
    /// Invocation of a macro whose body is tainted.
    TaintedInvocation,
    /// A section or directive name spliced around an
    /// invocation, or glued to one.
    SplicedName,
    /// A literal section name where only expansion can put
    /// one (a conditional value, a parametric argument, a
    /// generation argument, a macro body).
    LiteralSection,
    /// A brace form this scan does not model.
    UnknownForm,
}

/// One hazard: its kind and the construct as written, named
/// in refusal messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hazard {
    pub kind: HazardKind,
    pub construct: String,
}

/// Hazards one line carries, per target, plus whether the
/// line brings an include into the spec.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Hazards {
    pub changelog: Option<Hazard>,
    pub package: Option<Hazard>,
    pub include: bool,
}

impl Hazards {
    fn add(&mut self, target: Target, kind: HazardKind, construct: String) {
        let slot = match target {
            Target::Changelog => &mut self.changelog,
            Target::Package => &mut self.package,
        };
        if slot.is_none() {
            *slot = Some(Hazard { kind, construct });
        }
    }

    fn add_both(&mut self, kind: HazardKind, construct: String) {
        self.add(Target::Changelog, kind, construct.clone());
        self.add(Target::Package, kind, construct);
    }

    fn add_include(&mut self, construct: String) {
        // The changelog stamp refuses an include outright;
        // the summary represents it as an input plus the
        // include flag its consumers refuse on, so no package
        // hazard is recorded here.
        self.include = true;
        self.add(Target::Changelog, HazardKind::Include, construct);
    }

    fn merge(&mut self, other: Hazards) {
        if self.changelog.is_none() {
            self.changelog = other.changelog;
        }
        if self.package.is_none() {
            self.package = other.package;
        }
        self.include |= other.include;
    }
}

/// What a physical line is, for consumers that keep or drop
/// lines verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineKind {
    Normal,
    Comment,
    Dnl,
    Definition,
    DefinitionContinuation,
}

/// One scanned physical line.
#[derive(Debug, Clone)]
pub(crate) struct ScannedLine<'a> {
    pub text: &'a str,
    pub kind: LineKind,
    /// The `%word` the line opens with and what follows it,
    /// when it opens with one.
    pub directive: Option<(&'a str, &'a str)>,
    /// Canonical section name when the line is a section
    /// header rpm treats as a boundary.
    pub section: Option<&'static str>,
    /// Conditional nesting depth before this line.
    pub conditional_depth: i32,
    pub hazards: Hazards,
}

/// The whole-file scan result consumers ask typed questions
/// of instead of re-scanning literal text.
#[derive(Debug, Clone)]
pub(crate) struct SpecScan<'a> {
    pub lines: Vec<ScannedLine<'a>>,
    /// An include is present anywhere it can take effect:
    /// any position, conditional, indented, macro-generated,
    /// or defined in a comment and invoked.
    pub include_present: bool,
    /// Whether each literal `%package` header sits inside a
    /// conditional, in header order.
    pub package_headers: Vec<PackagePresence>,
    /// Positions in literal `%package` header order of
    /// headers a consuming `%dnl` continuation guards: the
    /// parser AST surfaces them, stock does not build them,
    /// so the summary drops exactly those positions.
    pub consumed_package_positions: Vec<usize>,
    /// Whether a main-package `BuildArch:` sits inside a
    /// literal conditional the parser AST may not surface
    /// (VT/FF-indented `%if`).
    pub build_arch_conditional: bool,
    /// Whether each literal package's `BuildArch:` sits
    /// inside such a conditional, in header order.
    pub package_build_arch_conditional: Vec<bool>,
    /// Conditional depth at end of file.
    pub final_depth: i32,
    /// An `%endif` with no matching conditional was seen.
    pub unmatched_endif: bool,
}

impl SpecScan<'_> {
    /// The first hazard that can introduce a package the
    /// summary cannot represent, if any.
    #[cfg(test)]
    pub fn first_package_hazard(&self) -> Option<&Hazard> {
        self.lines
            .iter()
            .find_map(|line| line.hazards.package.as_ref())
    }
}

/// What a macro body can introduce when invoked.
#[derive(Debug, Clone, Copy, Default)]
struct Taint {
    changelog: bool,
    package: bool,
    include: bool,
    /// Targets a definition performed by the body can
    /// introduce. Side effects execute at every invocation
    /// position, so this counts midline and in comments
    /// where the section taint above does not.
    side_changelog: bool,
    side_package: bool,
    side_include: bool,
    /// The body performs a definition, so an invocation
    /// argument can land in a defined body.
    defines: bool,
    /// Targets section content after a newline in the body
    /// can introduce at any invocation position: the
    /// embedded newline puts it at a line start.
    newline_changelog: bool,
    newline_package: bool,
    newline_include: bool,
    /// The body can end with a newline plus empty text, so
    /// a directive following the invocation sits at a line
    /// start in the expansion.
    newline_ending: bool,
}

impl Taint {
    fn any(self) -> bool {
        self.changelog
            || self.package
            || self.include
            || self.side_changelog
            || self.side_package
            || self.side_include
            || self.defines
            || self.newline_changelog
            || self.newline_package
            || self.newline_include
            || self.newline_ending
    }

    fn or(&mut self, other: Taint) {
        self.changelog |= other.changelog;
        self.package |= other.package;
        self.include |= other.include;
        self.side_changelog |= other.side_changelog;
        self.side_package |= other.side_package;
        self.side_include |= other.side_include;
        self.defines |= other.defines;
        self.newline_changelog |= other.newline_changelog;
        self.newline_package |= other.newline_package;
        self.newline_include |= other.newline_include;
        self.newline_ending |= other.newline_ending;
    }
}

/// Section names a composed spelling can form, enumerated
/// from the shared model for composition matching, which
/// needs the name list itself; pointwise classification is
/// `section_header`. `%end` is excluded: it closes a
/// `%lua` block, no section boundary here.
fn section_targets() -> impl Iterator<Item = &'static str> {
    SectionKind::iter()
        .filter(|kind| *kind != SectionKind::End)
        .map(|kind| kind.name())
}

/// Directive names whose spliced spelling is unmodelled,
/// enumerated from the shared model like
/// `section_targets`; pointwise classification is
/// `is_directive_target`, reconciling the `%bcond` family
/// (a model parser directive, no target here).
fn directive_targets() -> impl Iterator<Item = &'static str> {
    ParserDirectiveKind::iter()
        .filter(|kind| {
            !matches!(
                kind,
                ParserDirectiveKind::Bcond
                    | ParserDirectiveKind::BcondWith
                    | ParserDirectiveKind::BcondWithout
            )
        })
        .map(|kind| kind.name())
        .chain(ConditionalKind::iter().map(|kind| kind.name()))
}

/// Every composed-name target, sections then directives.
fn target_names() -> impl Iterator<Item = &'static str> {
    section_targets().chain(directive_targets())
}

/// The canonical section name `name` opens, by the shared
/// model exact, case-insensitive bare-name classification
/// (`preparation` opens nothing). `%end` opens nothing
/// here: it closes a `%lua` block, so the model `End`
/// kind is excluded.
pub(crate) fn section_header(name: &str) -> Option<&'static str> {
    match SectionKind::classify_name(name) {
        Some(SectionKind::End) | None => None,
        Some(kind) => Some(kind.name()),
    }
}

fn is_section_header(name: &str) -> bool {
    section_header(name).is_some()
}

/// Whether `name` is a directive target: the model
/// conditional/parser directives reconciled to this
/// scan refusal set. The model classifies exact-case
/// like rpm; spliced/literal refusal is case-insensitive,
/// so that reading lowercases first. The exact reading
/// serves the one site that judged the name as written.
fn is_directive_target(name: &str) -> bool {
    directive_target(name, true)
}

fn is_directive_target_exact(name: &str) -> bool {
    directive_target(name, false)
}

fn directive_target(name: &str, case_insensitive: bool) -> bool {
    // The case-insensitive refusal reading lowercases the
    // bare name; the model classification itself is
    // exact-case for conditional/parser directives.
    let lowered;
    let name = if case_insensitive {
        lowered = name.to_ascii_lowercase();
        &lowered
    } else {
        name
    };
    ConditionalKind::classify_name(name).is_some()
        || ParserDirectiveKind::classify_name(name).is_some_and(|kind| {
            !matches!(
                kind,
                ParserDirectiveKind::Bcond
                    | ParserDirectiveKind::BcondWith
                    | ParserDirectiveKind::BcondWithout
            )
        })
}

/// The conditional kind `name` is, exact-case like rpm:
/// literal conditional formation judges the name as
/// written, unlike the case-insensitive refusal reading
/// above. Openers, branches, and the closer are the
/// model's `is_opener`/`is_branch`/`is_closer` partition.
pub(crate) fn conditional_kind(name: &str) -> Option<ConditionalKind> {
    ConditionalKind::classify_name(name)
}

/// The parser directive kind `name` is, exact-case like
/// rpm, for the sites that judge the name as written.
fn parser_directive_kind(name: &str) -> Option<ParserDirectiveKind> {
    ParserDirectiveKind::classify_name(name)
}

/// The rpm-provided macro classification is the shared
/// model's literal fact layer (which names rpm provides,
/// where from, what an invocation expands to, whether its
/// output can carry a newline); which forms may pass,
/// refuse, or count as defined in this scan is policy
/// selected from those facts here, never a second name
/// list beside the model. A name the model does not know
/// is no provided macro: it may be a distro, config, or
/// tag-registered macro, judged by the scan's other
/// state, and `%discard` is such an unknown rpm does not
/// provide, kept as the one local name below.
fn provided_macro(name: &str) -> bool {
    ProvidedMacroKind::classify_name(name).is_some() || name == "discard"
}

/// Provided forms that produce no section text: the
/// empty/aborting kinds minus the side-effecting
/// definition, load, dump, and trace forms, plus the
/// definedness family and `%verbose`, whose output is a
/// `0`/`1` or a verbosity level, and the local
/// `%discard`. Their argument, where rpm expands it at
/// all, is scanned for side effects; `nil`, `dnl`, and
/// `verbose` do not expand theirs.
fn non_text_provided(name: &str) -> bool {
    if name == "discard" {
        return true;
    }
    let Some(kind) = ProvidedMacroKind::classify_name(name) else {
        return false;
    };
    match kind.expansion() {
        ProvidedMacroExpansion::Empty | ProvidedMacroExpansion::Aborts => !matches!(
            kind,
            ProvidedMacroKind::Define
                | ProvidedMacroKind::Global
                | ProvidedMacroKind::Load
                | ProvidedMacroKind::Undefine
                | ProvidedMacroKind::Dump
                | ProvidedMacroKind::Trace
        ),
        ProvidedMacroExpansion::Text => matches!(
            kind,
            ProvidedMacroKind::Verbose
                | ProvidedMacroKind::Defined
                | ProvidedMacroKind::Undefined
                | ProvidedMacroKind::With
                | ProvidedMacroKind::Without
        ),
        // A new expansion class upstream is unjudged here:
        // not non-text until this scan classifies it.
        _ => false,
    }
}

/// Provided forms known to transform their argument text:
/// text-expanding kinds whose output this scan judges
/// from the argument, so a midline form with a clean
/// argument may pass and every form refuses in header
/// position. The definedness family and `%verbose` are
/// non-text above; `%getncpus`, `%u2p`, `%uncompress`,
/// and `%P`/`%S` produce a count, a command, or a
/// registered filename rather than argument text, so
/// they stay unknown forms here. The exact partition is
/// pinned by a differential test over the model's kind
/// enumeration, so a kind added upstream is judged for
/// this scan on the repin instead of silently joining a
/// pass set by its expansion fact alone.
fn transforming_provided(name: &str) -> bool {
    ProvidedMacroKind::classify_name(name).is_some_and(|kind| {
        kind.expansion() == ProvidedMacroExpansion::Text
            && !matches!(
                kind,
                ProvidedMacroKind::Verbose
                    | ProvidedMacroKind::Defined
                    | ProvidedMacroKind::Undefined
                    | ProvidedMacroKind::With
                    | ProvidedMacroKind::Without
                    | ProvidedMacroKind::GetNCpus
                    | ProvidedMacroKind::U2p
                    | ProvidedMacroKind::Uncompress
                    | ProvidedMacroKind::Patch
                    | ProvidedMacroKind::Source
            )
    })
}

/// Transforming forms whose output is empty when their
/// argument expands to nothing, so the empty judgements
/// may read them through the argument. The rest produce
/// text from an empty argument (`%{len:}` and
/// `%{exists:}` expand to `0`, `%{shescape:}` to two
/// quotes, `%{basename:}`/`%{dirname:}` to `.`,
/// `%{url2path:}` to `/`) or refuse it in rpm
/// (`%{rpmversion:}`, `%{getconfdir:}`), so an
/// empty-argument form is never judged empty: a
/// sourcelist entry or header line carrying one is
/// entry or generation text, not nothing. The exact
/// partition is pinned by the differential test.
fn transforming_empty_with_argument(name: &str) -> bool {
    transforming_provided(name)
        && !matches!(
            name,
            "exists"
                | "len"
                | "shescape"
                | "rpmversion"
                | "getconfdir"
                | "basename"
                | "dirname"
                | "url2path"
        )
}

/// Transforming forms whose output can carry a newline
/// the argument does not contain, so they can start a
/// header midline: the model's newline fact, plus
/// `%expr` as this scan's conservative policy (a string
/// literal's `\n` stays literal in rpm), minus
/// `%expand`, whose re-expansion the argument analysis
/// and must-empty machinery already judge instead of a
/// blanket newline refusal.
fn newline_provided(name: &str) -> bool {
    ProvidedMacroKind::classify_name(name).is_some_and(|kind| {
        kind == ProvidedMacroKind::Expr
            || (kind.may_introduce_newline() && kind != ProvidedMacroKind::Expand)
    })
}

/// Core rpm macro names defined by the macro configuration
/// or by the spec tags themselves, before any definition
/// in the spec. A name outside every list is unknown: it
/// may be a distro or external macro, so a conditional on
/// it can expand in either form and refuses fail-closed
/// where the value is a hazard.
const CONFIG_DEFINED: &[&str] = &[
    "buildroot",
    "optflags",
    "suse_version",
    "_target_cpu",
    "_target_os",
    "_target_platform",
    "_host",
    "_host_cpu",
    "_host_os",
    "_build_cpu",
    "_build_os",
    "_arch",
    "_os",
    "_vendor",
    "_prefix",
    "_exec_prefix",
    "_bindir",
    "_sbindir",
    "_libexecdir",
    "_datadir",
    "_sysconfdir",
    "_sharedstatedir",
    "_localstatedir",
    "_includedir",
    "_infodir",
    "_mandir",
    "_docdir",
    "_libdir",
    "_lib",
    "_usr",
    "_var",
    "_tmppath",
    "_topdir",
    "_builddir",
    "_sourcedir",
    "_specdir",
    "_rpmdir",
    "_srcrpmdir",
    "_buildrootdir",
    "build_cflags",
    "set_build_flags",
    "make_build",
    "_smp_build_ncpus",
    "_rpmconfigdir",
    "_target",
    "python3_sitelib",
    "perl_vendorlib",
];

/// Names rpm defines only once the preamble ends: in the
/// preamble a conditional on one expands in its negated
/// form, after it in its positive form.
const BUILD_TIME_DEFINED: &[&str] = &["buildroot", "_builddir", "_buildrootdir"];

/// Tag names defined by their spec tag: before the tag a
/// conditional expands in its negated form, after it in
/// its positive form.
const TAG_DEFINED: &[&str] = &[
    "name",
    "version",
    "release",
    "epoch",
    "summary",
    "license",
    "url",
    "group",
    "vendor",
    "packager",
    "distribution",
    "prefix",
    "bugurl",
    "vcs",
    "modularitylabel",
    "prefixes",
    "removepathpostfixes",
    "sourcelicense",
    "disttag",
    "NAME",
    "VERSION",
    "RELEASE",
    "EPOCH",
    "SUMMARY",
    "LICENSE",
    "URL",
    "GROUP",
    "VENDOR",
    "PACKAGER",
    "DISTRIBUTION",
    "PREFIX",
    "BUGURL",
    "VCS",
    "MODULARITYLABEL",
    "PREFIXES",
    "REMOVEPATHPOSTFIXES",
    "SOURCELICENSE",
    "DISTTAG",
    "SOURCE0",
    "PATCH0",
];

/// Underlying stack depth of a config/builtin name in
/// rpm's macro configuration: one `%undefine` undefines
/// these, three for the depth-3 names, two for the rest.
const UNDERLYING_DEPTH_1: &[&str] = &[
    "suse_version",
    "_target_platform",
    "_host",
    "_host_cpu",
    "_host_os",
    "_build_cpu",
    "_build_os",
    "_arch",
    "_os",
    "_vendor",
    "_docdir",
    "_usr",
    "_var",
    "_tmppath",
    "_builddir",
    "_sourcedir",
    "_specdir",
    "_rpmdir",
    "_srcrpmdir",
    "_buildrootdir",
    "build_cflags",
    "make_build",
    "_smp_build_ncpus",
    "_rpmconfigdir",
    "python3_sitelib",
    "perl_vendorlib",
    "nil",
    "defined",
    "undefined",
    "with",
    "without",
];
const UNDERLYING_DEPTH_3: &[&str] = &["_sysconfdir", "_localstatedir", "_infodir", "_mandir"];

fn underlying_depth(name: &str) -> i32 {
    if UNDERLYING_DEPTH_1.contains(&name) {
        1
    } else if UNDERLYING_DEPTH_3.contains(&name) {
        3
    } else {
        2
    }
}

/// Whether a conditional value can expand, by definedness
/// at invocation time: tracked unconditional definitions
/// and builtins are certainly defined, tracked conditional
/// definitions and unknown names may be, and an explicit
/// undefine or a directive/section word certainly is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Definedness {
    Defined,
    Maybe,
    Undefined,
}

/// Parameter-reference emptiness for one invocation,
/// derived from the same getopt tokenisation substitution
/// uses, per body option spec: the positional list, each
/// present option's value emptiness (a flag's value is
/// empty, an absent option is empty in both forms), and
/// whether an expansion in the argument could carry an
/// option the literal tokens do not show. In a plain body
/// every reference but an option is literal, and an option
/// reference is empty.
#[derive(Debug, Clone, Default)]
struct ParamState {
    parametric: bool,
    positional_present: bool,
    positional_empty: bool,
    star_empty: bool,
    /// Present options and whether their value is empty;
    /// `None` is a flag, whose value is empty.
    options_present: std::collections::HashMap<char, Option<bool>>,
    options_unknown: bool,
}

impl ParamState {
    fn plain_body() -> Self {
        Self::default()
    }

    fn no_argument(parametric: bool) -> Self {
        Self {
            parametric,
            positional_present: false,
            positional_empty: false,
            star_empty: parametric,
            options_present: std::collections::HashMap::new(),
            options_unknown: false,
        }
    }

    /// An invocation whose argument is not known: every
    /// parameter reference can be empty.
    fn unknown_argument() -> Self {
        Self {
            parametric: true,
            positional_present: true,
            positional_empty: true,
            star_empty: true,
            options_present: std::collections::HashMap::new(),
            options_unknown: true,
        }
    }

    /// Whether an option reference can be empty.
    fn option_can_empty(&self, option: char, value_only: bool) -> bool {
        if !self.parametric || self.options_unknown {
            return true;
        }
        match self.options_present.get(&option) {
            None => true,
            Some(None) => value_only,
            Some(Some(value_empty)) => value_only && *value_empty,
        }
    }

    /// Whether an option reference is certainly empty.
    fn option_must_empty(&self, option: char, value_only: bool) -> bool {
        if !self.parametric {
            return true;
        }
        if self.options_unknown {
            return false;
        }
        match self.options_present.get(&option) {
            None => true,
            Some(None) => value_only,
            Some(Some(value_empty)) => value_only && *value_empty,
        }
    }

    /// Whether `%**` (every argument) can be empty: no
    /// positionals and no option passed, or an unknown
    /// argument that may carry neither.
    fn all_args_can_empty(&self) -> bool {
        self.star_empty && (self.options_unknown || self.options_present.is_empty())
    }

    /// Whether `%**` is certainly empty.
    fn all_args_must_empty(&self) -> bool {
        self.star_empty && !self.options_unknown && self.options_present.is_empty()
    }

    /// The memoisation signature of this invocation state.
    fn signature(&self) -> String {
        let mut options: Vec<String> = self
            .options_present
            .iter()
            .map(|(option, value)| format!("{option}:{value:?}"))
            .collect();
        options.sort();
        format!(
            "{}:{}:{}:{}:{}:{}",
            self.parametric,
            self.positional_present,
            self.positional_empty,
            self.star_empty,
            self.options_unknown,
            options.join(",")
        )
    }
}

/// One getopt tokenisation of an invocation argument, by
/// the body option spec: present options with their values,
/// the positional list, and whether an expansion token
/// could carry an option the literal tokens do not show.
/// A plain invocation tokenises on whitespace, `--` stops
/// option parsing, options permute past positionals, and a
/// repeated option keeps its last value. A brace invocation
/// does not tokenise: an argument starting with an option
/// cluster parses flags until a value option consumes the
/// rest of the argument as its value, and any other
/// argument is one positional whole. A brace invocation
/// with an empty argument carries one empty positional; a
/// plain invocation with no argument carries none.
fn parse_invocation(
    spec: &str,
    argument: Option<&str>,
    brace_form: bool,
    nil_empty: bool,
) -> (
    std::collections::HashMap<char, Option<String>>,
    Vec<String>,
    bool,
) {
    let mut present: std::collections::HashMap<char, Option<String>> =
        std::collections::HashMap::new();
    let mut positional: Vec<String> = Vec::new();
    let mut unknown = false;
    let Some(argument) = argument else {
        return (present, positional, unknown);
    };
    if brace_form {
        if argument.contains('%')
            && !matches!(argument, "%{verbose}")
            && !(nil_empty && matches!(argument, "%{nil}" | "%nil"))
        {
            unknown = true;
        }
        if argument.trim().is_empty() {
            // An empty brace argument is one empty
            // positional; a whitespace argument is one
            // whitespace positional.
            positional.push(argument.to_owned());
            return (present, positional, unknown);
        }
        if argument.trim() == "--" {
            return (present, positional, unknown);
        }
        if let Some(rest) = argument.strip_prefix("--")
            && starts_ascii_whitespace(rest)
        {
            positional.push(trim_ascii_start(rest).to_owned());
            return (present, positional, unknown);
        }
        let Some(cluster) = argument
            .strip_prefix('-')
            .filter(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_alphabetic()))
        else {
            positional.push(argument.to_owned());
            return (present, positional, unknown);
        };
        for (offset, option) in cluster.char_indices() {
            if !spec.contains(option) {
                unknown = true;
                break;
            }
            let takes_value = spec
                .split(option)
                .nth(1)
                .is_some_and(|tail| tail.starts_with(':'));
            if takes_value {
                let value = &cluster[offset + option.len_utf8()..];
                present.insert(option, Some(value.to_owned()));
                break;
            }
            present.insert(option, None);
            let next = &cluster[offset + option.len_utf8()..];
            if next.is_empty() {
                break;
            }
            if !next.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                // A flag cluster followed by anything but
                // another option letter is an invalid
                // option in rpm.
                unknown = true;
                break;
            }
        }
        return (present, positional, unknown);
    }
    let mut tokens = argument.split_whitespace().peekable();
    let mut after_dashdash = false;
    while let Some(token) = tokens.next() {
        if token.contains('%')
            && !matches!(token, "%{verbose}")
            && !(nil_empty && matches!(token, "%{nil}" | "%nil"))
        {
            unknown = true;
        }
        if after_dashdash {
            positional.push(token.to_owned());
            continue;
        }
        if token == "--" {
            after_dashdash = true;
            continue;
        }
        let Some(rest) = token.strip_prefix('-').filter(|rest| {
            !rest.is_empty() && rest.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        }) else {
            positional.push(token.to_owned());
            continue;
        };
        for (offset, option) in rest.char_indices() {
            if !spec.contains(option) {
                // An unknown option errors in rpm; keep the
                // token positional rather than guessing.
                positional.push(token.to_owned());
                break;
            }
            let takes_value = spec
                .split(option)
                .nth(1)
                .is_some_and(|tail| tail.starts_with(':'));
            if takes_value {
                let attached = &rest[offset + option.len_utf8()..];
                let value = if attached.is_empty() {
                    tokens.next().unwrap_or_default().to_owned()
                } else {
                    attached.to_owned()
                };
                if value.contains('%')
                    && !(nil_empty && matches!(value.as_str(), "%{nil}" | "%nil"))
                {
                    unknown = true;
                }
                present.insert(option, Some(value));
                break;
            }
            present.insert(option, None);
        }
    }
    (present, positional, unknown)
}

/// Where analysed text sits, deciding which hazards count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Position {
    /// Start of a line, a conditional value there, or a
    /// parametric argument's first token there: expansion is
    /// rescanned as spec structure. `represented` is true
    /// only for a literal header on its own line, which the
    /// summary and the stamp both model.
    Header { represented: bool },
    /// A parametric argument in header position: every token
    /// can be placed at a header by the macro body.
    Argument,
    /// A plain invocation's argument in header position:
    /// section text and newline generation count, a clean
    /// transforming form is argument text.
    ArgumentLite,
    /// Ordinary text: only newline generation, unknown
    /// forms, and generation arguments carrying section text
    /// count.
    Midline,
    /// A macro body: everything that can introduce a target
    /// anywhere in the body taints the name.
    Body,
}

impl Position {
    /// Whether literal or spliced section text, tainted
    /// invocations, and includes count anywhere in the text.
    fn counts_anywhere(self) -> bool {
        matches!(
            self,
            Position::Argument | Position::ArgumentLite | Position::Body
        )
    }

    /// Whether a generation construct counts wherever it
    /// sits, not only at the first token.
    fn generation_counts_anywhere(self) -> bool {
        matches!(self, Position::Argument | Position::Body)
    }
}

/// Sequential scan state: macro taint in definition order.
/// One macro stack level: body, option spec, conditional,
/// registration, the definition-time expansion capture
/// for an expanding definition, and local provenance:
/// `Some(depth)` for a definition local to a parametric
/// invocation scope at that depth, `None` for a
/// persistent or pre-scope level), and replacement
/// provenance: an event that may have replaced this
/// level's body taints the level itself, so a clean
/// redefinition above it does not clear the provenance
/// a pop or restart resurfaces.
type BodyLevel = (
    String,
    Option<String>,
    bool,
    bool,
    Option<CapturedExpansion>,
    Option<usize>,
    bool,
);

/// What an expanding definition's body expanded to at
/// definition time, judged against the state then: later
/// redefinition or scope exit of a referenced name does
/// not change the captured value. Only the preserved
/// parameter leaves of a parametric body expand per
/// invocation, so the capture carries the judgement for
/// every combination of those leaves, evaluated against
/// the definition-time state; the invocation state
/// selects its row. Fragments need no row: a parameter
/// reference contributes the percent and the invocation
/// argument's fragments ride on the invocation
/// construct.
#[derive(Clone)]
struct CapturedExpansion {
    empty: bool,
    must_empty: bool,
    fragments: (String, bool),
    param: Option<ParamCapture>,
}

/// Captured emptiness by preserved-leaf combination:
/// the positional and star leaves the body references
/// directly. A capture -- parametric or plain -- is
/// modelled only when its stored body is provably
/// constant or a tabulated direct leaf; anything
/// else refuses, uncertain both ways (can-be-empty
/// and not must-be-empty), fail-closed rather than
/// tabulating an options-presence or indirect leaf.
/// The refusal covers `%**` however it reaches the
/// capture, indirect `%1`/star leaves, escaped and
/// fragment-composed stored forms, bang/question and
/// constructed forms, transforming/shell and
/// argument-carrying invocations, and any referenced
/// name not certainly defined at capture time, since
/// a later definition can supply a leaf into the
/// stored body.
/// Option and conditional-option references are not
/// preserved through an expanding definition -- rpm
/// expands them at definition time against the absent
/// option state -- so they are part of the constant
/// captured part, judged once, and add no row. `%0`
/// (the macro name), `%2`..`%9` (a missing positional
/// stays literal, a present one is a non-empty token),
/// and `%{#}` (the count) are never empty and add no
/// row either.
#[derive(Clone)]
struct ParamCapture {
    positional: bool,
    star: bool,
    rows: Vec<(bool, bool)>,
}

/// One segment of an expanding capture's expansion,
/// judged provably constant: whether it may expand
/// empty, whether it may end with a bare percent
/// fragment a following segment could complete into
/// a stored construct, and whether it may start with
/// a spelling that completes such a fragment.
#[derive(Clone, Copy)]
struct CaptureSegment {
    empty_possible: bool,
    ends_fragment: bool,
    starts_completing: bool,
}

/// Whether a character can complete a bare percent
/// fragment into a stored construct spelling.
fn capture_completing(char: char) -> bool {
    char.is_ascii_alphanumeric()
        || matches!(
            char,
            '_' | '{' | '*' | '#' | '-' | '?' | '!' | '(' | '[' | '%'
        )
}

impl CapturedExpansion {
    /// Can-be-empty under one invocation state: the
    /// captured row for its parameter leaves, or the
    /// no-argument judgement for a plain body.
    fn empty_for(&self, state: &ParamState) -> bool {
        match &self.param {
            Some(param) => param.row(state).0,
            None => self.empty,
        }
    }

    /// Must-be-empty under one invocation state.
    fn must_empty_for(&self, state: &ParamState) -> bool {
        match &self.param {
            Some(param) => param.row(state).1,
            None => self.must_empty,
        }
    }
}

impl ParamCapture {
    fn row(&self, state: &ParamState) -> (bool, bool) {
        let mut index = 0usize;
        if self.positional {
            index = index * 2 + usize::from(state.positional_empty);
        }
        if self.star {
            index = index * 2 + usize::from(state.star_empty);
        }
        self.rows[index]
    }
}

/// The preserved parameter leaves a body references:
/// `%1` and the star forms, nested spellings included
/// (a raw scan, so a literal spelling only widens the
/// capture). Every other parameter spelling is a
/// definition-time constant or never empty.
fn referenced_param_leaves(body: &str) -> (bool, bool) {
    let positional = body.contains("%1") || body.contains("%{1}");
    let star = body.contains("%*") || body.contains("%{*}");
    (positional, star)
}

/// The tracked state of one name before a parametric
/// invocation's local definition shadowed it, restored
/// when the invocation scope ends.
struct LocalSnapshot {
    name: String,
    tainted: Option<Taint>,
    bodies: Option<Vec<String>>,
    parametric_bodies: Option<Vec<Option<String>>>,
    body_levels: Option<Vec<BodyLevel>>,
    defined: bool,
    defined_certain: bool,
    undefined_certain: bool,
    maybe: bool,
    uncertain: bool,
    conditional: bool,
    tag_registered: bool,
    underlying_gone: bool,
    defined_after_spliced: bool,
    replacement_uncertain: bool,
    restart_possible: bool,
    restart_popped: bool,
    guaranteed_depth: Option<usize>,
}

/// A stored macro body with its definition-time
/// continuation joins applied, as the expansion text
/// rpm rescans. The transform is two-stage: definition
/// reading halves a trailing backslash run (each pair
/// is one escaped backslash, an odd remainder joins the
/// lines), and the expansion rescan reads the halved
/// run again, so the next line executes exactly when
/// the halved run is even -- runs 1/5/9 execute, runs
/// 3/7 join into the inner definition body (period 4,
/// rpmspec 4.20.1). A run not before a newline is
/// literal body text and stands.
fn joined_continuations(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(char) = chars.next() {
        if char != '\\' {
            out.push(char);
            continue;
        }
        let mut run = 1usize;
        while chars.peek() == Some(&'\\') {
            chars.next();
            run += 1;
        }
        if chars.peek() == Some(&'\n') {
            chars.next();
            let halved = run / 2;
            out.extend(std::iter::repeat_n('\\', halved));
            if halved.is_multiple_of(2) {
                out.push('\n');
            }
        } else {
            out.extend(std::iter::repeat_n('\\', run));
        }
    }
    out
}

struct Scanner {
    /// Nested-argument descent depth, bounded so deeply
    /// nested constructs refuse instead of overflowing.
    recursion: Cell<usize>,
    tainted: HashMap<String, Taint>,
    defined: HashSet<String>,
    /// Definition bodies in order, for judging what a glued
    /// invocation can compose. A conditional definition
    /// appends; an unconditional one replaces.
    bodies: HashMap<String, Vec<String>>,
    /// The option specification of each tracked body,
    /// parallel to `bodies`: `None` is a plain body, where
    /// a parameter reference is literal text and an option
    /// reference is empty; `Some(spec)` is parametric.
    parametric_bodies: HashMap<String, Vec<Option<String>>>,
    /// Names certainly defined / certainly undefined at
    /// this point: an unconditional definition or undefine
    /// decides, a conditional one leaves both open.
    defined_certain: HashSet<String>,
    undefined_certain: HashSet<String>,
    /// Names whose definedness is open: a conditional
    /// define/undefine or an unknown-certainty branch
    /// registration may or may not have happened.
    maybe_names: HashSet<String>,
    /// Names touched by a conditional operation whose
    /// possible stack states a later pop must preserve.
    uncertain_names: HashSet<String>,
    /// Names whose tracked bodies are conditional only.
    conditional_names: HashSet<String>,
    /// Remaining underlying levels of a config/builtin
    /// name: `%undefine` pops one, and the name is
    /// undefined only when the stack empties.
    underlying_levels: HashMap<String, i32>,
    /// Plain underlying pops, replayed by a BuildArch
    /// preamble restart.
    underlying_pops: HashMap<String, i32>,
    /// User definition stack per name: body, option spec,
    /// and whether the level was conditional. `%undefine`
    /// pops exactly one level.
    body_levels: HashMap<String, Vec<BodyLevel>>,
    /// Tag names whose tag has registered them, separate
    /// from a user definition of the same name.
    tag_registered: HashSet<String>,
    /// Underlying definitions already popped, so a later
    /// user define+undefine restores nothing.
    underlying_gone: HashSet<String>,
    /// The next registration is a tag/section level.
    registration_level: bool,
    /// Highest source/patch number registered so far:
    /// an unnumbered tag or list entry registers the
    /// next index.
    source_max: Option<u64>,
    patch_max: Option<u64>,
    source_certain_max: Option<u64>,
    patch_certain_max: Option<u64>,
    /// The next source/patch index is not certain
    /// (conditional registration or preamble restart).
    source_uncertain: bool,
    patch_uncertain: bool,
    /// Generation or a spliced tag may have registered
    /// a source/patch index beyond every modelled one,
    /// so a later unnumbered registration may land on
    /// any tracked index, not only the computed range.
    source_counter_unbounded: bool,
    patch_counter_unbounded: bool,
    /// A spliced tag name registered an unmodelled tag:
    /// definedness from here is open.
    spliced_tag_unmodelled: bool,
    /// Literal `%package` headers a consuming `%dnl`
    /// guards, by position in literal header order.
    consumed_package_positions: Vec<usize>,
    literal_package_headers: usize,
    depth: i32,
    /// Whether the scan is still in the declaration
    /// preamble, before the first non-package section.
    in_preamble: bool,
    /// Branch certainty per conditional depth: `Some(true)`
    /// the branch is certainly taken, `Some(false)`
    /// certainly not, `None` unknown.
    branch_stack: Vec<BranchFrame>,
    /// The request arch branch certainty judges against,
    /// when the caller knows it.
    request_arch: Option<String>,
    /// A conditional BuildArch stands before any certain
    /// one: %ifarch certainty is unknown until a certain
    /// BuildArch restarts the parse.
    build_arch_uncertain: bool,
    /// A BuildArch tag stands later in the source: its
    /// restart re-judges earlier arch conditionals
    /// against the restart arch, so certainty before it
    /// is unknown, never the request arch.
    build_arch_pending: bool,
    /// The literal single-arch `BuildArch:` value, when
    /// one stands unconditionally: `%ifarch` certainty
    /// follows it. Unknown otherwise, fail-closed.
    build_arch: Option<String>,
    /// Names the spec (or the caller's macro environment,
    /// seeded before the scan) defines or undefines: an
    /// arch-family macro among them is overridden, so its
    /// standard expansion cannot be trusted, while an
    /// untouched family name keeps the standard meaning.
    /// Tracked separately from definedness, where an
    /// untouched name and an explicitly undefined one both
    /// read open.
    overridden_names: HashSet<String>,
    /// The caller-environment subset of `overridden_names`,
    /// seeded before the scan and never mutated by it: a
    /// spec definition is judged by its tracked body, a
    /// caller definition has no body to judge.
    caller_overridden_names: HashSet<String>,
    /// Unmodelled generation may have defined any name, so
    /// no family expansion is trusted past it.
    any_name_overridden: bool,
    /// Names unconditionally defined after the last
    /// event that may have replaced their body -- an
    /// unmodelled spliced tag, generation, an uncertain
    /// list entry, or an uncertain-index registration:
    /// their tracked body stands certain despite the
    /// uncertainty mark, until the next such event.
    defined_after_spliced: HashSet<String>,
    /// Tracked names an unmodelled generation event --
    /// an unknown invocation, shell, load, or lua --
    /// may have replaced by defining them, beyond
    /// the tag/source/patch class a generated tag can
    /// replace. An unconditional redefinition clears it.
    replacement_uncertain_names: HashSet<String>,
    /// Names whose underlying definition below the user
    /// stack an unmodelled generation event may have
    /// replaced: popping every user or registration
    /// level resurfaces that provenance, exactly as a
    /// marked level resurfaces its own.
    replacement_underlying_names: HashSet<String>,
    /// Replacement event pending in the expansion being
    /// registered: bit 1 a generated tag/source/patch
    /// class event, bit 2 unmodelled generation that
    /// may define any name, bits 4/8 an uncertain
    /// sourcelist/patchlist entry. A definition executed
    /// inside the same expansion earns no exemption
    /// from the event and its level carries the mark,
    /// whichever side of the generating construct it
    /// sits: ordering inside one expansion is not
    /// modelled finer than the expansion itself.
    pending_replacement: u8,
    /// Names whose stack may carry a level duplicated by
    /// an unmodelled spliced tag that expanded to a
    /// BuildArch restart: the possible level is retained
    /// on the stack, so a pop cannot judge the name
    /// certain-literal while it may still stand.
    restart_possible_names: HashSet<String>,
    /// Restart-possible names a pop has since removed a
    /// level from: the retained body is possible, not
    /// certain, so must-be-empty refuses for them.
    restart_popped_names: HashSet<String>,
    /// Guaranteed stack depth of a name: the minimum
    /// level count across every world the scan cannot
    /// distinguish, tracked continuously from the
    /// first registration. An unconditional
    /// registration raises it, a conditional
    /// registration or conditional BuildArch restart
    /// leaves it (the duplicated levels are possible,
    /// not guaranteed), an unconditional restart
    /// doubles it, a spliced tag leaves it (whether
    /// it restarted is unmodelled), and every pop or
    /// scope truncation lowers it. Definedness is
    /// open exactly when the guaranteed depth is
    /// spent while a possible level still stands --
    /// through every registration level above it,
    /// build-time included, whose registration and
    /// pop move the guaranteed depth like any other.
    /// Reconstructing it from level flags at the
    /// first spliced tag would count levels a prior
    /// conditional restart duplicated as guaranteed.
    guaranteed_depth: HashMap<String, usize>,
    /// Registration is suppressed in a certainly-dead
    /// branch: definitions there do not happen.
    suppress_registration: bool,
    /// Memoised body judgements; cleared whenever a
    /// definition changes, so branching bodies judge in
    /// linear time instead of exponential.
    fragment_cache: RefCell<HashMap<String, (String, bool)>>,
    empty_cache: RefCell<HashMap<String, bool>>,
    must_cache: RefCell<HashMap<(String, bool), bool>>,
    /// Cycle hits during body judgements: a result that
    /// depended on a cycle is not memoised.
    cycle_hits: Cell<usize>,
    newline_cache: RefCell<HashMap<String, bool>>,
    generation_cache: RefCell<HashMap<String, u8>>,
    executed_defining: RefCell<HashSet<String>>,
    local_define_depth: Cell<usize>,
    /// Local-definition snapshots per parametric invocation
    /// scope, innermost last: a plain %define inside the
    /// scope registers for invocations within it and is
    /// restored away when the scope ends, while %global
    /// and %define -g persist.
    local_frames: Vec<(usize, Vec<LocalSnapshot>)>,
    /// Names whose stack carries a local level, so a
    /// scope exit sweeps exactly those names.
    local_level_names: HashSet<String>,
    defines_cache: RefCell<HashMap<String, (u64, bool)>>,
    references_cache: RefCell<HashMap<String, Option<HashSet<String>>>>,
    /// Every undefined name some cached judgement
    /// references: defining one invalidates the caches,
    /// checked in constant time per definition.
    undefined_referenced: RefCell<HashSet<String>>,
    /// Brace-argument body judgements by whether the
    /// argument can / must be empty: the judgement does
    /// not depend on the argument spelling, so branching
    /// bodies with distinct arguments judge in linear time.
    empty_arg_cache: RefCell<HashMap<(String, String), bool>>,
    must_arg_cache: RefCell<HashMap<(String, String), bool>>,
    /// Total judgement work, bounded: past the bound the
    /// scan refuses fail-closed instead of running
    /// exponential or quadratic time on crafted bodies.
    work: Cell<usize>,
    work_exceeded: Cell<bool>,
}

/// Whether a line opens with an uncertain-empty expansion
/// glued to `%dnl`: consumption depends on the actual
/// expansion, so a following section/directive line
/// refuses fail-closed.
/// Whether the constructs before a plain `%dnl` on the
/// line can all expand to nothing (must-empty when
/// `must`), so the `%dnl` sits at a line start in the
/// expansion and does not consume the next line.
fn empty_prefix_dnl(text: &str, scanner: &Scanner, must: bool) -> bool {
    let mut index = 0;
    let mut constructs = 0;
    let mut previous_undefine = false;
    while index < text.len() {
        if text.as_bytes()[index] == b'%' {
            let construct = parse_construct(text, index);
            if matches!(construct.kind, ConstructKind::Plain { name: "dnl" }) {
                return constructs > 0;
            }
            previous_undefine = matches!(construct.kind, ConstructKind::Plain { name: "undefine" });
            let empty = if must {
                scanner.construct_must_be_empty(
                    &construct.kind,
                    &text[index..construct.end],
                    &mut Vec::new(),
                )
            } else {
                scanner.construct_is_empty(
                    &construct.kind,
                    &text[index..construct.end],
                    &mut Vec::new(),
                )
            };
            if !empty {
                return false;
            }
            constructs += 1;
            index = construct.end.max(index + 1);
        } else if is_rpm_whitespace(text.as_bytes()[index] as char)
            || (previous_undefine
                && (text.as_bytes()[index].is_ascii_alphanumeric()
                    || text.as_bytes()[index] == b'_'))
        {
            index += 1;
        } else {
            return false;
        }
    }
    false
}

fn uncertain_glued_dnl(text: &str, scanner: &Scanner) -> bool {
    // A glued sequence of constructs before `%dnl`: when
    // every construct can be empty and at least one is not
    // certainly empty, whether the `%dnl` consumes is
    // uncertain and the line refuses.
    let mut index = 0;
    let mut constructs = 0;
    let mut uncertain = false;
    while text[index..].starts_with('%') {
        let construct = parse_construct(text, index);
        if matches!(construct.kind, ConstructKind::Plain { name: "dnl" }) {
            return constructs > 0 && uncertain;
        }
        if !scanner.construct_is_empty(
            &construct.kind,
            &text[index..construct.end],
            &mut Vec::new(),
        ) {
            return false;
        }
        if !scanner.construct_must_be_empty(
            &construct.kind,
            &text[index..construct.end],
            &mut Vec::new(),
        ) {
            uncertain = true;
        }
        constructs += 1;
        index = construct.end.max(index + 1);
    }
    false
}

/// Whether a glued construct sequence at the line start
/// certainly expands to nothing before its `%dnl`, so the
/// `%dnl` does not consume.
fn must_empty_glued_dnl(text: &str, scanner: &Scanner) -> bool {
    let mut index = 0;
    let mut constructs = 0;
    while text[index..].starts_with('%') {
        let construct = parse_construct(text, index);
        if matches!(construct.kind, ConstructKind::Plain { name: "dnl" }) {
            return constructs > 0;
        }
        if !scanner.construct_must_be_empty(
            &construct.kind,
            &text[index..construct.end],
            &mut Vec::new(),
        ) {
            return false;
        }
        constructs += 1;
        index = construct.end.max(index + 1);
    }
    false
}

/// Hazards when a `%dnl` continuation line is a directive,
/// definition, or include line rpm still executes in this
/// position: definitions and loads execute under every
/// consuming `%dnl`, and an indented `%dnl` does not guard
/// a following directive or include either.
fn dnl_continuation_hazards(
    next_line: &str,
    indented_dnl: bool,
    dnl_line: &str,
    scanner: &mut Scanner,
) -> Hazards {
    // A literal `%package` on the consumed line is a
    // header the parser AST surfaces and stock does not
    // build: record its literal position so the summary
    // drops exactly it, as the stamp already ignores it.
    if next_line.starts_with('%')
        && let Some((name, rest)) = directive_name(next_line)
        && name.eq_ignore_ascii_case("package")
        && (rest.is_empty() || starts_ascii_whitespace(rest))
    {
        let position = scanner.literal_package_headers + scanner.consumed_package_positions.len();
        scanner.consumed_package_positions.push(position);
    }
    // A `%dnl` continuation the model does not consume
    // executes in stock: definitions, loads, and setter
    // invocations anywhere on the next line, composed or
    // spliced directives, and — for an indented `%dnl` —
    // whatever the next line generates at its header.
    let mut hazards = Hazards::default();
    let trimmed = trim_ascii_start(next_line);
    if let Some((name, _)) = directive_name(trimmed) {
        let lowered = name.to_ascii_lowercase();
        if matches!(lowered.as_str(), "define" | "global") {
            hazards.add_both(HazardKind::Generation, format!("%{lowered}"));
        } else if lowered == "load" {
            hazards.add_include("%load".to_owned());
        } else if indented_dnl && is_directive_target(name) {
            if lowered == "include" {
                hazards.add_include("%include".to_owned());
            } else {
                hazards.add_both(HazardKind::LiteralSection, format!("%{lowered}"));
            }
        }
    }
    if has_plain_definition(next_line) || has_brace_definition_or_load(next_line) {
        hazards.add_both(HazardKind::Generation, "%define".to_owned());
    }
    if !indented_dnl && !empty_prefix_dnl(dnl_line, scanner, false) {
        // A consuming `%dnl` guards the next line's section
        // text; only its side effects execute.
        let effects = scanner.body_effects(next_line);
        if effects.changelog {
            hazards.add(
                Target::Changelog,
                HazardKind::Generation,
                "%define".to_owned(),
            );
        }
        if effects.package {
            hazards.add(
                Target::Package,
                HazardKind::Generation,
                "%define".to_owned(),
            );
        }
        if effects.include {
            hazards.add_include("%load".to_owned());
        }
        return hazards;
    }
    // A tainted invocation or plain load anywhere on the
    // next line.
    let mut index = 0;
    while index < next_line.len() {
        if next_line.as_bytes()[index] == b'%' {
            let construct = parse_construct(next_line, index);
            match &construct.kind {
                ConstructKind::Plain { name } | ConstructKind::Brace { name, .. } => {
                    scanner.add_taint_hazards(&mut hazards, name);
                    if *name == "load" {
                        hazards.add_include("%load".to_owned());
                    }
                }
                _ => {}
            }
            index = construct.end.max(index + 1);
        } else {
            index += 1;
        }
    }
    // A literal section header on the consumed line is
    // represented by the consumed-position record, not a
    // hazard: stock does not build it and every consumer
    // drops or ignores exactly it.
    let literal_section = next_line.starts_with('%')
        && directive_name(next_line).is_some_and(|(name, rest)| {
            (rest.is_empty() || starts_ascii_whitespace(rest)) && is_section_header(name)
        });
    // Composed directives/sections on the next line.
    if !literal_section {
        hazards
            .merge(scanner.composition_hazards(next_line, Position::Header { represented: false }));
    }
    // Nested/space/Lua setter, definition, and load forms
    // anywhere on the next line execute in stock, on a
    // literal section line as on any other; the line's own
    // header reading is represented, its side effects are
    // not.
    let effects = scanner.body_effects(next_line);
    if effects.changelog {
        hazards.add(
            Target::Changelog,
            HazardKind::Generation,
            "%define".to_owned(),
        );
    }
    if effects.package {
        hazards.add(
            Target::Package,
            HazardKind::Generation,
            "%define".to_owned(),
        );
    }
    if effects.include {
        hazards.add_include("%load".to_owned());
    }
    hazards.merge(scanner.analyse(next_line, Position::Midline));
    if indented_dnl && !literal_section {
        hazards.merge(scanner.analyse(next_line, Position::Header { represented: false }));
    }
    // An undefine performed before the `%dnl` (plain, brace,
    // nested, or through a defining macro) still executes
    // in stock; the next line then runs as written.
    if empty_prefix_dnl(dnl_line, scanner, false) {
        hazards.merge(scanner.analyse(next_line, Position::Header { represented: false }));
        if let Some((name, _)) = directive_name(trimmed)
            && let Some(target) = name_target(name)
        {
            scanner.add_name_hazard(
                &mut hazards,
                target,
                HazardKind::LiteralSection,
                format!("%{name}"),
            );
        }
    }
    hazards
}

/// Whether text contains a brace definition or load
/// construct anywhere, including nested in arguments.
fn has_brace_definition_or_load(text: &str) -> bool {
    let mut index = 0;
    while index < text.len() {
        if text.as_bytes()[index] == b'%'
            && matches!(
                parse_construct(text, index).kind,
                ConstructKind::Brace {
                    name: "define" | "global" | "load",
                    ..
                }
            )
        {
            return true;
        }
        index += 1;
    }
    false
}

/// Substitute parameter references in an executed defining
/// body with the invocation argument, by rpm's model: in a
/// parametric body getopt tokenises the argument (combined
/// and attached forms, `--` stops option parsing, options
/// permute past positionals, a repeated option keeps its
/// last value), `%1`..`%9` are positionals (a missing one
/// stays literal), `%*` the positionals, `%**` every
/// argument, `%{#}` the positional count, `%-x`/`%{-x}` the
/// option as passed, `%-x*`/`%{-x*}` its value, and a
/// conditional option form expands its value exactly when
/// the option is present (or absent, negated). In a plain
/// body positional and star references are literal text
/// and every option reference is empty.
fn substitute_params(
    body: &str,
    name: &str,
    options: Option<&str>,
    argument: Option<&str>,
    brace_form: bool,
    nil_empty: bool,
) -> String {
    // `%%` is a literal percent, never a reference start.
    let protected = body.replace("%%", "\u{1}");
    let Some(spec) = options else {
        let mut result = String::new();
        let mut rest = protected.as_str();
        while let Some(index) = rest.find('%') {
            result.push_str(&rest[..index]);
            let tail = &rest[index..];
            if let Some((_, _, consumed)) = option_reference(tail) {
                rest = &tail[consumed..];
            } else if let Some((_, value, consumed, _)) = conditional_option(tail, false) {
                result.push_str(&value);
                rest = &tail[consumed..];
            } else {
                result.push('%');
                rest = &tail[1..];
            }
        }
        result.push_str(rest);
        return result.replace('\u{1}', "%");
    };
    let (present, positional, _) = parse_invocation(spec, argument, brace_form, nil_empty);
    let mut result = String::new();
    let mut rest = protected.as_str();
    while let Some(index) = rest.find('%') {
        result.push_str(&rest[..index]);
        let tail = &rest[index..];
        if let Some((option, value_only, consumed)) = option_reference(tail) {
            match present.get(&option) {
                Some(value) if value_only => {
                    result.push_str(value.as_deref().unwrap_or_default());
                }
                Some(Some(value)) => {
                    result.push_str(&format!("-{option} {value}"));
                }
                Some(None) => result.push_str(&format!("-{option}")),
                None => {}
            }
            rest = &tail[consumed..];
        } else if let Some((option, value, consumed, no_value_positive)) =
            conditional_option(tail, present.contains_key(&option_of(tail)))
        {
            result.push_str(&value);
            // The no-value positive form expands to the
            // option as passed, value included.
            if no_value_positive && let Some(Some(passed)) = present.get(&option) {
                result.push_str(&format!(" {passed}"));
            }
            rest = &tail[consumed..];
        } else if let Some(stripped) = tail.strip_prefix("%**") {
            result.push_str(argument.unwrap_or_default().trim());
            rest = stripped;
        } else if tail.starts_with("%{*}") || tail.starts_with("%*") {
            result.push_str(&positional.join(" "));
            rest = &tail[if tail.starts_with("%{*}") { 4 } else { 2 }..];
        } else if let Some(stripped) = tail.strip_prefix("%{#}") {
            result.push_str(&positional.len().to_string());
            rest = stripped;
        } else if let Some(digit) = tail[1..].chars().next().filter(|c| c.is_ascii_digit())
            && (tail.len() == 2 || !tail[2..].starts_with(|c: char| c.is_ascii_digit()))
        {
            if digit == '0' {
                result.push_str(name);
            } else if let Some(value) = positional.get(digit as usize - '1' as usize) {
                result.push_str(value);
            } else {
                result.push_str(&tail[..2]);
            }
            rest = &tail[2..];
        } else if tail.starts_with("%{")
            && tail[2..].chars().next().is_some_and(|c| c.is_ascii_digit())
            && tail[3..].starts_with('}')
        {
            let digit = tail.as_bytes()[2] as char;
            if digit == '0' {
                result.push_str(name);
            } else if let Some(value) = positional.get(digit as usize - '1' as usize) {
                result.push_str(value);
            } else {
                result.push_str(&tail[..4]);
            }
            rest = &tail[4..];
        } else {
            result.push('%');
            rest = &tail[1..];
        }
    }
    result.push_str(rest);
    result.replace('\u{1}', "%")
}

/// The option letter a conditional option form tests.
fn option_of(tail: &str) -> char {
    tail.trim_start_matches("%{")
        .trim_start_matches("!?")
        .trim_start_matches("?!")
        .trim_start_matches('?')
        .trim_start_matches('!')
        .trim_start_matches('-')
        .chars()
        .next()
        .unwrap_or('\0')
}

/// A digit parameter reference at `tail`: `%0`..`%9` or
/// `%{0}`..`%{9}`. Returns the digit and the consumed
/// length. Only `%1` can be empty (an empty first
/// positional); `%0` is the macro name, and `%2`..`%9`
/// are a non-empty token or stay literal when missing.
fn digit_reference(tail: &str) -> Option<(char, usize)> {
    let bytes = tail.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'%' && bytes[1].is_ascii_digit() {
        Some((bytes[1] as char, 2))
    } else if bytes.len() >= 4
        && tail.starts_with("%{")
        && bytes[2].is_ascii_digit()
        && bytes[3] == b'}'
    {
        Some((bytes[2] as char, 4))
    } else {
        None
    }
}

/// An option reference at `tail`: `%-x`, `%-x*`, `%{-x}`,
/// or `%{-x*}`. Returns the letter, whether only the value
/// expands, and the consumed length.
fn option_reference(tail: &str) -> Option<(char, bool, usize)> {
    if let Some(rest) = tail.strip_prefix("%-") {
        let option = rest.chars().next().filter(|c| c.is_ascii_alphabetic())?;
        let value_only = rest[option.len_utf8()..].starts_with('*');
        Some((
            option,
            value_only,
            2 + option.len_utf8() + usize::from(value_only),
        ))
    } else if let Some(rest) = tail.strip_prefix("%{-") {
        let option = rest.chars().next().filter(|c| c.is_ascii_alphabetic())?;
        let after = &rest[option.len_utf8()..];
        if let Some(stripped) = after.strip_prefix("*}") {
            let _ = stripped;
            Some((option, true, 3 + option.len_utf8() + 2))
        } else if after.starts_with('}') {
            Some((option, false, 3 + option.len_utf8() + 1))
        } else {
            None
        }
    } else {
        None
    }
}

/// A conditional option form at `tail`:
/// `%{?-x:value}`, `%{!-x:value}`, and the negated
/// spellings. Returns the letter, the expansion given
/// whether the option is present, and the consumed
/// length, and whether it is the no-value positive
/// form. The positive form with no value (or an
/// empty one) or a space suffix expands to the
/// option as passed. The
/// modelled suffixes are exactly those: none, a colon
/// value, or a literal space first character. Every
/// other suffix -- the star forms expand to the option
/// value, `%{?-x+}` and a tab/CR/FF first character
/// to nothing -- is refused as an unknown form,
/// fail-closed, rather than judged by a suffix table.
fn conditional_option(tail: &str, present: bool) -> Option<(char, String, usize, bool)> {
    let rest = tail.strip_prefix("%{")?;
    let (negated, rest) = if let Some(rest) = rest.strip_prefix("!?") {
        (true, rest)
    } else if let Some(rest) = rest.strip_prefix("?!") {
        (true, rest)
    } else if let Some(rest) = rest.strip_prefix('?') {
        (false, rest)
    } else {
        (true, rest.strip_prefix('!')?)
    };
    let rest = rest.strip_prefix('-')?;
    let option = rest.chars().next().filter(|c| c.is_ascii_alphabetic())?;
    let after = &rest[option.len_utf8()..];
    // The value runs to the matching close brace, by the
    // same model span `parse_construct` judges: a quoted
    // or escaped closer in the value closes nothing, and
    // an unclosed or exotic-fallback span is no option
    // form, refused as an unknown form.
    let span = first_macro_span(tail)?;
    if !span.closed || !span.exact {
        return None;
    }
    let end = span.span.end - (tail.len() - after.len()) - 1;
    let suffix = &after[..end];
    if !(suffix.is_empty() || suffix.starts_with(':') || suffix.starts_with(' ')) {
        return None;
    }
    let value = after.strip_prefix(':').map(|value| &value[..end - 1]);
    let expands = present != negated;
    // The parsed no-value positive form: bare, empty
    // colon, and space suffix alike expand to the
    // option as passed, value included.
    let no_value_positive = !negated && value.is_none_or(|value| value.is_empty());
    Some((
        option,
        if !expands {
            String::new()
        } else if no_value_positive {
            // No value written (or an empty one): the
            // positive form expands to the option as
            // passed, `-a` plus its value; the letter
            // alone is the non-empty part judgement
            // needs, and substitution appends the value.
            format!("-{option}")
        } else {
            value.unwrap_or_default().to_owned()
        },
        tail.len() - after.len() + end + 1,
        no_value_positive,
    ))
}

/// Whether a body carries a parameter reference, so an
/// executed defining invocation's memo key must carry the
/// argument spelling.
fn body_has_param_ref(body: &str) -> bool {
    body.contains("%-")
        || body.contains("%{-")
        || body.contains("%{?-")
        || body.contains("%{!?-")
        || body.contains("%{?!-")
        || body.contains("%{!-")
        || body.contains("%*")
        || body.contains("%{#}")
        || body.contains("%{*}")
        || (1..=9).any(|digit| {
            body.contains(&format!("%{digit}")) || body.contains(&format!("%{{{digit}}}"))
        })
        || body.contains("%0")
}

/// A `Source<n>`/`Patch<n>` tag, registering the
/// uppercase `SOURCE<n>`/`PATCH<n>` macro the shared
/// model names.
fn is_source_patch_tag(tag: &str) -> bool {
    source_patch_macro_name(tag).is_some()
}

/// The tag prefix of a line: the text before the first
/// colon outside a brace span, so a colon inside braces
/// is argument text, and whether an exotic-fallback span
/// covers that colon. A colon inside `%(...)` still
/// counts, as under plain brace counting.
fn tag_prefix(trimmed: &str) -> Option<(&str, bool)> {
    let spans = macro_spans(trimmed);
    for (index, byte) in trimmed.bytes().enumerate() {
        if byte != b':' {
            continue;
        }
        let covering = spans
            .iter()
            .filter(|span| span.kind == MacroKind::Brace && span.span.contains(&index));
        let mut covered = false;
        for span in covering {
            if !span.exact {
                return Some((&trimmed[..index], true));
            }
            covered = true;
        }
        if !covered {
            return Some((&trimmed[..index], false));
        }
    }
    None
}

/// A tag line whose name carries a macro construct.
fn spliced_tag_line(trimmed: &str) -> bool {
    tag_prefix(trimmed).is_some_and(|(prefix, _)| prefix.contains('%'))
}

/// Whether a prefix is a literal BuildArch separated
/// only by whitespace and macro constructs from its
/// colon: `BuildArch %{nil}:`, `BuildArch %foo:`, the
/// shell and expression spellings included. A construct
/// expanding empty leaves the tag standing, so the
/// whitespace is not the script-word whitespace that
/// cannot restart; any other literal text beside the
/// name disqualifies the prefix, which keeps a
/// definition value from restarting.
fn whitespace_spliced_build_arch_prefix(prefix: &str) -> bool {
    let spans = macro_spans(prefix);
    let bytes = prefix.as_bytes();
    let mut literal = String::new();
    let mut construct = false;
    let mut index = 0;
    while index < bytes.len() {
        if let Some(span) = spans
            .iter()
            .filter(|span| span.span.start == index)
            .max_by_key(|span| span.span.end)
        {
            construct = true;
            index = span.span.end;
            continue;
        }
        let byte = bytes[index];
        if byte == b'%' {
            match bytes.get(index + 1) {
                // Escaped percent: literal text, and the
                // pair opens no construct.
                Some(b'%') => {
                    literal.push('%');
                    index += 2;
                    continue;
                }
                // A bare macro invocation, with its
                // parenthesised arguments when present.
                Some(next) if next.is_ascii_alphanumeric() || *next == b'_' => {
                    construct = true;
                    index += 1;
                    while index < bytes.len()
                        && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
                    {
                        index += 1;
                    }
                    if bytes.get(index) == Some(&b'(') {
                        let mut depth = 0usize;
                        while index < bytes.len() {
                            match bytes[index] {
                                b'(' => depth += 1,
                                b')' => {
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
                    }
                    continue;
                }
                // A construct this check cannot bound:
                // everything from here to the colon may
                // be its interior.
                Some(next) if !next.is_ascii_whitespace() => {
                    construct = true;
                    break;
                }
                _ => return false,
            }
        }
        if byte.is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if !byte.is_ascii_alphanumeric() {
            return false;
        }
        literal.push(byte as char);
        index += 1;
    }
    construct && literal.eq_ignore_ascii_case("buildarch")
}

/// Whether a line with no colon outside a brace span is
/// a whole-line construct emitting a BuildArch tag:
/// `%{expand:BuildArch: noarch}` or
/// `%{lua: print("BuildArch: noarch")}`. The tag colon
/// stands inside the span, so no tag prefix exists; a
/// literal BuildArch colon inside a leading braced
/// construct may still restart the parse. A braced
/// definition carrying the text in its value emits
/// nothing and does not restart, however the value
/// spells a tag.
fn whole_line_build_arch_construct(trimmed: &str) -> bool {
    let Some(inner) = trimmed.strip_prefix("%{") else {
        return false;
    };
    let inner = inner.trim_start_matches(|c: char| c.is_ascii_whitespace());
    for keyword in ["define", "global", "undefine", "dnl"] {
        if let Some(after) = inner.strip_prefix(keyword)
            && (after.is_empty()
                || after.starts_with(|c: char| c.is_ascii_whitespace())
                || after.starts_with(':')
                || after.starts_with('}'))
        {
            return false;
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some(at) = rest.find("buildarch") {
        rest = &rest[at + "buildarch".len()..];
        if rest
            .trim_start_matches(|c: char| c.is_ascii_whitespace())
            .starts_with(':')
        {
            return true;
        }
    }
    false
}

/// Whether a preamble line may restart the parse as a
/// BuildArch tag: a literal BuildArch tag, a spliced
/// tag whose prefix is tag-shaped, a literal BuildArch
/// separated from its colon only by whitespace and
/// constructs, or a whole-line construct emitting the
/// tag. A definition carrying a URL, an assignment,
/// and script text are not tag lines, however many
/// percents stand before their colons; an
/// exotic-fallback prefix, and a prefix carrying a `%`
/// construct the span model does not bound, fail closed
/// as candidates.
fn plausible_build_arch_restart_line(trimmed: &str) -> bool {
    if trimmed.starts_with('#') {
        return false;
    }
    if let Some((name, _)) = directive_name(trimmed)
        && (is_section_header(name)
            || conditional_kind(name).is_some()
            || parser_directive_kind(name).is_some())
    {
        return false;
    }
    let Some((prefix, exotic)) = tag_prefix(trimmed) else {
        return whole_line_build_arch_construct(trimmed);
    };
    let prefix = prefix.trim_end();
    if prefix.is_empty() {
        return false;
    }
    if prefix.bytes().any(|byte| byte.is_ascii_whitespace())
        && whitespace_spliced_build_arch_prefix(prefix)
    {
        return true;
    }
    if !exotic {
        // Literal text outside macro spans is tag-name
        // text only: whitespace, a URL, an assignment, or
        // a script word before the colon cannot restart
        // as a tag. Inside a span of either kind the text
        // is the splice itself -- shell or lua words and
        // their whitespace included -- so a spliced
        // `%(echo BuildArch)` or `%{lua: print(...)}` tag
        // still may restart the parse. A `%` construct the
        // span model does not bound -- an expression
        // `%[ "BuildArch" ]`, a bare conditional `%?tag`,
        // any `%` opening on punctuation other than the
        // escaped `%%` -- is unbounded splice text from
        // its opener to the colon, quotes and whitespace
        // included, so it fails closed as a candidate
        // instead of being judged literal; only the
        // literal head before it must stay tag-shaped,
        // which keeps a definition carrying such a
        // construct in its value from restarting.
        let spans = macro_spans(prefix);
        let bytes = prefix.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if spans.iter().any(|span| span.span.contains(&index)) {
                index += 1;
                continue;
            }
            let byte = bytes[index];
            if byte == b'%' {
                match bytes.get(index + 1) {
                    // Escaped percent: literal text, and
                    // the pair opens no construct.
                    Some(b'%') => {
                        index += 2;
                        continue;
                    }
                    // A construct this check cannot bound:
                    // everything from here to the colon may
                    // be its interior.
                    Some(next)
                        if !next.is_ascii_alphanumeric()
                            && *next != b'_'
                            && !next.is_ascii_whitespace() =>
                    {
                        break;
                    }
                    _ => {}
                }
            }
            if !(byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.' | b'%' | b'(' | b')'))
            {
                return false;
            }
            index += 1;
        }
    }
    prefix.contains('%') || prefix.to_ascii_lowercase().contains("buildarch")
}

/// A literal lowercase arch token: the only arch list
/// spelling branch certainty follows. Anything else --
/// a macro, a glued expansion, a case variant -- is
/// unknown certainty, fail-closed.
fn is_literal_arch_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.'))
}

/// A modelled stored value: one pkg-config variable query,
/// the routine directory-macro definition
/// (`%(pkg-config --variable=udevdir udev)/rules.d`), with
/// an optional literal path prefix or suffix and no other
/// macro. The query prints the one variable value from the
/// module file, a single line, so the stored body expands
/// like a literal path macro wherever it is invoked. Any
/// other shell body is generation and taints its name.
pub(crate) fn modelled_pkg_config_value(body: &str) -> bool {
    let body = body.trim();
    if body.contains('\n') {
        return false;
    }
    let Some(open) = body.find("%(") else {
        return false;
    };
    let Some(close) = body[open + 2..].find(')') else {
        return false;
    };
    let command = &body[open + 2..open + 2 + close];
    let literal = |text: &str| {
        !text.contains('%') && !text.chars().any(|c| c.is_whitespace() || c.is_control())
    };
    if !literal(&body[..open]) || !literal(&body[open + 2 + close + 1..]) {
        return false;
    }
    let words: Vec<&str> = command.split_whitespace().collect();
    let variable = |word: &str| {
        !word.is_empty()
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '+'))
    };
    match words.as_slice() {
        [tool, flag, module]
            if matches!(*tool, "pkg-config" | "pkgconf")
                && flag.strip_prefix("--variable=").is_some_and(variable)
                && variable(module) =>
        {
            true
        }
        [tool, flag, name, module]
            if matches!(*tool, "pkg-config" | "pkgconf")
                && *flag == "--variable"
                && variable(name)
                && variable(module) =>
        {
            true
        }
        _ => false,
    }
}

pub(crate) fn scan_spec(source: &str) -> SpecScan<'_> {
    scan_spec_for_arch(source, None, &[])
}

/// Scan judging `%ifarch`/`%ifos` certainty against the
/// request arch (target OS Linux) when known.
/// `overridden_names` are the macro names the caller's
/// environment (distro and caller macros) defines or
/// undefines: an arch-family token naming one cannot be
/// judged by its standard expansion.
pub(crate) fn scan_spec_for_arch<'a>(
    source: &'a str,
    request_arch: Option<&str>,
    overridden_names: &[String],
) -> SpecScan<'a> {
    // Keep a trailing CR on each line: `lines()` strips
    // it, which would read backslash-CR as a continuation
    // rpm does not perform.
    let mut physical: Vec<&str> = source.split('\n').collect();
    if source.ends_with('\n') {
        physical.pop();
    }
    // Last line that may carry a BuildArch restart tag:
    // a plausible tag line in a preamble, spliced
    // spellings included. Definitions, script bodies,
    // and description text cannot restart the parse, so
    // they leave earlier arch conditionals certain (see
    // `build_arch_pending`).
    let mut last_build_arch_line = None;
    let mut in_preamble = true;
    let mut conditional_depth = 0usize;
    for (index, line) in physical.iter().enumerate() {
        let trimmed = trim_ascii_start(line);
        let directive = directive_name(trimmed);
        if line.starts_with('%')
            && let Some((name, rest)) = directive
            && (rest.is_empty() || starts_ascii_whitespace(rest))
            && let Some(section) = section_header(name)
        {
            // A package preamble may restart wherever it
            // stands; another section ends the preamble
            // only outside a conditional, where a dead or
            // uncertain branch cannot hide a later tag.
            if section == "package" {
                in_preamble = true;
            } else if conditional_depth == 0 {
                in_preamble = false;
            }
            continue;
        }
        if let Some((name, rest)) = directive
            && (rest.is_empty() || starts_ascii_whitespace(rest))
            && let Some(kind) = conditional_kind(name)
        {
            if kind.is_opener() {
                conditional_depth += 1;
            } else if kind.is_closer() {
                conditional_depth = conditional_depth.saturating_sub(1);
            }
        }
        if in_preamble && plausible_build_arch_restart_line(trimmed) {
            last_build_arch_line = Some(index);
        }
    }
    let mut scanner = Scanner::new();
    scanner.request_arch = request_arch.map(str::to_owned);
    scanner
        .overridden_names
        .extend(overridden_names.iter().cloned());
    scanner
        .caller_overridden_names
        .extend(overridden_names.iter().cloned());
    let mut lines = Vec::with_capacity(physical.len());
    let mut include_present = false;
    let mut package_headers = Vec::new();
    let mut build_arch_conditional = false;
    let mut package_build_arch_conditional: Vec<bool> = Vec::new();
    let mut unmatched_endif = false;
    let mut in_continuation = false;
    let mut list_kind: Option<&'static str> = None;
    let mut in_package_preamble = false;
    let mut continuation_chains = true;
    let mut index = 0;
    while index < physical.len() {
        let text = physical[index];
        scanner.build_arch_pending = last_build_arch_line.is_some_and(|last| index <= last);
        index += 1;
        let trimmed = trim_ascii_start(text);
        scanner.pending_replacement = 0;
        let depth_before = scanner.depth;
        scanner.suppress_registration = scanner.branch_dead();
        let directive = directive_name(trimmed);
        // Section headers are column-0 only in rpm; an
        // indented section name is body text. Definitions,
        // directives, and includes still take effect
        // indented, so only the section reading is gated.
        let section = if text.starts_with('%') {
            directive.and_then(|(name, rest)| {
                (rest.is_empty() || starts_ascii_whitespace(rest))
                    .then(|| section_header(name))
                    .flatten()
            })
        } else {
            None
        };
        let directive = match directive {
            Some((name, _))
                if section.is_none() && !text.starts_with('%') && is_section_header(name) =>
            {
                None
            }
            other => other,
        };
        if in_continuation {
            in_continuation = continuation_chains && definition_continues(text);
            lines.push(ScannedLine {
                text,
                kind: LineKind::DefinitionContinuation,
                directive: None,
                section: None,
                conditional_depth: depth_before,
                hazards: Hazards::default(),
            });
            continue;
        }
        if let Some(name) = section {
            in_package_preamble = name == "package";
            list_kind = match name {
                "sourcelist" => Some("source"),
                "patchlist" => Some("patch"),
                _ => None,
            };
        } else if let Some(prefix) = list_kind
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !scanner.branch_dead()
            && !directive.is_some_and(|(name, _)| conditional_kind(name).is_some())
            && parse_macro_definition(trimmed).is_none()
            && parse_macro_undefinition(trimmed).is_none()
        {
            // A list entry registers the next index only
            // when the line expands to entry text.
            let conditional = scanner.registration_conditional();
            let non_text_directive = directive.is_some_and(|(name, rest)| {
                matches!(
                    name,
                    "echo"
                        | "warn"
                        | "dnl"
                        | "bcond"
                        | "bcond_with"
                        | "bcond_without"
                        | "define"
                        | "global"
                        | "undefine"
                        | "load"
                        | "dump"
                ) || ((name == "trace" || scanner.exempt_builtin(name)) && rest.trim().is_empty())
            });
            if non_text_directive
                || scanner.text_must_be_empty(
                    trimmed,
                    &mut Vec::new(),
                    &ParamState::plain_body(),
                    0,
                )
            {
                // No entry text, no registration.
            } else if scanner.text_is_empty_depth(
                trimmed,
                &mut Vec::new(),
                &ParamState::plain_body(),
                0,
            ) {
                if prefix == "source" {
                    scanner.source_uncertain = true;
                    scanner.source_max = Some(scanner.source_max.map_or(0, |seen| seen + 1));
                } else {
                    scanner.patch_uncertain = true;
                    scanner.patch_max = Some(scanner.patch_max.map_or(0, |seen| seen + 1));
                }
                let (certain_next, modelled_max) = if prefix == "source" {
                    (
                        scanner.source_certain_max.map_or(0, |seen| seen + 1),
                        scanner.source_max.unwrap_or(0),
                    )
                } else {
                    (
                        scanner.patch_certain_max.map_or(0, |seen| seen + 1),
                        scanner.patch_max.unwrap_or(0),
                    )
                };
                scanner.pending_replacement |= if prefix == "source" { 4 } else { 8 };
                scanner.taint_source_patch_replacement(prefix, certain_next, modelled_max);
            } else {
                scanner.register_next_source_patch(prefix, trimmed, conditional);
            }
        }
        if !scanner.branch_dead()
            && trimmed.contains('%')
            && parse_macro_definition(trimmed).is_none()
            && parse_macro_undefinition(trimmed).is_none()
        {
            // Generation anywhere on a line can register
            // a tag: tag definedness is open. That broad
            // taint spends no exemption by itself -- a
            // known setter or wrapper invocation
            // generates nothing -- but a line that may
            // actually generate a registration replaces
            // tracked bodies of the class beyond index 0
            // and the computed index, and spends the
            // exemption those bodies earned.
            for name in TAG_DEFINED {
                scanner.uncertain_names.insert((*name).to_owned());
                scanner.uncertain_names.insert(name.to_ascii_uppercase());
            }
            scanner.source_uncertain = true;
            scanner.patch_uncertain = true;
            // A branch directive's expression is not a
            // generation position: a conditional test on
            // an unknown name there replaces nothing.
            // Openers and the `%elif` forms carry the
            // expression; `%else`/`%endif` carry none.
            let branch_expression = directive.is_some_and(|(name, _)| {
                conditional_kind(name).is_some_and(|kind| {
                    kind.is_opener()
                        || matches!(
                            kind,
                            ConditionalKind::Elif
                                | ConditionalKind::ElifArch
                                | ConditionalKind::ElifOs
                        )
                })
            });
            let generation = if branch_expression {
                0
            } else {
                scanner.text_may_generate_replacement(trimmed)
            };
            if generation > 0 {
                scanner.pending_replacement |= if generation > 1 { 2 } else { 1 };
                scanner.taint_generation_replacement(generation > 1);
            }
        }
        if trimmed.starts_with('#') {
            // A comment-line definition continues like a
            // definition line: rpm expands it with its
            // backslash continuation, consuming the next line
            // as body.
            let mut logical = trimmed.to_owned();
            if definition_may_continue(trimmed) || has_top_level_dnl(trimmed, false, &scanner) {
                let chain = definition_may_continue(trimmed);
                let mut lookahead = index;
                let mut continues = definition_continues(text);
                while continues && lookahead < physical.len() {
                    logical.push('\n');
                    logical.push_str(physical[lookahead]);
                    continues = chain && definition_continues(physical[lookahead]);
                    lookahead += 1;
                }
                in_continuation = definition_continues(text);
                continuation_chains = chain;
            }
            let mut hazards = scanner.scan_comment(&logical);
            if !has_plain_definition(trimmed)
                && has_top_level_dnl(trimmed, false, &scanner)
                && definition_continues(text)
                && index < physical.len()
            {
                hazards.merge(dnl_continuation_hazards(
                    physical[index],
                    false,
                    trimmed,
                    &mut scanner,
                ));
                scanner.register_side_effects(physical[index], scanner.registration_conditional());
            }
            if uncertain_glued_dnl(trimmed, &scanner)
                && definition_continues(text)
                && index < physical.len()
                && directive_name(trim_ascii_start(physical[index])).is_some()
            {
                hazards.add_both(HazardKind::Generation, "%dnl".to_owned());
            }
            include_present |= hazards.include;
            lines.push(ScannedLine {
                text,
                kind: LineKind::Comment,
                directive,
                section,
                conditional_depth: depth_before,
                hazards,
            });
            continue;
        }
        if text.starts_with('%')
            && matches!(directive, Some(("dnl", rest)) if rest.is_empty() || starts_ascii_whitespace(rest))
        {
            lines.push(ScannedLine {
                text,
                kind: LineKind::Dnl,
                directive,
                section,
                conditional_depth: depth_before,
                hazards: Hazards::default(),
            });
            continue;
        }
        if let Some(definition) = parse_macro_definition(trimmed) {
            // The body can continue on following lines; those
            // lines are definition text, accounted here and
            // never scanned as sections or invocations.
            let mut logical = definition.body.to_owned();
            let mut lookahead = index;
            let mut continues = definition_continues(text);
            while continues && lookahead < physical.len() {
                logical.push('\n');
                logical.push_str(physical[lookahead]);
                continues = definition_continues(physical[lookahead]);
                lookahead += 1;
            }
            let hazards = if definition.expand_at_definition && !scanner.branch_dead() {
                // An expanding body (%global, %define -e/-g)
                // runs at definition time: side effects and
                // newline generation in it
                // happen whether or not the name is invoked.
                let generation = scanner.text_may_generate_replacement(&logical);
                let saved_pending = scanner.pending_replacement;
                if logical.contains('\n') || Scanner::tag_shaped(&logical) || generation > 0 {
                    scanner.pending_replacement |= if generation > 1 { 2 } else { 1 };
                    scanner.taint_generation_replacement(generation > 1);
                }
                scanner.register_side_effects(&logical, true);
                scanner.pending_replacement = saved_pending;
                scanner.executed_global_hazards(&logical)
            } else {
                Hazards::default()
            };
            scanner.register(
                definition.name,
                &logical,
                scanner.registration_conditional(),
                definition.options.map(str::to_owned),
                definition.expand_at_definition,
                None,
            );
            in_continuation = definition_continues(text);
            continuation_chains = true;
            include_present |= hazards.include;
            lines.push(ScannedLine {
                text,
                kind: LineKind::Definition,
                directive,
                section,
                conditional_depth: depth_before,
                hazards,
            });
            continue;
        }
        if let Some(name) = parse_macro_undefinition(trimmed) {
            if scanner.branch_dead() {
                // A certainly-dead branch does not undefine.
            } else if scanner.registration_conditional() {
                scanner.conditional_undefine_name(name);
            } else {
                scanner.undefine_name(name);
            }
            let hazards = scanner.analyse(trimmed, Position::Header { represented: true });
            include_present |= hazards.include;
            lines.push(ScannedLine {
                text,
                kind: LineKind::Normal,
                directive,
                section,
                conditional_depth: depth_before,
                hazards,
            });
            continue;
        }
        // Definitions anywhere in the line register before
        // its invocations are judged, so a definition and
        // its invocation on one line refuse together. A
        // plain definition reached mid-text consumes its
        // backslash continuation lines as body, like a
        // definition line.
        let mut logical = trimmed.to_owned();
        if (definition_may_continue(trimmed)
            || has_top_level_dnl(trimmed, text.starts_with(is_rpm_whitespace), &scanner))
            && definition_continues(text)
        {
            let chain = definition_may_continue(trimmed);
            let mut lookahead = index;
            let mut continues = definition_continues(text);
            while continues && lookahead < physical.len() {
                logical.push('\n');
                logical.push_str(physical[lookahead]);
                continues = chain && definition_continues(physical[lookahead]);
                lookahead += 1;
            }
            in_continuation = definition_continues(text);
            continuation_chains = chain;
        }
        scanner.register_side_effects(&logical, scanner.registration_conditional());
        // Analyse the logical line so a mid-text %global's
        // continuation lines are judged as executed.
        let mut hazards = scanner.analyse(&logical, Position::Header { represented: true });
        if !has_plain_definition(trimmed)
            && has_top_level_dnl(trimmed, text.starts_with(is_rpm_whitespace), &scanner)
            && definition_continues(text)
            && index < physical.len()
        {
            let indented_dnl = text.starts_with(is_rpm_whitespace)
                && directive_name(trimmed).is_some_and(|(name, _)| name == "dnl");
            hazards.merge(dnl_continuation_hazards(
                physical[index],
                indented_dnl,
                trimmed,
                &mut scanner,
            ));
            scanner.register_side_effects(physical[index], scanner.registration_conditional());
        }
        if uncertain_glued_dnl(trimmed, &scanner)
            && definition_continues(text)
            && index < physical.len()
            && directive_name(trim_ascii_start(physical[index])).is_some()
        {
            hazards.add_both(HazardKind::Generation, "%dnl".to_owned());
        }
        include_present |= hazards.include;
        // The expansion is registered: a tag, source, or
        // build-time registration below executes after it
        // and earns its exemption from the event.
        scanner.pending_replacement = 0;
        if section == Some("package") {
            scanner.literal_package_headers += 1;
            package_headers.push(scanner.package_presence());
            package_build_arch_conditional.push(false);
        }
        if depth_before > 0
            && !scanner.branch_certain_taken()
            && trimmed
                .split_once(':')
                .is_some_and(|(tag, _)| tag.trim().eq_ignore_ascii_case("buildarch"))
        {
            match package_build_arch_conditional.last_mut() {
                Some(slot) => *slot = true,
                None => build_arch_conditional = true,
            }
        }
        if section.is_none()
            && text.starts_with(is_rpm_whitespace)
            && matches!(directive, Some(("package", rest)) if rest.is_empty() || starts_ascii_whitespace(rest))
        {
            // An indented `%package` is body text in rpm,
            // never a subpackage: represented, not a header.
            let position =
                scanner.literal_package_headers + scanner.consumed_package_positions.len();
            scanner.consumed_package_positions.push(position);
        }
        if scanner.in_preamble
            && !scanner.branch_dead()
            && trimmed.split_once(':').is_some_and(|(tag, _)| {
                matches!(
                    tag.trim().to_ascii_lowercase().as_str(),
                    "buildarch" | "buildarchitectures"
                )
            })
        {
            // A BuildArch tag restarts the preamble parse:
            // every definition level so far is duplicated,
            // and no buildarch macro is defined.
            let conditional = scanner.registration_conditional();
            if conditional
                || trimmed
                    .split_once(':')
                    .is_some_and(|(tag, _)| tag.trim().eq_ignore_ascii_case("buildarchitectures"))
            {
                scanner.build_arch_uncertain = true;
            }
            if !conditional
                && let Some((tag, value)) = trimmed.split_once(':')
                && tag.trim().eq_ignore_ascii_case("buildarch")
            {
                let value = value.trim();
                if !value.is_empty()
                    && value
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                {
                    scanner.build_arch = Some(value.to_owned());
                    scanner.build_arch_uncertain = false;
                } else {
                    // A macro or multi-arch restart arch is
                    // unmodelled: %ifarch certainty unknown.
                    scanner.build_arch_uncertain = true;
                }
            }
            if scanner.source_max.is_some() {
                scanner.source_uncertain = true;
            }
            if scanner.patch_max.is_some() {
                scanner.patch_uncertain = true;
            }
            // The restart replays pre-tag underlying pops
            // and arch setup adds a level for the target
            // names.
            let pops: Vec<(String, i32)> = scanner
                .underlying_pops
                .iter()
                .map(|(name, count)| (name.clone(), *count))
                .collect();
            for (name, count) in pops {
                if conditional || scanner.body_levels.contains_key(&name) {
                    // A conditional restart may not happen,
                    // and replay ordering against a user
                    // definition is not modelled: possible
                    // states, not certain arithmetic.
                    scanner.uncertain_names.insert(name.clone());
                }
                let level = scanner
                    .underlying_levels
                    .entry(name.clone())
                    .or_insert_with(|| underlying_depth(&name));
                *level -= count;
                if *level <= 0 {
                    scanner.undefined_certain.insert(name.clone());
                    scanner.underlying_gone.insert(name);
                }
            }
            for name in ["_target_cpu", "_docdir"] {
                if conditional {
                    scanner.uncertain_names.insert(name.to_owned());
                }
                let level = scanner
                    .underlying_levels
                    .entry(name.to_owned())
                    .or_insert_with(|| underlying_depth(name));
                *level += 1;
                if *level > 0 {
                    scanner.undefined_certain.remove(name);
                    scanner.underlying_gone.remove(name);
                }
            }
            let names: Vec<String> = scanner.body_levels.keys().cloned().collect();
            for name in names {
                if let Some(levels) = scanner.body_levels.get(&name).cloned() {
                    for _ in &levels {
                        scanner.tick();
                    }
                    if scanner.work_exceeded.get() {
                        scanner.uncertain_names.insert(name.clone());
                        continue;
                    }
                    // An unconditional restart duplicates
                    // in every world, doubling the
                    // guaranteed depth; a conditional
                    // restart duplicates only in the
                    // branch-taken world, leaving the
                    // minimum where it stood.
                    if !conditional
                        && let Some(guaranteed) = scanner.guaranteed_depth.get_mut(&name)
                    {
                        *guaranteed *= 2;
                    }
                    scanner
                        .body_levels
                        .entry(name.clone())
                        .or_default()
                        .extend(levels.iter().cloned());
                    if levels.iter().any(|level| level.6) {
                        // A restart replaying a possibly
                        // replaced level widens the whole
                        // duplicated stack, fail-closed.
                        scanner.mark_replacement(&name);
                    }
                    let all = scanner.body_levels.get(&name).cloned().unwrap_or_default();
                    scanner.restore_levels(&name, &all, false);
                    if conditional {
                        scanner.uncertain_names.insert(name);
                    }
                }
            }
            scanner.clear_caches();
        }
        if (scanner.in_preamble || in_package_preamble)
            && !scanner.branch_dead()
            && (spliced_tag_line(trimmed)
                || (trimmed.starts_with('%')
                    && section.is_none()
                    && parse_macro_definition(trimmed).is_none()
                    && parse_macro_undefinition(trimmed).is_none()
                    && !directive.is_some_and(|(name, _)| {
                        conditional_kind(name).is_some()
                            || name == "load"
                            || parser_directive_kind(name).is_some_and(|kind| {
                                !matches!(
                                    kind,
                                    ParserDirectiveKind::Define
                                        | ParserDirectiveKind::Global
                                        | ParserDirectiveKind::Undefine
                                )
                            })
                    })
                    && !trimmed.strip_prefix("%{").is_some_and(|rest| {
                        let name: String = rest
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        (scanner.non_text_builtin(&name)
                            && !matches!(
                                name.as_str(),
                                "defined" | "undefined" | "with" | "without"
                            ))
                            || transforming_provided(&name)
                            || matches!(
                                name.as_str(),
                                "define" | "global" | "undefine" | "load" | "trace" | "dump"
                            )
                    })))
        {
            // A spliced tag name registers the expanded
            // tag in stock; the expansion is not modelled,
            // so every tag macro and the next source/patch
            // index are uncertain. A spliced BuildArch
            // also restarts the preamble, duplicating
            // every level defined so far, so those names
            // lose certainty until redefined.
            for name in scanner.defined_certain.clone() {
                scanner.uncertain_names.insert(name);
            }
            for name in TAG_DEFINED {
                scanner.uncertain_names.insert((*name).to_owned());
                scanner.uncertain_names.insert(name.to_ascii_uppercase());
            }
            scanner.spliced_tag_unmodelled = true;
            // A spliced tag may be a BuildArch restart
            // against an arch the scan cannot see, so
            // %ifarch certainty against the old arch is
            // unknown until a literal BuildArch restarts
            // the parse again. A modelled macro statement
            // in the preamble is not a spliced tag and
            // leaves the arch standing.
            if spliced_tag_line(trimmed) {
                scanner.build_arch_uncertain = true;
            }
            scanner.defined_after_spliced.clear();
            scanner.taint_generation_replacement(false);
            // A spliced BuildArch restart duplicates every
            // level defined so far, exactly as the literal
            // restart does; whether this tag was one is
            // unmodelled, so the duplicated levels stand
            // as possible bodies and a later pop retains
            // them instead of judging the name
            // certain-literal. The restart also replays
            // underlying pops and adds an arch level, so
            // those names lose certainty too.
            for name in scanner.underlying_pops.keys().cloned().collect::<Vec<_>>() {
                scanner.uncertain_names.insert(name);
            }
            for name in ["_target_cpu", "_docdir"] {
                scanner.uncertain_names.insert(name.to_owned());
            }
            let names: Vec<String> = scanner.body_levels.keys().cloned().collect();
            for name in names {
                if let Some(levels) = scanner.body_levels.get(&name).cloned() {
                    for _ in &levels {
                        scanner.tick();
                    }
                    if scanner.work_exceeded.get() {
                        scanner.uncertain_names.insert(name);
                        continue;
                    }
                    // The guaranteed depth already
                    // stands from continuous tracking:
                    // whether this tag restarted is
                    // unmodelled, so the duplicated
                    // levels are possible only and the
                    // minimum does not move.
                    scanner
                        .body_levels
                        .entry(name.clone())
                        .or_default()
                        .extend(levels.iter().cloned());
                    if levels.iter().any(|level| level.6) {
                        // A restart replaying a possibly
                        // replaced level widens the whole
                        // duplicated stack, fail-closed.
                        scanner.mark_replacement(&name);
                    }
                    let all = scanner.body_levels.get(&name).cloned().unwrap_or_default();
                    scanner.restore_levels(&name, &all, false);
                    scanner.uncertain_names.insert(name.clone());
                    scanner.restart_possible_names.insert(name);
                }
            }
            scanner.source_uncertain = true;
            scanner.patch_uncertain = true;
            for prefix in ["SOURCE", "PATCH"] {
                let next = if prefix == "SOURCE" {
                    scanner.source_certain_max.map_or(0, |seen| seen + 1)
                } else {
                    scanner.patch_certain_max.map_or(0, |seen| seen + 1)
                };
                scanner.uncertain_names.insert(format!("{prefix}{next}"));
                scanner
                    .uncertain_names
                    .insert(format!("{prefix}{}", next + 1));
            }
            scanner.clear_caches();
        }
        if (scanner.in_preamble || in_package_preamble)
            && !scanner.branch_dead()
            && let Some((tag, value)) = trimmed.split_once(':')
            && (TAG_DEFINED.contains(&tag.trim().to_ascii_lowercase().as_str())
                || is_source_patch_tag(tag.trim()))
        {
            // Registration is a stack level: a user level
            // below it resurfaces when it is popped.
            let tag = tag.trim().to_ascii_lowercase();
            let conditional = scanner.registration_conditional();
            if matches!(tag.as_str(), "source" | "patch") {
                // Unnumbered registers the next index.
                scanner.register_next_source_patch(&tag, value.trim(), conditional);
            }
            let names: Vec<String> = if matches!(tag.as_str(), "source" | "patch") {
                Vec::new()
            } else if let Some(name) = source_patch_macro_name(&tag) {
                // A numbered tag advances the next index.
                let number: u64 = name
                    .trim_start_matches(|c: char| c.is_ascii_alphabetic())
                    .parse()
                    .unwrap_or(0);
                let (max, certain_max, uncertain) = if tag.starts_with("source") {
                    (
                        &mut scanner.source_max,
                        &mut scanner.source_certain_max,
                        &mut scanner.source_uncertain,
                    )
                } else {
                    (
                        &mut scanner.patch_max,
                        &mut scanner.patch_certain_max,
                        &mut scanner.patch_uncertain,
                    )
                };
                if conditional {
                    *uncertain = true;
                } else if !*uncertain {
                    *certain_max = Some(certain_max.map_or(number, |seen| seen.max(number)));
                }
                *max = Some(max.map_or(number, |seen| seen.max(number)));
                vec![name]
            } else {
                vec![tag.clone(), tag.to_ascii_uppercase()]
            };
            for name in names {
                if conditional {
                    scanner.uncertain_names.insert(name.clone());
                } else {
                    scanner.undefined_certain.remove(&name);
                    scanner.maybe_names.remove(&name);
                    scanner.underlying_gone.remove(&name);
                    scanner.tag_registered.insert(name.clone());
                }
                scanner.registration_level = true;
                scanner.register(&name, value.trim(), conditional, None, false, None);
                if conditional {
                    scanner.uncertain_names.insert(name);
                }
            }
            scanner.clear_caches();
        }
        if section.is_some() && scanner.in_preamble && !scanner.branch_dead() {
            // A `%package` body is past the preamble for
            // build-time names, which rpm already defines
            // there. Registration is the first preamble
            // transition only, as a stack level; an
            // unknown-certainty branch leaves their
            // definedness open.
            if scanner.registration_conditional() {
                for name in BUILD_TIME_DEFINED {
                    scanner.maybe_names.insert((*name).to_owned());
                    scanner.uncertain_names.insert((*name).to_owned());
                }
            } else {
                scanner.in_preamble = false;
                for name in BUILD_TIME_DEFINED {
                    scanner.maybe_names.remove(*name);
                    scanner.uncertain_names.remove(*name);
                    scanner.undefined_certain.remove(*name);
                    scanner.underlying_gone.remove(*name);
                    scanner.registration_level = true;
                    scanner.register(name, "x", false, None, false, None);
                }
            }
        }
        let conditional =
            directive.and_then(|(name, rest)| conditional_kind(name).map(|kind| (kind, rest)));
        match conditional {
            Some((kind, rest))
                if kind.is_opener() && (rest.is_empty() || starts_ascii_whitespace(rest)) =>
            {
                let certainty = scanner.conditional_certainty(kind, rest);
                scanner.depth += 1;
                scanner.branch_stack.push(BranchFrame::new(certainty));
            }
            Some((kind, rest))
                if kind.is_branch() && (rest.is_empty() || starts_ascii_whitespace(rest)) =>
            {
                let certainty = match kind {
                    ConditionalKind::Else => Some(true),
                    _ => scanner.conditional_certainty(kind, rest),
                };
                if let Some(top) = scanner.branch_stack.last_mut() {
                    top.advance(certainty);
                }
            }
            Some((kind, rest))
                if kind.is_closer() && (rest.is_empty() || starts_ascii_whitespace(rest)) =>
            {
                if scanner.depth == 0 {
                    unmatched_endif = true;
                } else {
                    scanner.depth -= 1;
                    scanner.branch_stack.pop();
                }
            }
            _ => {}
        }
        lines.push(ScannedLine {
            text,
            kind: LineKind::Normal,
            directive,
            section,
            conditional_depth: depth_before,
            hazards,
        });
    }
    if scanner.work_exceeded.get()
        && let Some(first) = lines.first_mut()
    {
        // Judgement work past the bound is unmodelled
        // generation: refuse rather than run unbounded.
        first
            .hazards
            .add_both(HazardKind::Generation, "%{...}".to_owned());
    }
    SpecScan {
        lines,
        include_present,
        package_headers,
        consumed_package_positions: scanner.consumed_package_positions.clone(),
        build_arch_conditional,
        package_build_arch_conditional,
        final_depth: scanner.depth,
        unmatched_endif,
    }
}

// rpm whitespace (ASCII whitespace plus VT) and the
// narrower definition separator whitespace (space/tab
// only) are the shared model's predicates: a non-ASCII
// space neither indents a section nor separates a
// directive from its argument, while VT and FF indent
// directives and glue empty expansions like a space, and
// a definition separated by them does not take effect.
fn trim_ascii_start(text: &str) -> &str {
    text.trim_start_matches(is_rpm_whitespace)
}

fn starts_ascii_whitespace(text: &str) -> bool {
    text.starts_with(is_rpm_whitespace)
}

/// Whether a macro definition line continues on the next
/// line: an odd count of trailing backslashes with no
/// trailing whitespace. Backslash+space and a double
/// backslash do not continue in rpm.
fn definition_continues(line: &str) -> bool {
    let trailing = line.bytes().rev().take_while(|b| *b == b'\\').count();
    trailing % 2 == 1
}

/// The `%word` a line opens with, and what follows the word.
/// `%%` content and other non-word `%` lines are not
/// directives and return `None`.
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

/// The lines of a plain definition body: the first line
/// plus each backslash-continuation line it consumes.
fn definition_body_lines(body: &str) -> &str {
    let mut end = body.len();
    let mut offset = 0;
    for line in body.split('\n') {
        offset += line.len();
        if !definition_continues(line) {
            end = offset;
            break;
        }
        offset += 1;
    }
    &body[..end]
}

/// End of the inert text a `%dnl` at `start` consumes:
/// the rest of its line plus exactly one
/// backslash-continuation line, which rpm consumes with
/// it when the `%dnl` is reached mid-text. A definition
/// body, by contrast, chains its continuation lines.
fn skip_inert_lines(text: &str, start: usize) -> usize {
    let Some(offset) = text[start..].find('\n') else {
        return text.len();
    };
    if !definition_continues(&text[start..start + offset]) {
        return start + offset;
    }
    let next = start + offset + 1;
    match text[next..].find('\n') {
        Some(offset) => next + offset,
        None => text.len(),
    }
}

/// End of a plain definition body starting at `start`:
/// the rest of its line plus each continuation line.
fn skip_definition_lines(text: &str, start: usize) -> usize {
    let mut end = start;
    loop {
        match text[end..].find('\n') {
            Some(offset) if definition_continues(&text[end..end + offset]) => {
                end += offset + 1;
            }
            Some(offset) => return end + offset,
            None => return text.len(),
        }
    }
}

/// Whether `text` carries a top-level plain `%dnl` whose
/// backslash continuation line rpm consumes: reached
/// mid-text, in a comment, or indented in a section body.
/// A `%dnl` at column 0 or glued to a line-start plain
/// conditional does not consume.
fn has_top_level_dnl(text: &str, indented: bool, scanner: &Scanner) -> bool {
    let mut index = 0;
    let mut previous: Option<(usize, usize, bool)> = None;
    while index < text.len() {
        if text.as_bytes()[index] != b'%' {
            index += 1;
            continue;
        }
        let construct = parse_construct(text, index);
        if let ConstructKind::Plain { name } = construct.kind {
            match name {
                "dnl" => {
                    if must_empty_glued_dnl(text, scanner) || empty_prefix_dnl(text, scanner, true)
                    {
                        return false;
                    }
                    if empty_prefix_dnl(text, scanner, false) {
                        // Uncertain empty prefix refuses in
                        // the scanner; model as consuming.
                        return true;
                    }
                    if uncertain_glued_dnl(text, scanner) {
                        return true;
                    }
                    if indented {
                        return true;
                    }
                    return match previous {
                        // Glued to a line-start empty
                        // expansion: no consumption.
                        Some((start, end, conditional))
                            if start == 0 && end == index && conditional =>
                        {
                            false
                        }
                        _ => index > 0,
                    };
                }
                "define" | "global" => return false,
                _ => {}
            }
            previous = Some((
                index,
                construct.end,
                scanner.construct_must_be_empty(
                    &construct.kind,
                    &text[index..construct.end],
                    &mut Vec::new(),
                ),
            ));
        } else {
            previous = Some((
                index,
                construct.end,
                text[index..].starts_with("%-")
                    || scanner.construct_must_be_empty(
                        &construct.kind,
                        &text[index..construct.end],
                        &mut Vec::new(),
                    ),
            ));
        }
        index = construct.end.max(index + 1);
    }
    false
}

/// Whether `text` carries a plain definition at the top
/// level of the line, so a backslash continuation on the
/// line is consumed as definition body. A definition
/// nested inside a construct argument does not reach the
/// physical line end and consumes nothing.
fn has_plain_definition(text: &str) -> bool {
    let mut index = 0;
    while index < text.len() {
        if text.as_bytes()[index] != b'%' {
            index += 1;
            continue;
        }
        let construct = parse_construct(text, index);
        if let ConstructKind::Plain { name } = construct.kind {
            match name {
                "define" | "global" => return true,
                "dnl" => return false,
                _ => {}
            }
        }
        index = construct.end.max(index + 1);
    }
    false
}

/// One `%` construct in analysed text: the shared
/// model's typed interior, read into the scan's refusal
/// classes. The literal grammar is the model's; which
/// class refuses where is this scan's policy.
struct Construct<'a> {
    /// Byte range end in the analysed text.
    end: usize,
    /// A brace construct found its closing brace; an
    /// unclosed brace is malformed and capture refuses
    /// it rather than judging it as if closed.
    closed: bool,
    kind: ConstructKind<'a>,
}

enum ConstructKind<'a> {
    /// `%%`: a literal percent.
    Escaped,
    /// `%(...)` shell or `%[...]` expression.
    ShellOrExpr { construct: &'static str },
    /// `%name`, optionally conditional (`%?name`).
    Plain { name: &'a str },
    /// `%{name}`, `%{name args}`, `%{name:arg}`, and the
    /// conditional forms `%{?name}` / `%{?name:value}`.
    Brace {
        name: &'a str,
        conditional: bool,
        argument: Option<&'a str>,
    },
    /// A brace interior the model does not type: a
    /// constructed name, an exotic tail, a whitespace-form
    /// definition keyword, an unconditional brace
    /// `%include` (no invocation in rpm), an unclosed
    /// parameter form, or a span read under the model's
    /// exotic fallback. Refused as the unknown form,
    /// never guessed at.
    Constructed,
    /// A brace parameter reference: `%{1}`, `%{*}`, `%{#}`,
    /// `%{-a}`, `%{-a*}`, a literal-space-suffix spelling
    /// (`%{-a foo}`, whose suffix rpm drops), or a
    /// conditional option form carrying its value.
    Parameter { value: Option<&'a str> },
    /// A `%` forming no construct (`%1`, `%-`, a trailing
    /// `%`): literal or a parameter reference.
    Other,
}

/// Parse the construct at `start`, where `text[start]` is
/// `%`, through the shared model's typed interior.
fn parse_construct(text: &str, start: usize) -> Construct<'_> {
    let construct = parse_macro_construct(text, start).expect("a % stands at the construct start");
    let kind = match construct.kind {
        MacroConstructKind::Escaped => ConstructKind::Escaped,
        MacroConstructKind::Shell => ConstructKind::ShellOrExpr {
            construct: "%(...)",
        },
        MacroConstructKind::Expression => ConstructKind::ShellOrExpr {
            construct: "%[...]",
        },
        MacroConstructKind::Plain { name, .. } => ConstructKind::Plain { name },
        MacroConstructKind::Brace {
            name,
            conditional,
            argument,
            ..
        } => ConstructKind::Brace {
            name,
            conditional: conditional.is_some(),
            argument: argument.map(|argument| argument.text),
        },
        MacroConstructKind::Parameter { value, .. } => ConstructKind::Parameter { value },
        MacroConstructKind::Unsupported => ConstructKind::Constructed,
        MacroConstructKind::Other => ConstructKind::Other,
        // The model enum is non-exhaustive: a kind added
        // upstream is unjudged here and refuses as the
        // unknown form until this scan classifies it.
        _ => ConstructKind::Constructed,
    };
    Construct {
        end: construct.span.end,
        closed: construct.closed,
        kind,
    }
}

/// Whether `name` is a case-variant of a known builtin:
/// inert literal text in rpm, where builtin names are
/// case-sensitive and section names are not.
fn case_variant_builtin(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    name != lowered
        && (non_text_provided(&lowered)
            || transforming_provided(&lowered)
            || matches!(
                lowered.as_str(),
                "define" | "global" | "undefine" | "load" | "include"
            ))
}

/// The target a section or directive name threatens, when a
/// spliced or literal spelling of it is a hazard.
fn name_target(name: &str) -> Option<Option<Target>> {
    if name.eq_ignore_ascii_case("changelog") {
        Some(Some(Target::Changelog))
    } else if name.eq_ignore_ascii_case("package") {
        Some(Some(Target::Package))
    } else if name.eq_ignore_ascii_case("include") {
        Some(None)
    } else if is_directive_target(name) {
        // A spliced directive threatens both consumers: its
        // expansion is a directive neither models.
        Some(None)
    } else {
        None
    }
}

impl Scanner {
    /// The starting state `scan_spec` scans from; test
    /// helpers construct through here so they exercise
    /// the same initial values production does.
    fn new() -> Self {
        Self {
            recursion: Cell::new(0),
            tainted: HashMap::new(),
            defined: HashSet::new(),
            bodies: HashMap::new(),
            parametric_bodies: HashMap::new(),
            depth: 0,
            in_preamble: true,
            branch_stack: Vec::new(),
            request_arch: None,
            build_arch_uncertain: false,
            build_arch_pending: false,
            build_arch: None,
            overridden_names: HashSet::new(),
            caller_overridden_names: HashSet::new(),
            any_name_overridden: false,
            defined_after_spliced: HashSet::new(),
            replacement_uncertain_names: HashSet::new(),
            replacement_underlying_names: HashSet::new(),
            pending_replacement: 0,
            restart_possible_names: HashSet::new(),
            restart_popped_names: HashSet::new(),
            guaranteed_depth: HashMap::new(),
            suppress_registration: false,
            fragment_cache: RefCell::new(HashMap::new()),
            empty_cache: RefCell::new(HashMap::new()),
            must_cache: RefCell::new(HashMap::new()),
            cycle_hits: Cell::new(0),
            newline_cache: RefCell::new(HashMap::new()),
            generation_cache: RefCell::new(HashMap::new()),
            executed_defining: RefCell::new(HashSet::new()),
            local_define_depth: Cell::new(0),
            local_frames: Vec::new(),
            local_level_names: HashSet::new(),
            defines_cache: RefCell::new(HashMap::new()),
            references_cache: RefCell::new(HashMap::new()),
            undefined_referenced: RefCell::new(HashSet::new()),
            empty_arg_cache: RefCell::new(HashMap::new()),
            must_arg_cache: RefCell::new(HashMap::new()),
            work: Cell::new(0),
            work_exceeded: Cell::new(false),
            defined_certain: HashSet::new(),
            undefined_certain: HashSet::new(),
            maybe_names: HashSet::new(),
            uncertain_names: HashSet::new(),
            conditional_names: HashSet::new(),
            underlying_levels: HashMap::new(),
            underlying_pops: HashMap::new(),
            body_levels: HashMap::new(),
            tag_registered: HashSet::new(),
            underlying_gone: HashSet::new(),
            registration_level: false,
            source_max: None,
            patch_max: None,
            source_certain_max: None,
            patch_certain_max: None,
            source_uncertain: false,
            patch_uncertain: false,
            source_counter_unbounded: false,
            patch_counter_unbounded: false,
            spliced_tag_unmodelled: false,
            consumed_package_positions: Vec::new(),
            literal_package_headers: 0,
        }
    }

    /// Enter one nested-descent level; false past the bound.
    fn enter(&self) -> bool {
        let depth = self.recursion.get() + 1;
        self.recursion.set(depth);
        depth <= 64
    }

    fn leave(&self) {
        self.recursion.set(self.recursion.get().saturating_sub(1));
    }

    /// Charge one unit of judgement work; true past the
    /// bound, where judgements refuse fail-closed and the
    /// scan records a hazard instead of running on.
    fn tick(&self) -> bool {
        let work = self.work.get() + 1;
        self.work.set(work);
        if work > 1_000_000 {
            self.work_exceeded.set(true);
            return true;
        }
        false
    }

    /// Definedness of `name` at this point in the scan.
    fn definedness(&self, name: &str) -> Definedness {
        // A later unconditional definition earns its
        // exemption against the spliced tag too: the
        // tracked body stands certain.
        if self.defined_after_spliced.contains(name) {
            return Definedness::Defined;
        }
        // An unmodelled spliced tag registers a tag
        // macro, so only tag names lose certainty; a
        // tracked user definition stands.
        if self.spliced_tag_unmodelled
            && (TAG_DEFINED.iter().any(|tag| tag.eq_ignore_ascii_case(name))
                || source_patch_macro_name(name).is_some())
        {
            return Definedness::Maybe;
        }
        if self.guaranteed_depth.get(name).copied().unwrap_or(0) == 0
            && self
                .body_levels
                .get(name)
                .is_some_and(|levels| !levels.is_empty())
        {
            // Every guaranteed level is spent and only
            // possible levels stand -- a conditional
            // definition, a conditional restart
            // duplication, or a spliced-tag duplication:
            // which world holds decides, whatever
            // registration levels stood and popped above
            // it since (build-time included, whose
            // transition removes the uncertainty mark
            // but not this provenance).
            return Definedness::Maybe;
        }
        if self.replacement_uncertain_names.contains(name) {
            return Definedness::Maybe;
        }
        if self.maybe_names.contains(name) || self.uncertain_names.contains(name) {
            return Definedness::Maybe;
        }
        if self.undefined_certain.contains(name) {
            return Definedness::Undefined;
        }
        if self.defined_certain.contains(name) {
            return Definedness::Defined;
        }
        if self.bodies.contains_key(name) || self.defined.contains(name) {
            return Definedness::Maybe;
        }
        if self
            .underlying_levels
            .get(name)
            .is_some_and(|level| *level <= 0)
        {
            return Definedness::Undefined;
        }
        if name == "discard" {
            // An unknown name whose argument expands: a
            // conditional on it expands negated.
            return Definedness::Undefined;
        }
        if TAG_DEFINED.contains(&name) {
            return Definedness::Undefined;
        }
        if self.in_preamble && BUILD_TIME_DEFINED.contains(&name) {
            return Definedness::Undefined;
        }
        if provided_macro(name) || CONFIG_DEFINED.contains(&name) {
            return Definedness::Defined;
        }
        if name.eq_ignore_ascii_case("include")
            || is_section_header(name)
            || is_directive_target(name)
        {
            return Definedness::Undefined;
        }
        Definedness::Maybe
    }

    /// Whether the nil/defined-family builtin special
    /// case applies to `name`: the five names are
    /// redefinable, so the builtin judgement (nil empty
    /// and discarding its argument, the defined family
    /// non-empty and expanding theirs) models only when
    /// no tracked body shadows the name and it is
    /// certainly defined. Shadowed, the tracked body
    /// judges like any macro; undefined or maybe, the
    /// form refuses uncertain both ways.
    fn exempt_builtin(&self, name: &str) -> bool {
        // The macro-file five are exactly the provided
        // kinds a spec definition can shadow.
        ProvidedMacroKind::classify_name(name)
            .is_some_and(|kind| kind.origin() == ProvidedMacroOrigin::MacroFile)
            && !self.bodies.contains_key(name)
            && self.definedness(name) == Definedness::Defined
    }

    /// Whether the non-text builtin special case applies
    /// to `name`: the defined family and nil through
    /// `exempt_builtin`, `discard` only while no tracked
    /// body shadows it (rpm does not define it, and a
    /// shadow expands like any macro), and the remaining
    /// non-text builtins always (rpm refuses to redefine
    /// them).
    fn non_text_builtin(&self, name: &str) -> bool {
        non_text_provided(name)
            && match name {
                "nil" | "defined" | "undefined" | "with" | "without" => self.exempt_builtin(name),
                "discard" => !self.bodies.contains_key(name),
                _ => true,
            }
    }

    /// Whether a conditional form on `name` can expand its
    /// value: positive when it may be defined, negated
    /// when it may be undefined.
    fn conditional_can_expand(&self, name: &str, negated: bool) -> bool {
        match self.definedness(name) {
            Definedness::Defined => !negated,
            Definedness::Undefined => negated,
            Definedness::Maybe => true,
        }
    }

    /// Drop every memoised judgement: a definition or
    /// undefine changed what dependents judge.
    /// Whether an enclosing branch is certainly not taken.
    fn branch_dead(&self) -> bool {
        self.branch_stack
            .iter()
            .any(|frame| frame.current == Some(false))
    }

    /// Whether every enclosing branch is certainly taken.
    fn branch_certain_taken(&self) -> bool {
        self.depth > 0
            && self
                .branch_stack
                .iter()
                .all(|frame| frame.current == Some(true))
    }

    fn package_presence(&self) -> PackagePresence {
        if self.branch_dead() {
            PackagePresence::Absent
        } else if self.depth == 0 || self.branch_certain_taken() {
            PackagePresence::Present
        } else {
            PackagePresence::Conditional
        }
    }

    /// Branch certainty for one conditional directive:
    /// literal `%if 0`/`%if 1`, arch lists judged against
    /// the request arch (the literal BuildArch when the
    /// caller knows no request arch), and OS lists against
    /// the Linux target. Arch tokens are literal names or
    /// standard arch-family macros the spec has not
    /// shadowed; anything else is unknown, fail-closed.
    fn conditional_certainty(&self, kind: ConditionalKind, rest: &str) -> Option<bool> {
        match kind {
            ConditionalKind::If | ConditionalKind::Elif => match rest.trim() {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            },
            ConditionalKind::IfArch | ConditionalKind::IfNArch | ConditionalKind::ElifArch => {
                if self.build_arch_uncertain || self.build_arch_pending {
                    return None;
                }
                // A literal BuildArch restarts the parse:
                // %ifarch matches it, not the request arch.
                let arch = self
                    .build_arch
                    .as_deref()
                    .or(self.request_arch.as_deref())?;
                // Built lazily on the first token needing
                // expansion; literal lists never pay for it.
                let mut macros: Option<opensuse_spec_model::prjconf::PrjconfMacros> = None;
                let mut listed = false;
                let mut any = false;
                for token in rest.split_whitespace() {
                    any = true;
                    if is_literal_arch_token(token) {
                        listed |= token.eq_ignore_ascii_case(arch);
                        continue;
                    }
                    let name = token
                        .strip_prefix("%{")
                        .and_then(|inner| inner.strip_suffix('}'))
                        .or_else(|| token.strip_prefix('%'))?;
                    // An untouched family name keeps its
                    // standard meaning; a name the spec or
                    // the caller's environment defines or
                    // undefines is overridden and its
                    // expansion is whatever that says, not
                    // the standard family.
                    if !is_macro_name(name)
                        || self.any_name_overridden
                        || self.overridden_names.contains(name)
                    {
                        return None;
                    }
                    let expanded = macros
                        .get_or_insert_with(|| {
                            opensuse_spec_model::prjconf::PrjconfMacros::with_std_macros(arch)
                        })
                        .expand(token)
                        .ok()?;
                    if expanded.contains('%') {
                        return None;
                    }
                    listed |= expanded
                        .split_whitespace()
                        .any(|candidate| candidate.eq_ignore_ascii_case(arch));
                }
                any.then_some(listed == (kind != ConditionalKind::IfNArch))
            }
            ConditionalKind::IfOs | ConditionalKind::IfNos | ConditionalKind::ElifOs => {
                let mut listed = false;
                let mut any = false;
                for token in rest.split_whitespace() {
                    any = true;
                    if !is_literal_arch_token(token) {
                        return None;
                    }
                    listed |= token.eq_ignore_ascii_case("linux");
                }
                any.then_some(listed == (kind != ConditionalKind::IfNos))
            }
            _ => None,
        }
    }

    /// Whether `name` is a name a tag, source, or patch
    /// registration can replace: a tag macro in its lower
    /// or upper spelling, or an exact `SOURCE<n>` /
    /// `PATCH<n>`. Case variants rpm never registers from
    /// a tag (`Version`, `source0`, `SOURCE00`) are
    /// ordinary names.
    fn tag_source_patch_class(name: &str) -> bool {
        TAG_DEFINED.contains(&name)
            || TAG_DEFINED
                .iter()
                .any(|tag| tag.to_ascii_uppercase() == name)
            || source_patch_macro_name(name).is_some_and(|macro_name| macro_name == name)
    }

    /// A generation event may have registered any tag,
    /// source, or patch: every tracked name of the class
    /// is uncertain beyond index 0 and the computed
    /// index alike, its defined-after exemption is
    /// spent, and both counters are unbounded. Ordinary
    /// names keep their exemption under tag generation:
    /// a named define or undefine inside it registers
    /// through the side effects of the construct itself.
    /// Unmodelled generation (`any`) may define any
    /// tracked name, ordinary included.
    /// Mark every level of `name`, and the underlying
    /// definition below them, as possibly replaced.
    fn mark_replacement(&mut self, name: &str) {
        if let Some(levels) = self.body_levels.get_mut(name) {
            for level in levels {
                level.6 = true;
            }
        }
        self.replacement_underlying_names.insert(name.to_owned());
        self.replacement_uncertain_names.insert(name.to_owned());
    }

    /// Whether the replacement event pending in the
    /// current expansion may replace `name`.
    fn pending_affects(&self, name: &str) -> bool {
        let pending = self.pending_replacement;
        pending & 2 != 0
            || (pending & 1 != 0 && Self::tag_source_patch_class(name))
            || (pending & 4 != 0
                && source_patch_macro_name(name)
                    .is_some_and(|macro_name| macro_name == name && name.starts_with("SOURCE")))
            || (pending & 8 != 0
                && source_patch_macro_name(name)
                    .is_some_and(|macro_name| macro_name == name && name.starts_with("PATCH")))
    }

    fn taint_generation_replacement(&mut self, any: bool) {
        if any {
            self.any_name_overridden = true;
        }
        for name in TAG_DEFINED {
            self.uncertain_names.insert((*name).to_owned());
            self.uncertain_names.insert(name.to_ascii_uppercase());
        }
        let mut tracked: Vec<String> = self
            .bodies
            .keys()
            .chain(self.body_levels.keys())
            .chain(self.defined.iter())
            .chain(self.defined_certain.iter())
            .chain(self.conditional_names.iter())
            .chain(self.defined_after_spliced.iter())
            .filter(|name| any || Self::tag_source_patch_class(name))
            .cloned()
            .collect();
        if any {
            // Build-time names are tracked targets even
            // before the package transition registers
            // them: the event may have undefined the
            // level the transition later pops back to.
            tracked.extend(BUILD_TIME_DEFINED.iter().map(|name| (*name).to_owned()));
        }
        for name in tracked {
            self.uncertain_names.insert(name.clone());
            self.defined_after_spliced.remove(&name);
            self.mark_replacement(&name);
        }
        self.source_uncertain = true;
        self.patch_uncertain = true;
        self.source_counter_unbounded = true;
        self.patch_counter_unbounded = true;
        self.clear_caches();
    }

    /// An uncertain list entry or unnumbered registration
    /// for `prefix` may land on every index in the
    /// modelled range -- and, when generation or a
    /// spliced tag left the counter unbounded, on any
    /// tracked index of that prefix beyond the computed
    /// one. Those names are uncertain and their
    /// defined-after exemption is spent.
    fn taint_source_patch_replacement(
        &mut self,
        prefix: &str,
        certain_next: u64,
        modelled_max: u64,
    ) {
        let unbounded = if prefix == "source" {
            self.source_counter_unbounded
        } else {
            self.patch_counter_unbounded
        };
        if unbounded {
            let upper = prefix.to_ascii_uppercase();
            let tracked: Vec<String> = self
                .bodies
                .keys()
                .chain(self.defined_certain.iter())
                .chain(self.conditional_names.iter())
                .chain(self.defined_after_spliced.iter())
                .filter(|name| {
                    source_patch_macro_name(name)
                        .is_some_and(|macro_name| macro_name == **name && name.starts_with(&upper))
                })
                .cloned()
                .collect();
            for name in tracked {
                self.uncertain_names.insert(name.clone());
                self.defined_after_spliced.remove(&name);
                self.mark_replacement(&name);
            }
        }
        let mut index = certain_next;
        while index <= modelled_max && index < certain_next + 100_000 {
            self.tick();
            let name = format!("{}{index}", prefix.to_ascii_uppercase());
            self.uncertain_names.insert(name.clone());
            self.defined_after_spliced.remove(&name);
            self.mark_replacement(&name);
            index += 1;
        }
        if modelled_max >= certain_next + 100_000 {
            self.work_exceeded.set(true);
        }
        let name = format!("{}{modelled_max}", prefix.to_ascii_uppercase());
        self.uncertain_names.insert(name.clone());
        self.defined_after_spliced.remove(&name);
        self.mark_replacement(&name);
    }

    /// Whether every macro reference inside a modelled
    /// family argument expands to a single modelled
    /// token: a tracked body must itself be one token
    /// whose references are likewise safe, a tainted,
    /// parametric, or caller-overridden name refuses, and
    /// an untracked name stands for a system/tag value
    /// (`%{name}`, `%{?psuffix}`) unless it is a provided
    /// builtin or section/directive word. The argument
    /// grammar alone does not prove the inner expansion,
    /// so an unsafe reference unmodels the invocation.
    fn modelled_family_argument_safe(&self, argument: &str) -> bool {
        self.modelled_refs_safe(
            &crate::rpm::macro_families::argument_refs(argument),
            &mut Vec::new(),
        )
    }

    fn modelled_refs_safe(&self, refs: &[String], visited: &mut Vec<String>) -> bool {
        refs.iter().all(|name| {
            if visited.contains(name)
                || self.any_name_overridden
                || self.caller_overridden_names.contains(name)
                || self.tainted.get(name).is_some_and(|taint| taint.any())
                || self
                    .parametric_bodies
                    .get(name)
                    .is_some_and(|bodies| bodies.iter().any(|body| body.is_some()))
            {
                return false;
            }
            match self.bodies.get(name) {
                Some(bodies) => {
                    visited.push(name.clone());
                    let safe = bodies.iter().all(|body| {
                        let body = body.trim();
                        body.is_empty()
                            || (crate::rpm::macro_families::modelled_path_token(body)
                                && self.modelled_refs_safe(
                                    &crate::rpm::macro_families::argument_refs(body),
                                    visited,
                                ))
                    });
                    visited.pop();
                    safe
                }
                None => {
                    !(provided_macro(name)
                        && !CONFIG_DEFINED.contains(&name.as_str())
                        && !TAG_DEFINED.contains(&name.as_str()))
                        && !is_section_header(name)
                        && !is_directive_target_exact(name)
                }
            }
        })
    }

    /// Whether expanding `text` may generate a line that
    /// registers a tag, source, or patch, replacing a
    /// tracked body of the class (1), or may define any
    /// tracked name at all (2): a newline-bearing or
    /// tag-shaped tracked body is class generation; an
    /// unknown or maybe-defined invocation, a
    /// shell/expression, constructed name, load/lua, or
    /// a newline-capable
    /// transforming builtin is unmodelled generation,
    /// either nested in an expanding argument, a
    /// conditional value that can expand, or an expanding
    /// definition body. A known setter, wrapper, builtin,
    /// config, or tag invocation generates nothing, and a
    /// plain definition body does not execute.
    fn text_may_generate_replacement(&self, text: &str) -> u8 {
        if !self.enter() {
            self.leave();
            return 2;
        }
        let result = self.text_may_generate_replacement_inner(text, &mut Vec::new(), false);
        self.leave();
        result
    }

    fn text_may_generate_replacement_inner(
        &self,
        text: &str,
        visited: &mut Vec<String>,
        in_body: bool,
    ) -> u8 {
        // Inner argument walks carry the depth guard
        // too: tick bounds total work, not call depth,
        // and syntactic nesting recurses here directly.
        if !self.enter() {
            self.leave();
            return 2;
        }
        let result = self.text_may_generate_replacement_walk(text, visited, in_body);
        self.leave();
        result
    }

    fn text_may_generate_replacement_walk(
        &self,
        text: &str,
        visited: &mut Vec<String>,
        in_body: bool,
    ) -> u8 {
        if self.tick() {
            return 2;
        }
        let mut generation = if Self::leading_tag_shaped(text) { 1 } else { 0 };
        let mut index = 0;
        while index < text.len() {
            if text.as_bytes()[index] != b'%' {
                index += 1;
                continue;
            }
            let construct = parse_construct(text, index);
            let raw = &text[index..construct.end];
            let generates = match &construct.kind {
                ConstructKind::Escaped | ConstructKind::Other => 0,
                ConstructKind::ShellOrExpr { .. } | ConstructKind::Constructed => 2,
                ConstructKind::Parameter { value } => value.map_or(0, |value| {
                    self.text_may_generate_replacement_inner(value, visited, in_body)
                }),
                ConstructKind::Plain { name } => {
                    let name = *name;
                    if matches!(name, "define" | "global") {
                        // The rest of the line is the
                        // definition body: it executes now
                        // only for an expanding definition.
                        return generation.max(parse_macro_definition(&text[index..]).map_or(
                            0,
                            |definition| {
                                if !definition.expand_at_definition {
                                    return 0;
                                }
                                let class = definition.body.contains('\n')
                                    || Self::tag_shaped(definition.body)
                                    || Self::leading_tag_shaped(definition.body);
                                self.text_may_generate_replacement_inner(
                                    definition.body,
                                    visited,
                                    true,
                                )
                                .max(if class { 1 } else { 0 })
                            },
                        ));
                    }
                    if matches!(name, "undefine") {
                        return generation;
                    }
                    if name == "dnl" && self.non_text_builtin(name) {
                        // The rest of the line is inert.
                        return generation;
                    }
                    if matches!(name, "nil" | "verbose") && self.non_text_builtin(name) {
                        // Zero-text constructs: constructs
                        // after them still expand.
                        0
                    } else if name == "include" {
                        // The include itself is the
                        // represented hazard; its file may
                        // register a tag, but ordinary
                        // provenance stands as modelled
                        // after it.
                        1
                    } else if matches!(name, "load" | "lua")
                        && (in_body || text[..index].trim().is_empty())
                    {
                        2
                    } else if is_section_header(name)
                        || is_directive_target_exact(name)
                        || matches!(
                            name,
                            "bcond" | "bcond_with" | "bcond_without" | "trace" | "dump"
                        )
                    {
                        // A directive or section header
                        // itself registers no tag; its
                        // argument constructs still expand
                        // and are scanned as the walk goes
                        // on. Inside a tracked body the
                        // directive can land at a line
                        // start the invocation composes.
                        if in_body && conditional_kind(name).is_none() {
                            1
                        } else {
                            0
                        }
                    } else if case_variant_builtin(name) && !self.bodies.contains_key(name) {
                        0
                    } else if !self.any_name_overridden
                        && !self.overridden_names.contains(name)
                        && !self.bodies.contains_key(name)
                        && (crate::rpm::macro_families::STORED_DEFINITION_MACROS.contains(&name)
                            || name == "python_subpackages")
                    {
                        // A modelled family statement defines
                        // its own known names, never any name.
                        0
                    } else {
                        let argument_class = self.bodies.get(name).is_some_and(|bodies| {
                            bodies.iter().any(|body| {
                                body.contains("%1")
                                    || body.contains("%{1}")
                                    || body.contains("%*")
                                    || body.contains("%{*}")
                            })
                        }) && Self::tag_shaped(&text[construct.end..]);
                        self.invocation_may_generate_replacement(name, visited)
                            .max(if argument_class { 1 } else { 0 })
                    }
                }
                ConstructKind::Brace {
                    name,
                    conditional,
                    argument,
                } => {
                    let name = *name;
                    let negated = raw.starts_with("%{!?") || raw.starts_with("%{?!");
                    if *conditional {
                        if !self.conditional_can_expand(name, negated)
                            || (argument.is_none()
                                && !self.any_name_overridden
                                && !self.overridden_names.contains(name)
                                && !self.bodies.contains_key(name)
                                && crate::rpm::macro_families::STORED_DEFINITION_MACROS
                                    .contains(&name))
                        {
                            0
                        } else if let Some(argument) = argument {
                            self.text_may_generate_replacement_inner(argument, visited, in_body)
                                .max(if Self::tag_shaped(argument) { 1 } else { 0 })
                        } else {
                            self.invocation_may_generate_replacement(name, visited)
                        }
                    } else if matches!(name, "define" | "global") {
                        // A brace definition body executes
                        // now only for %global or an
                        // expanding option.
                        argument.map_or(0, |argument| {
                            // The same parsed expansion flag
                            // brace_definition registers: a
                            // space after the colon does not
                            // hide -e/-g.
                            let options = skip_define_options(argument);
                            let (expand, global) = (options.expand, options.global);
                            if name == "global" || expand || global {
                                self.text_may_generate_replacement_inner(argument, visited, true)
                            } else {
                                0
                            }
                        })
                    } else if name == "undefine" {
                        0
                    } else if name == "include" {
                        1
                    } else if matches!(name, "load" | "lua") {
                        2
                    } else if matches!(name, "nil" | "dnl" | "verbose")
                        && self.non_text_builtin(name)
                    {
                        0
                    } else if transforming_provided(name) && !self.bodies.contains_key(name) {
                        if newline_provided(name) {
                            2
                        } else {
                            argument.map_or(0, |argument| {
                                self.text_may_generate_replacement_inner(argument, visited, in_body)
                                    .max(if Self::tag_shaped(argument) { 1 } else { 0 })
                            })
                        }
                    } else if !self.any_name_overridden
                        && !self.overridden_names.contains(name)
                        && !self.bodies.contains_key(name)
                        && (argument.is_some_and(|argument| {
                            crate::rpm::macro_families::modelled_parametric(name, argument)
                                && self.modelled_family_argument_safe(argument)
                        }) || (argument.is_none()
                            && crate::rpm::macro_families::STORED_DEFINITION_MACROS
                                .contains(&name)))
                    {
                        // A modelled family invocation expands
                        // to dependency text, scriptlet shell,
                        // or its own stored definition.
                        0
                    } else if self.bodies.contains_key(name)
                        || self.definedness(name) == Definedness::Maybe
                    {
                        self.invocation_may_generate_replacement(name, visited).max(
                            argument.map_or(0, |argument| {
                                self.text_may_generate_replacement_inner(argument, visited, in_body)
                                    .max(if Self::tag_shaped(argument) { 1 } else { 0 })
                            }),
                        )
                    } else {
                        argument.map_or(0, |argument| {
                            let class = Self::tag_shaped(argument)
                                || argument
                                    .split_once(':')
                                    .is_some_and(|(_, tail)| Self::tag_shaped(tail));
                            self.text_may_generate_replacement_inner(argument, visited, in_body)
                                .max(if class { 1 } else { 0 })
                        })
                    }
                }
            };
            generation = generation.max(generates);
            if generation == 2 {
                return 2;
            }
            index = construct.end.max(index + 1);
        }
        generation
    }

    /// Whether invoking `name` may expand to generated
    /// text: any tracked body carrying a newline, a
    /// tag-shaped opening, or a generating construct, or
    /// an unknown/maybe-defined name whose unmodelled
    /// body may define anything. A certain builtin,
    /// config, tag, or undefined name generates nothing.
    fn invocation_may_generate_replacement(&self, name: &str, visited: &mut Vec<String>) -> u8 {
        if self.tick() || visited.len() >= 64 {
            return 2;
        }
        if visited.iter().any(|seen| seen == name) {
            self.cycle_hits.set(self.cycle_hits.get() + 1);
            return 0;
        }
        if let Some(cached) = self.generation_cache.borrow().get(name) {
            return *cached;
        }
        let Some(bodies) = self.bodies.get(name) else {
            return if self.definedness(name) == Definedness::Maybe
                || matches!(name, "set_build_flags" | "make_build")
            {
                2
            } else {
                0
            };
        };
        let cycle_hits = self.cycle_hits.get();
        visited.push(name.to_owned());
        let result = bodies
            .iter()
            .map(|body| {
                let class =
                    body.contains('\n') || Self::tag_shaped(body) || Self::leading_tag_shaped(body);
                self.text_may_generate_replacement_inner(body, visited, true)
                    .max(if class { 1 } else { 0 })
            })
            .max()
            .unwrap_or(0);
        visited.pop();
        if self.cycle_hits.get() == cycle_hits && !self.work_exceeded.get() {
            self.generation_cache
                .borrow_mut()
                .insert(name.to_owned(), result);
        }
        result
    }

    /// Whether `text` opens with a tag, source, or patch
    /// registration shape, so expanding it at a line
    /// start registers that name.
    fn tag_shaped(text: &str) -> bool {
        let trimmed = trim_ascii_start(text);
        let Some((tag, _)) = trimmed.split_once(':') else {
            return false;
        };
        let tag = tag.trim();
        TAG_DEFINED
            .iter()
            .any(|known| known.eq_ignore_ascii_case(tag))
            || source_patch_macro_name(tag).is_some()
            || matches!(
                tag.to_ascii_lowercase().as_str(),
                "source" | "patch" | "buildarch" | "buildarchitectures"
            )
    }

    /// Whether `text` opens with constructs glued to a
    /// tag registration shape -- `%{nil}Version: 2` --
    /// so expanding it at a line start registers the tag
    /// the constructs splice.
    fn leading_tag_shaped(text: &str) -> bool {
        let mut rest = trim_ascii_start(text);
        if !rest.starts_with('%') {
            return false;
        }
        while rest.starts_with('%') {
            let construct = parse_construct(rest, 0);
            rest = trim_ascii_start(&rest[construct.end.min(rest.len())..]);
            if Self::tag_shaped(rest) {
                return true;
            }
        }
        false
    }

    /// Register the next source/patch index for an
    /// unnumbered tag or list entry.
    fn register_next_source_patch(&mut self, prefix: &str, value: &str, conditional: bool) {
        let (max, certain_max, uncertain) = if prefix == "source" {
            (
                &mut self.source_max,
                &mut self.source_certain_max,
                &mut self.source_uncertain,
            )
        } else {
            (
                &mut self.patch_max,
                &mut self.patch_certain_max,
                &mut self.patch_uncertain,
            )
        };
        let next = max.map_or(0, |seen| seen + 1);
        let certain_next = certain_max.map_or(0, |seen| seen + 1);
        if conditional {
            *uncertain = true;
        }
        let uncertain = *uncertain;
        *max = Some(next);
        if !conditional && !uncertain {
            *certain_max = Some(next);
        }
        if uncertain || conditional {
            // Every index this registration could take is
            // tainted and its exemption spent, not only
            // the computed one: the modelled range, and
            // any tracked index when the counter is
            // unbounded.
            self.taint_source_patch_replacement(prefix, certain_next, next);
        }
        let name = format!("{}{next}", prefix.to_ascii_uppercase());
        if conditional || uncertain || next >= 2_147_483_648 {
            self.uncertain_names.insert(name.clone());
            self.uncertain_names
                .insert(format!("{}0", prefix.to_ascii_uppercase()));
        } else {
            self.undefined_certain.remove(&name);
            self.maybe_names.remove(&name);
            self.underlying_gone.remove(&name);
            self.tag_registered.insert(name.clone());
        }
        self.registration_level = true;
        // An uncertain index is a conditional
        // registration: the level appends as a possible
        // body and the guaranteed depth leaves, exactly
        // as a conditional numbered tag leaves it.
        self.register(&name, value, conditional || uncertain, None, false, None);
        if conditional || uncertain {
            self.uncertain_names.insert(name);
        }
        self.clear_caches();
    }

    /// Whether a registration at this point is conditional:
    /// inside a conditional whose branch is not certainly
    /// taken.
    fn registration_conditional(&self) -> bool {
        self.depth > 0 && !self.branch_certain_taken()
    }

    fn clear_caches(&self) {
        self.fragment_cache.borrow_mut().clear();
        self.empty_cache.borrow_mut().clear();
        self.must_cache.borrow_mut().clear();
        self.empty_arg_cache.borrow_mut().clear();
        self.must_arg_cache.borrow_mut().clear();
        self.newline_cache.borrow_mut().clear();
        self.generation_cache.borrow_mut().clear();
        self.executed_defining.borrow_mut().clear();
        self.defines_cache.borrow_mut().clear();
        self.references_cache.borrow_mut().clear();
        self.undefined_referenced.borrow_mut().clear();
    }

    /// An unconditional undefine of `name`: rpm's macro
    /// stack pops one level. A user definition pops to the
    /// level below it, or to the underlying tag/config/
    /// build-time definition; a plain undefine pops that
    /// underlying level itself (tag and build-time names,
    /// config and builtin names only when their stack
    /// empties). A conditional user definition may not
    /// have happened, so undefining it leaves definedness
    /// open.
    fn undefine_name(&mut self, name: &str) {
        self.overridden_names.insert(name.to_owned());
        self.defined_after_spliced.remove(name);
        if self.restart_possible_names.contains(name) {
            self.restart_popped_names.insert(name.to_owned());
        }
        if let Some(guaranteed) = self.guaranteed_depth.get_mut(name) {
            *guaranteed = guaranteed.saturating_sub(1);
        }
        if let Some(levels) = self.body_levels.get_mut(name)
            && let Some((_, _, conditional, registration, _, _, _)) = levels.pop()
        {
            let remaining = levels.clone();
            if remaining.is_empty() {
                self.body_levels.remove(name);
            }
            self.tainted.remove(name);
            self.defined.remove(name);
            self.bodies.remove(name);
            self.parametric_bodies.remove(name);
            self.conditional_names.remove(name);
            if conditional {
                self.defined_certain.remove(name);
                self.undefined_certain.remove(name);
                self.maybe_names.insert(name.to_owned());
            }
            if registration {
                self.tag_registered.remove(name);
                self.underlying_gone.insert(name.to_owned());
            }
            if !remaining.is_empty() {
                self.restore_levels(name, &remaining, conditional);
                self.clear_caches();
                return;
            }
            // Every level popped: the underlying
            // provenance resurfaces.
            if self.replacement_underlying_names.contains(name) {
                self.replacement_uncertain_names.insert(name.to_owned());
                self.uncertain_names.insert(name.to_owned());
            }
            if conditional {
                self.clear_caches();
                return;
            }
            if registration {
                // Popping the registration level itself:
                // nothing below it remains.
                self.defined_certain.remove(name);
                self.undefined_certain.insert(name.to_owned());
                self.underlying_gone.insert(name.to_owned());
                self.clear_caches();
                return;
            }
            // The underlying definition is restored, unless
            // it was already popped.
            self.undefined_certain.remove(name);
            if self.underlying_gone.contains(name) {
                self.defined_certain.remove(name);
                self.undefined_certain.insert(name.to_owned());
            } else if TAG_DEFINED.contains(&name) && self.tag_registered.contains(name) {
                self.defined_certain.insert(name.to_owned());
            } else if CONFIG_DEFINED.contains(&name)
                || provided_macro(name)
                || (BUILD_TIME_DEFINED.contains(&name) && !self.in_preamble)
            {
                self.defined_certain.remove(name);
            } else if name.starts_with('_') {
                // An unlisted config name may be restored.
                self.defined_certain.remove(name);
                self.maybe_names.insert(name.to_owned());
            } else {
                self.defined_certain.remove(name);
                self.undefined_certain.insert(name.to_owned());
            }
            self.clear_caches();
            return;
        }
        self.tainted.remove(name);
        self.defined.remove(name);
        self.bodies.remove(name);
        self.parametric_bodies.remove(name);
        self.conditional_names.remove(name);
        if TAG_DEFINED.contains(&name) || BUILD_TIME_DEFINED.contains(&name) {
            *self.underlying_pops.entry(name.to_owned()).or_insert(0) += 1;
            self.defined_certain.remove(name);
            self.undefined_certain.insert(name.to_owned());
            self.underlying_gone.insert(name.to_owned());
        } else if CONFIG_DEFINED.contains(&name) || provided_macro(name) {
            *self.underlying_pops.entry(name.to_owned()).or_insert(0) += 1;
            let level = self
                .underlying_levels
                .entry(name.to_owned())
                .or_insert_with(|| underlying_depth(name));
            *level -= 1;
            if *level <= 0 {
                self.undefined_certain.insert(name.to_owned());
                self.underlying_gone.insert(name.to_owned());
            } else {
                self.undefined_certain.remove(name);
            }
        } else {
            // An untracked name may be a config macro that
            // survives, so it stays unknown. The pop is
            // still recorded for restart replay.
            *self.underlying_pops.entry(name.to_owned()).or_insert(0) += 1;
            self.defined_certain.remove(name);
            self.undefined_certain.remove(name);
        }
        self.clear_caches();
    }

    /// Restore the tracked bodies from the remaining stack
    /// levels after a pop or scope truncation. The
    /// possible bodies walk top-down through conditional
    /// levels to the first unconditional level inclusive:
    /// below it no level can be the body without another
    /// pop, and an unconditional top is exact. When the
    /// stack state itself is open -- a conditional
    /// undefine may have popped, or the popped level was
    /// conditional and may never have existed -- every
    /// level stays a possible body.
    fn restore_levels(&mut self, name: &str, levels: &[BodyLevel], keep_all: bool) {
        self.defined_after_spliced.remove(name);
        let alternatives: Vec<BodyLevel> = if keep_all {
            levels.to_vec()
        } else {
            let first = levels.iter().rposition(|level| !level.2).unwrap_or(0);
            levels[first..].to_vec()
        };
        let top_conditional = levels.last().is_some_and(|level| level.2);
        let mut taint = Taint::default();
        if alternatives.iter().any(|level| level.6) {
            self.replacement_uncertain_names.insert(name.to_owned());
            self.uncertain_names.insert(name.to_owned());
        } else {
            self.replacement_uncertain_names.remove(name);
        }
        for (body, options, _, _, _, _, _) in &alternatives {
            taint.or(self.body_taint(body, options.as_deref()));
        }
        self.tainted.insert(name.to_owned(), taint);
        self.bodies.insert(
            name.to_owned(),
            alternatives.iter().map(|level| level.0.clone()).collect(),
        );
        self.parametric_bodies.insert(
            name.to_owned(),
            alternatives.iter().map(|level| level.1.clone()).collect(),
        );
        self.defined.insert(name.to_owned());
        if top_conditional {
            self.conditional_names.insert(name.to_owned());
            self.uncertain_names.insert(name.to_owned());
            self.defined_certain.remove(name);
            self.undefined_certain.remove(name);
        } else {
            self.defined_certain.insert(name.to_owned());
            self.undefined_certain.remove(name);
            self.maybe_names.remove(name);
        }
    }

    /// A conditional undefine: definedness is open again.
    fn conditional_undefine_name(&mut self, name: &str) {
        self.overridden_names.insert(name.to_owned());
        self.defined_after_spliced.remove(name);
        if self.restart_possible_names.contains(name) {
            self.restart_popped_names.insert(name.to_owned());
        }
        if let Some(guaranteed) = self.guaranteed_depth.get_mut(name) {
            *guaranteed = guaranteed.saturating_sub(1);
        }
        self.defined_certain.remove(name);
        self.undefined_certain.remove(name);
        self.maybe_names.insert(name.to_owned());
        self.uncertain_names.insert(name.to_owned());
        // The pop may have happened: every level below the
        // top is a possible body again.
        if let Some(levels) = self.body_levels.get(name).cloned()
            && !levels.is_empty()
        {
            self.restore_levels(name, &levels, true);
            self.maybe_names.insert(name.to_owned());
            self.uncertain_names.insert(name.to_owned());
        } else if self.replacement_underlying_names.contains(name) {
            self.replacement_uncertain_names.insert(name.to_owned());
        }
        self.clear_caches();
    }

    /// Whether the tracked body at `index` is parametric.
    fn body_parametric(&self, name: &str, index: usize) -> bool {
        self.parametric_bodies
            .get(name)
            .and_then(|flags| flags.get(index))
            .is_some_and(|options| options.is_some())
    }

    /// The option specification of the tracked body at
    /// `index`: `None` plain, `Some(spec)` parametric.
    fn body_options(&self, name: &str, index: usize) -> Option<String> {
        self.parametric_bodies
            .get(name)
            .and_then(|flags| flags.get(index))
            .cloned()
            .flatten()
            .or_else(|| self.body_parametric(name, index).then(String::new))
    }

    /// The invocation state of a brace argument against one
    /// body's option spec, judged can-be-empty or
    /// must-be-empty per token.
    fn param_state(
        &self,
        options: Option<&str>,
        argument: &str,
        must: bool,
        outer: &ParamState,
        visited: &mut Vec<String>,
        depth: usize,
    ) -> ParamState {
        self.param_state_form(options, argument, must, outer, visited, depth, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn param_state_form(
        &self,
        options: Option<&str>,
        argument: &str,
        must: bool,
        outer: &ParamState,
        visited: &mut Vec<String>,
        depth: usize,
        brace_form: bool,
    ) -> ParamState {
        let Some(spec) = options else {
            return ParamState::plain_body();
        };
        let (present, positional, unknown) =
            parse_invocation(spec, Some(argument), brace_form, self.exempt_builtin("nil"));
        let token_empty = |token: &str, visited: &mut Vec<String>| {
            if must {
                self.text_must_be_empty(token, visited, outer, depth + 1)
            } else {
                self.text_is_empty_depth(token, visited, outer, depth + 1)
            }
        };
        let positional_empty = positional
            .first()
            .is_some_and(|token| token_empty(token, visited));
        let star_empty = positional.is_empty()
            || (positional.len() == 1 && positional_empty)
            || (!must && positional.iter().all(|token| token_empty(token, visited)));
        let options_present = present
            .into_iter()
            .map(|(option, value)| {
                let value_empty = value.as_deref().map(|value| token_empty(value, visited));
                (option, value_empty)
            })
            .collect();
        ParamState {
            parametric: true,
            positional_present: !positional.is_empty(),
            // An expansion in the argument can expand to an
            // option or to nothing, so the positional list
            // can be empty whatever the literal tokens say.
            positional_empty: positional_empty || (unknown && !must),
            star_empty: star_empty || (unknown && !must),
            options_present,
            options_unknown: unknown,
        }
    }

    /// Register a definition's taint. A conditional
    /// definition may or may not take effect, so its taint
    /// ORs with whatever stands; an unconditional one
    /// replaces.
    /// Whether invoking `name` can perform a definition,
    /// judged against current bodies: a forward-referenced
    /// or redefined inner setter counts as it stands now.
    fn defines_dynamic(&self, name: &str, visited: &mut Vec<String>) -> bool {
        if self.tick() {
            return false;
        }
        if let Some((hash, cached)) = self.defines_cache.borrow().get(name)
            && *hash == self.bodies_hash(name)
        {
            return *cached;
        }
        if self.tainted.get(name).is_some_and(|taint| taint.defines) {
            return true;
        }
        if visited.iter().any(|seen| seen == name) {
            self.cycle_hits.set(self.cycle_hits.get() + 1);
            return false;
        }
        if visited.len() >= 64 {
            return false;
        }
        let Some(bodies) = self.bodies.get(name) else {
            return false;
        };
        let cycle_hits = self.cycle_hits.get();
        visited.push(name.to_owned());
        let result =
            bodies.iter().any(|body| {
                body.contains("%define")
                    || body.contains("%global")
                    || body.contains("%undefine")
                    || body.contains("%load")
                    || {
                        let mut index = 0;
                        let mut found = false;
                        while index < body.len() {
                            if body.as_bytes()[index] == b'%' {
                                let construct = parse_construct(body, index);
                                if let ConstructKind::Plain { name }
                                | ConstructKind::Brace { name, .. } = construct.kind
                                    && self.defines_dynamic(name, visited)
                                {
                                    found = true;
                                    break;
                                }
                                index = construct.end.max(index + 1);
                            } else {
                                index += 1;
                            }
                        }
                        found
                    }
            });
        visited.pop();
        if self.cycle_hits.get() == cycle_hits {
            // Cache even when the body references an
            // undefined name: defining that name clears
            // every cache, so the judgement cannot go stale.
            let _ = self.references_undefined(name);
            self.defines_cache
                .borrow_mut()
                .insert(name.to_owned(), (self.bodies_hash(name), result));
        }
        result
    }

    /// Whether a tracked body references a macro that is
    /// not defined yet: its judgement can change when that
    /// name is first defined, so it must not be memoised.
    fn references_undefined(&self, name: &str) -> bool {
        if let Some(cached) = self.references_cache.borrow().get(name) {
            return cached.is_some();
        }
        let mut undefined = HashSet::new();
        let result = self.references_undefined_collect(name, &mut Vec::new(), &mut undefined);
        if result {
            self.undefined_referenced
                .borrow_mut()
                .extend(undefined.iter().cloned());
        }
        self.references_cache
            .borrow_mut()
            .insert(name.to_owned(), if result { Some(undefined) } else { None });
        result
    }

    fn references_undefined_collect(
        &self,
        name: &str,
        visited: &mut Vec<String>,
        undefined: &mut HashSet<String>,
    ) -> bool {
        if let Some(cached) = self.references_cache.borrow().get(name) {
            if let Some(names) = cached {
                undefined.extend(names.iter().cloned());
                return true;
            }
            return false;
        }
        self.references_undefined_inner(name, visited, undefined)
    }

    fn references_undefined_inner(
        &self,
        name: &str,
        visited: &mut Vec<String>,
        undefined: &mut HashSet<String>,
    ) -> bool {
        if self.tick() {
            undefined.insert(name.to_owned());
            return true;
        }
        let Some(bodies) = self.bodies.get(name) else {
            return true;
        };
        if visited.iter().any(|seen| seen == name) {
            return false;
        }
        if visited.len() >= 64 {
            undefined.insert(name.to_owned());
            return true;
        }
        visited.push(name.to_owned());
        let result = bodies.iter().any(|body| {
            let mut index = 0;
            while index < body.len() {
                if body.as_bytes()[index] == b'%' {
                    let construct = parse_construct(body, index);
                    if let ConstructKind::Plain { name } | ConstructKind::Brace { name, .. } =
                        construct.kind
                        && !(self.non_text_builtin(name) && name != "discard")
                        && !transforming_provided(name)
                        && !is_directive_target(name)
                        && !is_section_header(name)
                        && {
                            if !self.bodies.contains_key(name) {
                                undefined.insert(name.to_owned());
                                true
                            } else {
                                self.references_undefined_collect(name, visited, undefined)
                            }
                        }
                    {
                        return true;
                    }
                }
                index += 1;
            }
            false
        });
        visited.pop();
        result
    }

    fn bodies_hash(&self, name: &str) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        self.bodies.get(name).hash(&mut hasher);
        hasher.finish()
    }

    /// The taint of one tracked body.
    fn body_taint(&self, body: &str, options: Option<&str>) -> Taint {
        // A modelled pkg-config variable query is a stored
        // single-line value, like a literal path macro: its
        // invocation cannot introduce a section.
        if modelled_pkg_config_value(body) {
            return Taint::default();
        }
        let hazards = self.analyse(body, Position::Body);
        let effects = self.body_effects(body);
        // Section content after a newline in the body sits
        // at a line start wherever the macro is invoked.
        let newline_hazards = match body.split_once('\n') {
            Some((_, rest)) => self.analyse(rest, Position::Body),
            None => Hazards::default(),
        };
        let tail_state = ParamState::no_argument(options.is_some());
        Taint {
            changelog: hazards.changelog.is_some(),
            package: hazards.package.is_some(),
            include: hazards.include,
            side_changelog: effects.changelog,
            side_package: effects.package,
            side_include: effects.include,
            defines: effects.defines,
            newline_changelog: newline_hazards.changelog.is_some(),
            newline_package: newline_hazards.package.is_some(),
            newline_include: newline_hazards.include,
            newline_ending: body.rsplit_once('\n').is_some_and(|(_, tail)| {
                self.text_is_empty_depth(tail, &mut Vec::new(), &tail_state, 0)
            }),
        }
    }

    /// Whether an expanding capture body -- parametric
    /// or plain -- is refused as unmodelled: its stored
    /// body is not provably constant or a tabulated
    /// direct leaf. The analysis is by construction,
    /// not by spelling: a capture is modelled only
    /// when every segment of its expansion is a literal,
    /// a direct parameter/option leaf, a conditional
    /// literal value, or a reference to a name certainly
    /// defined at capture whose every possible body is
    /// itself provably constant, and no segment
    /// boundary can compose a stored construct from
    /// fragments (a segment that may end with a bare
    /// percent followed, past any may-be-empty
    /// segments, by a segment that may start with a
    /// completing spelling). Everything else refuses
    /// uncertain both ways: `%**` however it reaches
    /// the capture, indirect `%1`/star leaves, escaped
    /// stored forms, fragment composition, bang/question
    /// and constructed forms, transforming/shell and
    /// argument-carrying invocations, and any referenced
    /// name not certainly defined at capture -- `discard`
    /// and exempt names undefined to undefined/maybe
    /// included -- since a later definition can supply
    /// a leaf into the stored body and it then expands
    /// per invocation or per later definition
    /// (rpmspec 4.20.1). Past the walk bound the
    /// capture refuses, fail-closed.
    fn capture_reaches_unmodelled(&self, body: &str) -> bool {
        let mut visited = Vec::new();
        let mut work = 0usize;
        self.capture_text_segment(body, true, &mut visited, &mut work)
            .is_none()
    }

    /// The provably-constant segment a capture text
    /// expands to, or `None` when it refuses. `direct`
    /// is true only in the capture body itself, where
    /// `%1` and star leaves are tabulated (parametric)
    /// or stored literal (plain); through a referenced
    /// macro they are preserved untabulated and refuse.
    fn capture_text_segment(
        &self,
        text: &str,
        direct: bool,
        visited: &mut Vec<String>,
        work: &mut usize,
    ) -> Option<CaptureSegment> {
        // Conditional and parameter values recurse
        // syntactically: the work limit counts
        // constructs, not stack depth, so descent
        // through both carries the depth guard and
        // refuses past it.
        if !self.enter() {
            self.leave();
            return None;
        }
        let result = self.capture_text_segment_inner(text, direct, visited, work);
        self.leave();
        result
    }

    fn capture_text_segment_inner(
        &self,
        text: &str,
        direct: bool,
        visited: &mut Vec<String>,
        work: &mut usize,
    ) -> Option<CaptureSegment> {
        if text.contains("%**") || text.contains("%{**") {
            return None;
        }
        let mut segments = Vec::new();
        let mut index = 0;
        while index < text.len() {
            if text.as_bytes()[index] != b'%' {
                let end = text[index..]
                    .find('%')
                    .map_or(text.len(), |offset| index + offset);
                segments.push(CaptureSegment {
                    empty_possible: false,
                    ends_fragment: false,
                    starts_completing: text[index..end]
                        .chars()
                        .next()
                        .is_some_and(capture_completing),
                });
                index = end;
                continue;
            }
            *work += 1;
            if *work > 100_000 {
                return None;
            }
            let tail = &text[index..];
            let construct = parse_construct(text, index);
            let raw = &text[index..construct.end];
            if !construct.closed {
                return None;
            }
            let (segment, advance) = match &construct.kind {
                ConstructKind::Escaped => (
                    CaptureSegment {
                        empty_possible: false,
                        ends_fragment: true,
                        starts_completing: true,
                    },
                    construct.end,
                ),
                ConstructKind::ShellOrExpr { .. } | ConstructKind::Constructed => return None,
                ConstructKind::Other => {
                    if let Some((_, _, consumed)) = option_reference(tail) {
                        (
                            CaptureSegment {
                                empty_possible: true,
                                ends_fragment: false,
                                starts_completing: true,
                            },
                            index + consumed,
                        )
                    } else if tail.len() >= 2
                        && (tail.as_bytes()[1].is_ascii_digit() || tail.as_bytes()[1] == b'*')
                    {
                        let leaf = tail.as_bytes()[1];
                        if !direct && (leaf == b'1' || leaf == b'*') {
                            return None;
                        }
                        (
                            CaptureSegment {
                                empty_possible: leaf == b'1' || leaf == b'*',
                                ends_fragment: false,
                                starts_completing: true,
                            },
                            index + 2,
                        )
                    } else {
                        // Bang/question spellings, a trailing
                        // percent, and every other form the
                        // parser cannot name refuse outright.
                        return None;
                    }
                }
                ConstructKind::Parameter { value } => {
                    if !direct && matches!(raw, "%{1}" | "%{*}") {
                        return None;
                    }
                    let value_segment = match value {
                        Some(value) => {
                            Some(self.capture_text_segment(value, direct, visited, work)?)
                        }
                        None => None,
                    };
                    (
                        CaptureSegment {
                            empty_possible: true,
                            ends_fragment: value_segment
                                .is_some_and(|segment| segment.ends_fragment),
                            starts_completing: true,
                        },
                        construct.end,
                    )
                }
                ConstructKind::Plain { name } => {
                    let mut segment = self.capture_name_segment(name, visited, work)?;
                    if tail.starts_with("%?") || tail.starts_with("%!?") || tail.starts_with("%?!")
                    {
                        segment.empty_possible = true;
                    }
                    (segment, construct.end)
                }
                ConstructKind::Brace {
                    name,
                    conditional,
                    argument,
                } => {
                    let segment = if *conditional {
                        // A conditional test name is skipped
                        // only for the modelled non-empty
                        // colon value, which expands the
                        // value and never the test body.
                        // Empty-colon and space-argument
                        // forms expand the body, and a
                        // non-space whitespace argument is
                        // an unknown form (rpmspec 4.20.1).
                        // An unclosed conditional is
                        // malformed: refuse, never slice a
                        // name out of an empty inner.
                        let inner = raw
                            .strip_prefix("%{")
                            .and_then(|inner| inner.strip_suffix('}'))?;
                        let (negated, inner) = if let Some(rest) = inner.strip_prefix("!?") {
                            (true, rest)
                        } else if let Some(rest) = inner.strip_prefix("?!") {
                            (true, rest)
                        } else {
                            (false, inner.strip_prefix('?').unwrap_or(inner))
                        };
                        let tail = inner.strip_prefix(name)?;
                        if tail.starts_with(|c: char| is_rpm_whitespace(c) && c != ' ') {
                            return None;
                        }
                        if let Some(value) = tail.strip_prefix(':').filter(|v| !v.is_empty()) {
                            let mut segment =
                                self.capture_text_segment(value, direct, visited, work)?;
                            let may_not_expand = match self.definedness(name) {
                                Definedness::Defined => negated,
                                Definedness::Undefined => !negated,
                                Definedness::Maybe => true,
                            };
                            segment.empty_possible |= may_not_expand;
                            segment
                        } else {
                            if argument.is_some_and(|argument| argument.contains('%')) {
                                return None;
                            }
                            let mut segment = self.capture_name_segment(name, visited, work)?;
                            segment.empty_possible = true;
                            segment
                        }
                    } else {
                        // The nil/defined/with special
                        // cases are exempt names like any
                        // other: they model only when
                        // certainly defined at capture,
                        // the same gate capture_name_segment
                        // applies. Undefined or maybe, the
                        // reference stays literal in the
                        // stored body and a later
                        // definition supplies the leaf, so
                        // it refuses uncertain both ways.
                        match (*name, argument) {
                            ("nil", _) if self.exempt_builtin("nil") => CaptureSegment {
                                empty_possible: true,
                                ends_fragment: false,
                                starts_completing: false,
                            },
                            ("defined" | "undefined" | "with" | "without", Some(argument))
                                if is_macro_name(argument) && self.exempt_builtin(name) =>
                            {
                                CaptureSegment {
                                    empty_possible: false,
                                    ends_fragment: false,
                                    starts_completing: true,
                                }
                            }
                            (_, Some(_)) => return None,
                            _ => self.capture_name_segment(name, visited, work)?,
                        }
                    };
                    (segment, construct.end)
                }
            };
            segments.push(segment);
            index = advance.max(index + 1);
        }
        // Fragment composition: a segment that may end
        // with a bare percent, followed past any
        // may-be-empty segments by a segment that may
        // start with a completing spelling, composes a
        // stored construct neither segment names.
        for (position, segment) in segments.iter().enumerate() {
            if !segment.ends_fragment {
                continue;
            }
            for next in &segments[position + 1..] {
                if next.starts_completing {
                    return None;
                }
                if !next.empty_possible {
                    break;
                }
            }
        }
        Some(CaptureSegment {
            empty_possible: segments.iter().all(|segment| segment.empty_possible),
            ends_fragment: {
                let mut ends = false;
                for segment in segments.iter().rev() {
                    if segment.ends_fragment {
                        ends = true;
                        break;
                    }
                    if !segment.empty_possible {
                        break;
                    }
                }
                ends
            },
            starts_completing: {
                let mut starts = false;
                for segment in &segments {
                    if segment.starts_completing {
                        starts = true;
                        break;
                    }
                    if !segment.empty_possible {
                        break;
                    }
                }
                starts
            },
        })
    }

    /// The provably-constant segment a referenced name
    /// expands to at capture time, or `None` when it
    /// refuses: the name must be certainly defined at
    /// capture, and either every possible body is
    /// itself provably constant or it is a config name
    /// whose value carries no construct. Builtins that
    /// transform, generate, or need an argument, and
    /// names rpm does not define at capture, refuse.
    fn capture_name_segment(
        &self,
        name: &str,
        visited: &mut Vec<String>,
        work: &mut usize,
    ) -> Option<CaptureSegment> {
        if visited.iter().any(|seen| seen == name) || visited.len() > 64 {
            return None;
        }
        if self.definedness(name) != Definedness::Defined {
            return None;
        }
        visited.push(name.to_owned());
        let result = match self.bodies.get(name) {
            Some(bodies) => {
                let mut combined: Option<CaptureSegment> = None;
                for body in bodies {
                    let segment = self.capture_text_segment(body, false, visited, work)?;
                    combined = Some(match combined {
                        None => segment,
                        Some(previous) => CaptureSegment {
                            empty_possible: previous.empty_possible || segment.empty_possible,
                            ends_fragment: previous.ends_fragment || segment.ends_fragment,
                            starts_completing: previous.starts_completing
                                || segment.starts_completing,
                        },
                    });
                }
                combined
            }
            None if name == "nil" => Some(CaptureSegment {
                empty_possible: true,
                ends_fragment: false,
                starts_completing: false,
            }),
            None if CONFIG_DEFINED.contains(&name) => Some(CaptureSegment {
                empty_possible: true,
                ends_fragment: false,
                starts_completing: true,
            }),
            None => None,
        };
        visited.pop();
        result
    }

    fn register(
        &mut self,
        name: &str,
        body: &str,
        conditional: bool,
        options: Option<String>,
        expand: bool,
        local_scope: Option<usize>,
    ) {
        if self.suppress_registration {
            // A definition in a certainly-dead branch does
            // not happen: an untracked name stays undefined.
            if !self.bodies.contains_key(name)
                && !self.defined.contains(name)
                && !self.defined_certain.contains(name)
                && !CONFIG_DEFINED.contains(&name)
                && !provided_macro(name)
                && !TAG_DEFINED.contains(&name)
            {
                self.undefined_certain.insert(name.to_owned());
            }
            return;
        }
        self.overridden_names.insert(name.to_owned());
        // Defining a name some cached judgement referenced
        // while undefined, or redefining a tracked name,
        // can change dependents' judgements.
        if self.undefined_referenced.borrow().contains(name) || self.bodies.contains_key(name) {
            self.clear_caches();
        }
        let taint = self.body_taint(body, options.as_deref());
        // An expanding body (%global, %define -e/-g) expands
        // at definition time: capture what it expanded to
        // against the current state, before this
        // registration changes it.
        let captured = expand.then(|| {
            let state = ParamState::no_argument(options.is_some());
            // A parametric body's preserved leaves expand
            // per invocation against the definition-time
            // state for everything else, option references
            // included: judge every preserved-leaf
            // combination now, with options absent, while
            // that state stands.
            // A capture whose stored body is not
            // provably constant or a tabulated direct
            // leaf refuses, uncertain both ways,
            // however the unmodelled form reaches it:
            // spelled in the body, composed from
            // fragments, through a referenced macro's
            // possible bodies, or through a name a
            // later definition could supply it to.
            // Plain captures refuse the same stored
            // forms as parametric ones.
            let capture_unmodelled = self.capture_reaches_unmodelled(body);
            let param = options.as_ref().and_then(|_| {
                let (positional, star) = referenced_param_leaves(body);
                if !positional && !star {
                    return None;
                }
                let combinations = (if positional { 2 } else { 1 }) * (if star { 2 } else { 1 });
                let rows = (0..combinations)
                    .map(|mut index| {
                        // Decode in row() order, least
                        // significant leaf last.
                        let star_leaf = star && index % 2 == 1;
                        if star {
                            index /= 2;
                        }
                        let positional_leaf = positional && index % 2 == 1;
                        let synthetic = ParamState {
                            parametric: true,
                            positional_present: true,
                            positional_empty: positional_leaf,
                            star_empty: star_leaf,
                            options_present: std::collections::HashMap::new(),
                            options_unknown: false,
                        };
                        if capture_unmodelled {
                            (true, false)
                        } else {
                            (
                                self.text_is_empty_depth(body, &mut Vec::new(), &synthetic, 0),
                                self.text_must_be_empty(body, &mut Vec::new(), &synthetic, 0),
                            )
                        }
                    })
                    .collect();
                Some(ParamCapture {
                    positional,
                    star,
                    rows,
                })
            });
            CapturedExpansion {
                empty: capture_unmodelled
                    || self.text_is_empty_depth(body, &mut Vec::new(), &state, 0),
                must_empty: !capture_unmodelled
                    && self.text_must_be_empty(body, &mut Vec::new(), &state, 0),
                fragments: self.text_fragments(body, 0, &mut Vec::new()),
                param,
            }
        });
        let registration = std::mem::take(&mut self.registration_level);
        if local_scope.is_some() {
            self.local_level_names.insert(name.to_owned());
        }
        let pending_marked = self.pending_affects(name);
        self.body_levels.entry(name.to_owned()).or_default().push((
            body.to_owned(),
            options.clone(),
            conditional,
            registration,
            captured,
            local_scope,
            pending_marked,
        ));
        if pending_marked {
            self.replacement_underlying_names.insert(name.to_owned());
            self.replacement_uncertain_names.insert(name.to_owned());
            self.uncertain_names.insert(name.to_owned());
        }
        if conditional {
            self.tainted.entry(name.to_owned()).or_default().or(taint);
            self.bodies
                .entry(name.to_owned())
                .or_default()
                .push(body.to_owned());
            self.parametric_bodies
                .entry(name.to_owned())
                .or_default()
                .push(options);
            self.defined_certain.remove(name);
            self.undefined_certain.remove(name);
            self.conditional_names.insert(name.to_owned());
            self.uncertain_names.insert(name.to_owned());
            self.defined_after_spliced.remove(name);
        } else {
            self.tainted.insert(name.to_owned(), taint);
            self.bodies.insert(name.to_owned(), vec![body.to_owned()]);
            self.parametric_bodies
                .insert(name.to_owned(), vec![options]);
            self.defined_certain.insert(name.to_owned());
            self.undefined_certain.remove(name);
            self.conditional_names.remove(name);
            self.maybe_names.remove(name);
            // The duplicated possible level stays below
            // the new certain level and resurfaces on a
            // pop, so only the popped mark clears. The
            // new level is guaranteed in every world,
            // user, tag, source and build-time
            // registration alike; a conditional
            // registration above leaves the minimum
            // where it stood.
            self.restart_popped_names.remove(name);
            *self.guaranteed_depth.entry(name.to_owned()).or_insert(0) += 1;
            if !pending_marked {
                self.replacement_uncertain_names.remove(name);
            }
            if !pending_marked
                && (self.spliced_tag_unmodelled
                    || self.uncertain_names.contains(name)
                    || (Self::tag_source_patch_class(name)
                        && ((name.starts_with("SOURCE") && self.source_uncertain)
                            || (name.starts_with("PATCH") && self.patch_uncertain))))
            {
                // Defined unconditional after the last
                // event that may have replaced the body:
                // the tracked body stands certain until
                // the next generation, list entry, or
                // uncertain-index registration spends it.
                self.defined_after_spliced.insert(name.to_owned());
            }
        }
        self.defined.insert(name.to_owned());
    }
    /// Side effects expanding `text` performs: definitions
    /// whose defined body can introduce a target, loads,
    /// generation that can define or start a section from
    /// any position, and invocations of macros that do any
    /// of those. The returned taint's section fields name
    /// the targets at risk; `defines` records that a
    /// definition happens at all, so an invocation argument
    /// can land in a defined body.
    fn body_effects(&self, text: &str) -> Taint {
        if !self.enter() {
            self.leave();
            return Taint {
                changelog: true,
                package: true,
                defines: true,
                ..Taint::default()
            };
        }
        let effects = self.body_effects_inner(text);
        self.leave();
        effects
    }

    fn body_effects_inner(&self, text: &str) -> Taint {
        if self.tick() {
            return Taint {
                changelog: true,
                package: true,
                defines: true,
                ..Taint::default()
            };
        }
        let mut effects = Taint::default();
        let mut index = 0;
        while index < text.len() {
            if text.as_bytes()[index] != b'%' {
                index += 1;
                continue;
            }
            let construct = parse_construct(text, index);
            match construct.kind {
                ConstructKind::ShellOrExpr { .. } | ConstructKind::Constructed => {
                    effects.changelog = true;
                    effects.package = true;
                    effects.defines = true;
                }
                ConstructKind::Plain { name } => match name {
                    "load" => {
                        effects.defines = true;
                        effects.include = true;
                    }
                    "define" | "global" => {
                        // The rest of the line plus its
                        // continuation lines is the defined
                        // body; its section content is what
                        // the definition can introduce.
                        effects.defines = true;
                        let rest = &text[construct.end..];
                        let line = definition_body_lines(rest);
                        let hazards = self.analyse(line, Position::Body);
                        effects.changelog |= hazards.changelog.is_some();
                        effects.package |= hazards.package.is_some();
                        effects.include |= hazards.include;
                        if parse_macro_definition(&text[index..])
                            .is_some_and(|definition| definition.expand_at_definition)
                        {
                            effects.or(self.body_effects(line));
                        }
                    }
                    "undefine" | "dnl" => effects.defines = true,
                    _ => {
                        if let Some(taint) = self.tainted.get(name) {
                            effects.changelog |= taint.side_changelog | taint.newline_changelog;
                            effects.package |= taint.side_package | taint.newline_package;
                            effects.include |= taint.side_include | taint.newline_include;
                            effects.defines |= taint.defines;
                        }
                    }
                },
                ConstructKind::Brace {
                    name,
                    conditional,
                    argument,
                } => {
                    if case_variant_builtin(name) {
                        // Inert literal text.
                    } else if conditional {
                        let raw = &text[index..construct.end];
                        let negated = raw.starts_with("%{!?") || raw.starts_with("%{?!");
                        if !self.conditional_can_expand(name, negated) {
                            // The value does not expand.
                        } else {
                            match argument {
                                Some(value) => effects.or(self.body_effects(value)),
                                None => {
                                    if let Some(taint) = self.tainted.get(name) {
                                        effects.changelog |=
                                            taint.side_changelog | taint.newline_changelog;
                                        effects.package |=
                                            taint.side_package | taint.newline_package;
                                        effects.include |=
                                            taint.side_include | taint.newline_include;
                                        effects.defines |= taint.defines;
                                    }
                                }
                            }
                        }
                    } else {
                        match (name, argument) {
                            ("define" | "global", Some(argument)) => {
                                effects.defines = true;
                                if let Some(definition) =
                                    parse_macro_definition_argument(argument, name == "global")
                                {
                                    let body = definition.body;
                                    let hazards = self.analyse(body, Position::Body);
                                    effects.changelog |= hazards.changelog.is_some();
                                    effects.package |= hazards.package.is_some();
                                    effects.include |= hazards.include;
                                    if definition.expand_at_definition {
                                        // The body expands at
                                        // definition time.
                                        effects.or(self.body_effects(body));
                                        let executed = self.analyse(body, Position::Midline);
                                        effects.changelog |= executed.changelog.is_some();
                                        effects.package |= executed.package.is_some();
                                        effects.include |= executed.include;
                                    }
                                }
                            }
                            ("undefine", _) => effects.defines = true,
                            ("load", Some(_)) => {
                                effects.defines = true;
                                effects.include = true;
                            }
                            _ if matches!(name, "dnl" | "verbose")
                                || self.exempt_builtin(name) && name == "nil" =>
                            {
                                // The argument is not expanded.
                            }
                            _ if self.non_text_builtin(name) => {
                                // defined/undefined/with/without
                                // and echo/warn/error expand
                                // their argument.
                                if let Some(argument) = argument {
                                    effects.or(self.body_effects(argument));
                                }
                            }
                            _ if argument.is_none() => {
                                if let Some(taint) = self.tainted.get(name) {
                                    effects.changelog |=
                                        taint.side_changelog | taint.newline_changelog;
                                    effects.package |= taint.side_package | taint.newline_package;
                                    effects.include |= taint.side_include | taint.newline_include;
                                    effects.defines |= taint.defines;
                                }
                            }
                            _ if self.defined.contains(name) => {
                                let defines = self
                                    .tainted
                                    .get(name)
                                    .map(|taint| {
                                        effects.changelog |=
                                            taint.side_changelog | taint.newline_changelog;
                                        effects.package |=
                                            taint.side_package | taint.newline_package;
                                        effects.include |=
                                            taint.side_include | taint.newline_include;
                                        effects.defines |= taint.defines;
                                        taint.defines
                                    })
                                    .unwrap_or(false);
                                if let Some(argument) = argument {
                                    if defines {
                                        // The argument can land
                                        // in a defined body.
                                        let hazards = self.analyse(argument, Position::Body);
                                        effects.changelog |= hazards.changelog.is_some();
                                        effects.package |= hazards.package.is_some();
                                        effects.include |= hazards.include;
                                    }
                                    effects.or(self.body_effects(argument));
                                }
                            }
                            _ if transforming_provided(name) => {
                                if newline_provided(name) {
                                    effects.changelog = true;
                                    effects.package = true;
                                    effects.defines = true;
                                }
                                if let Some(argument) = argument {
                                    effects.or(self.body_effects(argument));
                                }
                            }
                            _ => {
                                // An unknown brace form with an
                                // argument is unmodelled
                                // generation.
                                effects.changelog = true;
                                effects.package = true;
                                effects.defines = true;
                            }
                        }
                    }
                }
                ConstructKind::Parameter { value } => {
                    if let Some(value) = value {
                        effects.or(self.body_effects(value));
                    }
                }
                ConstructKind::Escaped | ConstructKind::Other => {}
            }
            index = construct.end.max(index + 1);
        }
        effects
    }

    /// Whether an invocation of `name` executes in the
    /// scan: a defining macro's body registers its side
    /// effects, and a parametric invocation's scope exit
    /// sweeps exposed locals even when its body defines
    /// nothing, so it executes whenever a sweep is
    /// pending at the depth it would enter. Reachability
    /// follows invocation nesting: a plain wrapper whose
    /// body reaches a parametric invocation executes for
    /// the sweep too, and the conditional certainty of
    /// the nested invocation decides the sweep itself.
    fn invocation_executes(&self, name: &str) -> bool {
        if self.defines_dynamic(name, &mut Vec::new()) {
            return true;
        }
        let depth = self.local_frames.len() + 1;
        let sweep_pending = self.local_level_names.iter().any(|local| {
            self.body_levels.get(local).is_some_and(|levels| {
                let keep = levels
                    .iter()
                    .rposition(|level| level.5.is_none_or(|provenance| provenance < depth))
                    .map_or(0, |index| index + 1);
                keep < levels.len()
            })
        });
        sweep_pending && self.reaches_parametric(name, &mut Vec::new())
    }

    /// Whether the side effects of invoking `name` are
    /// conditional: the invocation line's own
    /// conditionality, or the defining macro's
    /// provenance. A macro with alternative bodies
    /// executes only the body the branch world
    /// selected, and a conditional-only or
    /// maybe-defined macro may not execute at all, so
    /// its define/undefine side effects register as
    /// conditional -- the guaranteed depth of their
    /// targets leaves, exactly as a directly
    /// conditional registration leaves it. An uncertain
    /// tag, source, or patch name widens likewise: a
    /// spliced or generated tag registration may have
    /// replaced its tracked body, so the body an
    /// invocation executes is open. That widening is
    /// fail-closed for the whole class -- a version
    /// setter under a spliced Name tag, or under a
    /// conditional restart that only duplicated its
    /// level, hazards though rpm executes its body in
    /// both worlds. An ordinary uncertain name does
    /// not widen: a spliced tag or a conditional
    /// restart duplicates its levels without replacing
    /// its body, and that body is still certain. A name
    /// defined unconditional after the spliced tag
    /// stands certain again. Nested invocations
    /// inherit the widening through the conditional
    /// they are registered under, so a wrapper around
    /// an alternative-body setter is covered at the
    /// inner invocation.
    fn invocation_side_effects_conditional(
        &self,
        name: &str,
        bodies: usize,
        conditional: bool,
    ) -> bool {
        conditional
            || bodies > 1
            || self.conditional_names.contains(name)
            || self.maybe_names.contains(name)
            || (self.uncertain_names.contains(name)
                && !self.defined_after_spliced.contains(name)
                && (Self::tag_source_patch_class(name)
                    || self.replacement_uncertain_names.contains(name)))
    }

    /// Whether invoking `name` can reach a parametric
    /// invocation, through nested invocations and
    /// expanding arguments. Definition arguments do not
    /// expand, so they are not followed.
    fn reaches_parametric(&self, name: &str, visited: &mut Vec<String>) -> bool {
        if self.tick() || visited.len() >= 64 {
            return false;
        }
        if self
            .bodies
            .get(name)
            .is_some_and(|bodies| (0..bodies.len()).any(|index| self.body_parametric(name, index)))
        {
            return true;
        }
        if visited.iter().any(|seen| seen == name) {
            return false;
        }
        let Some(bodies) = self.bodies.get(name) else {
            return false;
        };
        visited.push(name.to_owned());
        let result = bodies
            .iter()
            .any(|body| self.text_reaches_parametric(body, visited));
        visited.pop();
        result
    }

    fn text_reaches_parametric(&self, text: &str, visited: &mut Vec<String>) -> bool {
        // Brace arguments and parameter values recurse
        // syntactically; the visited-name set cannot
        // bound that nesting, so past the depth limit
        // a parametric invocation is assumed.
        if !self.enter() {
            self.leave();
            return true;
        }
        let result = self.text_reaches_parametric_inner(text, visited);
        self.leave();
        result
    }

    fn text_reaches_parametric_inner(&self, text: &str, visited: &mut Vec<String>) -> bool {
        let mut index = 0;
        while index < text.len() {
            if text.as_bytes()[index] != b'%' {
                index += 1;
                continue;
            }
            let construct = parse_construct(text, index);
            let reached = match construct.kind {
                ConstructKind::Plain { name } => {
                    !matches!(name, "define" | "global" | "undefine" | "dnl" | "load")
                        && self.reaches_parametric(name, visited)
                }
                ConstructKind::Brace { name, argument, .. } => {
                    (!matches!(
                        name,
                        "define" | "global" | "undefine" | "dnl" | "load" | "verbose"
                    ) && !self.exempt_builtin(name)
                        && self.reaches_parametric(name, visited))
                        || argument.is_some_and(|argument| {
                            !matches!(name, "define" | "global" | "undefine" | "dnl")
                                && !(name == "nil" && self.exempt_builtin(name))
                                && self.text_reaches_parametric(argument, visited)
                        })
                }
                ConstructKind::Parameter { value } => {
                    value.is_some_and(|value| self.text_reaches_parametric(value, visited))
                }
                ConstructKind::ShellOrExpr { .. } => {
                    let inner = &text[index + 2..construct.end]
                        .strip_suffix([')', ']'])
                        .unwrap_or(&text[index + 2..construct.end]);
                    self.text_reaches_parametric(inner, visited)
                }
                ConstructKind::Escaped | ConstructKind::Constructed | ConstructKind::Other => false,
            };
            if reached {
                return true;
            }
            index = construct.end.max(index + 1);
        }
        false
    }

    /// Register a definition local to the innermost
    /// parametric invocation scope: visible to invocations
    /// inside the scope, restored away at its end. With no
    /// scope open the name stays unregistered.
    fn register_local(
        &mut self,
        name: &str,
        body: &str,
        conditional: bool,
        options: Option<String>,
        expand: bool,
    ) {
        let Some((scope, frame)) = self.local_frames.last_mut() else {
            return;
        };
        let scope = *scope;
        if !frame.iter().any(|snapshot| snapshot.name == name) {
            frame.push(LocalSnapshot {
                name: name.to_owned(),
                tainted: self.tainted.get(name).copied(),
                bodies: self.bodies.get(name).cloned(),
                parametric_bodies: self.parametric_bodies.get(name).cloned(),
                body_levels: self.body_levels.get(name).cloned(),
                defined: self.defined.contains(name),
                defined_certain: self.defined_certain.contains(name),
                undefined_certain: self.undefined_certain.contains(name),
                maybe: self.maybe_names.contains(name),
                uncertain: self.uncertain_names.contains(name),
                conditional: self.conditional_names.contains(name),
                tag_registered: self.tag_registered.contains(name),
                underlying_gone: self.underlying_gone.contains(name),
                defined_after_spliced: self.defined_after_spliced.contains(name),
                replacement_uncertain: self.replacement_uncertain_names.contains(name),
                restart_possible: self.restart_possible_names.contains(name),
                restart_popped: self.restart_popped_names.contains(name),
                guaranteed_depth: self.guaranteed_depth.get(name).copied(),
            });
        }
        self.register(name, body, conditional, options, expand, Some(scope));
    }

    fn push_local_frame(&mut self) {
        // Provenance is scope depth, not identity: a
        // sibling invocation at the same depth sweeps an
        // exposed local from an earlier invocation.
        let depth = self.local_frames.len() + 1;
        self.local_frames.push((depth, Vec::new()));
    }

    fn restore_snapshot(&mut self, snapshot: LocalSnapshot) {
        let name = &snapshot.name;
        match snapshot.tainted {
            Some(taint) => {
                self.tainted.insert(name.clone(), taint);
            }
            None => {
                self.tainted.remove(name);
            }
        }
        match snapshot.bodies {
            Some(bodies) => {
                self.bodies.insert(name.clone(), bodies);
            }
            None => {
                self.bodies.remove(name);
            }
        }
        match snapshot.parametric_bodies {
            Some(bodies) => {
                self.parametric_bodies.insert(name.clone(), bodies);
            }
            None => {
                self.parametric_bodies.remove(name);
            }
        }
        match snapshot.body_levels {
            Some(levels) => {
                self.body_levels.insert(name.clone(), levels);
            }
            None => {
                self.body_levels.remove(name);
            }
        }
        for (set, present) in [
            (&mut self.defined, snapshot.defined),
            (&mut self.defined_certain, snapshot.defined_certain),
            (&mut self.undefined_certain, snapshot.undefined_certain),
            (&mut self.maybe_names, snapshot.maybe),
            (&mut self.uncertain_names, snapshot.uncertain),
            (&mut self.conditional_names, snapshot.conditional),
            (&mut self.tag_registered, snapshot.tag_registered),
            (&mut self.underlying_gone, snapshot.underlying_gone),
            (
                &mut self.defined_after_spliced,
                snapshot.defined_after_spliced,
            ),
            (
                &mut self.replacement_uncertain_names,
                snapshot.replacement_uncertain,
            ),
            (&mut self.restart_possible_names, snapshot.restart_possible),
            (&mut self.restart_popped_names, snapshot.restart_popped),
        ] {
            if present {
                set.insert(name.clone());
            } else {
                set.remove(name);
            }
        }
        match snapshot.guaranteed_depth {
            Some(guaranteed) => {
                self.guaranteed_depth.insert(name.clone(), guaranteed);
            }
            None => {
                self.guaranteed_depth.remove(name);
            }
        }
    }

    /// End the innermost parametric invocation scope.
    /// Level provenance is scope depth carried on the
    /// level itself: the exit sweeps every name carrying
    /// a local level, dropping exposed locals at or
    /// below the exiting depth above the last retained
    /// (persistent or outer-scope) level. A local under
    /// a retained level stays on the stack and resurfaces
    /// when that level is undefined, until a later scope
    /// exit at its depth or above sweeps it exposed;
    /// undefines inside the scope have already popped the
    /// actual levels they named. A snapshot restores only
    /// where its levels were never popped: popped
    /// snapshot state stands.
    fn restore_local_frame(&mut self, conditional: bool) {
        let Some((depth, frame)) = self.local_frames.pop() else {
            return;
        };
        let mut snapshots: HashMap<String, LocalSnapshot> = frame
            .into_iter()
            .map(|snapshot| (snapshot.name.clone(), snapshot))
            .collect();
        // A conditional invocation may not execute, so
        // its exit sweeps only its own frame: sweeping an
        // exposed local from an earlier scope would drop
        // a hazard the branch may never remove.
        let mut names: Vec<String> = if conditional {
            Vec::new()
        } else {
            self.local_level_names.iter().cloned().collect()
        };
        for name in snapshots.keys() {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        for name in names {
            let current = self.body_levels.get(&name).cloned().unwrap_or_default();
            if current.is_empty() {
                // Every level was undefined inside the
                // scope; that state already stands.
                self.local_level_names.remove(&name);
                continue;
            }
            let keep = current
                .iter()
                .rposition(|level| level.5.is_none_or(|local| local < depth))
                .map_or(0, |index| index + 1);
            if keep == current.len() {
                continue;
            }
            if self.restart_possible_names.contains(&name) {
                self.restart_popped_names.insert(name.clone());
            }
            // Only removed guaranteed levels spend the
            // guaranteed depth: register raised it for
            // unconditional levels alone, so sweeping a
            // conditional local shadow leaves a
            // guaranteed outer level standing.
            let removed_guaranteed = current[keep..].iter().filter(|level| !level.2).count();
            if let Some(guaranteed) = self.guaranteed_depth.get_mut(&name) {
                *guaranteed = guaranteed.saturating_sub(removed_guaranteed);
            }
            let final_levels = current[..keep].to_vec();
            if final_levels.iter().all(|level| level.5.is_none()) {
                self.local_level_names.remove(&name);
            }
            if !final_levels.is_empty() {
                self.body_levels.insert(name.clone(), final_levels.clone());
                self.restore_levels(&name, &final_levels, false);
                // The retained level resurfaces with the
                // provenance it had before the scope: a
                // local redefinition earning certainty
                // inside the scope does not spend the
                // replacement uncertainty standing on it.
                if let Some(snapshot) = snapshots.get(&name) {
                    if snapshot.uncertain {
                        self.uncertain_names.insert(name.clone());
                    }
                    if snapshot.replacement_uncertain {
                        self.replacement_uncertain_names.insert(name.clone());
                    }
                    // The retained stack is the pre-scope
                    // stack itself: uncertainty the swept
                    // local levels carried (a conditional
                    // shadow marks the name uncertain while
                    // it stands) does not outlive the
                    // scope. Guaranteed depth and the
                    // defined-after exemption are not
                    // restored: an in-scope conditional
                    // undefine spends those even when the
                    // levels stand unchanged.
                    let restored_stack = snapshot.body_levels.as_ref().is_some_and(|levels| {
                        levels.len() == final_levels.len()
                            && levels.iter().zip(&final_levels).all(|(before, after)| {
                                before.0 == after.0
                                    && before.1 == after.1
                                    && before.2 == after.2
                                    && before.3 == after.3
                                    && before.5 == after.5
                                    && before.6 == after.6
                            })
                    });
                    if restored_stack {
                        for (set, present) in [
                            (&mut self.uncertain_names, snapshot.uncertain),
                            (&mut self.maybe_names, snapshot.maybe),
                            (&mut self.conditional_names, snapshot.conditional),
                            (&mut self.defined_certain, snapshot.defined_certain),
                            (&mut self.undefined_certain, snapshot.undefined_certain),
                        ] {
                            if present {
                                set.insert(name.clone());
                            } else {
                                set.remove(&name);
                            }
                        }
                    }
                }
                continue;
            }
            self.body_levels.remove(&name);
            match snapshots.remove(&name) {
                // No levels stood before the scope: the
                // shadowed definedness is restored.
                Some(snapshot)
                    if snapshot
                        .body_levels
                        .as_ref()
                        .is_none_or(|levels| levels.is_empty()) =>
                {
                    self.restore_snapshot(snapshot);
                }
                // Snapshot levels were popped inside the
                // scope, or an exposed local from an
                // earlier scope was swept: the popped
                // state stands, undefined unless an
                // underlying definition remains.
                _ => {
                    self.tainted.remove(&name);
                    self.defined.remove(&name);
                    self.bodies.remove(&name);
                    self.parametric_bodies.remove(&name);
                    self.conditional_names.remove(&name);
                    self.maybe_names.remove(&name);
                    if self.tag_registered.contains(&name) && !self.underlying_gone.contains(&name)
                    {
                        self.defined_certain.insert(name.clone());
                        self.undefined_certain.remove(&name);
                    } else if CONFIG_DEFINED.contains(&name.as_str()) || provided_macro(&name) {
                        self.defined_certain.remove(&name);
                        self.undefined_certain.remove(&name);
                    } else {
                        self.defined_certain.remove(&name);
                        self.undefined_certain.insert(name.clone());
                    }
                }
            }
        }
        self.clear_caches();
    }

    /// Register definitions and undefinitions anywhere in
    /// `text`, brace and plain alike: rpm executes plain
    /// `%define`/`%global` wherever expansion reaches them,
    /// mid-comment and mid-text included. Descends into
    /// construct arguments except where rpm does not expand
    /// them, and into shell/expression text. Definitions
    /// inside a conditional value or a generation argument
    /// may or may not execute, so they OR their taint.
    fn register_side_effects(&mut self, text: &str, conditional: bool) {
        if self.suppress_registration {
            return;
        }
        if !self.enter() {
            self.leave();
            return;
        }
        self.register_side_effects_inner(text, conditional);
        self.leave();
    }

    fn register_side_effects_inner(&mut self, text: &str, conditional: bool) {
        if self.tick() {
            return;
        }
        // Every complete directive in the registered text
        // overrides its name for arch-family judgement,
        // including forms the construct model does not
        // register (whitespace-braced, glued-option, and
        // continuation-split names, joined here as rpm
        // joins them).
        let joined: std::borrow::Cow<'_, str> = if text.contains("\\\n") {
            std::borrow::Cow::Owned(text.replace("\\\n", ""))
        } else {
            std::borrow::Cow::Borrowed(text)
        };
        for directive in definition_directives(&joined) {
            self.overridden_names.insert(directive.name);
        }
        let mut index = 0;
        while index < text.len() {
            if text.as_bytes()[index] != b'%' {
                index += 1;
                continue;
            }
            let construct = parse_construct(text, index);
            match construct.kind {
                ConstructKind::ShellOrExpr { .. } => {
                    if construct.end > index + 2 {
                        let inner = text[index + 2..construct.end]
                            .strip_suffix([')', ']'])
                            .unwrap_or(&text[index + 2..construct.end]);
                        self.register_side_effects(inner, true);
                    }
                }
                ConstructKind::Plain { name } => match name {
                    "define" | "global" => {
                        if let Some(definition) = parse_macro_definition(&text[index..]) {
                            // A plain %define inside a parametric
                            // body is local to the invocation;
                            // %global and %define -g persist. An
                            // expanding local body (%define -e)
                            // still expands at definition time,
                            // so its side effects -- a persistent
                            // nested definition included --
                            // register before the local name is
                            // suppressed.
                            let local = name == "define"
                                && !definition.global
                                && self.local_define_depth.get() > 0;
                            let body = definition_body_lines(definition.body);
                            if definition.expand_at_definition {
                                self.register_side_effects(body, true);
                            }
                            if local {
                                self.register_local(
                                    definition.name,
                                    body,
                                    conditional,
                                    definition.options.map(str::to_owned),
                                    definition.expand_at_definition,
                                );
                            } else {
                                self.register(
                                    definition.name,
                                    body,
                                    conditional,
                                    definition.options.map(str::to_owned),
                                    definition.expand_at_definition,
                                    None,
                                );
                            }
                        }
                        // The definition body is the rest of
                        // the line plus its continuation
                        // lines; it is not expanded here
                        // beyond the %global execution above.
                        let mut end = index;
                        loop {
                            match text[end..].find('\n') {
                                Some(offset) if definition_continues(&text[end..end + offset]) => {
                                    end += offset + 1;
                                }
                                Some(offset) => {
                                    end += offset;
                                    break;
                                }
                                None => {
                                    end = text.len();
                                    break;
                                }
                            }
                        }
                        index = end;
                        continue;
                    }
                    "undefine" => {
                        if let Some(name) = parse_macro_undefinition(&text[index..]) {
                            if conditional {
                                self.conditional_undefine_name(name);
                            } else {
                                self.undefine_name(name);
                            }
                        }
                    }
                    "dnl" => {
                        // The rest of the line and its
                        // continuation lines are inert.
                        index = skip_inert_lines(text, index);
                        continue;
                    }
                    _ => {
                        // Invoking a defining macro executes
                        // the definitions in its body.
                        if self.invocation_executes(name)
                            && let Some(bodies) = self.bodies.get(name).cloned()
                        {
                            let argument = trim_ascii_start(&text[construct.end..]);
                            let argument =
                                argument.split('\n').next().unwrap_or_default().trim_end();
                            // A sweep at scope exit is certain
                            // only when every alternative body
                            // is parametric.
                            let sweep_conditional = conditional
                                || !(0..bodies.len())
                                    .all(|index| self.body_parametric(name, index));
                            let side_conditional = self.invocation_side_effects_conditional(
                                name,
                                bodies.len(),
                                conditional,
                            );
                            for (body_index, body) in bodies.iter().enumerate() {
                                let options = self
                                    .parametric_bodies
                                    .get(name)
                                    .and_then(|flags| flags.get(body_index))
                                    .cloned()
                                    .flatten();
                                let parametric =
                                    options.is_some() || self.body_parametric(name, body_index);
                                // The outer definition's
                                // continuation join leaves a
                                // newline in the stored body,
                                // not a definition-body
                                // continuation: a plain
                                // definition in the expansion
                                // ends at that newline and the
                                // next line executes.
                                let substituted = joined_continuations(&substitute_params(
                                    body,
                                    name,
                                    if parametric {
                                        Some(options.as_deref().unwrap_or_default())
                                    } else {
                                        None
                                    },
                                    Some(argument),
                                    false,
                                    self.exempt_builtin("nil"),
                                ));
                                if parametric {
                                    self.local_define_depth
                                        .set(self.local_define_depth.get() + 1);
                                    self.push_local_frame();
                                }
                                self.register_side_effects(&substituted, side_conditional);
                                if parametric {
                                    self.local_define_depth
                                        .set(self.local_define_depth.get() - 1);
                                    self.restore_local_frame(sweep_conditional);
                                }
                            }
                        }
                    }
                },
                ConstructKind::Brace {
                    name,
                    conditional: is_conditional,
                    argument,
                } => match (name, argument) {
                    ("define" | "global", Some(argument)) if !is_conditional => {
                        if let Some(definition) =
                            parse_macro_definition_argument(argument, name == "global")
                        {
                            // As the plain arm: an expanding
                            // local body registers its side
                            // effects before the local name is
                            // suppressed.
                            let local = name == "define"
                                && !definition.global
                                && self.local_define_depth.get() > 0;
                            if definition.expand_at_definition {
                                self.register_side_effects(definition.body, true);
                            }
                            if local {
                                self.register_local(
                                    definition.name,
                                    definition.body,
                                    conditional || is_conditional,
                                    definition.options.map(str::to_owned),
                                    definition.expand_at_definition,
                                );
                            } else {
                                self.register(
                                    definition.name,
                                    definition.body,
                                    conditional || is_conditional,
                                    definition.options.map(str::to_owned),
                                    definition.expand_at_definition,
                                    None,
                                );
                            }
                        }
                    }
                    ("undefine", Some(argument)) if !is_conditional => {
                        // The argument is the exact name: a
                        // leading or trailing space means rpm
                        // does not undefine.
                        let name = argument;
                        if (conditional || is_conditional) && is_macro_name(name) {
                            self.conditional_undefine_name(name);
                        } else if is_macro_name(name) {
                            self.undefine_name(name);
                        }
                    }
                    _ => {
                        // A conditional value expands by
                        // definedness even on a non-expanding
                        // builtin name: `%{?nil:...}` is not a
                        // `%{nil:...}` invocation.
                        let raw = &text[index..construct.end];
                        let negated = raw.starts_with("%{!?") || raw.starts_with("%{?!");
                        let value_can_expand =
                            !is_conditional || self.conditional_can_expand(name, negated);
                        if (is_conditional
                            || !matches!(name, "dnl" | "verbose")
                                && !(name == "nil" && self.exempt_builtin(name)))
                            && !case_variant_builtin(name)
                        {
                            if value_can_expand
                                && (!is_conditional || argument.is_none())
                                && self.invocation_executes(name)
                                && let Some(bodies) = self.bodies.get(name).cloned()
                            {
                                let sweep_conditional = conditional
                                    || is_conditional
                                    || !(0..bodies.len())
                                        .all(|index| self.body_parametric(name, index));
                                let side_conditional = self.invocation_side_effects_conditional(
                                    name,
                                    bodies.len(),
                                    conditional || is_conditional,
                                );
                                for (body_index, body) in bodies.iter().enumerate() {
                                    let options = self
                                        .parametric_bodies
                                        .get(name)
                                        .and_then(|flags| flags.get(body_index))
                                        .cloned()
                                        .flatten();
                                    let parametric =
                                        options.is_some() || self.body_parametric(name, body_index);
                                    let substituted = joined_continuations(&substitute_params(
                                        body,
                                        name,
                                        if parametric {
                                            Some(options.as_deref().unwrap_or_default())
                                        } else {
                                            None
                                        },
                                        argument,
                                        true,
                                        self.exempt_builtin("nil"),
                                    ));
                                    // A parametric body's plain
                                    // definitions are local; only
                                    // %global persists.
                                    if parametric {
                                        self.local_define_depth
                                            .set(self.local_define_depth.get() + 1);
                                        self.push_local_frame();
                                    }
                                    self.register_side_effects(&substituted, side_conditional);
                                    if parametric {
                                        self.local_define_depth
                                            .set(self.local_define_depth.get() - 1);
                                        self.restore_local_frame(sweep_conditional);
                                    }
                                }
                            }
                            if value_can_expand && let Some(argument) = argument {
                                // A conditional value on a
                                // certainly-defined (or
                                // certainly-undefined, negated)
                                // name executes certainly.
                                let argument_conditional = conditional
                                    || (is_conditional
                                        && self.definedness(name) == Definedness::Maybe);
                                self.register_side_effects(argument, argument_conditional);
                            }
                        }
                    }
                },
                ConstructKind::Parameter { value: Some(value) } => {
                    self.register_side_effects(value, true);
                }
                _ => {}
            }
            index = construct.end.max(index + 1);
        }
    }

    /// Hazards from a `%global` body expanding at definition
    /// time: executed side effects and generation, plus
    /// section content after an embedded newline, which
    /// sits at a line start in the expansion.
    fn executed_global_hazards(&self, body: &str) -> Hazards {
        let mut hazards = self.analyse(body, Position::Midline);
        if let Some((_, rest)) = body.split_once('\n') {
            hazards.merge(self.analyse(rest, Position::Body));
        }
        hazards
    }

    /// A comment line: invocations are inert, definition
    /// side effects persist. A generation construct carrying
    /// a definition the scan cannot name (a Lua
    /// `rpm.define`) and a `%{load:...}` refuse naming the
    /// construct.
    fn scan_comment(&mut self, trimmed: &str) -> Hazards {
        let mut hazards = Hazards::default();
        let body = trim_ascii_start(&trimmed[1..]);
        if let Some(definition) = parse_macro_definition(body) {
            let conditional = self.registration_conditional();
            if definition.expand_at_definition {
                // A comment expanding body (%global,
                // %define -e/-g) expands at definition time
                // like a %global line.
                self.register_side_effects(definition.body, true);
                hazards.merge(self.executed_global_hazards(definition.body));
            }
            let saved_pending = self.pending_replacement;
            self.pending_replacement = 0;
            self.register(
                definition.name,
                definition.body,
                conditional,
                definition.options.map(str::to_owned),
                definition.expand_at_definition,
                None,
            );
            self.pending_replacement = saved_pending;
            return hazards;
        }
        if let Some(name) = parse_macro_undefinition(body) {
            if self.depth == 0 {
                self.undefine_name(name);
            } else {
                self.conditional_undefine_name(name);
            }
            return hazards;
        }
        let conditional = self.registration_conditional();
        self.register_side_effects(trimmed, conditional);
        // Invocations in a comment are inert as section
        // text, but their side effects execute: a setter
        // invoked in a comment defines its target there.
        hazards.merge(self.comment_hazards(trimmed));
        // A newline-ending expansion escapes the comment:
        // what follows it sits at a line start.
        let newline_escape = self.text_has_newline_invocation(trimmed);
        if newline_escape {
            hazards.merge(self.analyse(trimmed, Position::Midline));
        }
        // Generation in a comment whose text defines a macro
        // or loads one persists; a brace definition inside it
        // is already registered above and needs no hazard.
        let mut index = 0;
        while index < trimmed.len() {
            if trimmed.as_bytes()[index] != b'%' {
                index += 1;
                continue;
            }
            let construct = parse_construct(trimmed, index);
            if let ConstructKind::Brace {
                name,
                argument: Some(argument),
                ..
            } = construct.kind
            {
                if name == "load" {
                    hazards.add_include("%{load:...}".to_owned());
                } else if transforming_provided(name)
                    && argument.to_ascii_lowercase().contains("define")
                    && !argument.contains("%{define:")
                    && !argument.contains("%{global:")
                {
                    hazards.add_both(HazardKind::Generation, format!("%{{{name}:...}}"));
                }
            }
            index = construct.end.max(index + 1);
        }
        hazards
    }

    /// Side-effect hazards in comment text: invocations of
    /// side-tainted macros, executed %global bodies, and
    /// side effects inside expanded arguments. Section text
    /// and generation without a definition path stay inert
    /// in a comment.
    fn comment_hazards(&self, text: &str) -> Hazards {
        if !self.enter() {
            self.leave();
            let mut hazards = Hazards::default();
            hazards.add_both(HazardKind::UnknownForm, "%{...}".to_owned());
            return hazards;
        }
        let hazards = self.comment_hazards_inner(text);
        self.leave();
        hazards
    }

    fn comment_hazards_inner(&self, text: &str) -> Hazards {
        let mut hazards = Hazards::default();
        if self.tick() {
            hazards.add_both(HazardKind::Generation, "%{...}".to_owned());
            return hazards;
        }
        let mut index = 0;
        while index < text.len() {
            if text.as_bytes()[index] != b'%' {
                index += 1;
                continue;
            }
            let construct = parse_construct(text, index);
            match construct.kind {
                ConstructKind::ShellOrExpr { .. } => {
                    // Shell and expression text expands in a
                    // comment; a setter inside it executes.
                    if construct.end > index + 2 {
                        let inner = text[index + 2..construct.end]
                            .strip_suffix([')', ']'])
                            .unwrap_or(&text[index + 2..construct.end]);
                        hazards.merge(self.comment_hazards(inner));
                    }
                }
                ConstructKind::Plain { name } => {
                    if name == "dnl" {
                        break;
                    }
                    if name == "load" {
                        hazards.add_include("%load".to_owned());
                    }
                    if matches!(name, "define" | "global")
                        && let Some(definition) = parse_macro_definition(&text[index..])
                        && definition.expand_at_definition
                    {
                        hazards.merge(self.executed_global_hazards(definition.body));
                    }
                    self.add_side_hazards(&mut hazards, name);
                    let rest = &text[construct.end..];
                    if self.tainted.get(name).is_some_and(|taint| taint.defines)
                        && starts_ascii_whitespace(rest)
                    {
                        let argument = trim_ascii_start(rest);
                        if !argument.is_empty() {
                            hazards.merge(self.analyse(argument, Position::Body));
                        }
                    }
                }
                ConstructKind::Brace {
                    name,
                    conditional,
                    argument,
                } => {
                    if case_variant_builtin(name) {
                        // Inert literal text.
                    } else if conditional {
                        let raw = &text[index..construct.end];
                        let negated = raw.starts_with("%{!?") || raw.starts_with("%{?!");
                        if self.conditional_can_expand(name, negated) {
                            match argument {
                                Some(value) => hazards.merge(self.comment_hazards(value)),
                                None => self.add_side_hazards(&mut hazards, name),
                            }
                        }
                    } else {
                        match (name, argument) {
                            ("define" | "global", Some(argument)) => {
                                if let Some(definition) =
                                    parse_macro_definition_argument(argument, name == "global")
                                    && definition.expand_at_definition
                                {
                                    hazards.merge(self.executed_global_hazards(definition.body));
                                }
                            }
                            ("undefine", _) => {}
                            ("load", Some(_)) => {
                                hazards.add_include("%{load:...}".to_owned());
                            }
                            _ if matches!(name, "dnl" | "verbose")
                                || self.exempt_builtin(name) && name == "nil" => {}
                            _ if self.non_text_builtin(name) => {
                                if let Some(argument) = argument {
                                    hazards.merge(self.comment_hazards(argument));
                                }
                            }
                            _ if argument.is_none() => {
                                self.add_side_hazards(&mut hazards, name);
                            }
                            _ if self.defined.contains(name) => {
                                self.add_side_hazards(&mut hazards, name);
                                if let Some(argument) = argument {
                                    let defines =
                                        self.tainted.get(name).is_some_and(|taint| taint.defines);
                                    if defines {
                                        hazards.merge(self.analyse(argument, Position::Body));
                                    } else {
                                        hazards.merge(self.comment_hazards(argument));
                                    }
                                }
                            }
                            _ => {
                                // Transforming and unknown forms:
                                // their argument expands, so a
                                // setter inside it executes.
                                if let Some(argument) = argument {
                                    hazards.merge(self.comment_hazards(argument));
                                }
                            }
                        }
                    }
                }
                ConstructKind::Parameter { value: Some(value) } => {
                    hazards.merge(self.comment_hazards(value));
                }
                ConstructKind::Constructed => {
                    // A brace definition with a space
                    // argument executes in comment expansion
                    // even though it is an unknown tag on a
                    // spec line.
                    let inner = text[index + 2..construct.end]
                        .strip_suffix('}')
                        .unwrap_or(&text[index + 2..construct.end]);
                    for (keyword, load) in [("define ", false), ("global ", false), ("load ", true)]
                    {
                        if inner.starts_with(keyword) {
                            if load {
                                hazards.add_include("%{load ...}".to_owned());
                            } else {
                                hazards.add_both(
                                    HazardKind::Generation,
                                    format!("%{{{}...}}", keyword.trim_end()),
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
            index = construct.end.max(index + 1);
        }
        hazards
    }

    /// Analyse text in a position, returning its hazards.
    fn analyse(&self, text: &str, position: Position) -> Hazards {
        if !self.enter() {
            self.leave();
            let mut hazards = Hazards::default();
            hazards.add_both(HazardKind::UnknownForm, "%{...}".to_owned());
            return hazards;
        }
        let hazards = self.analyse_inner(text, position);
        self.leave();
        hazards
    }

    fn analyse_inner(&self, text: &str, position: Position) -> Hazards {
        let mut hazards = Hazards::default();
        if self.tick() {
            hazards.add_both(HazardKind::Generation, "%{...}".to_owned());
            return hazards;
        }
        if matches!(position, Position::Header { .. }) || position.counts_anywhere() {
            hazards.merge(self.composition_hazards(text, position));
        }
        let mut index = 0;
        let mut first = true;
        // Whether everything before the current construct on
        // a header line expands to nothing: an empty
        // expansion plus whitespace before a directive name
        // still guards what follows in rpm, while the same
        // glue before a section name is not a section.
        let mut empty_prefix = matches!(position, Position::Header { .. });
        let mut glued_empty = false;
        let mut newline_prefix = false;
        let mut newline_indented = false;
        while index < text.len() {
            if text.as_bytes()[index] != b'%' {
                glued_empty = false;
                if is_rpm_whitespace(text.as_bytes()[index] as char) {
                    if newline_prefix {
                        newline_indented = true;
                    }
                } else {
                    first = false;
                    empty_prefix = false;
                    newline_prefix = false;
                    newline_indented = false;
                }
                index += 1;
                continue;
            }
            let at_header = matches!(position, Position::Header { .. }) && first;
            let construct = parse_construct(text, index);
            if let ConstructKind::Plain { name } = construct.kind {
                if name == "dnl" {
                    // The rest of the line and its
                    // continuation lines are inert.
                    index = skip_inert_lines(text, construct.end);
                    first = false;
                    empty_prefix = false;
                    continue;
                }
                if empty_prefix && !at_header && is_directive_target(name) {
                    let rest = &text[construct.end..];
                    if rest.is_empty() || starts_ascii_whitespace(rest) {
                        if name.eq_ignore_ascii_case("include") {
                            hazards.add_include("%include".to_owned());
                        } else {
                            hazards.add_both(HazardKind::LiteralSection, format!("%{name}"));
                        }
                    }
                }
            }
            if glued_empty && !at_header {
                // An empty expansion glued to a section or
                // tainted name puts it at the header.
                if let ConstructKind::Plain { name } = construct.kind {
                    if let Some(target) = name_target(name) {
                        self.add_name_hazard(
                            &mut hazards,
                            target,
                            HazardKind::SplicedName,
                            format!("%{name}"),
                        );
                    }
                    self.add_taint_hazards(&mut hazards, name);
                }
            }
            if empty_prefix && !at_header {
                // A name composed after an empty expansion
                // plus whitespace is judged like one at
                // header position.
                hazards.merge(self.composition_hazards(&text[index..], Position::Argument));
            }
            let empty_output = self.construct_is_empty(
                &construct.kind,
                &text[index..construct.end],
                &mut Vec::new(),
            ) || (matches!(construct.kind, ConstructKind::Other)
                && text[index..].starts_with("%-"));
            glued_empty = empty_output;
            if !empty_output {
                empty_prefix = false;
            }
            // A newline-ending invocation, then only empty
            // expansions, puts a following directive at a
            // line start.
            let construct_name = match &construct.kind {
                ConstructKind::Plain { name } | ConstructKind::Brace { name, .. } => Some(*name),
                _ => None,
            };
            if newline_prefix {
                hazards.merge(self.composition_hazards(&text[index..], Position::Argument));
                match &construct.kind {
                    ConstructKind::Plain { name } | ConstructKind::Brace { name, .. } => {
                        self.add_taint_hazards(&mut hazards, name);
                    }
                    _ => {}
                }
                if let ConstructKind::Brace {
                    name,
                    conditional,
                    argument: Some(argument),
                } = &construct.kind
                {
                    // A following construct at the line start
                    // the newline creates: its argument is
                    // header text only where the construct
                    // expands it there. A non-expanding form
                    // discards it, a conditional form expands
                    // it by definedness, and a defined macro's
                    // argument is judged by its body below.
                    let raw = &text[index..construct.end];
                    let negated = raw.starts_with("%{!?") || raw.starts_with("%{?!");
                    let argument_is_header = if *conditional {
                        self.conditional_can_expand(name, negated)
                    } else if matches!(*name, "dnl" | "verbose")
                        || self.exempt_builtin(name) && *name == "nil"
                    {
                        false
                    } else if self.defined.contains(*name) {
                        // A defined macro places its argument
                        // where its body references a parameter
                        // or defines a macro; a discarding body
                        // expands it midline only.
                        self.tainted.get(*name).is_some_and(|taint| taint.defines)
                            || self.bodies.get(*name).is_some_and(|bodies| {
                                bodies.iter().any(|body| body_has_param_ref(body))
                            })
                    } else {
                        true
                    };
                    if argument_is_header {
                        hazards
                            .merge(self.analyse(argument, Position::Header { represented: false }));
                    }
                }
            }
            if newline_prefix
                && let ConstructKind::Plain { name } = construct.kind
                && (is_directive_target(name) || (!newline_indented && is_section_header(name)))
            {
                if name.eq_ignore_ascii_case("include") {
                    hazards.add_include("%include".to_owned());
                } else {
                    hazards.add_both(HazardKind::LiteralSection, format!("%{name}"));
                }
            }
            let construct_argument = match &construct.kind {
                ConstructKind::Brace { argument, .. } => *argument,
                ConstructKind::Plain { .. } => {
                    let rest = &text[construct.end..];
                    if starts_ascii_whitespace(rest) {
                        Some(trim_ascii_start(rest))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let construct_newline = construct_name.is_some_and(|name| {
                self.body_can_end_newline_with(name, construct_argument, &mut Vec::new())
            }) || match &construct.kind {
                ConstructKind::Brace {
                    name,
                    conditional,
                    argument: Some(argument),
                } if *conditional
                    || matches!(
                        *name,
                        "expand" | "lower" | "upper" | "quote" | "url2path" | "basename"
                    ) =>
                {
                    self.text_can_end_newline(argument, &mut Vec::new())
                }
                ConstructKind::Brace {
                    name,
                    argument: Some(argument),
                    ..
                } if self
                    .bodies
                    .get(*name)
                    .is_some_and(|bodies| bodies.iter().any(|body| body_has_param_ref(body))) =>
                {
                    self.text_can_end_newline(argument, &mut Vec::new())
                }
                _ => false,
            };
            if construct_newline {
                newline_prefix = true;
                newline_indented = false;
            } else if !empty_output {
                newline_prefix = false;
                newline_indented = false;
            }
            let rest = &text[construct.end..];
            match construct.kind {
                ConstructKind::Escaped => {
                    if newline_prefix {
                        let word_end = rest
                            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .unwrap_or(rest.len());
                        if let Some(target) = name_target(&rest[..word_end]) {
                            self.add_name_hazard(
                                &mut hazards,
                                target,
                                HazardKind::LiteralSection,
                                format!("%{}", &rest[..word_end]),
                            );
                        }
                    }
                    // `%%section` expands to the section when
                    // rpm rescans it: at header position, in
                    // a body, or in an argument it is that
                    // name in unrepresented form.
                    if at_header || position.counts_anywhere() {
                        let word_end = rest
                            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .unwrap_or(rest.len());
                        if let Some(target) = name_target(&rest[..word_end]) {
                            self.add_name_hazard(
                                &mut hazards,
                                target,
                                HazardKind::LiteralSection,
                                format!("%{}", &rest[..word_end]),
                            );
                        }
                    }
                }
                ConstructKind::ShellOrExpr { construct } => {
                    hazards.add_both(HazardKind::Generation, construct.to_owned());
                }
                ConstructKind::Constructed => {
                    hazards.add_both(HazardKind::UnknownForm, "%{...}".to_owned());
                }
                ConstructKind::Parameter { value } => {
                    if let Some(value) = value {
                        let value_position = if at_header {
                            Position::Header { represented: false }
                        } else if position.counts_anywhere() {
                            position
                        } else {
                            Position::Midline
                        };
                        hazards.merge(self.analyse(value, value_position));
                    }
                }
                ConstructKind::Other => {}
                ConstructKind::Plain { name } => {
                    self.analyse_plain(&mut hazards, name, rest, position, at_header);
                    // A spliced name: this fragment, an
                    // invocation, and the letters after it
                    // spell a section or directive.
                    if (at_header || position.counts_anywhere()) && rest.starts_with('%') {
                        let inner = parse_construct(text, construct.end);
                        let after = &text[inner.end..];
                        let word_end = after
                            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .unwrap_or(after.len());
                        let spliced = format!("{name}{}", &after[..word_end]);
                        if word_end > 0
                            && let Some(target) = name_target(&spliced)
                        {
                            self.add_name_hazard(
                                &mut hazards,
                                target,
                                HazardKind::SplicedName,
                                format!("%{spliced}"),
                            );
                        }
                    }
                    // An empty invocation glued to a section
                    // name (`%nil%changelog`) is that section
                    // in a form no consumer represents.
                    if at_header
                        && name == "nil"
                        && self.construct_is_empty(&construct.kind, "%nil", &mut Vec::new())
                        && let Some((section, _)) = directive_name(rest)
                        && let Some(target) = name_target(section)
                    {
                        self.add_name_hazard(
                            &mut hazards,
                            target,
                            HazardKind::SplicedName,
                            format!("%{section}"),
                        );
                    }
                }
                ConstructKind::Brace {
                    name,
                    conditional,
                    argument,
                } => {
                    let raw = &text[index..construct.end];
                    let negated = raw.starts_with("%{!?") || raw.starts_with("%{?!");
                    self.analyse_brace(
                        &mut hazards,
                        name,
                        conditional,
                        negated,
                        argument,
                        position,
                        at_header,
                    );
                    self.add_newline_ending_hazards(&mut hazards, name, rest, argument);
                    // An empty brace form glued to a section
                    // name (`%{?foo}%changelog`) likewise.
                    if at_header
                        && (conditional
                            || matches!(name, "dnl" | "verbose")
                            || name == "discard"
                            || (name == "nil"
                                && self.construct_is_empty(&construct.kind, raw, &mut Vec::new())))
                        && let Some((section, _)) = directive_name(rest)
                        && let Some(target) = name_target(section)
                    {
                        self.add_name_hazard(
                            &mut hazards,
                            target,
                            HazardKind::SplicedName,
                            format!("%{section}"),
                        );
                    }
                }
            }
            first = false;
            index = construct.end.max(index + 1);
        }
        hazards
    }

    fn add_name_hazard(
        &self,
        hazards: &mut Hazards,
        target: Option<Target>,
        kind: HazardKind,
        construct: String,
    ) {
        match target {
            Some(target) => hazards.add(target, kind, construct),
            None if construct.eq_ignore_ascii_case("%include") => {
                hazards.add_include(construct);
            }
            None => hazards.add_both(kind, construct),
        }
    }

    /// Whether a construct's expansion can be empty: an
    /// empty builtin, a conditional form, a brace
    /// definition (which returns nothing), or a tracked
    /// macro that can expand to nothing.
    fn construct_is_empty(
        &self,
        kind: &ConstructKind,
        raw: &str,
        visited: &mut Vec<String>,
    ) -> bool {
        self.construct_is_empty_param(kind, raw, visited, 0, &ParamState::plain_body())
    }

    fn construct_is_empty_param(
        &self,
        kind: &ConstructKind,
        raw: &str,
        visited: &mut Vec<String>,
        depth: usize,
        state: &ParamState,
    ) -> bool {
        if depth >= 64 || visited.len() >= 64 || self.tick() {
            return true;
        }
        match kind {
            ConstructKind::Plain { name } => {
                if matches!(*name, "nil" | "defined" | "undefined" | "with" | "without") {
                    // The plain builtin forms expand to
                    // nothing; shadowed, the tracked body
                    // judges, and undefined or maybe the
                    // form refuses can-be-empty.
                    return self.exempt_builtin(name)
                        || self.definedness(name) != Definedness::Defined
                        || self.body_is_empty_depth(name, visited, depth);
                }
                raw.starts_with("%?")
                    || raw.starts_with("%!?")
                    || matches!(
                        *name,
                        "dnl" | "verbose" | "echo" | "warn" | "define" | "global" | "undefine"
                    )
                    || self.body_is_empty_depth(name, visited, depth)
            }
            ConstructKind::Brace {
                name,
                conditional,
                argument,
            } => {
                if *conditional {
                    let negated = raw.starts_with("%{!?") || raw.starts_with("%{?!");
                    if !self.conditional_can_expand(name, negated) {
                        return true;
                    }
                    if self.definedness(name) == Definedness::Maybe {
                        return true;
                    }
                    return match argument {
                        Some(value) => self.text_is_empty_depth(value, visited, state, depth + 1),
                        None => self.body_is_empty_depth(name, visited, depth),
                    };
                }
                if matches!(*name, "nil" | "defined" | "undefined" | "with" | "without")
                    && !self.exempt_builtin(name)
                {
                    // Shadowed certainly defined, the
                    // tracked body judges below like any
                    // macro; undefined or maybe, the form
                    // refuses can-be-empty.
                    if self.definedness(name) != Definedness::Defined {
                        return true;
                    }
                } else if matches!(
                    *name,
                    "nil"
                        | "dnl"
                        | "verbose"
                        | "echo"
                        | "warn"
                        | "define"
                        | "global"
                        | "undefine"
                        | "trace"
                        | "dump"
                ) {
                    return true;
                }
                if matches!(*name, "defined" | "undefined" | "with" | "without")
                    && self.exempt_builtin(name)
                {
                    // A plain name expands 0/1 and a colon
                    // tail expands with :0/:1 appended:
                    // neither is empty. Other argument
                    // spellings are not modelled.
                    return argument.is_none_or(|argument| {
                        !argument.contains(':') && !is_macro_name(argument)
                    });
                }
                if transforming_empty_with_argument(name) {
                    return argument.is_some_and(|argument| {
                        self.text_is_empty_depth(argument, visited, state, depth + 1)
                    });
                }
                match argument {
                    None => self.body_is_empty_depth(name, visited, depth),
                    Some(argument) => {
                        // The body expands with this argument;
                        // parameter references in it are empty
                        // by the invocation state, not by the
                        // argument spelling. A recursive
                        // invocation is not empty: rpm errors
                        // on it, and the scan must refuse
                        // rather than recurse.
                        if visited.iter().any(|seen| seen == name) {
                            self.cycle_hits.set(self.cycle_hits.get() + 1);
                            return false;
                        }
                        let body_count = self.bodies.get(*name).map_or(0, |bodies| bodies.len());
                        let states: Vec<ParamState> = (0..body_count)
                            .map(|index| {
                                let options = self.body_options(name, index);
                                self.param_state(
                                    options.as_deref(),
                                    argument,
                                    false,
                                    state,
                                    visited,
                                    depth,
                                )
                            })
                            .collect();
                        let signature = format!(
                            "{}:{}",
                            self.bodies_hash(name),
                            states
                                .iter()
                                .map(|state| state.signature())
                                .collect::<Vec<_>>()
                                .join("|")
                        );
                        if let Some(cached) = self
                            .empty_arg_cache
                            .borrow()
                            .get(&((*name).to_owned(), signature.clone()))
                        {
                            return *cached;
                        }
                        let cycle_hits = self.cycle_hits.get();
                        visited.push((*name).to_owned());
                        let empty = self.bodies.get(*name).is_some_and(|bodies| {
                            bodies.iter().enumerate().any(|(index, body)| {
                                match self.captured_expansion(name, index) {
                                    Some(captured) => captured.empty_for(&states[index]),
                                    None => self.text_is_empty_depth(
                                        body,
                                        visited,
                                        &states[index],
                                        depth + 1,
                                    ),
                                }
                            })
                        });
                        visited.pop();
                        if self.cycle_hits.get() == cycle_hits {
                            let _ = self.references_undefined(name);
                            self.empty_arg_cache
                                .borrow_mut()
                                .insert(((*name).to_owned(), signature), empty);
                        }
                        empty
                    }
                }
            }
            ConstructKind::Parameter { value } => {
                if raw == "%{#}" {
                    false
                } else if raw == "%{*}" {
                    state.star_empty
                } else if value.is_some() {
                    true
                } else if let Some((option, value_only, _)) = option_reference(raw) {
                    state.option_can_empty(option, value_only)
                } else {
                    // Only %{1} can be empty; %{0} is the
                    // macro name and a missing %{2}..%{9}
                    // stays literal.
                    digit_reference(raw).is_some_and(|(digit, _)| digit == '1')
                        && state.positional_empty
                }
            }
            ConstructKind::Other => raw == "%-",
            _ => false,
        }
    }

    /// Whether a construct's expansion is certainly empty:
    /// the glued-%dnl non-consumption judgement, where
    /// can-be-empty is the wrong direction. Conditional
    /// forms and any-body conditional definitions are
    /// uncertain, not must-be-empty.
    fn construct_must_be_empty(
        &self,
        kind: &ConstructKind,
        raw: &str,
        visited: &mut Vec<String>,
    ) -> bool {
        self.construct_must_be_empty_param(kind, raw, visited, 0, &ParamState::plain_body())
    }

    fn construct_must_be_empty_param(
        &self,
        kind: &ConstructKind,
        raw: &str,
        visited: &mut Vec<String>,
        depth: usize,
        state: &ParamState,
    ) -> bool {
        if depth >= 64 || self.tick() {
            return false;
        }
        match kind {
            ConstructKind::Plain { name } => {
                if matches!(*name, "nil" | "defined" | "undefined" | "with" | "without") {
                    // The plain builtin forms are certainly
                    // empty; shadowed certainly defined,
                    // the tracked body judges, and
                    // undefined or maybe the form refuses
                    // must-be-empty.
                    return self.exempt_builtin(name)
                        || (self.definedness(name) == Definedness::Defined
                            && self.body_must_be_empty(name, visited, depth));
                }
                matches!(
                    *name,
                    "dnl" | "echo" | "warn" | "define" | "global" | "undefine" | "trace" | "dump"
                ) || self.body_must_be_empty(name, visited, depth)
            }
            ConstructKind::Brace {
                name,
                conditional,
                argument,
            } => {
                if *conditional {
                    let negated = raw.starts_with("%{!?") || raw.starts_with("%{?!");
                    if !self.conditional_can_expand(name, negated) {
                        return true;
                    }
                    if self.definedness(name) == Definedness::Maybe {
                        return false;
                    }
                    return match argument {
                        Some(value) => self.text_must_be_empty(value, visited, state, depth + 1),
                        None => self.body_must_be_empty(name, visited, depth),
                    };
                }
                if matches!(*name, "nil" | "defined" | "undefined" | "with" | "without")
                    && !self.exempt_builtin(name)
                {
                    // Shadowed certainly defined, the
                    // tracked body judges below like any
                    // macro; undefined or maybe, the form
                    // refuses must-be-empty.
                    if self.definedness(name) != Definedness::Defined {
                        return false;
                    }
                } else if matches!(
                    *name,
                    "nil"
                        | "dnl"
                        | "echo"
                        | "warn"
                        | "define"
                        | "global"
                        | "undefine"
                        | "trace"
                        | "dump"
                ) {
                    return true;
                }
                if matches!(*name, "defined" | "undefined" | "with" | "without")
                    && self.exempt_builtin(name)
                {
                    return argument.is_none_or(|argument| {
                        !argument.contains(':')
                            && !is_macro_name(argument)
                            && self.text_must_be_empty(argument, visited, state, depth + 1)
                    });
                }
                if transforming_empty_with_argument(name) {
                    return argument.is_some_and(|argument| {
                        self.text_must_be_empty(argument, visited, state, depth + 1)
                    });
                }
                if self.restart_popped_names.contains(*name) {
                    return false;
                }
                match argument {
                    None => self.body_must_be_empty(name, visited, depth),
                    Some(argument) => {
                        if visited.iter().any(|seen| seen == name) {
                            self.cycle_hits.set(self.cycle_hits.get() + 1);
                            return false;
                        }
                        let body_count = self.bodies.get(*name).map_or(0, |bodies| bodies.len());
                        let states: Vec<ParamState> = (0..body_count)
                            .map(|index| {
                                let options = self.body_options(name, index);
                                self.param_state(
                                    options.as_deref(),
                                    argument,
                                    true,
                                    state,
                                    visited,
                                    depth,
                                )
                            })
                            .collect();
                        let signature = format!(
                            "{}:{}",
                            self.bodies_hash(name),
                            states
                                .iter()
                                .map(|state| state.signature())
                                .collect::<Vec<_>>()
                                .join("|")
                        );
                        if let Some(cached) = self
                            .must_arg_cache
                            .borrow()
                            .get(&((*name).to_owned(), signature.clone()))
                        {
                            return *cached;
                        }
                        let cycle_hits = self.cycle_hits.get();
                        visited.push((*name).to_owned());
                        let empty = self.bodies.get(*name).is_some_and(|bodies| {
                            bodies.iter().enumerate().all(|(index, body)| {
                                match self.captured_expansion(name, index) {
                                    Some(captured) => captured.must_empty_for(&states[index]),
                                    None => self.text_must_be_empty(
                                        body,
                                        visited,
                                        &states[index],
                                        depth + 1,
                                    ),
                                }
                            })
                        });
                        visited.pop();
                        if self.cycle_hits.get() == cycle_hits {
                            let _ = self.references_undefined(name);
                            self.must_arg_cache
                                .borrow_mut()
                                .insert(((*name).to_owned(), signature), empty);
                        }
                        empty
                    }
                }
            }
            ConstructKind::Parameter { value } => {
                if raw == "%{*}" {
                    state.star_empty
                } else if value.is_some() {
                    false
                } else if let Some((option, value_only, _)) = option_reference(raw) {
                    state.option_must_empty(option, value_only)
                } else if raw == "%{#}" {
                    false
                } else {
                    digit_reference(raw).is_some_and(|(digit, _)| digit == '1')
                        && state.positional_empty
                }
            }
            ConstructKind::Other => raw == "%-",
            _ => false,
        }
    }

    fn body_must_be_empty(&self, name: &str, visited: &mut Vec<String>, depth: usize) -> bool {
        if self.tick() || self.restart_popped_names.contains(name) {
            return false;
        }
        if let Some(must) = self.must_cache.borrow().get(&(name.to_owned(), true)) {
            return *must;
        }
        let Some(bodies) = self.bodies.get(name) else {
            return false;
        };
        if visited.iter().any(|seen| seen == name) {
            self.cycle_hits.set(self.cycle_hits.get() + 1);
            return false;
        }
        let cycle_hits = self.cycle_hits.get();
        visited.push(name.to_owned());
        let empty = bodies.iter().enumerate().all(|(index, body)| {
            let state = ParamState::no_argument(self.body_parametric(name, index));
            match self.captured_expansion(name, index) {
                Some(captured) => captured.must_empty_for(&state),
                None => self.text_must_be_empty(body, visited, &state, depth + 1),
            }
        });
        visited.pop();
        if self.cycle_hits.get() == cycle_hits {
            let _ = self.references_undefined(name);
            self.must_cache
                .borrow_mut()
                .insert((name.to_owned(), true), empty);
        }
        empty
    }

    /// Empty judgement of a plain invocation of a tracked
    /// parametric macro, consuming its argument: judged by
    /// the plain getopt tokenisation of that argument, like
    /// the brace form. `None` for a plain or untracked body,
    /// whose argument is literal following text.
    fn plain_invocation_empty(
        &self,
        name: &str,
        argument: &str,
        must: bool,
        outer: &ParamState,
        visited: &mut Vec<String>,
        depth: usize,
    ) -> Option<bool> {
        let bodies = self.bodies.get(name)?;
        if !(0..bodies.len()).any(|index| self.body_parametric(name, index)) {
            return None;
        }
        if must && self.restart_popped_names.contains(name) {
            return Some(false);
        }
        if visited.iter().any(|seen| seen == name) {
            self.cycle_hits.set(self.cycle_hits.get() + 1);
            return Some(false);
        }
        let states: Vec<ParamState> = (0..bodies.len())
            .map(|index| {
                let options = self.body_options(name, index);
                self.param_state_form(
                    options.as_deref(),
                    argument,
                    must,
                    outer,
                    visited,
                    depth,
                    false,
                )
            })
            .collect();
        visited.push(name.to_owned());
        let empty = if must {
            bodies.iter().enumerate().all(|(index, body)| {
                match self.captured_expansion(name, index) {
                    Some(captured) => captured.must_empty_for(&states[index]),
                    None => self.text_must_be_empty(body, visited, &states[index], depth + 1),
                }
            })
        } else {
            bodies.iter().enumerate().any(|(index, body)| {
                match self.captured_expansion(name, index) {
                    Some(captured) => captured.empty_for(&states[index]),
                    None => self.text_is_empty_depth(body, visited, &states[index], depth + 1),
                }
            })
        };
        visited.pop();
        Some(empty)
    }

    fn text_must_be_empty(
        &self,
        text: &str,
        visited: &mut Vec<String>,
        state: &ParamState,
        depth: usize,
    ) -> bool {
        if depth >= 64 {
            return false;
        }
        let mut index = 0;
        while index < text.len() {
            let byte = text.as_bytes()[index];
            if byte == b'%' {
                let tail = &text[index..];
                if let Some((option, value_only, consumed)) = option_reference(tail) {
                    if !state.option_must_empty(option, value_only) {
                        return false;
                    }
                    index += consumed;
                    continue;
                }
                if let Some((option, value, consumed, _)) = conditional_option(
                    tail,
                    if state.options_unknown {
                        tail.starts_with("%{!?-") || tail.starts_with("%{?!-")
                    } else {
                        state.options_present.contains_key(&option_of(tail))
                    },
                ) {
                    let _ = option;
                    if state.parametric && state.options_unknown {
                        return false;
                    }
                    if !self.text_must_be_empty(&value, visited, state, depth + 1) {
                        return false;
                    }
                    index += consumed;
                    continue;
                }
                if tail.starts_with("%**") || tail.starts_with("%{*}") || tail.starts_with("%*") {
                    let empty = if tail.starts_with("%**") {
                        state.all_args_must_empty()
                    } else {
                        state.star_empty
                    };
                    if !empty {
                        return false;
                    }
                    index += if tail.starts_with("%**") {
                        3
                    } else if tail.starts_with("%{*}") {
                        4
                    } else {
                        2
                    };
                    continue;
                }
                if let Some((digit, consumed)) = digit_reference(tail) {
                    if digit != '1' || !state.positional_empty {
                        return false;
                    }
                    index += consumed;
                    continue;
                }
                let construct = parse_construct(text, index);
                if let ConstructKind::Plain { name } = construct.kind
                    && matches!(name, "dnl" | "define" | "global" | "undefine")
                {
                    index = if name == "dnl" {
                        skip_inert_lines(text, construct.end)
                    } else {
                        skip_definition_lines(text, construct.end)
                    };
                    continue;
                }
                if let ConstructKind::Plain { name } = construct.kind {
                    let rest = &text[construct.end..];
                    if rest.is_empty() || starts_ascii_whitespace(rest) {
                        let (argument, suffix) = match rest.split_once('\n') {
                            Some((argument, suffix)) => (argument, Some(suffix)),
                            None => (rest, None),
                        };
                        if let Some(empty) = self.plain_invocation_empty(
                            name,
                            trim_ascii_start(argument),
                            true,
                            state,
                            visited,
                            depth + 1,
                        ) {
                            return empty
                                && suffix.is_none_or(|suffix| {
                                    self.text_must_be_empty(suffix, visited, state, depth + 1)
                                });
                        }
                    }
                }
                if !self.construct_must_be_empty_param(
                    &construct.kind,
                    &text[index..construct.end],
                    visited,
                    depth + 1,
                    state,
                ) {
                    return false;
                }
                index = construct.end.max(index + 1);
            } else if byte == b'\\' && text[index + 1..].starts_with('\n') {
                index += 2;
            } else {
                // Whitespace expands to itself: a
                // whitespace-only expansion is not empty.
                return false;
            }
        }
        true
    }

    /// Whether any tracked body of `name` can expand to
    /// nothing. A conditional definition may or may not
    /// take effect, so can-be-empty is any body, not all.
    /// The definition-time expansion capture for the
    /// tracked body at `index`, when that body was an
    /// expanding definition. Tracked bodies are the last
    /// levels of the stack: an unconditional definition
    /// replaces the bodies while its level stacks.
    fn captured_expansion(&self, name: &str, index: usize) -> Option<&CapturedExpansion> {
        let bodies = self.bodies.get(name)?;
        let levels = self.body_levels.get(name)?;
        let offset = levels.len().saturating_sub(bodies.len());
        levels.get(offset + index)?.4.as_ref()
    }

    fn body_is_empty_depth(&self, name: &str, visited: &mut Vec<String>, depth: usize) -> bool {
        if self.tick() {
            return true;
        }
        if visited.len() >= 64 {
            // Past the bound the expansion cannot be ruled
            // non-empty; refuse as empty rather than recurse.
            return true;
        }
        if let Some(empty) = self.empty_cache.borrow().get(name) {
            return *empty;
        }
        let Some(bodies) = self.bodies.get(name) else {
            return false;
        };
        if visited.iter().any(|seen| seen == name) {
            self.cycle_hits.set(self.cycle_hits.get() + 1);
            return false;
        }
        let cycle_hits = self.cycle_hits.get();
        visited.push(name.to_owned());
        let empty = bodies.iter().enumerate().any(|(index, body)| {
            let state = ParamState::no_argument(self.body_parametric(name, index));
            match self.captured_expansion(name, index) {
                Some(captured) => captured.empty_for(&state),
                None => self.text_is_empty_depth(body, visited, &state, depth + 1),
            }
        });
        visited.pop();
        if self.cycle_hits.get() == cycle_hits {
            let _ = self.references_undefined(name);
            self.empty_cache.borrow_mut().insert(name.to_owned(), empty);
        }
        empty
    }

    /// Whether text can expand to nothing: only empty
    /// constructs, whitespace, continuation joins, and
    /// `%dnl` line tails.
    fn text_is_empty_depth(
        &self,
        text: &str,
        visited: &mut Vec<String>,
        state: &ParamState,
        depth: usize,
    ) -> bool {
        if depth >= 64 {
            return true;
        }
        let mut index = 0;
        while index < text.len() {
            let byte = text.as_bytes()[index];
            if byte == b'%' {
                let tail = &text[index..];
                if let Some((option, value_only, consumed)) = option_reference(tail) {
                    if !state.option_can_empty(option, value_only) {
                        return false;
                    }
                    index += consumed;
                    continue;
                }
                if let Some((option, value, consumed, _)) = conditional_option(
                    tail,
                    if state.options_unknown {
                        tail.starts_with("%{!?-") || tail.starts_with("%{?!-")
                    } else {
                        state.options_present.contains_key(&option_of(tail))
                    },
                ) {
                    let _ = option;
                    if !(state.parametric && state.options_unknown)
                        && !self.text_is_empty_depth(&value, visited, state, depth + 1)
                    {
                        return false;
                    }
                    index += consumed;
                    continue;
                }
                if tail.starts_with("%**") || tail.starts_with("%{*}") || tail.starts_with("%*") {
                    let empty = if tail.starts_with("%**") {
                        state.all_args_can_empty()
                    } else {
                        state.star_empty
                    };
                    if !empty {
                        return false;
                    }
                    index += if tail.starts_with("%**") {
                        3
                    } else if tail.starts_with("%{*}") {
                        4
                    } else {
                        2
                    };
                    continue;
                }
                if let Some((digit, consumed)) = digit_reference(tail) {
                    if digit != '1' || !state.positional_empty {
                        return false;
                    }
                    index += consumed;
                    continue;
                }
                let construct = parse_construct(text, index);
                if let ConstructKind::Plain { name } = construct.kind
                    && matches!(name, "dnl" | "define" | "global" | "undefine")
                {
                    // A plain definition returns nothing and
                    // its body is the rest of the line; a
                    // %dnl tail is inert for one
                    // continuation line.
                    index = if name == "dnl" {
                        skip_inert_lines(text, construct.end)
                    } else {
                        skip_definition_lines(text, construct.end)
                    };
                    continue;
                }
                if let ConstructKind::Plain { name } = construct.kind {
                    let rest = &text[construct.end..];
                    if rest.is_empty() || starts_ascii_whitespace(rest) {
                        let (argument, suffix) = match rest.split_once('\n') {
                            Some((argument, suffix)) => (argument, Some(suffix)),
                            None => (rest, None),
                        };
                        if let Some(empty) = self.plain_invocation_empty(
                            name,
                            trim_ascii_start(argument),
                            false,
                            state,
                            visited,
                            depth + 1,
                        ) {
                            return empty
                                && suffix.is_none_or(|suffix| {
                                    self.text_is_empty_depth(suffix, visited, state, depth + 1)
                                });
                        }
                    }
                }
                if !self.construct_is_empty_param(
                    &construct.kind,
                    &text[index..construct.end],
                    visited,
                    depth,
                    state,
                ) {
                    return false;
                }
                index = construct.end.max(index + 1);
            } else if is_rpm_whitespace(byte as char) {
                index += 1;
            } else if byte == b'\\' && text[index + 1..].starts_with('\n') {
                index += 2;
            } else {
                return false;
            }
        }
        true
    }

    /// A section or directive name composed across glued
    /// fragments and expansions: `%cha%{nil}nge%{nil}log`,
    /// `%{?foo:%change}log`, `%{echo:}%changelog`. The line
    /// is judged by the literal fragments a glued sequence
    /// can compose, across any number of junctions, empty
    /// or conditional expansions, and boundary splits; a
    /// composition that cannot be ruled out refuses instead
    /// of enumerating spellings. Header position judges the
    /// first sequence; a body or argument judges every
    /// sequence, since any of them can land at a header.
    fn composition_hazards(&self, text: &str, position: Position) -> Hazards {
        let mut hazards = Hazards::default();
        if self.tick() {
            hazards.add_both(HazardKind::Generation, "%{...}".to_owned());
            return hazards;
        }
        let first_only = matches!(position, Position::Header { .. });
        // One glued segment: its fragments, whether its
        // expansion can carry the percent a name needs,
        // whether it can expand to nothing, and whether it
        // is literal text. A composed name is a hazard only
        // where every segment before it can be empty: a
        // non-empty prefix puts the name midline, where a
        // section name is body text.
        struct Segment {
            fragments: String,
            percent: bool,
            can_empty: bool,
            literal: bool,
        }
        let mut segments: Vec<Segment> = Vec::new();
        let mut index = 0;
        // Whether everything before the current sequence on
        // the line can expand to nothing. Literal prefix text
        // (`- %%define ...` in a changelog entry) puts the
        // sequence midline, where an escaped name is literal
        // text rpm never rescans into a directive; only a
        // sequence a header rescan can reach composes a name.
        let mut prefix_can_empty = true;
        let mut sequence_prefix_can_empty = true;
        macro_rules! evaluate {
            () => {
                if !segments.is_empty() {
                    if first_only && !sequence_prefix_can_empty {
                        return hazards;
                    }
                    let mut prefix_can_empty = true;
                    for start in 0..segments.len() {
                        if start > 0 && !segments[start - 1].can_empty {
                            prefix_can_empty = false;
                        }
                        if !prefix_can_empty {
                            break;
                        }
                        let suffix = &segments[start..];
                        let constructs = suffix.iter().filter(|segment| !segment.literal).count();
                        let literal = suffix.iter().any(|segment| segment.literal);
                        let has_percent = suffix.iter().any(|segment| segment.percent);
                        if constructs > 0 && has_percent && (literal || constructs >= 2) {
                            let composed: String = suffix
                                .iter()
                                .map(|segment| segment.fragments.as_str())
                                .collect();
                            self.composed_name_hazards(&mut hazards, &composed);
                        }
                    }
                    if first_only {
                        return hazards;
                    }
                    segments.clear();
                }
            };
        }
        while index < text.len() {
            let byte = text.as_bytes()[index];
            if byte == b'%' {
                // A plain parameter reference contributes no
                // fragment of its own; the argument fragments
                // ride on the invocation segment.
                let tail = &text[index..];
                let parameter_len = if tail.starts_with("%**") {
                    Some(3)
                } else if tail.starts_with("%*")
                    || (tail.len() > 1 && tail.as_bytes()[1].is_ascii_digit())
                {
                    Some(2)
                } else {
                    option_reference(tail).map(|(_, _, consumed)| consumed)
                };
                if let Some(consumed) = parameter_len {
                    if segments.is_empty() {
                        sequence_prefix_can_empty = prefix_can_empty;
                    }
                    segments.push(Segment {
                        fragments: String::new(),
                        percent: true,
                        can_empty: true,
                        literal: false,
                    });
                    index += consumed;
                    continue;
                }
                let construct = parse_construct(text, index);
                match construct.kind {
                    ConstructKind::Other => {
                        if text[index..].starts_with("%-") {
                            // `%-` expands to nothing and
                            // glues the next name into
                            // header position.
                            if segments.is_empty() {
                                sequence_prefix_can_empty = prefix_can_empty;
                            }
                            segments.push(Segment {
                                fragments: String::new(),
                                percent: true,
                                can_empty: true,
                                literal: false,
                            });
                        } else {
                            evaluate!();
                            prefix_can_empty = false;
                        }
                    }
                    ConstructKind::Escaped => {
                        // `%%` contributes the percent a
                        // composed name needs; the fragments
                        // after it spell the name.
                        if segments.is_empty() {
                            sequence_prefix_can_empty = prefix_can_empty;
                        }
                        segments.push(Segment {
                            fragments: String::new(),
                            percent: true,
                            can_empty: false,
                            literal: false,
                        });
                    }
                    _ => {
                        let (text_fragments, percent) =
                            self.construct_fragments(&construct.kind, 0, &mut Vec::new());
                        let can_empty = self.construct_is_empty(
                            &construct.kind,
                            &text[index..construct.end],
                            &mut Vec::new(),
                        );
                        if segments.is_empty() {
                            sequence_prefix_can_empty = prefix_can_empty;
                        }
                        prefix_can_empty &= can_empty;
                        segments.push(Segment {
                            fragments: text_fragments,
                            percent,
                            can_empty,
                            literal: false,
                        });
                    }
                }
                if matches!(construct.kind, ConstructKind::Escaped) {
                    prefix_can_empty = false;
                }
                index = construct.end.max(index + 1);
            } else if byte.is_ascii_alphanumeric() || byte == b'_' {
                let start = index;
                while index < text.len()
                    && (text.as_bytes()[index].is_ascii_alphanumeric()
                        || text.as_bytes()[index] == b'_')
                {
                    index += 1;
                }
                if segments.is_empty() {
                    sequence_prefix_can_empty = prefix_can_empty;
                }
                prefix_can_empty = false;
                segments.push(Segment {
                    fragments: text[start..index].to_ascii_lowercase(),
                    percent: false,
                    can_empty: false,
                    literal: true,
                });
            } else {
                evaluate!();
                if byte == b'\n' {
                    // A new line is a new header position.
                    prefix_can_empty = true;
                } else if !is_rpm_whitespace(byte as char) {
                    prefix_can_empty = false;
                }
                index += 1;
            }
        }
        evaluate!();
        hazards
    }

    /// Hazards for one composed fragment string, when it
    /// can spell a section or directive name.
    fn composed_name_hazards(&self, hazards: &mut Hazards, composed: &str) {
        if composed.len() < 2 {
            return;
        }
        for target in target_names() {
            // The composed name sits at the sequence start:
            // fragments before it that cannot be empty put
            // it midline, and the suffix evaluation already
            // skips empty prefixes.
            let matched = if target.len() < 4 {
                composed == target || (composed.len() >= 2 && target.starts_with(composed))
            } else {
                composed.starts_with(target)
                    || (composed.len() >= 3 && target.contains(composed))
                    || (composed.len() >= 4 && is_subsequence(composed, target))
                    || (composed.starts_with(&target[..1]) && is_subsequence(target, composed))
            };
            if matched {
                let construct = format!("%{target}");
                match target {
                    "changelog" => {
                        hazards.add(Target::Changelog, HazardKind::SplicedName, construct)
                    }
                    "package" => hazards.add(Target::Package, HazardKind::SplicedName, construct),
                    "include" => hazards.add_include(construct),
                    _ => hazards.add_both(HazardKind::SplicedName, construct),
                }
            }
        }
    }

    /// Literal fragments one construct can contribute to a
    /// composed name, and whether its expansion can carry
    /// the `%` a section name needs. A defined macro
    /// contributes its body fragments; an argument
    /// contributes its own; a builtin name contributes
    /// nothing, since the name itself is not output.
    fn construct_fragments(
        &self,
        kind: &ConstructKind,
        depth: usize,
        visited: &mut Vec<String>,
    ) -> (String, bool) {
        if depth >= 64 || self.tick() {
            let mut fragments = String::new();
            for target in target_names() {
                fragments.push_str(target);
                fragments.push(' ');
            }
            return (fragments, true);
        }
        match kind {
            ConstructKind::Plain { name } => {
                if let Some(fragments) = self.body_fragments(name, depth, visited) {
                    (fragments.0, true)
                } else {
                    (name.to_ascii_lowercase(), true)
                }
            }
            ConstructKind::ShellOrExpr { .. } | ConstructKind::Constructed => (String::new(), true),
            ConstructKind::Escaped => (String::new(), true),
            ConstructKind::Parameter { value } => match value {
                Some(value) => self.text_fragments(value, depth + 1, visited),
                None => (String::new(), true),
            },
            ConstructKind::Other => (String::new(), false),
            ConstructKind::Brace {
                name,
                conditional,
                argument,
            } => {
                if case_variant_builtin(name) {
                    return (String::new(), false);
                }
                if *conditional {
                    return match argument {
                        Some(value) => self.text_fragments(value, depth + 1, visited),
                        None => self
                            .body_fragments(name, depth, visited)
                            .unwrap_or_else(|| (name.to_ascii_lowercase(), false)),
                    };
                }
                match (*name, argument) {
                    ("define" | "global" | "undefine" | "load", _) => (String::new(), false),
                    _ if matches!(*name, "dnl" | "verbose")
                        || self.exempt_builtin(name) && *name == "nil" =>
                    {
                        (String::new(), false)
                    }
                    _ if self.non_text_builtin(name) || transforming_provided(name) => {
                        match argument {
                            Some(argument) => self.text_fragments(argument, depth + 1, visited),
                            None => (String::new(), false),
                        }
                    }
                    _ => {
                        // A defined or unknown macro invocation:
                        // body fragments where tracked, argument
                        // fragments where given, the name itself
                        // where neither is known.
                        let mut fragments = String::new();
                        let mut percent = false;
                        if let Some((body, body_percent)) =
                            self.body_fragments(name, depth, visited)
                        {
                            fragments.push_str(&body);
                            percent |= body_percent;
                        }
                        // An untracked brace invocation expands
                        // to unknown text: it contributes no
                        // fragment, so the surrounding fragments
                        // are judged as a composition it could
                        // complete.
                        if let Some(argument) = argument {
                            let (argument_fragments, argument_percent) =
                                self.text_fragments(argument, depth + 1, visited);
                            fragments.push_str(&argument_fragments);
                            percent |= argument_percent;
                        }
                        (fragments, percent)
                    }
                }
            }
        }
    }

    /// Fragments a defined macro's bodies can contribute, or
    /// `None` when the name is not tracked. Expansion runs
    /// to a fixpoint over tracked bodies; a cycle or nesting
    /// past the bound is unmodelled and refuses.
    fn body_fragments(
        &self,
        name: &str,
        depth: usize,
        visited: &mut Vec<String>,
    ) -> Option<(String, bool)> {
        if depth >= 64 {
            let mut fragments = String::new();
            for target in target_names() {
                fragments.push_str(target);
                fragments.push(' ');
            }
            return Some((fragments, true));
        }
        if let Some(cached) = self.fragment_cache.borrow().get(name) {
            return Some(cached.clone());
        }
        let bodies = self.bodies.get(name)?;
        if visited.iter().any(|seen| seen == name) {
            self.cycle_hits.set(self.cycle_hits.get() + 1);
        }
        if depth >= 64 || visited.iter().any(|seen| seen == name) {
            // Composition that cannot be expanded to a
            // fixpoint is unmodelled: it refuses as every
            // name it could compose instead of truncating
            // silently to the macro name.
            let mut fragments = String::new();
            for target in target_names() {
                fragments.push_str(target);
                fragments.push(' ');
            }
            return Some((fragments, true));
        }
        let cycle_hits = self.cycle_hits.get();
        visited.push(name.to_owned());
        let mut fragments = String::new();
        let mut percent = false;
        for (index, body) in bodies.iter().enumerate() {
            let (body_fragments, body_percent) = match self.captured_expansion(name, index) {
                Some(captured) => captured.fragments.clone(),
                None => self.text_fragments(body, depth + 1, visited),
            };
            fragments.push_str(&body_fragments);
            percent |= body_percent;
        }
        visited.pop();
        if fragments.len() > 8192 {
            // Branching bodies double the fragment string;
            // past the cap composition is unmodelled and
            // refuses as every name it could compose.
            fragments.clear();
            for target in target_names() {
                fragments.push_str(target);
                fragments.push(' ');
            }
            percent = true;
        }
        if self.cycle_hits.get() == cycle_hits {
            let _ = self.references_undefined(name);
            self.fragment_cache
                .borrow_mut()
                .insert(name.to_owned(), (fragments.clone(), percent));
        }
        Some((fragments, percent))
    }

    /// Literal fragments in arbitrary text: word runs and
    /// construct contributions, in order.
    fn text_fragments(
        &self,
        text: &str,
        depth: usize,
        visited: &mut Vec<String>,
    ) -> (String, bool) {
        let mut fragments = String::new();
        let mut percent = false;
        let mut index = 0;
        while index < text.len() {
            let byte = text.as_bytes()[index];
            if byte == b'%' {
                let tail = &text[index..];
                let parameter_len = if tail.starts_with("%**") {
                    Some(3)
                } else if tail.starts_with("%*")
                    || (tail.len() > 1 && tail.as_bytes()[1].is_ascii_digit())
                {
                    Some(2)
                } else {
                    option_reference(tail).map(|(_, _, consumed)| consumed)
                };
                if let Some(consumed) = parameter_len {
                    percent = true;
                    index += consumed;
                    continue;
                }
                let construct = parse_construct(text, index);
                let (construct_fragments, construct_percent) =
                    self.construct_fragments(&construct.kind, depth + 1, visited);
                fragments.push_str(&construct_fragments);
                percent |= construct_percent;
                index = construct.end.max(index + 1);
            } else if byte.is_ascii_alphanumeric() || byte == b'_' {
                let start = index;
                while index < text.len()
                    && (text.as_bytes()[index].is_ascii_alphanumeric()
                        || text.as_bytes()[index] == b'_')
                {
                    index += 1;
                }
                fragments.push_str(&text[start..index].to_ascii_lowercase());
            } else {
                index += 1;
            }
        }
        (fragments, percent)
    }

    /// A plain `%name` invocation or directive.
    fn analyse_plain(
        &self,
        hazards: &mut Hazards,
        name: &str,
        rest: &str,
        position: Position,
        at_header: bool,
    ) {
        // Side effects execute at every invocation position,
        // comment and midline included, where section text
        // does not count.
        self.add_side_hazards(hazards, name);
        if name == "load" {
            // Plain %load loads the macro file wherever
            // expansion reaches it, like %{load:...}.
            hazards.add_include("%load".to_owned());
            return;
        }
        if matches!(name, "define" | "global") && position != Position::Body {
            let text = format!("%{name}{rest}");
            if let Some(definition) = parse_macro_definition(&text)
                && definition.expand_at_definition
            {
                hazards.merge(self.executed_global_hazards(definition.body));
            }
        }
        let counts = at_header || position.counts_anywhere();
        if !counts {
            // A defining macro's argument can land in a
            // defined body wherever the invocation sits.
            if self.tainted.get(name).is_some_and(|taint| taint.defines)
                && starts_ascii_whitespace(rest)
            {
                let argument = trim_ascii_start(rest);
                if !argument.is_empty() {
                    hazards.merge(self.analyse(argument, Position::Body));
                }
            }
            return;
        }
        // A literal section header on its own line is
        // represented; the same name in an argument, a
        // conditional value, or a body is a section only
        // expansion can put there.
        if is_section_header(name) {
            let represented = matches!(position, Position::Header { represented: true })
                && at_header
                && (rest.is_empty() || starts_ascii_whitespace(rest));
            if !represented && let Some(target) = name_target(name) {
                self.add_name_hazard(
                    hazards,
                    target,
                    HazardKind::LiteralSection,
                    format!("%{name}"),
                );
            }
            if represented {
                // Generation in a section header's argument
                // can still start a section of its own.
                hazards.merge(self.analyse(rest, Position::ArgumentLite));
            }
            return;
        }
        if name == "include" {
            hazards.add_include("%include".to_owned());
            return;
        }
        if transforming_provided(name) && rest.starts_with('{') {
            // `%lua{...}` and friends: a generation form
            // with no modelled argument syntax.
            hazards.add_both(HazardKind::Generation, format!("%{{{name}:...}}"));
            return;
        }
        if matches!(name, "define" | "global" | "undefine" | "dnl") {
            // Definition lines are handled by the caller;
            // the same words in a body or argument are text
            // whose section content the body analysis sees.
            return;
        }
        if is_directive_target(name) {
            // A literal conditional directive on its own line
            // is represented by the literal depth; the same
            // name in a body, an argument, or a conditional
            // value is a conditional only expansion can put
            // there, and generated conditionals have no
            // literal depth to represent them.
            let represented = matches!(position, Position::Header { represented: true })
                && at_header
                && (rest.is_empty() || starts_ascii_whitespace(rest));
            if !represented {
                hazards.add_both(HazardKind::LiteralSection, format!("%{name}"));
            }
            return;
        }
        self.add_taint_hazards(hazards, name);
        let invocation_argument = if starts_ascii_whitespace(rest) {
            Some(trim_ascii_start(rest))
        } else {
            None
        };
        self.add_newline_ending_hazards(hazards, name, rest, invocation_argument);
        // The argument of a header-position invocation can
        // be placed at a header by the macro body. A defined
        // macro's argument is judged in full; an unknown
        // one's clean transforming forms are argument text.
        // A defining macro's argument can land in a defined
        // body at any position.
        if starts_ascii_whitespace(rest) {
            let argument = trim_ascii_start(rest);
            if !argument.is_empty() {
                let defines = self.tainted.get(name).is_some_and(|taint| taint.defines);
                let argument_position = if defines {
                    Position::Body
                } else if at_header && self.defined.contains(name) {
                    Position::Argument
                } else if at_header {
                    Position::ArgumentLite
                } else {
                    Position::Midline
                };
                if at_header || defines {
                    hazards.merge(self.analyse(argument, argument_position));
                }
            }
        }
    }

    /// A `%{name}`, `%{name args}`, `%{name:arg}`, or
    /// conditional brace form.
    #[allow(clippy::too_many_arguments)]
    fn analyse_brace(
        &self,
        hazards: &mut Hazards,
        name: &str,
        conditional: bool,
        negated: bool,
        argument: Option<&str>,
        position: Position,
        at_header: bool,
    ) {
        if case_variant_builtin(name) {
            return;
        }
        if conditional {
            if !self.conditional_can_expand(name, negated) {
                return;
            }
            // The value expands where the conditional sits;
            // without a value the macro itself expands.
            match argument {
                Some(value) => {
                    let value_position = if at_header {
                        Position::Header { represented: false }
                    } else if position.counts_anywhere() {
                        position
                    } else {
                        Position::Midline
                    };
                    hazards.merge(self.analyse(value, value_position));
                }
                None => {
                    self.add_side_hazards(hazards, name);
                    if at_header || position.counts_anywhere() {
                        self.add_taint_hazards(hazards, name);
                    }
                }
            }
            return;
        }
        match (name, argument) {
            ("define" | "global", Some(argument)) => {
                // A definition in a body taints the body when
                // the defined body can introduce a target;
                // on a line it is a registered side effect.
                // A %global body expands at definition time,
                // so its executed hazards count wherever the
                // definition sits.
                if let Some(definition) =
                    parse_macro_definition_argument(argument, name == "global")
                {
                    if position == Position::Body {
                        hazards.merge(self.analyse(definition.body, Position::Body));
                    } else if definition.expand_at_definition {
                        hazards.merge(self.executed_global_hazards(definition.body));
                    }
                }
            }
            ("undefine", _) => {}
            ("load", Some(_)) => {
                hazards.add_include("%{load:...}".to_owned());
            }
            _ if self.non_text_builtin(name) => {
                // nil/dnl/verbose do not expand their
                // argument; defined/undefined/with/without
                // and echo/warn/error expand theirs, side
                // effects included.
                if !matches!(name, "nil" | "dnl" | "verbose")
                    && let Some(argument) = argument
                {
                    // A defined-family colon tail expands
                    // where the construct sits.
                    let argument_position =
                        if matches!(name, "defined" | "undefined" | "with" | "without") {
                            Position::Header { represented: false }
                        } else {
                            Position::Midline
                        };
                    hazards.merge(self.analyse(argument, argument_position));
                    if matches!(name, "defined" | "undefined" | "with" | "without")
                        && !is_macro_name(argument.split(':').next().unwrap_or(argument).trim())
                        && argument.contains('%')
                    {
                        // The name part expands before the
                        // colon split, so its expansion can
                        // carry the tail.
                        hazards.add_both(HazardKind::UnknownForm, format!("%{{{name}:...}}"));
                    }
                    if matches!(name, "defined" | "undefined" | "with" | "without")
                        && let Some((_, tail)) = argument.split_once(':')
                    {
                        hazards.merge(self.analyse(tail, Position::Header { represented: false }));
                    }
                }
            }
            _ if argument.is_none() => {
                self.add_side_hazards(hazards, name);
                if at_header || position.counts_anywhere() {
                    self.add_taint_hazards(hazards, name);
                }
            }
            _ if self.defined.contains(name) => {
                // A parametric invocation of a tracked macro:
                // its taint and its argument both count, and
                // its side effects count at every position.
                self.add_side_hazards(hazards, name);
                if at_header || position.counts_anywhere() {
                    self.add_taint_hazards(hazards, name);
                }
                if let Some(argument) = argument {
                    let defines = self.tainted.get(name).is_some_and(|taint| taint.defines);
                    let argument_position = if defines {
                        Position::Body
                    } else if at_header || position.counts_anywhere() {
                        Position::Argument
                    } else {
                        Position::Midline
                    };
                    hazards.merge(self.analyse(argument, argument_position));
                }
            }
            _ if transforming_provided(name) => {
                let construct = format!("%{{{name}:...}}");
                if let Some(argument) = argument {
                    // The argument's own hazards name the
                    // construct more precisely (an include
                    // inside an expand refuses as an include);
                    // section text in the argument is the
                    // generation construct's own output.
                    let mut argument_hazards = self.analyse(argument, Position::Argument);
                    for slot in [
                        &mut argument_hazards.changelog,
                        &mut argument_hazards.package,
                    ] {
                        if let Some(hazard) = slot
                            && matches!(
                                hazard.kind,
                                HazardKind::LiteralSection | HazardKind::SplicedName
                            )
                        {
                            hazard.kind = HazardKind::Generation;
                            hazard.construct = construct.clone();
                        }
                    }
                    hazards.merge(argument_hazards);
                }
                // An identity transform of a certainly
                // empty argument (a definition or undefine
                // side effect) expands to nothing: its
                // argument hazards above are the whole
                // story, not generation.
                let empty_output = matches!(
                    name,
                    "expand" | "lower" | "upper" | "quote" | "shrink" | "reverse" | "suffix"
                ) && argument.is_some_and(|argument| {
                    self.text_must_be_empty(argument, &mut Vec::new(), &ParamState::plain_body(), 0)
                });
                if !empty_output
                    && (at_header
                        || position.generation_counts_anywhere()
                        || newline_provided(name))
                {
                    hazards.add_both(HazardKind::Generation, construct);
                }
            }
            _ if !self.any_name_overridden
                && !self.overridden_names.contains(name)
                && !self.bodies.contains_key(name)
                && !self.defined.contains(name)
                && argument.is_some_and(|argument| {
                    crate::rpm::macro_families::modelled_parametric(name, argument)
                        && self.modelled_family_argument_safe(argument)
                }) =>
            {
                // A modelled macro family (systemd, ruby,
                // python dependency/scriptlet macros) with
                // an argument in its grammar expands to
                // dependency text or scriptlet shell, never
                // a section. A defined or overridden name
                // keeps its own expansion above.
            }
            _ => {
                // An unknown brace form with an argument is
                // unmodelled generation, never literal text.
                hazards.add_both(HazardKind::UnknownForm, format!("%{{{name}:...}}"));
            }
        }
    }

    /// Whether a tracked body can expand to text ending
    /// with a newline plus empty text, judged against the
    /// current definitions: a nested invocation or a
    /// late-bound tail counts as it stands now.
    fn text_has_newline_invocation(&self, text: &str) -> bool {
        if !self.enter() {
            self.leave();
            return true;
        }
        let result = self.text_has_newline_invocation_inner(text);
        self.leave();
        result
    }

    fn text_has_newline_invocation_inner(&self, text: &str) -> bool {
        if self.tick() {
            return true;
        }
        let mut index = 0;
        while index < text.len() {
            if text.as_bytes()[index] == b'%' {
                let construct = parse_construct(text, index);
                match &construct.kind {
                    ConstructKind::Plain { name }
                        if self.body_can_end_newline(name, &mut Vec::new()) =>
                    {
                        return true;
                    }
                    ConstructKind::Brace { name, argument, .. }
                        if self.body_can_end_newline_with(name, *argument, &mut Vec::new()) =>
                    {
                        return true;
                    }
                    ConstructKind::Brace {
                        name,
                        conditional,
                        argument: Some(argument),
                    } if {
                        let raw = &text[index..construct.end];
                        let negated = raw.starts_with("%{!?") || raw.starts_with("%{?!");
                        // A conditional value expands by
                        // definedness at invocation time; a
                        // non-expanding builtin discards its
                        // argument, every other form expands it.
                        if *conditional {
                            self.conditional_can_expand(name, negated)
                        } else {
                            !matches!(*name, "dnl" | "verbose")
                                && !(*name == "nil" && self.exempt_builtin(name))
                        }
                    } && (self.text_has_newline_invocation(argument)
                        || self.text_can_end_newline(argument, &mut Vec::new())) =>
                    {
                        return true;
                    }
                    ConstructKind::Parameter { value: Some(value) }
                        if self.text_has_newline_invocation(value)
                            || self.text_can_end_newline(value, &mut Vec::new()) =>
                    {
                        return true;
                    }
                    _ => {}
                }
                index = construct.end.max(index + 1);
            } else {
                index += 1;
            }
        }
        false
    }

    fn body_can_end_newline(&self, name: &str, visited: &mut Vec<String>) -> bool {
        if visited.iter().any(|seen| seen == name) {
            self.cycle_hits.set(self.cycle_hits.get() + 1);
            return false;
        }
        if visited.len() >= 64 {
            return false;
        }
        if let Some(cached) = self.newline_cache.borrow().get(name) {
            return *cached;
        }
        let Some(bodies) = self.bodies.get(name) else {
            return false;
        };
        let cycle_hits = self.cycle_hits.get();
        visited.push(name.to_owned());
        let result = bodies
            .iter()
            .any(|body| self.text_can_end_newline(body, visited));
        visited.pop();
        if self.cycle_hits.get() == cycle_hits {
            let _ = self.references_undefined(name);
            self.newline_cache
                .borrow_mut()
                .insert(name.to_owned(), result);
        }
        result
    }

    /// Whether invoking `name` with this argument can end
    /// in a newline: a parameter reference in the tail is
    /// judged by the argument, so `%{e:y}` with a `%1` tail
    /// does not end in a newline and `%{e:%{nil}}` does.
    fn body_can_end_newline_with(
        &self,
        name: &str,
        argument: Option<&str>,
        visited: &mut Vec<String>,
    ) -> bool {
        let Some(argument) = argument else {
            return self.body_can_end_newline(name, visited);
        };
        if visited.iter().any(|seen| seen == name) || visited.len() >= 64 {
            return false;
        }
        let Some(bodies) = self.bodies.get(name) else {
            return false;
        };
        visited.push(name.to_owned());
        let result = bodies.iter().enumerate().any(|(index, body)| {
            let options = self.body_options(name, index);
            let state = self.param_state(
                options.as_deref(),
                argument,
                false,
                &ParamState::plain_body(),
                &mut Vec::new(),
                0,
            );
            self.text_can_end_newline_state(body, visited, &state)
        });
        visited.pop();
        result
    }

    fn text_can_end_newline(&self, text: &str, visited: &mut Vec<String>) -> bool {
        self.text_can_end_newline_state(text, visited, &ParamState::unknown_argument())
    }

    fn text_can_end_newline_state(
        &self,
        text: &str,
        visited: &mut Vec<String>,
        state: &ParamState,
    ) -> bool {
        if !self.enter() {
            self.leave();
            return true;
        }
        let result = self.text_can_end_newline_inner(text, visited, state);
        self.leave();
        result
    }

    fn text_can_end_newline_inner(
        &self,
        text: &str,
        visited: &mut Vec<String>,
        state: &ParamState,
    ) -> bool {
        if self.tick() {
            return true;
        }
        if let Some((_, tail)) = text.rsplit_once('\n')
            && self.text_is_empty_depth(tail, &mut Vec::new(), state, 0)
        {
            return true;
        }
        // Ends with an invocation that can end in a newline,
        // followed only by empty text.
        let mut index = 0;
        while index < text.len() {
            if text.as_bytes()[index] == b'%' {
                let construct = parse_construct(text, index);
                let name = match &construct.kind {
                    ConstructKind::Plain { name } | ConstructKind::Brace { name, .. } => {
                        Some(*name)
                    }
                    _ => None,
                };
                let wrapper = match &construct.kind {
                    ConstructKind::Brace {
                        name,
                        conditional,
                        argument: Some(argument),
                    } if *conditional
                        || matches!(
                            *name,
                            "expand" | "lower" | "upper" | "quote" | "url2path" | "basename"
                        ) =>
                    {
                        if *conditional {
                            let raw = &text[index..construct.end];
                            let negated = raw.starts_with("%{!?") || raw.starts_with("%{?!");
                            self.conditional_can_expand(name, negated)
                                && self.text_can_end_newline(argument, visited)
                        } else {
                            self.text_can_end_newline(argument, visited)
                        }
                    }
                    ConstructKind::Brace {
                        name,
                        argument: Some(argument),
                        ..
                    } if self.bodies.get(*name).is_some_and(|bodies| {
                        bodies.iter().any(|body| body_has_param_ref(body))
                    }) =>
                    {
                        self.text_can_end_newline(argument, visited)
                    }
                    _ => false,
                };
                if (wrapper || name.is_some_and(|name| self.body_can_end_newline(name, visited)))
                    && self.text_is_empty_depth(&text[construct.end..], &mut Vec::new(), state, 0)
                {
                    return true;
                }
                index = construct.end.max(index + 1);
            } else {
                index += 1;
            }
        }
        false
    }

    /// A body ending in a newline puts a directive or
    /// section following the invocation at a line start.
    fn add_newline_ending_hazards(
        &self,
        hazards: &mut Hazards,
        name: &str,
        rest: &str,
        argument: Option<&str>,
    ) {
        if !self.body_can_end_newline_with(name, argument, &mut Vec::new()) {
            return;
        }
        // Whitespace after the newline indents what follows
        // in the expansion: a section header there is body
        // text, a directive or include still takes effect.
        let indented = starts_ascii_whitespace(rest);
        let rest = trim_ascii_start(rest);
        if let Some((directive, _)) = directive_name(rest) {
            let is_section = is_section_header(directive);
            if indented && is_section {
                return;
            }
            if let Some(target) = name_target(directive) {
                self.add_name_hazard(
                    hazards,
                    target,
                    HazardKind::LiteralSection,
                    format!("%{directive}"),
                );
            } else if is_section {
                hazards.add_both(HazardKind::LiteralSection, format!("%{directive}"));
            }
        }
    }

    /// Hazards from side effects invoking `name` performs
    /// and from section content after a newline in its
    /// body, counted at every invocation position.
    fn add_side_hazards(&self, hazards: &mut Hazards, name: &str) {
        if let Some(taint) = self.tainted.get(name) {
            if taint.side_include || taint.newline_include {
                hazards.add_include(format!("%{name}"));
            }
            if taint.side_changelog || taint.newline_changelog {
                hazards.add(
                    Target::Changelog,
                    HazardKind::TaintedInvocation,
                    format!("%{name}"),
                );
            }
            if taint.side_package || taint.newline_package {
                hazards.add(
                    Target::Package,
                    HazardKind::TaintedInvocation,
                    format!("%{name}"),
                );
            }
        }
    }

    fn add_taint_hazards(&self, hazards: &mut Hazards, name: &str) {
        if let Some(taint) = self.tainted.get(name) {
            if taint.include {
                hazards.add_include(format!("%{name}"));
            }
            if taint.changelog {
                hazards.add(
                    Target::Changelog,
                    HazardKind::TaintedInvocation,
                    format!("%{name}"),
                );
            }
            if taint.package {
                hazards.add(
                    Target::Package,
                    HazardKind::TaintedInvocation,
                    format!("%{name}"),
                );
            }
        }
    }
}

/// Whether every character of `needle` appears in
/// `haystack` in order: a composed name with an expansion
/// supplying the missing letters.
fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut chars = haystack.chars();
    needle
        .chars()
        .all(|wanted| chars.by_ref().any(|candidate| candidate == wanted))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hazards(spec: &str) -> (bool, bool, bool) {
        let scan = scan_spec(spec);
        (
            scan.lines
                .iter()
                .any(|line| line.hazards.changelog.is_some()),
            scan.lines.iter().any(|line| line.hazards.package.is_some()),
            scan.include_present,
        )
    }

    fn spec(body: &str) -> String {
        format!("Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n{body}")
    }

    /// Index of the first body line in `spec(body)`,
    /// derived from the fixture so adding a header line
    /// cannot silently shift every offset assertion.
    fn first_body_line() -> usize {
        spec("").lines().count()
    }

    #[test]
    fn composed_section_names_refuse() {
        for form in [
            "%cha%{nil}nge%{nil}log\n- old\n",
            "%change%{nil}l%{nil}og\n- old\n",
            "%{?foo:%change}log\n- old\n",
            "%change%{?foo:l}og\n- old\n",
            "%define id(x) %1\n%{id:%change}log\n- old\n",
            "%define e %{nil}\n%e%changelog\n- old\n",
            "%define e %{nil}\n%{e}%changelog\n- old\n",
            "%{echo:}%changelog\n- old\n",
            "%{warn:}%changelog\n- old\n",
            "%cha%{e}nge%{nil}log\n- old\n",
        ] {
            let (changelog, _, _) = hazards(&spec(form));
            assert!(changelog, "changelog hazard for {form:?}");
        }
        for form in [
            "%pa%{nil}ck%{nil}age sub\nSummary: sub\n",
            "%{?foo:%pack}age sub\nSummary: sub\n",
            "%define e %{nil}\n%e%package sub\nSummary: sub\n",
            "%{echo:}%package sub\nSummary: sub\n",
        ] {
            let (_, package, _) = hazards(&spec(form));
            assert!(package, "package hazard for {form:?}");
        }
        let (_, _, include) = hazards(&spec("%in%{nil}cl%{nil}ude file\n"));
        assert!(include, "include composed name");
    }

    #[test]
    fn side_effects_count_at_every_position() {
        for form in [
            "%define setter %{define:oldlog %changelog}\nSummary: demo %setter\n%oldlog\n- old\n",
            "%define setter %{define:oldlog %changelog}\n%prep\necho %setter\n%oldlog\n- old\n",
            "%define setter %{define:oldlog %changelog}\n# %setter\n%oldlog\n- old\n",
            "%define setter %{define:oldlog %changelog}\n%changelog\n- entry %setter\n%oldlog\n- old\n",
            "Summary: demo %{global:x %{lua:rpm.define(\"oldlog %changelog\")}}\n%oldlog\n- old\n",
            "# %{global:x %{lua:rpm.define(\"oldlog %changelog\")}}\n%oldlog\n- old\n",
            "Summary: %{defined:%{define:oldlog %changelog}}\n%oldlog\n- old\n",
            "# %{with:%{define:oldlog %changelog}}\n%oldlog\n- old\n",
            "%define id(x) %{global:inner %1}\nSummary: demo %{id:%changelog}\n%inner\n- old\n",
        ] {
            let (changelog, _, _) = hazards(&spec(form));
            assert!(changelog, "changelog hazard for {form:?}");
        }
        let (_, _, include) = hazards(&spec("Summary: demo %{global:x %{load:file}}\n"));
        assert!(include, "brace-global load executes at definition");
        let (_, package, _) = hazards(&spec(
            "%define setter %{define:subpkg %package sub}\nSummary: demo %setter\n%subpkg\n",
        ));
        assert!(package, "setter package form");
    }

    #[test]
    fn malformed_non_ascii_and_unclosed_conditional_refuse_without_panic() {
        // Non-ASCII after `%` and an unclosed conditional
        // are malformed input: scanning refuses or stays
        // literal, never unwinds on a byte boundary.
        let _ = scan_spec("%define foo %\u{e9}x\n%foo\nName: demo\n");
        let _ = hazards(&spec("%global alias %{?foo\n"));
        let _ = hazards(&spec("%define alias %{?foo\n%alias\n"));
        // Every unclosed brace capture refuses (can be
        // empty), not only the conditional spelling:
        // nested, plain, defined-family, and parameter.
        for form in [
            "%global alias %{?foo:%{bar}\n%{alias} %include file\n",
            "%global alias %{bar\n%{alias} %include file\n",
            "%global alias %{defined:bar\n%{alias} %include file\n",
            "%global alias(a) %{1\n%{alias} %include file\n",
            "%define foo bar\n%global alias %{?foo\u{b}bar}\n%{alias} %include file\n",
        ] {
            let (_, _, include) = hazards(&spec(form));
            assert!(include, "unclosed/VT capture refuses for {form:?}");
        }
    }

    #[test]
    fn option_bearing_define_registers() {
        // %define -e/-g (combined, separate, glued, brace,
        // comment) defines its name like the plain form, and
        // its body expands at definition time like %global.
        // The replacement walk uses the same parsed
        // expansion flag: a space after the colon does
        // not hide -e/-g from it.
        for form in [
            "%{define:-e x %(echo hi)}",
            "%{define: -e x %(echo hi)}",
            "%{define: -g x %(echo hi)}",
            "%{define:\t-e x %(echo hi)}",
        ] {
            assert!(
                test_scanner().text_may_generate_replacement(form) > 0,
                "expanding spaced option {form:?}"
            );
        }
        assert_eq!(
            test_scanner().text_may_generate_replacement("%{define: x %(echo hi)}"),
            0
        );
        for form in [
            "%define -e subpkg %package sub\n%subpkg\n",
            "%define -g subpkg %package sub\n%subpkg\n",
            "%define -eg subpkg %package sub\n%subpkg\n",
            "%define -e -g subpkg %package sub\n%subpkg\n",
            "%define-e subpkg %package sub\n%subpkg\n",
            "%{define:-e subpkg %package sub}\n%subpkg\n",
            "%{define: -e subpkg %package sub}\n%subpkg\n",
            "%{define: -g subpkg %package sub}\n%subpkg\n",
            "# %define -e subpkg %package sub\n%subpkg\n",
        ] {
            let (_, package, _) = hazards(&spec(form));
            assert!(package, "package hazard for {form:?}");
        }
        for form in [
            "%define -e x %{define:oldlog %changelog}\n%oldlog\n- old\n",
            "%define -g x %{define:oldlog %changelog}\n%oldlog\n- old\n",
            "%define-eg x %{define:oldlog %changelog}\n%oldlog\n- old\n",
            "%{define:-e x %{define:oldlog %changelog}}\n%oldlog\n- old\n",
            "%{define: -e x %{define:oldlog %changelog}}\n%oldlog\n- old\n",
            "# %define -e x %{define:oldlog %changelog}\n%oldlog\n- old\n",
            // A -g definition inside a parametric body is
            // global: it persists past the invocation, where
            // a plain %define there stays local.
            "%define setter(x) %define -g inner %changelog\n\
             %setter y\n%inner\n- old\n",
            "%define setter(x) %{define:-g inner %changelog}\n\
             %setter y\n%inner\n- old\n",
        ] {
            let (changelog, _, _) = hazards(&spec(form));
            assert!(changelog, "changelog hazard for {form:?}");
        }
    }

    #[test]
    fn local_define_scope_registers_persistent_nested() {
        // A local expanding definition inside a parametric
        // invocation still expands its body at definition
        // time: a persistent nested definition in that body
        // registers, plain and brace alike, even though the
        // local name itself does not persist.
        for form in [
            "%define setter(x) %define -e inner %{global:oldlog %changelog}\n%setter y\n%oldlog\n- old\n",
            "%define setter(x) %{define:-e inner %{global:oldlog %changelog}}\n%{setter:y}\n%oldlog\n- old\n",
            "%define setter(x) %define -e inner %global oldlog %changelog\n%setter y\n%oldlog\n- old\n",
        ] {
            let (changelog, _, _) = hazards(&spec(form));
            assert!(changelog, "changelog hazard for {form:?}");
        }
        for form in [
            "%define setter(x) %define -e inner %{global:e %{nil}}\n%setter y\n%{e} %include file\n",
            "%define setter(x) %{define:-e inner %{global:e %{nil}}}\n%{setter:y}\n%{e} %include file\n",
            "%define setter(x) %define -e inner %define -e inner2 %{global:e %{nil}}\n%setter y\n%{e} %include file\n",
            "%define setter(x) %define -e inner %{global:e %{nil}}\n# %setter y\n%{e} %include file\n",
        ] {
            let (_, _, include) = hazards(&spec(form));
            assert!(include, "include hazard for {form:?}");
        }
        // A non-expanding local definition invoked inside
        // the same parametric scope executes there: a
        // persistent nested definition in its body
        // registers, plain and brace alike.
        for form in [
            "%define setter(x) %{define:inner %{global:e %{nil}}}%{inner}\n%{setter:y}\n%{e} %include file\n",
            "%define setter(x) %{define:inner %{global:e %{nil}}}%{?inner:%{inner}}\n%{setter:y}\n%{e} %include file\n",
            "%define setter(x) %{define:inner(y) %{global:e %{nil}}}%{inner:z}\n%{setter:y}\n%{e} %include file\n",
            "%define setter(x) %{define:inner %{nil}}%{global:inner %{nil}}\n%{setter:y}\n%{inner} %include file\n",
        ] {
            let (_, _, include) = hazards(&spec(form));
            assert!(include, "include hazard for {form:?}");
        }
        // The local name itself still does not persist: an
        // inner defined only inside the invocation is gone
        // after it, and a shadowed outer definition is
        // restored.
        assert_eq!(
            hazards(&spec(
                "%define setter(x) %{define:inner %{global:e %{nil}}}%{inner}\n%{setter:y}\n%{inner} %include file\n"
            )),
            (false, false, false)
        );
        let (_, _, include) = hazards(&spec(
            "%define inner %{nil}\n%define setter(x) %{define:inner %changelog}\n%{setter:y}\n%{inner} %include file\n",
        ));
        assert!(include, "shadowed outer definition restored");
        // A plain local definition invoked on the
        // continuation line of the parametric body executes
        // in scope: the outer definition's continuation
        // join leaves a newline, not a definition-body
        // continuation, in the expansion.
        for form in [
            "%define setter(x) %define inner %{global:e %{nil}} \\\n%inner\n%setter y\n%{e} %include file\n",
            "%define setter(x) %define inner %{global:e %{nil}} \\\n%{inner}\n%setter y\n%{e} %include file\n",
        ] {
            let (_, _, include) = hazards(&spec(form));
            assert!(include, "include hazard for {form:?}");
        }
        // A persistent definition over a local retains the
        // local level under it: undefining the persistent
        // level resurfaces the local body.
        let (_, _, include) = hazards(&spec(
            "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%{inner} %include file\n",
        ));
        assert!(include, "local level resurfaces after undefine");
        assert_eq!(
            hazards(&spec(
                "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%{inner} %include file\n"
            )),
            (false, false, false),
            "persistent level is the active body"
        );
        // An expanding definition captures its body's
        // emptiness at definition time: a local (or later
        // undefined/redefined) name it referenced does not
        // change the captured value.
        for form in [
            "%define setter(x) %{define:inner %{nil}}%{global:alias %{inner}}\n%{setter:y}\n%{alias} %include file\n",
            "%define inner %{nil}\n%global alias %{inner}\n%undefine inner\n%{alias} %include file\n",
            "%define inner %{nil}\n%global alias %{inner}\n%define inner x\n%{alias} %include file\n",
            "%define inner %{nil}\n%global alias %inc%{inner}\n%define inner x\n%{alias}lude file\n",
        ] {
            let (_, _, include) = hazards(&spec(form));
            assert!(include, "include hazard for {form:?}");
        }
        // Stack provenance is carried on the level: an
        // undefine inside the scope pops the actual local
        // level, and a persistent definition after it is
        // the active body past the scope.
        let (_, _, include) = hazards(&spec(
            "%define setter(x) %{define:inner %{nil}}%{undefine:inner}%{global:inner %{nil}}\n%{setter:y}\n%{inner} %include file\n",
        ));
        assert!(include, "persistent level after in-scope undefine");
        // Captured expansion replaces body judgement: an
        // expanding body that captured a non-empty value
        // stays non-empty when the referenced name is
        // later redefined empty.
        assert_eq!(
            hazards(&spec(
                "%define inner x\n%global alias %{inner}\n%define inner %{nil}\n%{alias} %include file\n"
            )),
            (false, false, false),
            "captured non-empty value stands"
        );
        // An odd backslash run past one is an escaped
        // backslash plus a continuation join: the next
        // line is definition body, not an invocation.
        assert_eq!(
            hazards(&spec(
                "%define setter(x) %define inner %{global:e %{nil}} \\\\\n%inner\n%setter y\n%{e} %include file\n"
            )),
            (false, false, false),
            "escaped backslash continuation joins body"
        );
        // A plain nested definition in that expanding body
        // is still local to the parametric invocation: it
        // does not persist past it.
        for form in [
            "%define setter(x) %define -e inner %{define:e %{nil}}\n%setter y\n%{e} %include file\n",
            "%define setter(x) %{define:-e inner %{define:e %{nil}}}\n%{setter:y}\n%{e} %include file\n",
        ] {
            assert_eq!(hazards(&spec(form)), (false, false, false), "{form:?}");
        }
    }

    #[test]
    fn scanner_model_depths() {
        // Continuation runs in a parametric body are
        // period-4 (rpmspec 4.20.1): runs 1/5/9 leave a
        // newline in the expansion so the next line
        // executes, runs 3/7 join it into the inner
        // definition body, and even runs do not continue
        // the outer definition at all. Plain and brace
        // invocation and inner forms alike.
        for invoke in ["%setter y", "%{setter:y}"] {
            for inner in ["%inner", "%{inner}"] {
                for run in 1..=9usize {
                    let form = format!(
                        "%define setter(x) %define inner %{{global:e %{{nil}}}} {}\n{inner}\n{invoke}\n%{{e}} %include file\n",
                        "\\".repeat(run)
                    );
                    let (_, _, include) = hazards(&spec(&form));
                    assert_eq!(include, run % 4 == 1, "run {run} {invoke} {inner}");
                }
            }
        }
        // An expanding parametric definition captures the
        // non-parameter expansion at definition time; the
        // parameter part expands per invocation.
        for (form, include) in [
            ("%global alias(x) %1\n%{alias:} %include file\n", true),
            ("%global alias(x) %1\n%{alias:hello} %include file\n", false),
            ("%global alias(x) %1\n%{alias} %include file\n", false),
            ("%global alias(x) %*\n%{alias:} %include file\n", true),
            ("%global alias(x) %*\n%{alias:hello} %include file\n", false),
            ("%global alias(a:) %{-a*}\n%{alias:} %include file\n", true),
            // Option references are not preserved through
            // an expanding definition: they expand against
            // the definition-time absent state, so the
            // captured option part is a constant however
            // the invocation passes the option (rpmspec
            // 4.20.1, every spelling).
            (
                "%global alias(a:) %{-a*}\n%{alias:-a foo} %include file\n",
                true,
            ),
            (
                "%global alias(a:) %-a*\n%{alias:-a foo} %include file\n",
                true,
            ),
            ("%global alias(a) %{-a}\n%{alias:-a} %include file\n", true),
            ("%global alias(a) %-a\n%{alias:-a} %include file\n", true),
            (
                "%{global:alias(a:) %{-a*}}\n%{alias:-a foo} %include file\n",
                true,
            ),
            (
                "%global alias(a:) %{expand:%{-a*}}\n%{alias:-a foo} %include file\n",
                true,
            ),
            (
                "%global alias(a:) %{?-a:yes}\n%{alias:-a foo} %include file\n",
                true,
            ),
            (
                "%global alias(a:) %{!-a:no}\n%{alias:-a foo} %include file\n",
                false,
            ),
            (
                "%global alias(a:) %{!-a:%1}\n%{alias:hello} %include file\n",
                false,
            ),
            (
                "%global alias(a:) %{!-a:%1}\n%{alias:} %include file\n",
                true,
            ),
            // %0 is the macro name and a missing %2 stays
            // literal: neither can be empty.
            ("%global alias(x) %0\n%{alias:} %include file\n", false),
            ("%global alias(x) %{0}\n%{alias:} %include file\n", false),
            ("%global alias(x) %2\n%{alias:} %include file\n", false),
            (
                "%global alias(x) %{2}\n%{alias:hello} %include file\n",
                false,
            ),
            ("%global alias(x) %{#}\n%{alias:} %include file\n", false),
            (
                "%define inner %{nil}\n%global alias(x) %{inner}%1\n%define inner x\n%{alias:} %include file\n",
                true,
            ),
            (
                "%define inner %{nil}\n%global alias(x) %{inner}%1\n%define inner x\n%{alias:hello} %include file\n",
                false,
            ),
            (
                "%define inner x\n%global alias(x) %{inner}%1\n%define inner %{nil}\n%{alias:} %include file\n",
                false,
            ),
            ("%global alias(x) %1%*\n%{alias:} %include file\n", true),
            (
                "%global alias(x) %1%*\n%{alias:hello} %include file\n",
                false,
            ),
            (
                "%global alias(a:) %{?-a:%1}\n%{alias:} %include file\n",
                true,
            ),
            (
                "%global alias(a:) %{?-a:%1}\n%{alias:-a hello} %include file\n",
                true,
            ),
            // Referenced options add no capture rows, so
            // many option leaves stay modelled.
            (
                "%global alias(a:b:c:d:e:) %{-a*}%{-b*}%{-c*}%{-d*}%{-e*}\n%{alias:-a 1 -b 1 -c 1 -d 1 -e 1} %include file\n",
                true,
            ),
            (
                "%global alias(a:b:c:d:e:f:g:) %{-a*}%{-b*}%{-c*}%{-d*}%{-e*}%{-f*}%{-g*}\n%{alias:-a 1 -b 1 -c 1 -d 1 -e 1 -f 1 -g 1} %include file\n",
                true,
            ),
            // Fragments carry the parameter part: the
            // argument completes the composed name.
            ("%global alias(x) %inc%1\n%{alias:}lude file\n", true),
        ] {
            let (_, _, actual) = hazards(&spec(form));
            assert_eq!(actual, include, "{form:?}");
        }
        let (changelog, _, _) = hazards(&spec("%global alias(x) %cha%1\n%{alias:nge}log\n- old\n"));
        assert!(changelog, "captured fragments compose with argument");
        let (changelog, _, _) = hazards(&spec("%global alias(x) %1\n%{alias:%change}log\n- old\n"));
        assert!(changelog, "argument fragments through captured body");
        // Must-empty capture is per invocation too: the
        // empty-argument expansion certainly expands to
        // nothing before a glued %dnl, so the %dnl does
        // not consume the section line.
        assert_eq!(
            hazards(&spec(
                "%global alias(x) %1\n%define e %{alias:}\n%{e} %dnl x \\\n%changelog\n- old\n"
            )),
            (false, false, false),
            "captured must-empty per invocation"
        );
        // A conditional option with no value expands to
        // the option as passed, so a glued %dnl after it
        // consumes the section line (rpmspec 4.20.1).
        for form in ["%{?-a}", "%{?-a:}"] {
            let text = spec(&format!(
                "%define alias(a:) {form}\n%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            ));
            assert!(
                scan_spec(&text)
                    .lines
                    .iter()
                    .all(|line| line.section != Some("changelog")),
                "conditional option no-value consumes via %dnl: {form}"
            );
        }
        // %** is every argument: an option alone makes
        // it non-empty, so a glued %dnl after it
        // consumes; no argument is must-empty.
        let text =
            spec("%define alias(a:) %**\n%files\n%{alias:-a foo}%dnl x \\\n%changelog\n- old\n");
        assert!(
            scan_spec(&text)
                .lines
                .iter()
                .all(|line| line.section != Some("changelog")),
            "%** with an option consumes via %dnl"
        );
        assert_eq!(
            hazards(&spec(
                "%define alias(a:) %**\n%{alias:-a foo} %include file\n"
            )),
            (false, false, false),
            "%** with an option is not empty"
        );
        // Narrowed bound: `%**` in an expanding
        // parametric capture is unmodelled, in every
        // spelling that reaches the capture. The
        // judgement is uncertain both ways (can-be-empty
        // and not must-be-empty), so a glued `%dnl`
        // refuses and an include after it is kept,
        // whatever the invocation passes (rpmspec
        // 4.20.1: the option-only form expands to the
        // option as passed, the empty form to nothing).
        for form in [
            "%global alias(a:) %**\n%files\n%{alias:-a foo}%dnl x \\\n%changelog\n- old\n",
            "%global alias(a:) %**\n%files\n%{alias:}%dnl x \\\n%changelog\n- old\n",
            "%global alias(a:) %{expand:%**}\n%files\n%{alias:-a foo}%dnl x \\\n%changelog\n- old\n",
            "%{global:alias(a:) %**}\n%files\n%{alias:-a foo}%dnl x \\\n%changelog\n- old\n",
            "%define -e alias(a:) %**\n%files\n%{alias:-a foo}%dnl x \\\n%changelog\n- old\n",
            "%define -g alias(a:) %**\n%files\n%{alias:-a foo}%dnl x \\\n%changelog\n- old\n",
            "%global alias(a:) %**\n%files\n%alias%dnl x \\\n%changelog\n- old\n",
        ] {
            let (changelog, package, _) = hazards(&spec(form));
            assert!(changelog || package, "captured %** refused: {form:?}");
        }
        let (_, _, include) = hazards(&spec(
            "%global alias(a:) %**\n%{alias:-a foo} %include file\n",
        ));
        assert!(include, "captured %** can-be-empty keeps the include");
        // `%{**}` stays an unknown form, refused as
        // before.
        let (changelog, package, _) = hazards(&spec(
            "%global alias(a:) %{**}\n%{alias:-a foo} %include file\n",
        ));
        assert!(changelog || package, "%{{**}} refused");
        // Narrowed bound: a conditional option is
        // modelled only with no suffix, a colon value,
        // or a space suffix. Every other suffix
        // (the star forms expand to the option value,
        // `%{?-a+}` to nothing; rpmspec 4.20.1) is an
        // unknown form and refuses, present or absent,
        // positive or negated.
        for form in [
            "%{?-a*}",
            "%{?-a*:}",
            "%{?-a*:yes}",
            "%{?-a**}",
            "%{!?-a*}",
            "%{?!-a*:yes}",
            "%{!-a*}",
            "%{?-a+}",
        ] {
            for invoke in ["%{alias:-a}", "%{alias:}"] {
                let text = format!("%define alias(a) {form}\n{invoke} %include file\n");
                let (changelog, package, _) = hazards(&spec(&text));
                assert!(
                    changelog || package,
                    "conditional option suffix refused: {form} {invoke}"
                );
            }
        }
        // A refused suffix in an expanding capture
        // refuses the same way.
        let (changelog, package, _) = hazards(&spec(
            "%global alias(a) %{?-a*}\n%{alias:-a} %include file\n",
        ));
        assert!(changelog || package, "captured conditional suffix refused");
        // The space suffix stays modelled: it expands
        // to the option as passed, and a tab after the
        // space changes nothing (rpmspec 4.20.1).
        for form in ["%{?-a }", "%{?-a \t}"] {
            assert_eq!(
                hazards(&spec(&format!(
                    "%define alias(a) {form}\n%{{alias:-a}} %include file\n"
                ))),
                (false, false, false),
                "conditional option space suffix modelled: {form:?}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "%define alias(a) {form}\n%{{alias:}} %include file\n"
            )));
            assert!(include, "conditional option space suffix absent: {form:?}");
        }
        // Narrowed bound: only a literal space first
        // character is the modelled suffix. A tab, CR,
        // FF, or VT first character expands to nothing
        // in rpm even with the option present, so those
        // suffixes refuse as unknown forms, present or
        // absent, positive or negated, plain or captured.
        for form in [
            "%{?-a\t}",
            "%{?-a\r}",
            "%{?-a\u{c}}",
            "%{?-a\u{b}}",
            "%{?-a\t }",
            "%{!?-a\t}",
            "%{?!-a\r}",
            "%{!-a\t}",
        ] {
            for invoke in ["%{alias:-a}", "%{alias:}"] {
                let text = format!("%define alias(a) {form}\n{invoke} %include file\n");
                let (changelog, package, _) = hazards(&spec(&text));
                assert!(
                    changelog || package,
                    "conditional option non-space suffix refused: {form:?} {invoke}"
                );
            }
        }
        let (changelog, package, _) = hazards(&spec(
            "%global alias(a) %{?-a\t}\n%{alias:-a} %include file\n",
        ));
        assert!(
            changelog || package,
            "captured conditional non-space suffix refused"
        );
        // Reachability bound: `%**` reaching an
        // expanding parametric capture through a
        // referenced macro refuses exactly like the
        // direct spelling, uncertain both ways. The
        // refusal follows transitive possible bodies,
        // conditional forms included, and a name
        // undefined or uncertain at capture time that a
        // later definition could supply (rpmspec
        // 4.20.1: the option-only invocation expands to
        // the option as passed, the empty one to
        // nothing, late-defined names included).
        for (setup, body) in [
            ("%define other %**\n", "%{other}"),
            ("%define other %**\n", "%other"),
            ("%global other %**\n", "%{other}"),
            ("%define other(x) %**\n", "%{other}"),
            ("%define other %**\n%define other2 %{other}\n", "%{other2}"),
            ("%define other %**\n%define other2 %{?other}\n", "%{other2}"),
            ("%define other %**\n", "%{?other}"),
            ("%define other %**\n", "%{?other:%{other}}"),
            ("%define other %**\n", "%{expand:%{other}}"),
            ("%define other %**\n", "%{quote:%{other}}"),
            (
                "%define other x\n%ifarch i586\n%define other %**\n%endif\n",
                "%{other}",
            ),
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "indirect captured %** refused via %dnl: {setup:?} {body}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%{{alias:}} %include file\n"
            )));
            assert!(
                include,
                "indirect captured %** can-be-empty keeps include: {setup:?} {body}"
            );
        }
        // Every expanding capture spelling refuses the
        // indirect form, plain invocation included.
        for capture in [
            "%global alias(a:) %{other}\n",
            "%define -e alias(a:) %{other}\n",
            "%define -g alias(a:) %{other}\n",
            "%{global:alias(a:) %{other}}\n",
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "%define other %**\n{capture}%files\n%alias%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "indirect captured %** refused: {capture:?}"
            );
        }
        // A name undefined or uncertain at capture time
        // refuses: a later definition can supply `%**`
        // (or any leaf) into the captured body, directly
        // or through a referenced body.
        for setup in [
            "%global alias(a:) %{other}\n%define other %**\n",
            "%global alias(a:) %{other2}\n%define other %**\n%define other2 %{other}\n",
            "%define other %{later}\n%global alias(a:) %{other}\n%define later %**\n",
            "%global alias(a:) %{other}\n",
            "%ifarch i586\n%define other x\n%endif\n%global alias(a:) %{other}\n",
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "{setup}%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "uncertain captured reference refused via %dnl: {setup:?}"
            );
            let (_, _, include) = hazards(&spec(&format!("{setup}%{{alias:}} %include file\n")));
            assert!(
                include,
                "uncertain captured reference keeps include: {setup:?}"
            );
        }
        // Sibling spellings of the same reachability:
        // shell and constructed interiors, negated and
        // plain conditional forms, a shadowed builtin
        // or config name, and an untracked tag name all
        // refuse the same way.
        for (setup, body) in [
            ("%define other %**\n", "%(echo %{other})"),
            ("%define other %**\n", "%{%{other}}"),
            ("%define other %**\n", "%{!?other}"),
            ("%define other %**\n", "%?other"),
            ("%define other %**\n", "%{?foo:%{other}}"),
            ("%define nil %**\n", "%{nil}"),
            ("%define buildroot %**\n", "%{buildroot}"),
            ("", "%{epoch}"),
            ("%define other %{**}\n", "%{other}"),
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "sibling indirect captured %** refused: {setup:?} {body}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%{{alias:}} %include file\n"
            )));
            assert!(
                include,
                "sibling indirect captured %** keeps include: {setup:?} {body}"
            );
        }
        // A conditional test name with a value expands
        // the value, never its own body, and an escaped
        // reference is literal text: neither refuses.
        assert_eq!(
            hazards(&spec(
                "%define other %**\n%global alias(a:) %{?other:x}\n%{alias:-a foo} %include file\n"
            )),
            (false, false, false),
            "conditional test body not reached"
        );
        // A certainly defined referenced body without
        // `%**`, a config name, and a builtin stay
        // modelled: no refusal.
        assert_eq!(
            hazards(&spec(
                "%define other x\n%global alias(a:) %{other}\n%{alias:-a foo} %include file\n"
            )),
            (false, false, false),
            "defined referenced body modelled"
        );
        assert_eq!(
            hazards(&spec(
                "%define other x\n%define other2 %{other}\n%global alias(a:) %{other2}\n%{alias:} %include file\n"
            )),
            (false, false, false),
            "defined referenced chain modelled"
        );
        let (_, _, include) = hazards(&spec(
            "%define other %{nil}\n%global alias(a:) %{other}\n%{alias:} %include file\n",
        ));
        assert!(include, "defined empty referenced body modelled");
        assert_eq!(
            hazards(&spec(
                "%global alias(a:) %{optflags}\n%{alias:-a foo} %include file\n"
            )),
            (false, false, false),
            "config reference in capture modelled"
        );
        // Normalization bound: the stored captured body
        // is the unescaped, argument-normalised form,
        // so an escaped reference or leaf in an
        // expanding capture expands per invocation
        // (rpmspec 4.20.1: `%%{other}` with
        // `other = %**` expands to the option as
        // passed, empty with no argument). Escaped
        // forms refuse uncertain both ways, directly,
        // in a referenced body, and in a conditional
        // value.
        for (setup, body) in [
            ("%define other %**\n", "%%{other}"),
            ("%define other %**\n", "%%other"),
            ("", "%%*"),
            ("", "%%1"),
            ("", "%%-a"),
            ("", "%%{?-a }"),
            ("%define later %**\n%define other %%{later}\n", "%{other}"),
            ("%define other %**\n%define foo 1\n", "%{?foo:%%{other}}"),
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "escaped captured form refused via %dnl: {setup:?} {body}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%{{alias:}} %include file\n"
            )));
            assert!(
                include,
                "escaped captured form can-be-empty keeps include: {setup:?} {body}"
            );
        }
        // A conditional test name is skipped only for
        // the modelled non-empty colon value: an empty
        // colon, a space argument, a tab argument, and
        // the plain bang form expand the test body in
        // rpm (rpmspec 4.20.1), so they walk the name
        // and refuse like the plain conditional.
        for body in [
            "%{?other:}",
            "%{?other }",
            "%{?other x}",
            "%{?other\tx}",
            "%!other",
            "%!other:x",
            "%{!?other:}",
            "%{!?other x}",
            "%{!other}",
            "%{!other:x}",
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "%define other %**\n%global alias(a:) {body}\n%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "conditional argument form refused via %dnl: {body:?}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "%define other %**\n%global alias(a:) {body}\n%{{alias:}} %include file\n"
            )));
            assert!(
                include,
                "conditional argument form can-be-empty keeps include: {body:?}"
            );
        }
        // Exemption only for names certainly defined at
        // capture: build-time names are undefined in
        // the preamble and section/directive names are
        // not macros until defined, so a later
        // definition supplies `%**` per invocation
        // (rpmspec 4.20.1) and the capture refuses.
        for name in [
            "buildroot",
            "_builddir",
            "_buildrootdir",
            "files",
            "changelog",
            "include",
            "if",
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "%global alias(a:) %{{{name}}}\n%define {name} %**\n%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "later-defined exempt name refused via %dnl: {name}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "%global alias(a:) %{{{name}}}\n%define {name} %**\n%{{alias:}} %include file\n"
            )));
            assert!(
                include,
                "later-defined exempt name can-be-empty keeps include: {name}"
            );
        }
        // Preserved `%1` and star leaves reaching the
        // capture through a referenced macro are not
        // tabulated: rpm preserves them into the
        // captured body (rpmspec 4.20.1: empty and
        // option-only invocations expand empty, a
        // positional expands to it), so indirect,
        // chain, and conditional forms refuse
        // uncertain both ways.
        for (setup, body) in [
            ("%define other %*\n", "%{other}"),
            ("%define other %{*}\n", "%{other}"),
            ("%define other %1\n", "%{other}"),
            ("%define other %{1}\n", "%{other}"),
            ("%define other %*\n%define other2 %{other}\n", "%{other2}"),
            ("%define other %*\n", "%{?other}"),
            ("%define other %(echo %*)\n", "%{other}"),
            ("%define foo 1\n%define other %{?foo:%1}\n", "%{other}"),
            ("%define foo 1\n%define other %*\n", "%{?foo:%{other}}"),
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "indirect preserved leaf refused via %dnl: {setup:?} {body}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%{{alias:}} %include file\n"
            )));
            assert!(
                include,
                "indirect preserved leaf can-be-empty keeps include: {setup:?} {body}"
            );
        }
        // Sibling spellings: case-variant section and
        // directive names and plain directive forms
        // refuse the same way, while a build-time name
        // past the preamble is certainly defined and
        // stays modelled.
        for body in ["%{Files}", "%{INCLUDE}", "%include", "%if"] {
            let (_, _, include) = hazards(&spec(&format!(
                "%global alias(a:) {body}\n%{{alias:}} %include file\n"
            )));
            assert!(include, "directive/section capture refused: {body}");
        }
        assert_eq!(
            hazards(&spec(
                "%description\nx\n%global alias(a:) %{buildroot}\n%{alias:} %include file\n"
            )),
            (false, false, false),
            "build-time name past preamble modelled"
        );
        // Indirect option and never-empty leaves stay
        // modelled: they expand at definition time or
        // never expand empty (rpmspec 4.20.1).
        for (setup, include) in [
            ("%define other %-a\n", true),
            ("%define other %{-a*}\n", true),
            ("%define other %{?-a}\n", true),
            ("%define other %0\n", false),
            ("%define other %2\n", false),
            ("%define other %{#}\n", false),
        ] {
            let (_, _, actual) = hazards(&spec(&format!(
                "{setup}%global alias(a:) %{{other}}\n%{{alias:}} %include file\n"
            )));
            assert_eq!(actual, include, "indirect modelled leaf: {setup:?}");
        }
        // Refuse-captures bound: an expanding capture
        // (parametric or plain) is modelled only when
        // its stored body is provably constant or a
        // tabulated direct leaf. A referenced name not
        // certainly defined at capture -- `discard`,
        // which rpm does not define, and exempt names
        // undefined or conditionally undefined to
        // undefined/maybe -- stays literal in the stored
        // body and a later definition supplies the leaf
        // per invocation (rpmspec 4.20.1), so it refuses
        // uncertain both ways.
        for (before, body, after) in [
            ("", "%{discard}", "%define discard %**\n"),
            ("", "%discard", "%define discard %**\n"),
            ("", "%{discard:x}", "%define discard %**\n"),
            (
                "%define discard x\n%undefine discard\n",
                "%{discard}",
                "%define discard %**\n",
            ),
            (
                "%undefine suse_version\n",
                "%{suse_version}",
                "%define suse_version %**\n",
            ),
            (
                "%undefine _prefix\n%undefine _prefix\n",
                "%{_prefix}",
                "%define _prefix %**\n",
            ),
            (
                "%undefine optflags\n%undefine optflags\n",
                "%{optflags}",
                "%define optflags %**\n",
            ),
            (
                "%ifarch i586\n%undefine suse_version\n%endif\n",
                "%{suse_version}",
                "%define suse_version %**\n",
            ),
            ("", "%{bcond_with}", "%define bcond_with %**\n"),
            (
                "%description\nx\n%undefine buildroot\n",
                "%{buildroot}",
                "%define buildroot %**\n",
            ),
            // The brace nil/defined/with special cases
            // are exempt names like any other: undefining
            // (or conditionally undefining) one leaves
            // the reference literal in the stored body
            // and a later definition supplies the leaf
            // (rpmspec 4.20.1), so they refuse uncertain
            // both ways instead of modelling must-empty
            // or non-empty constant.
            ("%undefine nil\n", "%{nil}", "%define nil %**\n"),
            ("%undefine nil\n", "%{nil x}", "%define nil %**\n"),
            ("%undefine nil\n", "%{nil:%{other}}", "%define nil %**\n"),
            (
                "%ifarch i586\n%undefine nil\n%endif\n",
                "%{nil}",
                "%define nil %**\n",
            ),
            ("%undefine with\n", "%{with:foo}", "%define with %**\n"),
            (
                "%undefine without\n",
                "%{without:foo}",
                "%define without %**\n",
            ),
            (
                "%undefine defined\n",
                "%{defined:foo}",
                "%define defined %**\n",
            ),
            (
                "%undefine undefined\n",
                "%{undefined:foo}",
                "%define undefined %**\n",
            ),
            ("%undefine with\n", "%{with foo}", "%define with %**\n"),
            (
                "%undefine defined\n",
                "%{defined foo}",
                "%define defined %**\n",
            ),
            (
                "%ifarch i586\n%undefine with\n%endif\n",
                "%{with:foo}",
                "%define with %**\n",
            ),
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "{before}%global alias(a:) {body}\n{after}%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "not-certainly-defined capture refused via %dnl: {before:?} {body}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "{before}%global alias(a:) {body}\n{after}%{{alias:}} %include file\n"
            )));
            assert!(
                include,
                "not-certainly-defined capture can-be-empty keeps include: {before:?} {body}"
            );
        }
        // Undefining one underlying level of a config
        // name leaves the config value: still modelled.
        for setup in ["%undefine _prefix\n", "%undefine optflags\n"] {
            let name = if setup.contains("_prefix") {
                "_prefix"
            } else {
                "optflags"
            };
            assert_eq!(
                hazards(&spec(&format!(
                    "{setup}%global alias(a:) %{{{name}}}\n%{{alias:-a foo}} %include file\n"
                ))),
                (false, false, false),
                "config level remains modelled: {setup:?}"
            );
        }
        // A stored reference or leaf assembled from
        // expansion fragments across construct
        // boundaries composes in the stored body and
        // expands per invocation (rpmspec 4.20.1):
        // fragment composition in an expanding capture
        // refuses by construction, whatever spelling
        // assembles it.
        for (setup, body) in [
            ("%define other %**\n%define pct %%\n", "%{pct}{other}"),
            ("%define other %**\n%define pct %%\n", "%{pct}other"),
            ("%define pct %%\n", "%{pct}*"),
            ("%define pct %%\n", "%{pct}1"),
            ("%define pct %%\n", "%{pct}**"),
            ("%define pct %%\n", "%{pct}-a"),
            ("%define pct %%\n", "%{pct}{?-a }"),
            (
                "%define other %**\n%define pct %%\n%define nm other\n",
                "%{pct}{%{nm}}",
            ),
            ("%define pct %%\n%define star *\n", "%{pct}%{star}"),
            ("%define other %**\n%define pct %%\n", "%{pct}%{nil}{other}"),
            ("%define other %**\n%define brace {other}\n", "%%%{brace}"),
            ("%define other %**\n%define foo 1\n", "%{?foo:%%}{other}"),
            ("%define other %**\n", "%{!-a:%%}{other}"),
            (
                "%define other %**\n%define pct %%\n%define mid %{pct}{other}\n",
                "%{mid}",
            ),
            (
                "%define other %**\n%define pct %%\n",
                "%{pct}%{pct}%{pct}{other}",
            ),
            ("%define other %**\n%define pct %%\n", "%{pct}%{pct}{other}"),
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "fragment-composed capture refused via %dnl: {setup:?} {body}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%{{alias:}} %include file\n"
            )));
            assert!(
                include,
                "fragment-composed capture can-be-empty keeps include: {setup:?} {body}"
            );
        }
        // Bang/question prefix forms are unknown forms
        // in the capture: they expand the test body in
        // rpm (rpmspec 4.20.1) in spellings the walk
        // cannot name, so they refuse outright.
        for body in [
            "%!{other}",
            "%!!other",
            "%!?{other}",
            "%?{other}",
            "%!{?other}",
            "%!{other:x}",
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "%define other %**\n%global alias(a:) {body}\n%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "bang/question capture refused via %dnl: {body}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "%define other %**\n%global alias(a:) {body}\n%{{alias:}} %include file\n"
            )));
            assert!(
                include,
                "bang/question capture can-be-empty keeps include: {body}"
            );
        }
        // Transforming, shell, and argument-carrying
        // invocations in an expanding capture are not
        // provably constant leaves: they refuse.
        for body in [
            "%{expand:x}",
            "%{lower:X}",
            "%{quote:x}",
            "%(echo x)",
            "%{other:y}",
            "%{P:0}",
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "%define other x\n%global alias(a:) {body}\n%files\n%{{alias:-a foo}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "unmodelled invocation capture refused via %dnl: {body}"
            );
            let (_, _, include) = hazards(&spec(&format!(
                "%define other x\n%global alias(a:) {body}\n%{{alias:}} %include file\n"
            )));
            assert!(
                include,
                "unmodelled invocation capture can-be-empty keeps include: {body}"
            );
        }
        // A plain expanding capture refuses the same
        // stored forms: the stored body expands per
        // later definition exactly as a parametric one
        // (rpmspec 4.20.1).
        for setup in [
            "%global alias %{later}\n%define later %{nil}\n",
            "%global alias %{discard}\n%define discard %{nil}\n",
            "%define pct %%\n%define other %{nil}\n%global alias %{pct}{other}\n",
            "%define other %{nil}\n%global alias %!{other}\n",
            "%define other x\n%global alias %%{other}\n%define other %{nil}\n",
            "%define other %*\n%global alias %{other}\n%define other %{nil}\n",
        ] {
            let (changelog, package, _) = hazards(&spec(&format!(
                "{setup}%files\n%{{alias}}%dnl x \\\n%changelog\n- old\n"
            )));
            assert!(
                changelog || package,
                "plain capture refused via %dnl: {setup:?}"
            );
            let (_, _, include) = hazards(&spec(&format!("{setup}%{{alias}} %include file\n")));
            assert!(
                include,
                "plain capture can-be-empty keeps include: {setup:?}"
            );
        }
        // The same undef-defined special cases refuse
        // however they reach the capture: through a
        // referenced body, a conditional or negated
        // conditional-option value, a plain capture,
        // and a local capture inside a parametric
        // invocation (rpmspec 4.20.1).
        for setup in [
            "%undefine nil\n%define inner %{nil}\n%global alias(a:) %{inner}\n%define nil %**\n",
            "%undefine with\n%define inner %{with:foo}\n%global alias(a:) %{inner}\n%define with %**\n",
            "%undefine nil\n%define foo 1\n%global alias(a:) %{?foo:%{nil}}\n%define nil %**\n",
            "%undefine nil\n%global alias(a:) %{!-a:%{nil}}\n%define nil %**\n",
            "%undefine with\n%global alias %{with:foo}\n%define with %{nil}\n",
            "%undefine nil\n%global alias %{nil}\n%define nil x\n",
        ] {
            let (_, _, include) = hazards(&spec(&format!("{setup}%{{alias:}} %include file\n")));
            assert!(
                include,
                "undef-defined special case can-be-empty keeps include: {setup:?}"
            );
        }
        let (changelog, package, _) = hazards(&spec(
            "%undefine with\n%define setter(x) %{global:alias %{with:foo}}\n%setter y\n%define with %{nil}\n%files\n%{alias}%dnl x \\\n%changelog\n- old\n",
        ));
        assert!(
            changelog || package,
            "local undef-defined special case refused via %dnl"
        );
        // Certainly defined special cases stay
        // modelled with the correct direction, and
        // define-then-undefine restores the builtin.
        for (setup, include) in [
            ("%global alias(a:) %{nil}\n%{alias:} %include file\n", true),
            (
                "%global alias(a:) %{with:foo}\n%{alias:} %include file\n",
                false,
            ),
            (
                "%global alias(a:) %{defined:foo}\n%{alias:} %include file\n",
                false,
            ),
            (
                "%define nil x\n%undefine nil\n%global alias(a:) %{nil}\n%{alias:} %include file\n",
                true,
            ),
            (
                "%define with x\n%undefine with\n%global alias(a:) %{with:foo}\n%{alias:} %include file\n",
                false,
            ),
        ] {
            let (_, _, actual) = hazards(&spec(setup));
            assert_eq!(actual, include, "defined special case modelled: {setup:?}");
        }
        // Provably constant captures stay modelled,
        // plain and parametric: literal text, `%{nil}`,
        // a certainly defined constant reference and
        // chain, a config name, a conditional literal
        // value, and an escaped percent that cannot
        // compose (rpmspec 4.20.1).
        for (setup, include) in [
            ("%global alias literal\n%{alias} %include file\n", false),
            ("%global alias %{nil}\n%{alias} %include file\n", true),
            (
                "%define inner x\n%global alias %{inner}\n%{alias} %include file\n",
                false,
            ),
            (
                "%define inner %{nil}\n%global alias %{inner}\n%{alias} %include file\n",
                true,
            ),
            (
                "%define inner 1\n%global alias %{?inner:yes}\n%{alias} %include file\n",
                false,
            ),
            ("%global alias %% \n%{alias} %include file\n", false),
            ("%global alias(a:) %% \n%{alias:} %include file\n", false),
            (
                "%global alias(a:) %{optflags}\n%{alias:} %include file\n",
                false,
            ),
        ] {
            let (_, _, actual) = hazards(&spec(setup));
            assert_eq!(actual, include, "constant capture modelled: {setup:?}");
        }
        // Sibling composition spellings refuse the same
        // way: a fragment through a conditional value,
        // a reference cycle, and a shadowed builtin
        // name. A diamond reference to one constant
        // body stays modelled.
        for (setup, body) in [
            (
                "%define other %**\n%define pct %%\n%define foo 1\n",
                "%{?foo:%{pct}}{other}",
            ),
            ("%define a %{b}\n%define b %{a}\n", "%{a}"),
            ("%define defined %{nil}\n", "%{defined:inner}"),
        ] {
            let (_, _, include) = hazards(&spec(&format!(
                "{setup}%global alias(a:) {body}\n%{{alias:}} %include file\n"
            )));
            assert!(include, "sibling capture refused: {setup:?} {body}");
        }
        assert_eq!(
            hazards(&spec(
                "%define other x\n%global alias(a:) %{other}%{other}\n%{alias:} %include file\n"
            )),
            (false, false, false),
            "diamond constant reference modelled"
        );
        // Narrowed bound: `%ifarch` certainty only for
        // a wholly literal lowercase arch list against
        // a literal lowercase `BuildArch:`. A macro,
        // glued, or case-variant token (rpm expands the
        // list and matches case-insensitively, rpmspec
        // 4.20.1) leaves both branches uncertain: the
        // else branch does not sweep, a definition in
        // the branch is not suppressed, and `%ifnarch`
        // does not sweep either.
        for list in ["%{myarch}", "x86_64%{nil}", "X86_64", "x86_64 %{myarch}"] {
            let form = format!(
                "BuildArch: x86_64\n%define myarch x86_64\n%define setter(x) %{{define:inner %{{nil}}}}%{{global:inner x}}\n%{{setter:y}}\n%undefine inner\n%define other(x) %{{nil}}\n%ifarch {list}\n%else\n%{{other:y}}\n%endif\n%{{inner}} %include file\n"
            );
            let (_, _, include) = hazards(&spec(&form));
            assert!(include, "non-literal ifarch list uncertain: {list}");
        }
        for form in [
            "BuildArch: x86_64\n%define myarch x86_64\n%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%ifnarch %{myarch}\n%{other:y}\n%endif\n%{inner} %include file\n",
            "BuildArch: X86_64\n%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%ifarch x86_64\n%else\n%{other:y}\n%endif\n%{inner} %include file\n",
            "BuildArch: x86_64\n%define myarch x86_64\n%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%ifarch i586\n%elifarch %{myarch}\n%{other:y}\n%endif\n%{inner} %include file\n",
        ] {
            let (_, _, include) = hazards(&spec(form));
            assert!(include, "arch certainty refused: {form:?}");
        }
        for list in ["%{myarch}", "X86_64"] {
            let form = format!(
                "BuildArch: x86_64\n%define myarch x86_64\n%ifarch {list}\n%define e %{{nil}}\n%endif\n%{{e}} %include file\n"
            );
            let (_, _, include) = hazards(&spec(&form));
            assert!(include, "definition in uncertain ifarch stands: {list}");
        }
        // A wholly literal lowercase list still decides,
        // taken and not taken alike.
        for (list, branch) in [("i586 x86_64", ""), ("i586 aarch64", "%else\n")] {
            let form = format!(
                "BuildArch: x86_64\n%define setter(x) %{{define:inner %{{nil}}}}%{{global:inner x}}\n%{{setter:y}}\n%undefine inner\n%define other(x) %{{nil}}\n%ifarch {list}\n{branch}%{{other:y}}\n%endif\n%{{inner}} %include file\n"
            );
            let (_, _, include) = hazards(&spec(&form));
            assert!(!include, "literal ifarch list decides: {list}");
        }
        // A literal lowercase `%elifarch` list still
        // decides after a certainly-not-taken branch.
        let (_, _, include) = hazards(&spec(
            "BuildArch: x86_64\n%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%ifarch i586\n%elifarch x86_64\n%{other:y}\n%endif\n%{inner} %include file\n",
        ));
        assert!(!include, "literal elifarch list decides");
        // Declared out of bound, fail-closed: a
        // brace-conditional plain wrapper sweeps only
        // its own frame, so the exposed local stands.
        let (_, _, include) = hazards(&spec(
            "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%define wrapper %{other:y}\n%{?wrapper}\n%{inner} %include file\n",
        ));
        assert!(include, "brace-conditional wrapper sweep out of bound");
        // Scope exit sweeps exposed locals by depth for
        // every name, and a snapshot whose levels were
        // popped inside the scope does not resurrect.
        for (form, include) in [
            // Snapshot levels popped: undefined after.
            (
                "%define inner %{nil}\n%define setter(x) %{define:inner x}%{undefine:inner}%{undefine:inner}%{define:inner x}\n%{setter:y}\n%{inner} %include file\n",
                false,
            ),
            // Descendant local exposed by an in-scope pop
            // of the persistent level above it.
            (
                "%define mid(x) %{define:inner %{nil}}%{global:inner x}\n%define setter(x) %{mid:y}%{undefine:inner}\n%{setter:y}\n%{inner} %include file\n",
                false,
            ),
            (
                "%define mid(x) %{define:inner %{nil}}%{global:inner x}\n%define setter(x) %{define:inner y}%{mid:y}%{undefine:inner}\n%{setter:y}\n%{inner} %include file\n",
                false,
            ),
            // Outer level under the swept locals stands.
            (
                "%define inner x\n%define mid(x) %{define:inner y}%{global:inner z}\n%define setter(x) %{define:inner %{nil}}%{mid:y}%{undefine:inner}\n%{setter:y}\n%{inner} %include file\n",
                false,
            ),
            // A previous invocation's exposed local is
            // swept by a sibling invocation's exit, even
            // one defining nothing or only undefining the
            // persistent level inside its scope.
            (
                "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%{other:y}\n%{inner} %include file\n",
                false,
            ),
            (
                "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%define other(x) %{undefine:inner}\n%{other:y}\n%{inner} %include file\n",
                false,
            ),
            // Before any sibling exit the exposed local
            // stands, and a local under a persistent level
            // or a shadowed outer level is retained.
            (
                "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%{inner} %include file\n",
                true,
            ),
            (
                "%define inner %{nil}\n%define setter(x) %{define:inner x}\n%{setter:y}\n%{inner} %include file\n",
                true,
            ),
            // Sweep reachability follows invocation
            // nesting: a plain non-defining wrapper, a
            // certainly-expanding conditional value, and
            // a certainly-taken branch all reach the
            // parametric invocation whose exit sweeps.
            (
                "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%define wrapper %other y\n%wrapper\n%{inner} %include file\n",
                false,
            ),
            (
                "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%define wrapper %{other:y}\n%{wrapper}\n%{inner} %include file\n",
                false,
            ),
            (
                "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%define foo 1\n%{?foo:%{other:y}}\n%{inner} %include file\n",
                false,
            ),
            (
                "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%if 1\n%{other:y}\n%endif\n%{inner} %include file\n",
                false,
            ),
            (
                "BuildArch: x86_64\n%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%ifarch x86_64\n%{other:y}\n%endif\n%{inner} %include file\n",
                false,
            ),
            // An uncertain conditional value does not
            // sweep the exposed local.
            (
                "%define setter(x) %{define:inner %{nil}}%{global:inner x}\n%{setter:y}\n%undefine inner\n%define other(x) %{nil}\n%{?foo:%{other:y}}\n%{inner} %include file\n",
                true,
            ),
        ] {
            let (_, _, actual) = hazards(&spec(form));
            assert_eq!(actual, include, "{form:?}");
        }
        // Possible bodies after an unconditional pop or
        // scope truncation walk top-down through
        // conditional levels to the first unconditional
        // level: levels below it cannot be the body.
        for (form, include) in [
            (
                "%define inner %{nil}\n%define inner x\n%define inner y\n%undefine inner\n%{inner} %include file\n",
                false,
            ),
            (
                "%define inner %{nil}\n%define inner x\n%define setter(x) %{define:inner y}\n%{setter:y}\n%{inner} %include file\n",
                false,
            ),
            // A conditional level above the unconditional
            // one is a possible body.
            (
                "%define inner x\n%ifarch i586\n%define inner %{nil}\n%endif\n%{inner} %include file\n",
                true,
            ),
        ] {
            let (_, _, actual) = hazards(&spec(form));
            assert_eq!(actual, include, "{form:?}");
        }
    }

    #[test]
    fn exempt_builtin_shadow_and_undefine_refuse_outside_capture() {
        // The nil/defined-family special cases are
        // redefinable names: shadowed, conditionally
        // shadowed, undefined, or undefined-then-redefined,
        // the builtin judgement (defined-family non-empty,
        // nil argument unexpanded) is wrong in rpm
        // (rpmspec 4.20.1) and every non-capture judgement
        // refuses uncertain both ways or judges the tracked
        // body, exactly as the capture walk does.
        for name in ["defined", "undefined", "with", "without"] {
            for form in [
                format!("%define {name} %{{nil}}\n%{{{name}:foo}} %include file\n"),
                format!(
                    "%define {name} %{{nil}}\n%define e %{{{name}:foo}}\n%{{e}} %include file\n"
                ),
                format!("%define {name} %{{nil}}\n%{{{name} foo}} %include file\n"),
                format!(
                    "%ifarch i586\n%define {name} %{{nil}}\n%endif\n%{{{name}:foo}} %include file\n"
                ),
                format!(
                    "%undefine {name}\n%define e %{{{name}:foo}}\n%define {name} %{{nil}}\n%{{e}} %include file\n"
                ),
                format!("%undefine {name}\n%{{{name}:foo}} %include file\n"),
                format!("%ifarch i586\n%undefine {name}\n%endif\n%{{{name}:foo}} %include file\n"),
            ] {
                let (_, _, include) = hazards(&spec(&form));
                assert!(include, "shadowed/undefined {name} keeps include: {form:?}");
            }
            // A shadowed body with side effects counts at
            // invocation, and a parametric shadow expands
            // its argument.
            let (changelog, _, _) = hazards(&spec(&format!(
                "%define {name} %{{define:oldlog %changelog}}\n%{{{name}:foo}}\n%oldlog\n- old\n"
            )));
            assert!(changelog, "shadowed {name} side effect: {name}");
            let (changelog, _, _) = hazards(&spec(&format!(
                "%define {name}(x) %1\n%{{{name}:%changelog}}\n- old\n"
            )));
            assert!(changelog, "parametric shadowed {name} argument: {name}");
            // Must-be-empty direction: a conditionally
            // shadowed or undefined form glued to %dnl
            // is uncertain whether the %dnl consumes.
            for form in [
                format!(
                    "%ifarch i586\n%define {name} %{{nil}}\n%endif\n%files\n%{{{name}:foo}}%dnl x \\\n%changelog\n- old\n"
                ),
                format!("%undefine {name}\n%files\n%{{{name}:foo}}%dnl x \\\n%changelog\n- old\n"),
            ] {
                let (changelog, package, _) = hazards(&spec(&form));
                assert!(
                    changelog || package,
                    "uncertain {name} glued %dnl: {form:?}"
                );
            }
        }
        // Shadowed parametric nil expands its argument:
        // direct, through a referenced body, and as a
        // registration side effect.
        for form in [
            "%define nil(x) %1\n%define e %{nil:%changelog}\n%e\n- old\n",
            "%define nil(x) %1\nSummary: %{nil:%{define:oldlog %changelog}}\n%oldlog\n- old\n",
            "%undefine nil\n%{nil:%changelog}\n- old\n",
            "%ifarch i586\n%define nil(x) %1\n%endif\n%{nil:%changelog}\n- old\n",
        ] {
            let (changelog, package, _) = hazards(&spec(form));
            assert!(
                changelog || package,
                "shadowed/undefined nil argument hazard: {form:?}"
            );
        }
        // A shadowed nil body with side effects counts,
        // and its fragments compose a section name.
        let (changelog, _, _) = hazards(&spec(
            "%define nil %{define:oldlog %changelog}\n%{nil}\n%oldlog\n- old\n",
        ));
        assert!(changelog, "shadowed nil side effect");
        let (changelog, _, _) = hazards(&spec("%define nil %change\n%{nil}log\n- old\n"));
        assert!(changelog, "shadowed nil fragments compose changelog");
        // Plain forms judge the tracked body too: plain
        // %nil/%with shadowed non-empty glued to %dnl do
        // not consume it.
        for form in [
            "%ifarch i586\n%define nil x\n%endif\n%files\n%nil%dnl x \\\n%changelog\n- old\n",
            "%ifarch i586\n%define with x\n%endif\n%files\n%with%dnl x \\\n%changelog\n- old\n",
            "%undefine nil\n%files\n%nil%dnl x \\\n%changelog\n- old\n",
            "%undefine nil\n%files\n%{nil}%dnl x \\\n%changelog\n- old\n",
            "%undefine with\n%files\n%{with:foo}%dnl x \\\n%changelog\n- old\n",
        ] {
            let (changelog, package, _) = hazards(&spec(form));
            assert!(
                changelog || package,
                "plain/brace shadowed or undefined glued %dnl: {form:?}"
            );
        }
        // A judgement cached against the builtin does
        // not survive shadowing it.
        let (_, _, include) = hazards(&spec(
            "%define e %{with:foo}\n%{e} %include file\n%define with %{nil}\n%{e} %include file\n",
        ));
        assert!(include, "shadowing with invalidates cached judgement");
        // Certainly-defined controls stay modelled in
        // both directions, and define-then-undefine
        // restores the builtin.
        for (form, include) in [
            ("%{with:foo} %include file\n", false),
            ("%{defined:foo} %include file\n", false),
            ("%{nil} %include file\n", true),
            (
                "%define with x\n%undefine with\n%{with:foo} %include file\n",
                false,
            ),
            ("%define nil x\n%undefine nil\n%{nil} %include file\n", true),
            (
                "%define with %{nil}\n%undefine with\n%{with:foo} %include file\n",
                false,
            ),
        ] {
            let (_, _, actual) = hazards(&spec(form));
            assert_eq!(actual, include, "defined special case modelled: {form:?}");
        }
        for form in [
            "%{nil:%changelog}\n- old\n",
            "%define nil(x) %1\n%undefine nil\n%{nil:%changelog}\n- old\n",
            "%define defined x\n%files\n%{defined:foo}%dnl x \\\n%changelog\n- old\n",
            "%define nil x\n%files\n%nil%dnl x \\\n%changelog\n- old\n",
        ] {
            let (changelog, package, _) = hazards(&spec(form));
            assert!(
                !changelog && !package,
                "defined special case must-empty modelled: {form:?}"
            );
        }
    }

    #[test]
    fn generated_conditional_directives_refuse() {
        for form in [
            "%define c %if 0\n%c\n%package sub\nSummary: sub\n%endif\n",
            "%define c %ifarch aarch64\n%c\n%package sub\nSummary: sub\n%endif\n",
            "%{?foo:%if 0}\n%package sub\nSummary: sub\n%endif\n",
            "%define id() %*\n%id %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%package sub\nSummary: sub\n%define c %if 0\n%c\nBuildArch: noarch\n%endif\n",
        ] {
            let (_, package, _) = hazards(&spec(form));
            assert!(package, "package hazard for {form:?}");
        }
    }

    #[test]
    fn rpm_line_model() {
        // Comment-line definition continuation consumes the
        // next line as body; the defined name is tainted and
        // the continuation line is not a section.
        let text =
            spec("# %define oldlog clean \\\n%changelog\n%description\ndemo\n%oldlog\n- old\n");
        let scan = scan_spec(&text);
        assert!(
            scan.lines
                .iter()
                .all(|line| line.section != Some("changelog")),
            "continuation line is definition body, not a section"
        );
        let (changelog, _, _) = hazards(&text);
        assert!(changelog, "comment-define continuation taints oldlog");
        // NBSP is not rpm whitespace: no section, no hazard.
        let text = spec("%files\n/usr/bin/demo\n\u{a0}%changelog\n/usr/bin/other\n");
        let scan = scan_spec(&text);
        assert!(
            scan.lines
                .iter()
                .all(|line| line.section != Some("changelog")),
            "NBSP-indented %changelog is not a section"
        );
        assert_eq!(hazards(&text), (false, false, false));
    }

    #[test]
    fn sibling_forms_refuse() {
        for form in [
            // Setter executed through conditional, expand,
            // and echo argument expansion midline.
            "%define setter %{define:oldlog %changelog}\nSummary: %{?foo:%setter}\n%oldlog\n- old\n",
            "%define setter %{define:oldlog %changelog}\nSummary: %{expand:%setter}\n%oldlog\n- old\n",
            "%define setter %{define:oldlog %changelog}\nSummary: %{echo:%setter}\n%oldlog\n- old\n",
            // Brace-global body defining the tainted name.
            "Summary: %{global:x %{define:oldlog %changelog}}\n%oldlog\n- old\n",
            // Setter defined in a comment, invoked midline.
            "# %define setter %{define:oldlog %changelog}\nSummary: demo %setter\n%oldlog\n- old\n",
            // Defined macro body fragment composing a section.
            "%define f %change\n%f%{nil}log\n- old\n",
            "%change%{foo}og\n- old\n",
            // Defining macro argument carrying a directive.
            "%define id(x) %{global:inner %1}\nSummary: %{id:%if 0}\n%package sub\nSummary: sub\n%endif\n",
            // Comment global continuation.
            "# %global oldlog clean \\\n%changelog\n%description\ndemo\n%oldlog\n- old\n",
        ] {
            let (changelog, package, _) = hazards(&spec(form));
            assert!(changelog || package, "hazard for {form:?}");
        }
        // Spliced conditional directive around a package.
        let (_, package, _) = hazards(&spec("%i%{nil}f 0\n%package sub\nSummary: sub\n%endif\n"));
        assert!(package, "spliced %if");
        // NBSP-indented package is not a literal header.
        let text = spec("\u{a0}%package sub\nSummary: sub\n");
        assert!(scan_spec(&text).package_headers.is_empty());
    }

    #[test]
    fn deep_and_newline_and_plain_definition_forms_refuse() {
        for form in [
            // Composition through a deep defined-macro chain.
            "%define a5 %change\n%define a4 %a5\n%define a3 %a4\n%define a2 %a3\n%define a1 %a2\n%a1%{nil}log\n- old\n",
            // Newline-carrying body invoked midline/comment.
            "%define oldlog x \\\n%changelog\nSummary: demo %oldlog\n- old\n",
            "%define oldlog x \\\n%changelog\n# %oldlog\n- old\n",
            // Plain definitions at every expansion position.
            "# foo %define oldlog %changelog\n%oldlog\n- old\n",
            "# foo %global oldlog %changelog\n%oldlog\n- old\n",
            "%description\nfoo %define oldlog %changelog\n%oldlog\n- old\n",
            "%prep\nfoo %define oldlog %changelog\n%oldlog\n- old\n",
            "Summary: foo %define oldlog %changelog\n%oldlog\n- old\n",
            "%global x %define oldlog %changelog\n%oldlog\n- old\n",
            "# %global x %{lua:rpm.define(\"oldlog %changelog\")}\n%oldlog\n- old\n",
            "# %global x %{define:oldlog %changelog}\n%oldlog\n- old\n",
            "%define setter %{define:oldlog %changelog}\n# %global x %setter\n%oldlog\n- old\n",
            "%define setter %{define:oldlog %changelog}\n# %(echo %setter)\n%oldlog\n- old\n",
            "%define setter %{define:oldlog %changelog}\n# %[%setter]\n%oldlog\n- old\n",
        ] {
            let (changelog, _, _) = hazards(&spec(form));
            assert!(changelog, "changelog hazard for {form:?}");
        }
        for form in [
            "%define a5 %pack\n%define a4 %a5\n%define a3 %a4\n%define a2 %a3\n%define a1 %a2\n%a1%{nil}age sub\nSummary: sub\n",
            "%define subpkg x \\\n%package sub\nSummary: demo %subpkg\n",
            "%define c x \\\n%if 0\nSummary: demo %c\n%package sub\nSummary: sub\n%endif\n",
            "%{?foo} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%{echo:} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%{?foo}\t%else\n%package sub\nSummary: sub\n",
        ] {
            let (_, package, _) = hazards(&spec(form));
            assert!(package, "package hazard for {form:?}");
        }
        let (_, _, include) = hazards(&spec(
            "%define inc x \\\n%include file\nSummary: demo %inc\n",
        ));
        assert!(include, "newline include body midline");
        let (_, _, include) = hazards(&spec("# %global x %{load:file}\n"));
        assert!(include, "comment global load executes");
    }

    #[test]
    fn indented_sections_are_not_sections() {
        for indent in [" ", "\t", "\u{c}"] {
            let text = spec(&format!(
                "%files\n/usr/bin/demo\n{indent}%changelog\n/usr/bin/other\n"
            ));
            let scan = scan_spec(&text);
            assert!(
                scan.lines
                    .iter()
                    .all(|line| line.section != Some("changelog")),
                "indented %changelog is not a section: {indent:?}"
            );
            assert_eq!(hazards(&text), (false, false, false), "{indent:?}");
            let text = spec(&format!("{indent}%package sub\nSummary: sub\n"));
            assert!(scan_spec(&text).package_headers.is_empty(), "{indent:?}");
        }
    }

    #[test]
    fn escaped_load_continuation_and_empty_glue_forms_refuse() {
        for form in [
            "%%changelog\n- old\n",
            "%%cha%{nil}ngelog\n- old\n",
            "%load macros.file\n%oldlog\n- old\n",
            "# %load macros.file\n%oldlog\n- old\n",
            "# foo %load macros.file\n%oldlog\n- old\n",
            "Summary: demo %load macros.file\n%oldlog\n- old\n",
            "%define setter %load macros.file\nSummary: demo %setter\n%oldlog\n- old\n",
            "%description\nfoo %define oldlog x \\\n%changelog\n- first\n%oldlog\n- second\n",
            "# foo %define oldlog x \\\n%changelog\n- first\n%oldlog\n- second\n",
            "# foo %global oldlog x \\\n%changelog\n- first\n%oldlog\n- second\n",
            "%description %define oldlog x \\\n%changelog\n- first\n%oldlog\n- second\n",
        ] {
            let (changelog, _, include) = hazards(&spec(form));
            assert!(changelog || include, "hazard for {form:?}");
        }
        for form in [
            "%%package sub\nSummary: sub\n",
            "%%if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e %{nil}\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%{?foo} %i%{nil}f 0\n%package sub\nSummary: sub\n%endif\n",
            "%define c %elif 1\n%if 0\n%c\n%package sub\nSummary: sub\n%endif\n",
        ] {
            let (_, package, _) = hazards(&spec(form));
            assert!(package, "package hazard for {form:?}");
        }
        for form in [
            "%%include file\n",
            "%define e %{nil}\n%{e} %include file\n",
            concat!("%{?foo} %in%{nil}cl", "ude file\n"),
        ] {
            let (_, _, include) = hazards(&spec(form));
            assert!(include, "include hazard for {form:?}");
        }
    }

    #[test]
    fn empty_and_continuation_siblings_refuse() {
        for form in [
            "%{define:x y} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%{global:x y} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%{undefine:x} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%{nil} %{define:x y} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e(x) %{nil}\n%{e:foo} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e(x) %1\n%{e:} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e(x) %1\n%{e:%{nil}} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e %{define:x y}\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e %?undefzz\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define foo bar\n%define e %?!foo\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e %dnl foo\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%?!undefzz %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e notempty\n%if %{?foo}\n%define e %{nil}\n%endif\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
        ] {
            let (_, package, _) = hazards(&spec(form));
            assert!(package, "package hazard for {form:?}");
        }
        for form in [
            "%{define:x y} %include file\n",
            "%define e(x) %{nil}\n%{e:foo} %include file\n",
            "%description\nfoo %global x y \\\n%load file\n",
        ] {
            let (_, _, include) = hazards(&spec(form));
            assert!(include, "include hazard for {form:?}");
        }
        // Definition inside an argument does not consume the
        // physical continuation: the next line is a section.
        for form in [
            "Summary: %{?undefzz:%define oldlog x} \\\n%changelog\n- old\n",
            "Summary: %{echo:%define oldlog x} \\\n%changelog\n- old\n",
            "# %(echo %define oldlog x) \\\n%changelog\n- old\n",
        ] {
            let text = spec(form);
            let scan = scan_spec(&text);
            assert!(
                scan.lines
                    .iter()
                    .any(|line| line.section == Some("changelog")),
                "continuation line is a real section for {form:?}"
            );
        }
        // Mid-text %global continuation executes.
        let (changelog, _, _) = hazards(&spec(
            "%define setter %{define:oldlog %changelog}\n%description\nfoo %global x y \\\n%setter\n%oldlog\n- old\n",
        ));
        assert!(changelog, "mid-text global continuation setter");
    }

    #[test]
    fn empty_dnl_and_vt_siblings_refuse() {
        for form in [
            "%define e %!?undefzz\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e(x) %1%{nil}\n%{e:} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e(x) %{nil}%1\n%{e:} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e(x) %1 %1\n%{e:} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e(x) %*%{nil}\n%{e:} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%{nil}\u{b}%if 0\n%package sub\nSummary: sub\n%endif\n",
        ] {
            let (_, package, _) = hazards(&spec(form));
            assert!(package, "package hazard for {form:?}");
        }
        // VT-indented %if is a literal conditional: depth counts.
        let text = spec("\u{b}%if 0\n%package sub\nSummary: sub\n%endif\n");
        assert_eq!(
            scan_spec(&text).package_headers,
            vec![PackagePresence::Absent]
        );
        let (_, _, include) = hazards(&spec("%{nil}\u{b}%include file\n"));
        assert!(include, "VT empty glue include");
        let (_, _, include) = hazards(&spec("\u{b}%include file\n"));
        assert!(include, "VT indented include");
        // Mid-text %dnl consumes its continuation line: the
        // consumed %package is not a literal header.
        for form in [
            "%description\nfoo %dnl x \\\n%package sub\nSummary: sub\n",
            "# foo %dnl x \\\n%package sub\nSummary: sub\n",
            "%prep\nfoo %dnl x \\\n%package sub\nSummary: sub\n",
        ] {
            let text = spec(form);
            assert!(
                scan_spec(&text).package_headers.is_empty(),
                "dnl-consumed package for {form:?}"
            );
        }
        let text = spec("%files\n/usr/bin/demo\nfoo %dnl x \\\n%changelog\n- old\n");
        assert!(
            scan_spec(&text)
                .lines
                .iter()
                .all(|line| line.section != Some("changelog")),
            "dnl-consumed changelog is not a section"
        );
    }

    #[test]
    fn plain_empty_separator_and_dnl_edges_refuse() {
        for form in [
            "%define e %define foo bar\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e %global foo bar\n%e %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e %undefine foo\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e(x) %{e:%1}\n%{e:} %if 0\n%package sub\nSummary: sub\n%endif\n",
        ] {
            let (_, package, _) = hazards(&spec(form));
            assert!(package, "package hazard for {form:?}");
        }
        // VT/FF/CR are not definition separators: the
        // definition does not take effect in rpm, so the
        // earlier taint stands.
        for sep in ["\u{b}", "\u{c}", "\r"] {
            let form = format!("%define oldlog %changelog\n%undefine{sep}oldlog\n%oldlog\n- old\n");
            let (changelog, _, _) = hazards(&spec(&form));
            assert!(changelog, "separator {sep:?} undefine inert");
            let form =
                format!("%define oldlog %changelog\n%define{sep}oldlog clean\n%oldlog\n- old\n");
            let (changelog, _, _) = hazards(&spec(&form));
            assert!(changelog, "separator {sep:?} define inert");
        }
        // Glued conditional %dnl does not consume; indented
        // %dnl in a section body does.
        let (changelog, _, _) = hazards(&spec("%?foo%dnl x \\\n%changelog\n- old\n"));
        assert!(changelog, "uncertain glued conditional dnl refuses");
        let text = spec("%description\ndemo\n  %dnl x \\\n%package sub\nSummary: sub\n");
        assert!(
            scan_spec(&text).package_headers.is_empty(),
            "indented dnl consumes"
        );
    }

    #[test]
    fn separator_dnl_and_depth_edges_refuse() {
        for form in [
            "%define oldlog %changelog\n%undefine oldlog\u{b}extra\n%oldlog\n- old\n",
            "%define oldlog %changelog\n%undefine oldlog:extra\n%oldlog\n- old\n",
            "%define oldlog %changelog\n%{undefine:oldlog }\n%oldlog\n- old\n",
            "%define oldlog %changelog\n%{undefine: oldlog}\n%oldlog\n- old\n",
            "%define oldlog %changelog\n%{define oldlog clean}\n%oldlog\n- old\n",
            "%define oldlog %changelog\n%{define\toldlog clean}\n%oldlog\n- old\n",
        ] {
            let (changelog, _, _) = hazards(&spec(form));
            assert!(changelog, "changelog hazard for {form:?}");
        }
        // %dnl glued to literal text or in a comment consumes
        // exactly one continuation line.
        for form in [
            "%description\nfoo%dnl x \\\n%package sub\nSummary: sub\n",
            "#%dnl x \\\n%package sub\nSummary: sub\n",
            "# foo%dnl x \\\n%package sub\nSummary: sub\n",
        ] {
            assert!(
                scan_spec(&spec(form)).package_headers.is_empty(),
                "dnl consumes for {form:?}"
            );
        }
        let text = spec("%description\nfoo %dnl x \\\nbar \\\n%changelog\n- old\n");
        assert!(
            scan_spec(&text)
                .lines
                .iter()
                .any(|line| line.section == Some("changelog")),
            "dnl eats exactly one continuation line"
        );
        // Deep empty chain refuses instead of recursing.
        let mut form = String::new();
        for i in 0..200 {
            form.push_str(&format!("%define e{i} %{{e{}}}\n", i + 1));
        }
        form.push_str("%define e200 %{nil}\n%{e0} %if 0\n%package sub\nSummary: sub\n%endif\n");
        let (_, package, _) = hazards(&spec(&form));
        assert!(package, "deep empty chain");
    }

    #[test]
    fn comment_space_define_and_glued_dnl_refuse() {
        for form in [
            "# %{define oldlog %changelog}\n%oldlog\n- old\n",
            "# %{global oldlog %changelog}\n%oldlog\n- old\n",
            "# %{echo:%{define oldlog %changelog}}\n%oldlog\n- old\n",
        ] {
            let (changelog, _, _) = hazards(&spec(form));
            assert!(changelog, "changelog hazard for {form:?}");
        }
        let (_, _, include) = hazards(&spec("# %{load macros.file}\n"));
        assert!(include, "comment space load");
        for form in [
            "%{echo:foo}%dnl x \\\n%changelog\n- old\n",
            "%{warn:foo}%dnl x \\\n%changelog\n- old\n",
            "%define e(x) %{nil}\n%{e:foo}%dnl x \\\n%changelog\n- old\n",
        ] {
            let text = spec(form);
            assert!(
                scan_spec(&text)
                    .lines
                    .iter()
                    .any(|line| line.section == Some("changelog")),
                "glued empty dnl does not consume for {form:?}"
            );
        }
        // Parametric empty chain depth refuses.
        let mut form = String::new();
        for i in 0..200 {
            form.push_str(&format!("%define e{i}(x) %{{e{}:%1}}\n", i + 1));
        }
        form.push_str("%define e200(x) %{nil}\n%{e0:} %if 0\n%package sub\nSummary: sub\n%endif\n");
        let (_, package, _) = hazards(&spec(&form));
        assert!(package, "parametric deep empty chain");
    }

    #[test]
    fn empty_dnl_directive_and_depth_siblings_refuse() {
        for form in [
            "%define e(x) %1\n%{e:%{e:%{nil}}} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%- %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%{nil} %{lower:} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%{nil} %{expand:%{nil}} %if 0\n%package sub\nSummary: sub\n%endif\n",
        ] {
            let (_, package, _) = hazards(&spec(form));
            assert!(package, "package hazard for {form:?}");
        }
        // %dnl over a directive/definition line refuses.
        for form in [
            "%description\ndemo\n  %dnl x \\\n%if 0\n%package sub\nSummary: sub\n%endif\n",
            "%description\nfoo %dnl x \\\n%define oldlog %changelog\n%oldlog\n- old\n",
            "# foo %dnl x \\\n%global oldlog %changelog\n%oldlog\n- old\n",
        ] {
            let (changelog, package, _) = hazards(&spec(form));
            assert!(changelog || package, "hazard for {form:?}");
        }
        let (_, _, include) = hazards(&spec("%description\ndemo\n  %dnl x \\\n%include file\n"));
        assert!(include, "indented dnl over include");
        // Can-be-empty glued %dnl consumes: following line is
        // body text, not a section.
        let text = spec(
            "%define e foo\n%if 0\n%define e %{nil}\n%endif\n%files\n/usr/bin/demo\n%{e} %dnl x \\\n%changelog\n/usr/bin/other\n",
        );
        assert!(
            scan_spec(&text)
                .lines
                .iter()
                .all(|line| line.section != Some("changelog")),
            "uncertain-empty glued dnl consumes"
        );
        // Nested argument depth refuses instead of recursing.
        let mut form = String::from("%define e(x) %1\nSummary: ");
        for _ in 0..200 {
            form.push_str("%{e:");
        }
        form.push_str("%{nil}");
        for _ in 0..200 {
            form.push('}');
        }
        form.push('\n');
        let (changelog, package, _) = hazards(&spec(&form));
        assert!(changelog || package, "nested depth hazard");
    }

    #[test]
    fn percent_minus_dnl_sequence_and_depth_siblings_refuse() {
        for form in [
            "%-%changelog\n- old\n",
            "%{nil}%-%changelog\n- old\n",
            "%define oldlog %changelog\n%-%oldlog\n- old\n",
        ] {
            let (changelog, _, _) = hazards(&spec(form));
            assert!(changelog, "changelog hazard for {form:?}");
        }
        for form in [
            "%-%package sub\nSummary: sub\n",
            "%define subpkg %package sub\n%-%subpkg\n",
        ] {
            let (_, package, _) = hazards(&spec(form));
            assert!(package, "package hazard for {form:?}");
        }
        // %dnl continuation executes definitions/loads/setters
        // anywhere on the next line.
        for form in [
            "%description\nfoo %dnl x \\\n%{define:oldlog %changelog}\n%oldlog\n- old\n",
            "%description\nfoo %dnl x \\\n# %define oldlog %changelog\n%oldlog\n- old\n",
            "%description\nfoo %dnl x \\\nfoo %define oldlog %changelog\n%oldlog\n- old\n",
            "%define setter %{define:oldlog %changelog}\n%description\nfoo %dnl x \\\n%setter\n%oldlog\n- old\n",
            concat!("%description\n  %dnl x \\\n  %in%{nil}clu", "de file\n"),
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        // Must-empty glued sequences do not consume.
        for form in [
            "%define e %{nil}\n%files\n/usr/bin/demo\n%{nil}%{e} %dnl x \\\n%changelog\n- old\n",
            "%define e %{nil}\n%files\n/usr/bin/demo\n%-%{e} %dnl x \\\n%changelog\n- old\n",
            "%files\n/usr/bin/demo\n%-%-%dnl x \\\n%changelog\n- old\n",
        ] {
            let text = spec(form);
            assert!(
                scan_spec(&text)
                    .lines
                    .iter()
                    .any(|line| line.section == Some("changelog")),
                "must-empty sequence does not consume for {form:?}"
            );
        }
        // Whitespace-only and %verbose expansions consume.
        for form in [
            "%define e(x) %1\n%files\n/usr/bin/demo\n%{e: }%dnl x \\\n%changelog\n/usr/bin/other\n",
            "%files\n/usr/bin/demo\n%verbose%dnl x \\\n%changelog\n/usr/bin/other\n",
        ] {
            let text = spec(form);
            assert!(
                scan_spec(&text)
                    .lines
                    .iter()
                    .all(|line| line.section != Some("changelog")),
                "non-empty glued dnl consumes for {form:?}"
            );
        }
        // Multibyte glue does not panic.
        let _ = hazards(&spec(
            "%{nil}\u{a0}%if 0\n%package sub\nSummary: sub\n%endif\n",
        ));
        // Branching bodies judge without exponential blowup.
        let mut form = String::from("%define e0 %{nil}\n");
        for i in 1..30 {
            form.push_str(&format!("%define e{i} %{{e{}}}%{{e{}}}\n", i - 1, i - 1));
        }
        form.push_str("%{e29} %if 0\n%package sub\nSummary: sub\n%endif\n");
        let (_, package, _) = hazards(&spec(&form));
        assert!(package, "branching empty body");
    }

    #[test]
    fn dnl_deep_cache_param_crlf_and_multibyte_siblings_refuse() {
        for form in [
            "%define setter %{define:oldlog %changelog}\n%description\nfoo %dnl x \\\n%{echo:%setter}\n%oldlog\n- old\n",
            "%description\nfoo %dnl x \\\n%{define oldlog %changelog}\n%oldlog\n- old\n",
            "%description\nfoo %dnl x \\\n%{lua:rpm.define('oldlog %changelog')}\n%oldlog\n- old\n",
            "%{undefine:foo} %dnl x \\\n%include file\n",
            "%define setter %{undefine:foo}\n%setter %dnl x \\\n%include file\n",
            "%undefine foo %dnl x \\\n%{nil} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        let form = "%define a %{x}\n%define x %{a}\n%if %{?foo}\n%define x %{nil}\n%endif\nURL: %{x}\n%{a} %if 0\n%package sub\nSummary: sub\n%endif\n";
        let (_, package, _) = hazards(&spec(form));
        assert!(package, "empty cache poisoning");
        let text = spec(
            "%define e %1\n%files\n/usr/bin/demo\n%{e} %dnl x \\\n%changelog\n/usr/bin/other\n",
        );
        assert!(
            scan_spec(&text)
                .lines
                .iter()
                .all(|line| line.section != Some("changelog")),
            "param reference literal in plain body"
        );
        let text = spec("%description\nfoo %dnl x \\\r\n%changelog\n- old\n");
        assert!(
            scan_spec(&text)
                .lines
                .iter()
                .any(|line| line.section == Some("changelog")),
            "CRLF continuation does not consume"
        );
        for form in [
            "Summary: %(\u{a0}\n",
            "Summary: %[\u{a0}\n",
            "# %{define oldlog \u{a0}\n",
        ] {
            let _ = hazards(&spec(form));
        }
        let mut form = String::from("Summary: ");
        for _ in 0..40 {
            form.push_str("%{lower:");
        }
        form.push('x');
        for _ in 0..40 {
            form.push('}');
        }
        form.push('\n');
        let _ = hazards(&spec(&form));
    }

    #[test]
    fn dnl_literal_line_nested_undefine_param_and_newline_siblings_refuse() {
        for form in [
            "%define setter %{define:oldlog %changelog}\n%description\nfoo %dnl x \\\n%description %{echo:%setter}\n%oldlog\n- old\n",
            "%description\nfoo %dnl x \\\n%{echo:%define oldlog %changelog}\n%oldlog\n- old\n",
            "%{echo:%{undefine:foo}} %dnl x \\\n%include file\n",
            "%define setter %{undefine:foo}\n%{?bar:%setter} %dnl x \\\n%include file\n",
            "%define e x \\\n%{nil}\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e x \\\n%{nil}\n%{e} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        let form = "%define x(y) %{a}\n%define a %{x:}\n%if %{?foo}\n%define x(y) %{nil}\n%endif\nURL: %{x:}\n%{a} %if 0\n%package sub\nSummary: sub\n%endif\n";
        let (_, package, _) = hazards(&spec(form));
        assert!(package, "parametric cache poisoning");
        let form =
            "%define e(x) %{lower:%1}\n%{nil} %{e:} %if 0\n%package sub\nSummary: sub\n%endif\n";
        let (_, package, _) = hazards(&spec(form));
        assert!(package, "transforming param empty");
        let text = spec(
            "%define e %1\n%files\n/usr/bin/demo\n%{e:}%dnl x \\\n%changelog\n/usr/bin/other\n",
        );
        assert!(
            scan_spec(&text)
                .lines
                .iter()
                .all(|line| line.section != Some("changelog")),
            "plain body colon arg param literal"
        );
        let (changelog, package, include) = hazards(&spec(
            "%description\nfoo %dnl x \\\nfoo %{lower:HELLO}\n%changelog\n- old\n",
        ));
        assert_eq!((changelog, package, include), (false, false, false));
        let mut form = String::from("Summary: ");
        for _ in 0..2000 {
            form.push_str("%{lower:");
        }
        form.push('x');
        for _ in 0..2000 {
            form.push('}');
        }
        form.push('\n');
        let _ = hazards(&spec(&form));
    }

    #[test]
    fn newline_dynamic_dnl_register_empty_prefix_and_param_siblings_refuse() {
        for form in [
            "%define f x \\\n%{nil}\n%define e %{f}\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define f x\n%define e %{f}\n%define f x \\\n%{nil}\n%{e} %include file\n",
            "%define e x \\\n%{nil}\n%{e} %{nil} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%description\nfoo %dnl x \\\n%{echo:%define e %{nil}}\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define f(y) %1\n%define e(x) %{f:%1}\n%{e:} %if 0\n%package sub\nSummary: sub\n%endif\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        // Must-empty prefix %dnl does not consume: the next
        // line scans as written.
        for form in [
            "%{nil} %dnl x \\\n%if 0\n%package sub\nSummary: sub\n%endif\n",
            "%- %dnl x \\\n%if 0\n%package sub\nSummary: sub\n%endif\n",
        ] {
            assert_eq!(
                scan_spec(&spec(form)).package_headers,
                vec![PackagePresence::Absent],
                "empty prefix dnl does not consume for {form:?}"
            );
        }
        let text = spec("%undefine foo %dnl x \\\n%changelog\n- old\n");
        assert!(
            scan_spec(&text)
                .lines
                .iter()
                .any(|line| line.section == Some("changelog")),
            "undefine prefix dnl does not consume"
        );
        // Plain %1 body is not empty: no over-refusal.
        let (changelog, package, include) = hazards(&spec(
            "%define e %1\n%{e} %if 1\n%description\ndemo\n%endif\n",
        ));
        assert_eq!((changelog, package, include), (false, false, false));
        // Clean literal include under consuming dnl passes.
        let (changelog, package, include) = hazards(&spec(
            "%description\nfoo %dnl x \\\n%include file\n%changelog\n- old\n",
        ));
        assert_eq!((changelog, package, include), (false, false, false));
        // Undefine clears caches.
        let (changelog, package, include) = hazards(&spec(
            "%define e %{nil}\nURL: %{e}\n%{undefine:e}\n%{e} %if 1\n%description\ndemo\n%endif\n",
        ));
        assert_eq!((changelog, package, include), (false, false, false));
    }

    #[test]
    fn defining_macro_newline_wrapper_and_dnl_clean_siblings() {
        for form in [
            "%define setter %{define:e %{nil}}\n%setter\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define setter %{define:e %{nil}}\nSummary: %{echo:%setter}\n%{e} %include file\n",
            "%define setter %{define:e %{nil}}\n# %setter\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e x \\\n%{nil}\nfoo %{expand:%{e}} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define e x \\\n%{nil}\nfoo %{lower:%{e}} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        // Clean section text under consuming %dnl passes.
        for form in [
            "%description\nfoo %dnl x \\\n%package sub\nSummary: sub\n%changelog\n- old\n",
            "%define oldlog %changelog\n%description\nfoo %dnl x \\\n%oldlog\n%changelog\n- old\n",
        ] {
            assert_eq!(hazards(&spec(form)), (false, false, false), "{form:?}");
        }
        // Param arity over-refusal controls.
        let (changelog, package, include) = hazards(&spec(
            "%define e(x) %2\n%{e:} %if 1\n%description\ndemo\n%endif\n",
        ));
        assert_eq!((changelog, package, include), (false, false, false));
    }

    #[test]
    fn defining_scope_newline_body_wrapper_and_star_siblings() {
        for form in [
            "%define setter(x) %{global:e %*}\n%{setter:%{nil}}\n%{e} %include file\n",
            "%define setter(x) %{global:e %1}\n%{setter:%{nil}}\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
            "%define f x \\\n%{nil}\n%define g %{expand:%{f}}\nfoo %{g} %include file\n",
            "%define e x \\\n%{nil}\n%{e} %inc%{nil}lude file\n",
            "%define e(x) %*\n%{e} %if 0\n%package sub\nSummary: sub\n%endif\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        // Branching defining bodies register once.
        let mut form = String::from("%define s0 %{define:e0 %{nil}}\n");
        for i in 1..25 {
            form.push_str(&format!(
                "%define s{i} %{{s{}}}%{{s{}}}%{{define:e{i} %{{nil}}}}\n",
                i - 1,
                i - 1
            ));
        }
        form.push_str("%s24\n%description\ndemo\n");
        let _ = hazards(&spec(&form));
    }

    #[test]
    fn defining_state_newline_argument_and_star_star_siblings() {
        for form in [
            "%define setter %{define:e %{nil}}\n%setter\n%undefine e\n%setter\n%{e} %include file\n",
            "%define use(x) %1\n%define f x \\\n%{nil}\nfoo %{use:%{f}} %include file\n",
            "%define e x \\\n%{nil}\n%description\n# foo %{e} %include file\n",
            "%define e(x) %**\n%{e} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        // Parametric local define does not persist.
        let (changelog, package, include) = hazards(&spec(
            "%define setter(x) %{define:e %{nil}}\n%{setter:foo}\n%{e} %if 1\n%description\ndemo\n%endif\n",
        ));
        assert_eq!((changelog, package, include), (false, false, false));
    }

    #[test]
    fn first_definition_plain_setter_and_newline_following_siblings() {
        for form in [
            "%define g %{e}\n%{g} %include file\n%define e %{nil}\n%{g} %include file\n",
            "%define setter(x) %{global:e %*}\n%setter %{nil}\n%{e} %include file\n",
            "%define setter %{global:e %%{nil}}\n%setter\n%{e} %include file\n",
            "%define e x \\\n%{nil}\nfoo %{e} %{?foo:%include file}\n",
            "%define use(x) %1\n%define e x \\\n%{nil}\nfoo %{e} %{use:%include file}\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn transitive_cache_plain_memo_and_comment_wrapper_siblings() {
        for form in [
            "%define h %{e}\n%define g %{h}\n%{g} %include file\n%define e %{nil}\n%{g} %include file\n",
            "%define use(x) %1\n%define g %{use:%{e}}\n%{g} %include file\n%define e %{nil}\n%{g} %include file\n",
            "%define setter(x) %{global:e %*}\n%setter foo\n%setter %{nil}\n%{e} %include file\n",
            "%define e x \\\n%{nil}\n%description\n# foo %{expand:%{e}} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn references_redefinition_and_nonparametric_substitution_siblings() {
        let form = "%define e %{nil}\n%define g %{e}\n%{g} %include file\n%define e %{f}\n%define f %{nil}\n%{g} %include file\n";
        let (changelog, package, include) = hazards(&spec(form));
        assert!(changelog || package || include, "hazard for {form:?}");
        // Non-parametric following text is not substituted.
        let (changelog, package, include) = hazards(&spec(
            "%define setter %{global:e %1}\n%setter %{nil}\n%{e} %if 1\n%description\ndemo\n%endif\n",
        ));
        assert_eq!((changelog, package, include), (false, false, false));
    }

    #[test]
    fn option_setter_and_comment_negation_siblings() {
        for form in [
            "%define setter(a) %{global:e %-a}\n%{setter:-a x}\n%{setter:x}\n%{e} %include file\n",
            "%define e x \\\n%{nil}\n%description\n# foo %{!?undef:%{e}} %include file\n",
            "%define e x \\\n%{nil}\n%description\n# foo %{?nil:%{e}} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn option_definedness_and_following_siblings() {
        // Bypass forms: hazard expected.
        for form in [
            "%define setter(A) %{global:e %-A}\n%setter -A\n%setter\n%{e} %include file\n",
            "%define setter(a) %{global:e %-a*}\n%setter -a\n%{e} %include file\n",
            "%define setter %{global:e %-a}\n%setter -a x\n%{e} %include file\n",
            "# %{?nil:%{define:e %{nil}}}\n%{e} %include file\n",
            "# %{?verbose:%{define:e %{nil}}}\n%{e} %include file\n",
            "# %{?dnl:%{define:e %{nil}}}\n%{e} %include file\n",
            "%define e x \\\n%{nil}\n%description\n# foo %{?_prefix:%{e}} %include file\n",
            "%define e x \\\n%{nil}\n%description\n# foo %{!?include:%{e}} %include file\n",
            "%define e() x \\\n%1\n%{e:%{nil}}%package sub\n",
            "%define setter() %{global:e %{1}}\n%setter x\n%{setter %{nil}}\n%{e} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        // Clean forms: no hazard expected.
        for form in [
            "%define setter(a) %{global:e %-a}\n%setter\n%setter -a\n%{e} %include file\n",
            "%define setter(a:) %{global:e %-a}\n%setter\n%setter -a x\n%{e} %include file\n",
            "%define setter(ab:) %{global:e %-b}\n%setter\n%setter -ab x\n%{e} %include file\n",
            "%define setter() %{global:e %{#}}\n%setter\n%{e} %include file\n",
            "%define e %{nil}\n%{expand:%{undefine:e}}\n%{e} %include file\n",
            "%define e x \\\n%{nil}\n%description\n# foo %{!?_prefix:%{e}} %include file\n",
            "%define e x \\\n%{nil}\n%description\n# foo %{?include:%{e}} %include file\n",
            "%define e x \\\n%{nil}\n%{e} %{nil:%include file}\n",
            "%define e x \\\n%{nil}\n%{e} %package sub\n",
            "%define e x \\\n%{nil}\n%{e}\t%package sub\n",
            "%define e() x \\\n%1\n%{e:y}%package sub\n",
            "%define e %{nil}\n%undefine e extra\n%{e} %include file\n",
            "%define e(x) %*\n%{e:foo} %include file\n",
            "%define e %*\n%{e:foo} %include file\n",
            "%define e() %**\n%{e:foo} %include file\n",
        ] {
            assert_eq!(hazards(&spec(form)), (false, false, false), "{form:?}");
        }
    }

    #[test]
    fn getopt_state_memo_and_definedness_siblings() {
        for form in [
            "%define m(a) %*\n%{m:-a} %include file\n",
            "%define m(a:) %*\n%{m:-a x} %include file\n",
            "%define m(a) %-a*\n%{m:-a} %include file\n",
            "%define m(a) %{-a*}\n%{m:-a} %include file\n",
            "%define m(a:) %-x\n%{m:-ax} %include file\n",
            "%define m(a:b) %-b\n%{m:-a -b} %include file\n",
            "%define setter(a) %{global:e %{-a}}\n%setter -a\n%setter\n%{e} %include file\n",
            "%define setter(a) %{global:e %{?-a:x}}\n%setter -a\n%setter\n%{e} %include file\n",
            "%define setter(a) %{global:e %{!?-a:x}}\n%setter\n%setter -a\n%{e} %include file\n",
            "%define setter() %{global:e %{1}}\n%setter x\n%{setter:}\n%{e} %include file\n",
            "%define e x \\\n%{nil}\n%description\n# foo %{!?epoch:%{e}} %include file\n",
            "%undefine _prefix\n%define e x \\\n%{nil}\n%description\n# foo %{?_prefix:%{e}} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        // Name is undefined before its tag, defined after.
        let pre_tag = "%define e x \\\n%{nil}\n# foo %{!?name:%{e}} %include file\nName: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n";
        let scan = scan_spec(pre_tag);
        assert!(
            scan.lines.iter().any(|line| line.hazards.include),
            "pre-tag negated name escape"
        );
        for form in [
            "%define m(a) %-a\n%{m:-a} %include file\n",
            "%define m(a:) %-a*\n%{m:-a x} %include file\n",
            "%define e %{nil}\n%{discard:%{undefine:e}}\n%{?e:%include file}\n",
            "%if 0\n%define e %{nil}\n%endif\n%{?e:%include file}\n",
            "%if 1\n%define e %{nil}\n%endif\n%{!?e:%include file}\n",
        ] {
            assert_eq!(hazards(&spec(form)), (false, false, false), "{form:?}");
        }
    }

    #[test]
    fn brace_getopt_definedness_class_and_dead_tag_siblings() {
        for form in [
            "%define m(a) %-a\n%{m:x -a} %include file\n",
            "%define m(a:) %*\n%{m:-a -- x} %include file\n",
            "%define m(a:) %*\n%{m:-a 'x y'} %include file\n",
            "%define m(a) %*\n%define outer(a) %{m:%-a}\n%{outer:-a} %include file\n",
            "# %{?define:%{define:e %{nil}}}\n%{e} %include file\n",
            "%{?global:%{define:e %{nil}}}\n%{e} %include file\n",
            "%package sub\nSummary: sub\n%define e x \\\n%{nil}\n%description sub\n# foo %{?buildroot:%{e}} %include file\n",
            "%description\n%undefine buildroot\n%define e x \\\n%{nil}\n# foo %{!?buildroot:%{e}} %include file\n",
            "%if 0\nEpoch: 1\n%endif\n%{!?epoch:%{define:e %{nil}}}\n%{e} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        for form in [
            "%define m(a) %-a\n%{m:-a} %include file\n",
            "%define m(a:) %-a*\n%{m:-a x} %include file\n",
            "%{discard:foo} %include file\n",
        ] {
            assert_eq!(hazards(&spec(form)), (false, false, false), "{form:?}");
        }
    }

    #[test]
    fn plain_inner_stack_definedness_and_dashdash_siblings() {
        for form in [
            "%define m(a) %-a\n%define outer(a) %m x\n%description\n%{outer:-a} %include file\n",
            "%define m(a) %*\n%define outer(a) %m -a\n%description\n%{outer:x} %include file\n",
            "%define m(a) %*\n%{m:--} %include file\n",
            "%description\n%undefine name\n%{!?name:%{define:e %{nil}}}\n%{e} %include file\n",
            "%if %{?foo}\n%define e %{nil}\n%endif\n%undefine e\n%{?e:%include file}\n",
            "%if %{?foo}\n%undefine name\n%endif\n%define e x \\\n%{nil}\n%description\n# foo %{?name:%{e}} %include file\n",
            "%description\n%define buildroot x\n%undefine buildroot\n%define e x \\\n%{nil}\n# foo %{?buildroot:%{e}} %include file\n",
            "%undefine _prefix\n%undefine _prefix\n%define e x \\\n%{nil}\n%description\n# foo %{!?_prefix:%{e}} %include file\n",
            "%define _smp_mflags x\n%undefine _smp_mflags\n%define e x \\\n%{nil}\n%description\n# foo %{?_smp_mflags:%{e}} %include file\n",
            "%if %{?foo}\nEpoch: 1\n%endif\n%description\n%{!?epoch:%{define:e %{nil}}}\n%{e} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        for form in [
            "%define m(a) %-a\n%define outer(a) %m -a\n%description\n%{outer:-a} %include file\n",
            "%define m(a) %-a\n%define outer(a) %m -a\n%description\n%{outer:-a} %include file\n",
        ] {
            assert_eq!(hazards(&spec(form)), (false, false, false), "{form:?}");
        }
    }

    #[test]
    fn macro_stack_levels_and_underlying_depth_siblings() {
        for form in [
            "%define foo x\n%define foo x\n%undefine foo\n%{?foo:%{define:e %{nil}}}\n%{e} %include file\n",
            "%define _prefix %{nil}\n%define _prefix x\n%undefine _prefix\n%{_prefix} %include file\n",
            "%description\n%undefine suse_version\n%{!?suse_version:%{define:e %{nil}}}\n%{e} %include file\n",
            "%undefine _sysconfdir\n%undefine _sysconfdir\n%define e x \\\n%{nil}\n%description\n# foo %{?_sysconfdir:%{e}} %include file\n",
            "%define NAME x\n%undefine NAME\n%define e x \\\n%{nil}\n%description\n# foo %{?NAME:%{e}} %include file\n",
            "%define epoch x\n%undefine epoch\n%{!?epoch:%{define:e %{nil}}}\n%{e} %include file\n",
            "%undefine name\n%description\n%{!?name:%{define:e %{nil}}}\n%{e} %include file\n",
            "%undefine buildroot\n%description\n%define e x \\\n%{nil}\n# foo %{?buildroot:%{e}} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn conditional_uncertainty_registration_and_empty_builtin_siblings() {
        for form in [
            "%define foo x\n%if %{?bar}\n%define foo y\n%endif\n%undefine foo\n%description\n%{!?foo:%{define:e %{nil}}}\n%{e} %include file\n",
            "%define foo %{nil}\n%define foo x\n%if %{?bar}\n%undefine foo\n%endif\n%{foo} %include file\n",
            "%define epoch %{nil}\nEpoch: 1\n%undefine epoch\n%description\n%{epoch} %include file\n",
            "%description\n%undefine buildroot\n%files\n%{!?buildroot:%{define:e %{nil}}}\n%{e} %include file\n",
            "%define summary x\n%undefine summary\n%define e x \\\n%{nil}\n%description\n# foo %{?summary:%{e}} %include file\n",
            "%define setter %{define:foo x}\n%{setter}\n%{setter}\n%undefine foo\n%{?foo:%{define:e %{nil}}}\n%{e} %include file\n",
            "%description\n%{defined} %include file\n",
            "%description\n%{trace} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn possible_states_tag_inventory_and_whitespace_builtin_siblings() {
        for form in [
            "%define foo x\n%define foo %{nil}\n%if %{?bar}\n%undefine foo\n%endif\n%{foo} %include file\n",
            "%if %{?bar}\n%undefine _prefix\n%endif\n%define _prefix y\n%undefine _prefix\n%description\n%{!?_prefix:%{define:e %{nil}}}\n%{e} %include file\n",
            "Source1: demo.tar.gz\n%define SOURCE1 x\n%undefine SOURCE1\n%define e x \\\n%{nil}\n%description\n# foo %{?SOURCE1:%{e}} %include file\n",
            "%define buildarch %{nil}\nBuildArch: noarch\n%undefine buildarch\n%description\n%{buildarch} %include file\n",
            "%description\n%{defined:foo bar} %include file\n",
            "%description\n%{with: foo} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn buildarch_restart_source_normalisation_and_builtin_argument_siblings() {
        for form in [
            "%define foo %{nil}\nBuildArch: noarch\n%undefine foo\n%description\n%{foo} %include file\n",
            "BuildArch: noarch\n%description\n%{!?buildarch:%{define:e %{nil}}}\n%{e} %include file\n",
            "Source: demo.tar.gz\n%define SOURCE0 x\n%undefine SOURCE0\n%define e x \\\n%{nil}\n%description\n# foo %{?SOURCE0:%{e}} %include file\n",
            "Source01: demo.tar.gz\n%define SOURCE1 x\n%undefine SOURCE1\n%define e x \\\n%{nil}\n%description\n# foo %{?SOURCE1:%{e}} %include file\n",
            "DistTag: .demo\n%define disttag x\n%undefine disttag\n%define e x \\\n%{nil}\n%description\n# foo %{?disttag:%{e}} %include file\n",
            "%description\n%{defined:%{foo}} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn restart_underlying_source_overflow_and_nil_siblings() {
        for form in [
            "%undefine _prefix\nBuildArch: x86_64\n%description\n%{!?_prefix:%{define:e %{nil}}}\n%{e} %include file\n",
            "BuildArch: x86_64\n%undefine _target_cpu\n%undefine _target_cpu\n%define e x \\\n%{nil}\n%description\n# foo %{?_target_cpu:%{e}} %include file\n",
            "%undefine nil\n%description\n%{!?nil:%{define:e %{nil}}}\n%{e} %include file\n",
            "Source2147483648: demo.tar.gz\n%description\n%{!?SOURCE2147483648:%{define:e %{nil}}}\n%{e} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn conditional_restart_replay_order_and_builtin_must_siblings() {
        for form in [
            "%undefine _prefix\n%if %{?bar}\nBuildArch: x86_64\n%endif\n%description\n%{!?_prefix:x} %include file\n",
            "%undefine nil\n%define nil x\nBuildArch: x86_64\n%undefine nil\n%description\n%{?nil:x} %include file\n",
            "%define foo %changelog\n%description\n%{expand:%{defined:foo }} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn spliced_tag_restart_uncertainty_survives_undefine() {
        for form in [
            "%define foo %{nil}\n%{nil}BuildArch: noarch\n%undefine foo\n%description\n%{foo} %include file\n",
            "%define foo %{nil}\nBuildArch%{nil}: noarch\n%undefine foo\n%description\n%{foo} %include file\n",
            "%define foo %{nil}\n%{echo:}BuildArch: noarch\n%undefine foo\n%description\n%{foo} %include file\n",
            "%define foo %{nil}\n%define discard BuildArch\n%{discard}: noarch\n%undefine foo\n%description\n%{foo} %include file\n",
            "%define foo %{nil}\n%define discard BuildArch: noarch\n%{discard}\n%undefine foo\n%description\n%{foo} %include file\n",
            "%define foo %{nil}\n%{nil}BuildArch: noarch\n%undefine foo\n%description\n%{?foo:%include file}\n",
            "%define foo %{nil}\n%{nil}BuildArch: noarch\n%undefine foo\n%description\n%{!?foo:%include file}\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn spliced_restart_definedness_survives_build_time_registration() {
        // rpmspec 4.20.1: the spliced tag expanding to
        // BuildArch restarts and duplicates the user level,
        // expanding to Name it does not. A pop before the
        // %package build-time registration and a pop of
        // that registration therefore leave definedness
        // open for every build-time name, in both
        // conditional directions, empty and must-be-empty
        // alike; without the pre-package pop the original
        // level certainly stands after one post-package
        // pop, a second post-package pop reopens it, and
        // pops on both sides twice leave it certainly
        // undefined.
        for name in ["buildroot", "_builddir", "_buildrootdir"] {
            let head = format!("%define {name} %{{nil}}\n%{{nil}}BuildArch: noarch\n");
            let package = "%package sub\nSummary: sub\n";
            for tail in [
                format!("%{{!?{name}:%include file}}\n"),
                format!("%{{?{name}:%include file}}\n"),
                format!("%{{{name}}} %include file\n"),
                format!("%{{{name}}}%dnl\n%include file\n"),
            ] {
                let form = format!(
                    "{head}%undefine {name}\n{package}%undefine {name}\n%description sub\n{tail}"
                );
                let (changelog, package_hazard, include) = hazards(&spec(&form));
                assert!(
                    changelog || package_hazard || include,
                    "hazard for {form:?}"
                );
            }
            // No pre-package pop, two post-package pops:
            // definedness is open again.
            for tail in [
                format!("%{{!?{name}:%include file}}\n"),
                format!("%{{?{name}:%include file}}\n"),
            ] {
                let form = format!(
                    "{head}{package}%undefine {name}\n%undefine {name}\n%description sub\n{tail}"
                );
                let (changelog, package_hazard, include) = hazards(&spec(&form));
                assert!(
                    changelog || package_hazard || include,
                    "hazard for {form:?}"
                );
            }
            // Controls: no pre-package pop and one
            // post-package pop is certainly defined, so
            // the negated conditional drops the include
            // and the positive keeps it; pops on both
            // sides twice is certainly undefined.
            let form = format!(
                "{head}{package}%undefine {name}\n%description sub\n%{{!?{name}:%include file}}\n"
            );
            assert_eq!(hazards(&spec(&form)), (false, false, false), "{form:?}");
            let form = format!(
                "{head}{package}%undefine {name}\n%description sub\n%{{?{name}:%include file}}\n"
            );
            assert!(hazards(&spec(&form)).2, "include for {form:?}");
            let form = format!(
                "{head}%undefine {name}\n{package}%undefine {name}\n%undefine {name}\n%description sub\n%{{?{name}:%include file}}\n"
            );
            assert_eq!(hazards(&spec(&form)), (false, false, false), "{form:?}");
            let form = format!(
                "{head}%undefine {name}\n{package}%undefine {name}\n%undefine {name}\n%description sub\n%{{!?{name}:%include file}}\n"
            );
            assert!(hazards(&spec(&form)).2, "include for {form:?}");
        }
        // Registration-level siblings: a conditional
        // pop, a local definition snapshot, a user
        // redefinition, a second spliced tag, and a
        // literal restart all move the same guaranteed
        // depth; none erases it.
        for form in [
            "%define buildroot %{nil}\n%{nil}BuildArch: noarch\n%ifarch noarch\n%undefine buildroot\n%endif\n%package sub\nSummary: sub\n%undefine buildroot\n%description sub\n%{!?buildroot:%include file}\n",
            "%define buildroot %{nil}\n%{nil}BuildArch: noarch\n%undefine buildroot\n%define m(x) %{define:buildroot x}%1\n%m y\n%package sub\nSummary: sub\n%undefine buildroot\n%description sub\n%{!?buildroot:%include file}\n",
            "%define buildroot %{nil}\n%{nil}BuildArch: noarch\n%undefine buildroot\n%package sub\nSummary: sub\n%undefine buildroot\n%define buildroot x\n%undefine buildroot\n%description sub\n%{!?buildroot:%include file}\n",
            "%define buildroot %{nil}\n%{nil}BuildArch: noarch\n%{nil}BuildArch: noarch\n%package sub\nSummary: sub\n%undefine buildroot\n%undefine buildroot\n%description sub\n%{!?buildroot:%include file}\n",
            "%define buildroot %{nil}\n%{nil}BuildArch: noarch\nBuildArch: noarch\n%package sub\nSummary: sub\n%undefine buildroot\n%undefine buildroot\n%undefine buildroot\n%description sub\n%{!?buildroot:%include file}\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
        // Literal restart control: two post-package pops
        // still leave a guaranteed level either way.
        let form = "%define buildroot %{nil}\n%{nil}BuildArch: noarch\nBuildArch: noarch\n%package sub\nSummary: sub\n%undefine buildroot\n%undefine buildroot\n%description sub\n%{!?buildroot:%include file}\n";
        assert_eq!(hazards(&spec(form)), (false, false, false), "{form:?}");
    }

    #[test]
    fn cr_depth_shadow_spliced_and_option_suffix() {
        // Syntactic nesting past the scanner depth budget
        // refuses conservatively in every recursive walk:
        // capture segments (conditional and parameter
        // values), generation arguments, and parametric
        // reachability. Shallow nesting is judged.
        let scanner = Scanner::new();
        let deep_conditional = format!("{}x{}", "%{?foo:".repeat(200), "}".repeat(200));
        assert!(scanner.capture_reaches_unmodelled(&deep_conditional));
        assert!(!scanner.capture_reaches_unmodelled("%{?foo:x}"));
        let deep_parameter = format!("{}x{}", "%{?-a:".repeat(200), "}".repeat(200));
        assert!(scanner.capture_reaches_unmodelled(&deep_parameter));
        let deep_argument = format!("{}x{}", "%{expand:".repeat(200), "}".repeat(200));
        assert_eq!(scanner.text_may_generate_replacement(&deep_argument), 2);
        assert_eq!(scanner.text_may_generate_replacement("%{expand:x}"), 0);
        assert!(scanner.text_reaches_parametric(&deep_argument, &mut Vec::new()));
        assert!(!scanner.text_reaches_parametric("%{expand:x}", &mut Vec::new()));
        // The space-suffix conditional option is the
        // parsed no-value positive form: substitution
        // appends the passed value exactly as the bare
        // and empty-colon spellings do (rpmspec 4.20.1).
        for form in ["%{?-a}", "%{?-a:}", "%{?-a }", "%{?-a  \t}", "%{?-a bar}"] {
            assert_eq!(
                substitute_params(form, "alias", Some("a:"), Some("-a foo"), true, false),
                "-a  foo",
                "conditional option no-value form {form:?}"
            );
        }
        // A conditional local shadow swept at scope exit
        // does not spend the guaranteed outer level:
        // definedness stands certain after the scope.
        assert_eq!(
            hazards(&spec(
                "%define inner %{nil}\n%define setter(x) %{?foo:%{define:inner y}}\n%description\n%setter y\n%{!?inner:%include file}\n%files\n"
            )),
            (false, false, false),
            "conditional local shadow keeps guaranteed outer"
        );
        // An unconditional definition after a spliced tag
        // earns its exemption before the spliced-tag
        // uncertainty: version stands defined.
        assert_eq!(
            hazards(&spec(
                "%{nil}Version: 2\n%define version x\n%{!?version:%include file}\n"
            )),
            (false, false, false),
            "defined after spliced tag stands"
        );
    }

    #[test]
    fn guaranteed_depth_provenance_before_spliced_tag() {
        // rpmspec 4.20.1: a conditional literal BuildArch
        // restart before the first spliced tag duplicates
        // the user level only in the branch-taken world,
        // so the guaranteed depth is the pre-restart
        // depth, not the duplicated level count. After
        // the %package build-time registration and two
        // pops definedness is open for every build-time
        // name; the same holds with no spliced tag at
        // all, where the build-time transition removes
        // the conditional-restart uncertainty mark.
        for name in ["buildroot", "_builddir", "_buildrootdir"] {
            let define = format!("%define {name} %{{nil}}\n");
            let condlit = "%if 0%{?foo}\nBuildArch: noarch\n%endif\n";
            let spliced = "%{nil}BuildArch: noarch\n";
            let package = "%package sub\nSummary: sub\n";
            let pop = format!("%undefine {name}\n");
            for tail in [
                format!("%{{!?{name}:%include file}}\n"),
                format!("%{{?{name}:%include file}}\n"),
                format!("%{{{name}}} %include file\n"),
                format!("%{{{name}}}%dnl\n%include file\n"),
            ] {
                for head in [
                    format!("{define}{condlit}{spliced}{package}{pop}{pop}"),
                    format!("{define}{condlit}{package}{pop}{pop}"),
                ] {
                    let form = format!("{head}%description sub\n{tail}");
                    let (changelog, package_hazard, include) = hazards(&spec(&form));
                    assert!(
                        changelog || package_hazard || include,
                        "hazard for {form:?}"
                    );
                }
            }
            // Siblings: %ifarch form, a pop between the
            // conditional restart and the spliced tag, a
            // user level between them, two conditional
            // restarts, and conditional then unconditional
            // restart all leave the same guaranteed depth.
            for head in [
                format!(
                    "{define}%ifarch x86_64\nBuildArch: noarch\n%endif\n{spliced}{package}{pop}{pop}"
                ),
                format!("{define}{condlit}{pop}{spliced}{package}{pop}"),
                format!("{define}{condlit}%define {name} x\n{spliced}{package}{pop}{pop}{pop}"),
                format!("{define}{condlit}{condlit}{spliced}{package}{pop}{pop}"),
                format!("{define}{condlit}BuildArch: noarch\n{spliced}{package}{pop}{pop}{pop}"),
            ] {
                let form = format!("{head}%description sub\n%{{!?{name}:%include file}}\n");
                let (changelog, package_hazard, include) = hazards(&spec(&form));
                assert!(
                    changelog || package_hazard || include,
                    "hazard for {form:?}"
                );
            }
            // Controls: one post-package pop still leaves
            // the guaranteed level, so the negated
            // conditional drops the include; an
            // unconditional restart before the spliced tag
            // doubles the guaranteed depth (two pops
            // certain, three open); a conditional restart
            // after the spliced tag hazards.
            let form = format!(
                "{define}{condlit}{spliced}{package}{pop}%description sub\n%{{!?{name}:%include file}}\n"
            );
            assert_eq!(hazards(&spec(&form)), (false, false, false), "{form:?}");
            let form = format!(
                "{define}BuildArch: noarch\n{spliced}{package}{pop}{pop}%description sub\n%{{!?{name}:%include file}}\n"
            );
            assert_eq!(hazards(&spec(&form)), (false, false, false), "{form:?}");
            for head in [
                format!("{define}BuildArch: noarch\n{spliced}{package}{pop}{pop}{pop}"),
                format!("{define}{spliced}{condlit}{package}{pop}{pop}"),
            ] {
                let form = format!("{head}%description sub\n%{{!?{name}:%include file}}\n");
                let (changelog, package_hazard, include) = hazards(&spec(&form));
                assert!(
                    changelog || package_hazard || include,
                    "hazard for {form:?}"
                );
            }
        }
    }

    #[test]
    fn alternative_setter_side_effect_provenance() {
        // rpmspec 4.20.1: a defining macro with
        // alternative bodies executes only the body the
        // branch world selected, so its define/undefine
        // side effects are conditional even when the
        // invocation itself is unconditional. After the
        // %package build-time registration and one pop,
        // definedness of every build-time name is open
        // for the define, undefine, local+global, plain,
        // and wrapper forms alike; a certain setter is
        // the control.
        for name in ["buildroot", "_builddir", "_buildrootdir"] {
            let package = "%package sub\nSummary: sub\n";
            let pop = format!("%undefine {name}\n");
            let tails = [
                format!("%{{!?{name}:%include file}}\n"),
                format!("%{{?{name}:%include file}}\n"),
                format!("%{{{name}}} %include file\n"),
                format!("%{{{name}}}%dnl\n%include file\n"),
            ];
            let alt_define = format!(
                "%define setter(x) %{{nil}}\n%if 0%{{?foo}}\n%define setter(x) %{{global:{name} %{{nil}}}}\n%endif\n"
            );
            for head in [
                format!("{alt_define}%{{setter:y}}\n{package}{pop}"),
                format!("{alt_define}%setter y\n{package}{pop}"),
                format!(
                    "%define setter(x) %{{nil}}\n%if 0%{{?foo}}\n%define setter(x) %{{define:{name} %{{nil}}}}%{{global:{name} %{{nil}}}}\n%endif\n%{{setter:y}}\n{package}{pop}"
                ),
                format!(
                    "%define setter %{{nil}}\n%if 0%{{?foo}}\n%define setter %{{global:{name} %{{nil}}}}\n%endif\n%setter\n{package}{pop}"
                ),
                format!(
                    "%define setter %{{nil}}\n%if 0%{{?foo}}\n%define setter %{{global:{name} %{{nil}}}}\n%endif\n%{{setter}}\n{package}{pop}"
                ),
                format!("{alt_define}%define wrap(x) %{{setter:%1}}\n%{{wrap:y}}\n{package}{pop}"),
                format!("{alt_define}%define wrap %{{setter:y}}\n%wrap\n{package}{pop}"),
                format!("{alt_define}%define wrap %{{setter:y}}\n%{{wrap}}\n{package}{pop}"),
                format!(
                    "%if 0%{{?foo}}\n%define setter(x) %{{global:{name} %{{nil}}}}\n%endif\n%{{setter:y}}\n{package}{pop}"
                ),
                format!(
                    "%define setter(x) %{{global:{name} %{{nil}}}}\n%if 0%{{?foo}}\n%undefine setter\n%endif\n%{{setter:y}}\n{package}{pop}"
                ),
            ] {
                for tail in &tails {
                    let form = format!("{head}%description sub\n{tail}");
                    let (changelog, package_hazard, include) = hazards(&spec(&form));
                    assert!(
                        changelog || package_hazard || include,
                        "hazard for {form:?}"
                    );
                }
            }
            // The undefine form: the name stands defined
            // in the branch-not-taken world and undefined
            // in the taken world after the pop, so both
            // conditional directions hazard. Its body is
            // non-empty, so the empty/must tails do not
            // apply to this form.
            let head = format!(
                "%define {name} x\n%define setter(x) %{{nil}}\n%if 0%{{?foo}}\n%define setter(x) %{{undefine:{name}}}\n%endif\n%{{setter:y}}\n{package}{pop}"
            );
            for tail in &tails[..2] {
                let form = format!("{head}%description sub\n{tail}");
                let (changelog, package_hazard, include) = hazards(&spec(&form));
                assert!(
                    changelog || package_hazard || include,
                    "hazard for {form:?}"
                );
            }
            // Controls: a certain setter defines in every
            // world, so the negated conditional drops the
            // include after the pop; a conditional-value
            // invocation and an invocation after %package
            // hazard.
            let form = format!(
                "%define setter(x) %{{global:{name} %{{nil}}}}\n%{{setter:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n"
            );
            assert_eq!(hazards(&spec(&form)), (false, false, false), "{form:?}");
            for form in [
                format!(
                    "{alt_define}%{{?foo:%{{setter:y}}}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n"
                ),
                format!(
                    "{alt_define}{package}%{{setter:y}}\n{pop}%description sub\n%{{!?{name}:%include file}}\n"
                ),
            ] {
                let (changelog, package_hazard, include) = hazards(&spec(&form));
                assert!(
                    changelog || package_hazard || include,
                    "hazard for {form:?}"
                );
            }
        }
    }

    #[test]
    fn uncertain_setter_side_effect_provenance() {
        // rpmspec 4.20.1: an uncertain defining macro
        // may have had its body replaced by a spliced or
        // generated tag registration, so its side effects
        // register as conditional; an unnumbered
        // source/patch registration whose index is
        // uncertain is likewise conditional. After the
        // %package build-time registration and one pop,
        // definedness of every build-time name is open
        // for the tag, source, patch, and summary
        // setters and both unnumbered directions alike.
        // Widening on the whole tag class is the
        // fail-closed form: an other-tag setter under a
        // spliced tag hazards too, though rpm defines
        // it in both worlds; an ordinary setter under
        // the same spliced tag is the certain control.
        for name in ["buildroot", "_builddir", "_buildrootdir"] {
            let package = "%package sub\nSummary: sub\n";
            let pop = format!("%undefine {name}\n");
            let tails = [
                format!("%{{!?{name}:%include file}}\n"),
                format!("%{{?{name}:%include file}}\n"),
                format!("%{{{name}}} %include file\n"),
                format!("%{{{name}}}%dnl\n%include file\n"),
            ];
            let setter =
                |macro_name: &str| format!("%define {macro_name}(x) %{{global:{name} %{{nil}}}}\n");
            for head in [
                format!(
                    "{}%{{nil}}Version: 2\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "%define version %{{global:{name} %{{nil}}}}\n%{{nil}}Version: 2\nSummary: x%version\n{package}{pop}"
                ),
                format!(
                    "{}%{{nil}}Source0: a.tar.gz\nSummary: x%{{SOURCE0:y}}\n{package}{pop}",
                    setter("SOURCE0")
                ),
                format!(
                    "{}%{{nil}}Patch0: a.patch\nSummary: x%{{PATCH0:y}}\n{package}{pop}",
                    setter("PATCH0")
                ),
                format!(
                    "{}%{{nil}}Summary: s\nSummary: x%{{summary:y}}\n{package}{pop}",
                    setter("summary")
                ),
                format!(
                    "{}%{{nil}}Version: 2\n%define wrap %{{version:y}}\n%wrap\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{}%{{nil}}Version: 2\n# %{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "%define foo \\\nVersion: 2\n{}Summary: x%{{foo}}%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "%define foo \\\nSource0: a.tar.gz\n{}Summary: x%{{foo}}\nSummary: x%{{SOURCE0:y}}\n{package}{pop}",
                    setter("SOURCE0")
                ),
                format!(
                    "{}%if 0%{{?foo}}\nSource0: a.tar.gz\n%endif\nSource: b.tar.gz\nSummary: x%{{SOURCE1:y}}\n{package}{pop}",
                    setter("SOURCE1")
                ),
                format!(
                    "{}%if 0%{{?foo}}\nPatch0: a.patch\n%endif\nPatch: b.patch\nSummary: x%{{PATCH1:y}}\n{package}{pop}",
                    setter("PATCH1")
                ),
                format!(
                    "{}Source%{{nil}}5: a.tar.gz\nSource: b.tar.gz\nSummary: x%{{SOURCE0:y}}\n{package}{pop}",
                    setter("SOURCE0")
                ),
                format!(
                    "{}Source%{{nil}}0: a.tar.gz\nSource: b.tar.gz\nSummary: x%{{SOURCE1:y}}\n{package}{pop}",
                    setter("SOURCE1")
                ),
                format!(
                    "{}%{{nil}}Name: demo\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
            ] {
                for tail in &tails {
                    let form = format!("{head}%description sub\n{tail}");
                    let (changelog, package_hazard, include) = hazards(&spec(&form));
                    assert!(
                        changelog || package_hazard || include,
                        "hazard for {form:?}"
                    );
                }
            }
            // Controls: a setter defined or redefined
            // unconditional after the spliced tag executes
            // certainly, so the negated conditional drops
            // the include after the pop; a literal tag
            // after the setter replaces it certainly, so
            // the positive conditional drops it instead.
            for form in [
                format!(
                    "%{{nil}}Version: 2\n{}Summary: x%{{version:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("version")
                ),
                format!(
                    "{}%{{nil}}Version: 2\n{}Summary: x%{{version:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("version"),
                    setter("version")
                ),
            ] {
                assert_eq!(hazards(&spec(&form)), (false, false, false), "{form:?}");
            }
            let form = format!(
                "{}Version: 2\nSummary: x%{{version:y}}\n{package}{pop}%description sub\n%{{?{name}:%include file}}\n",
                setter("version")
            );
            assert_eq!(hazards(&spec(&form)), (false, false, false), "{form:?}");
            let form = format!(
                "{}%{{nil}}Name: demo\nSummary: x%{{setter:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                setter("setter")
            );
            assert_eq!(hazards(&spec(&form)), (false, false, false), "{form:?}");
        }
    }

    #[test]
    fn uncertain_setter_provenance_lifetime_and_coverage() {
        // rpmspec 4.20.1: the exemption a tag/source/patch
        // setter earns by being defined unconditional after
        // an unmodelled spliced tag lasts only until a later
        // event may replace its body -- a generated tag, an
        // uncertain sourcelist/patchlist entry, or an
        // uncertain-index unnumbered registration landing on
        // it. Generation and uncertain-index taint reach
        // tracked SOURCE/PATCH names beyond index 0 and the
        // computed index alike. A setter defined or
        // redefined unconditional after the replacement
        // event stands certain again. Widening is
        // fail-closed for the whole tag class: a generated
        // other-tag hazards though rpm executes the setter
        // body in both worlds.
        for name in ["buildroot", "_builddir", "_buildrootdir"] {
            let package = "%package sub\nSummary: sub\n";
            let pop = format!("%undefine {name}\n");
            let tails = [
                format!("%{{!?{name}:%include file}}\n"),
                format!("%{{?{name}:%include file}}\n"),
                format!("%{{{name}}} %include file\n"),
                format!("%{{{name}}}%dnl\n%include file\n"),
            ];
            let setter =
                |macro_name: &str| format!("%define {macro_name}(x) %{{global:{name} %{{nil}}}}\n");
            let generation = |tag: &str| format!("%define foo \\\n{tag}\nSummary: x%{{foo}}\n");
            let spliced = "%{nil}Name: demo\n";
            for head in [
                format!(
                    "{spliced}{}{}Summary: x%{{version:y}}\n{package}{pop}",
                    setter("version"),
                    generation("Version: 2")
                ),
                format!(
                    "{spliced}%define version %{{global:{name} %{{nil}}}}\n{}Summary: x%version\n{package}{pop}",
                    generation("Version: 2")
                ),
                format!(
                    "{spliced}{}{}%define wrap %{{version:y}}\n%wrap\n{package}{pop}",
                    setter("version"),
                    generation("Version: 2")
                ),
                format!(
                    "{spliced}{}{}# %{{version:y}}\n{package}{pop}",
                    setter("version"),
                    generation("Version: 2")
                ),
                format!(
                    "{spliced}{}{}Summary: x%{{expand:%{{version:y}}}}\n{package}{pop}",
                    setter("version"),
                    generation("Version: 2")
                ),
                format!(
                    "{spliced}{}{}Summary: x%{{version:%{{nil}}}}\n{package}{pop}",
                    setter("version"),
                    generation("Version: 2")
                ),
                format!(
                    "{spliced}{}{}{package}Summary: x%{{version:y}}\n{pop}",
                    setter("version"),
                    generation("Version: 2")
                ),
                format!(
                    "{spliced}{}{}Summary: x%{{VERSION:y}}\n{package}{pop}",
                    setter("VERSION"),
                    generation("Version: 2")
                ),
                format!(
                    "{spliced}{}{}Summary: x%{{release:y}}\n{package}{pop}",
                    setter("release"),
                    generation("Release: 2")
                ),
                format!(
                    "{spliced}{}{}Summary: x%{{SOURCE0:y}}\n{package}{pop}",
                    setter("SOURCE0"),
                    generation("Source0: a.tar.gz")
                ),
                format!(
                    "{spliced}{}{}Summary: x%{{version:y}}\n{package}{pop}",
                    setter("version"),
                    generation("Name: other")
                ),
                format!(
                    "{spliced}{}%sourcelist\n%{{?condflag:a.tar.gz}}\n{package}Summary: x%{{SOURCE0:y}}\n{pop}",
                    setter("SOURCE0")
                ),
                format!(
                    "{spliced}{}%patchlist\n%{{?condflag:a.patch}}\n{package}Summary: x%{{PATCH0:y}}\n{pop}",
                    setter("PATCH0")
                ),
                format!(
                    "{spliced}Source0: a.tar.gz\n{}%sourcelist\n%{{?condflag:b.tar.gz}}\n{package}Summary: x%{{SOURCE1:y}}\n{pop}",
                    setter("SOURCE1")
                ),
                format!(
                    "{spliced}{}%if 0%{{?condflag}}\nSource5: a.tar.gz\n%endif\nSource: b.tar.gz\nSummary: x%{{SOURCE0:y}}\n{package}{pop}",
                    setter("SOURCE0")
                ),
                format!(
                    "{}{}Summary: x%{{SOURCE1:y}}\n{package}{pop}",
                    setter("SOURCE1"),
                    generation("Source1: a.tar.gz")
                ),
                format!(
                    "{}{}Summary: x%{{SOURCE5:y}}\n{package}{pop}",
                    setter("SOURCE5"),
                    generation("Source5: a.tar.gz")
                ),
                format!(
                    "{}{}Summary: x%{{PATCH1:y}}\n{package}{pop}",
                    setter("PATCH1"),
                    generation("Patch1: a.patch")
                ),
                format!(
                    "%define SOURCE1 %{{global:{name} %{{nil}}}}\n{}Summary: x%SOURCE1\n{package}{pop}",
                    generation("Source1: a.tar.gz")
                ),
                format!(
                    "{}{}%define wrap %{{SOURCE1:y}}\n%wrap\n{package}{pop}",
                    setter("SOURCE1"),
                    generation("Source1: a.tar.gz")
                ),
                format!(
                    "{}{}# %{{SOURCE1:y}}\n{package}{pop}",
                    setter("SOURCE1"),
                    generation("Source1: a.tar.gz")
                ),
                format!(
                    "{}{}Source: b.tar.gz\nSummary: x%{{SOURCE1:y}}\n{package}{pop}",
                    setter("SOURCE1"),
                    generation("Source0: a.tar.gz")
                ),
                format!(
                    "{}{}Source: b.tar.gz\nSummary: x%{{SOURCE2:y}}\n{package}{pop}",
                    setter("SOURCE2"),
                    generation("Source1: a.tar.gz")
                ),
                format!(
                    "{}{}Patch: b.patch\nSummary: x%{{PATCH1:y}}\n{package}{pop}",
                    setter("PATCH1"),
                    generation("Patch0: a.patch")
                ),
                format!(
                    "{spliced}{}Source: a.tar.gz\nSummary: x%{{SOURCE1:y}}\n{package}{pop}",
                    setter("SOURCE1")
                ),
                format!(
                    "{spliced}{}Source: a.tar.gz\nSummary: x%{{SOURCE2:y}}\n{package}{pop}",
                    setter("SOURCE2")
                ),
                format!(
                    "{spliced}{}Patch: a.patch\nSummary: x%{{PATCH1:y}}\n{package}{pop}",
                    setter("PATCH1")
                ),
                format!(
                    "{}{}%sourcelist\n%{{?condflag:b.tar.gz}}\n{package}Summary: x%{{SOURCE1:y}}\n{pop}",
                    setter("SOURCE1"),
                    generation("Source0: a.tar.gz")
                ),
                format!(
                    "{spliced}{}%sourcelist\n%{{?condflag:a.tar.gz}}\n{package}Summary: x%{{SOURCE1:y}}\n{pop}",
                    setter("SOURCE1")
                ),
                format!(
                    "{spliced}{}Summary: x%{{unknownmacro}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{spliced}{}Summary: x%(echo hi)\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{spliced}{}%load file\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{spliced}{}Summary: x%{{lua:print(1)}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{spliced}{}{}Summary: x%{{expand:%{{foo}}}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version"),
                    "%define foo \\\nVersion: 2\n"
                ),
                format!(
                    "{spliced}{}{}Summary: x%{{?condflag:%{{foo}}}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version"),
                    "%define foo \\\nVersion: 2\n"
                ),
                format!(
                    "{spliced}{}{}%define wrap %{{foo}}\nSummary: x%{{wrap}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version"),
                    "%define foo \\\nVersion: 2\n"
                ),
                format!(
                    "{spliced}{}{}# %{{foo}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version"),
                    "%define foo \\\nVersion: 2\n"
                ),
                format!(
                    "{spliced}{}{}%global other %{{foo}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version"),
                    "%define foo \\\nVersion: 2\n"
                ),
                format!(
                    "{spliced}{}{}Summary: x%global other %{{foo}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version"),
                    "%define foo \\\nVersion: 2\n"
                ),
                format!(
                    "{spliced}{}%define gen Version: 2\n%gen\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{spliced}{}%define gen %{{nil}}Version: 2\n%gen\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{}Summary: x%{{unknownmacro}}\nSummary: x%{{setter:y}}\n{package}{pop}",
                    setter("setter")
                ),
                format!(
                    "{}Summary: x%(echo hi)\nSummary: x%{{setter:y}}\n{package}{pop}",
                    setter("setter")
                ),
                format!(
                    "{}%load file\nSummary: x%{{setter:y}}\n{package}{pop}",
                    setter("setter")
                ),
                format!(
                    "{}Summary: x%{{unknownmacro}}\n%define wrap(x) %{{define:setter %{{nil}}}}\n%{{wrap:y}}\nSummary: x%{{setter:y}}\n{package}{pop}",
                    setter("setter")
                ),
            ] {
                for (tail_index, tail) in tails.iter().enumerate() {
                    // Invocation inside %package: the pop
                    // removes the conditional setter level
                    // or the package level, leaving the
                    // package path or an absent literal,
                    // never empty, so the glued tail is
                    // clean in both worlds.
                    if tail_index == 2 && head.contains("Summary: sub\nSummary: x%{") {
                        continue;
                    }
                    let form = format!("{head}%description sub\n{tail}");
                    let (changelog, package_hazard, include) = hazards(&spec(&form));
                    assert!(
                        changelog || package_hazard || include,
                        "hazard for {form:?}"
                    );
                }
            }
            // The undefine direction: the generated tag
            // replaces the undefine setter, so the build-time
            // name stands defined after the pop in rpm and
            // the positive conditional keeps the include.
            let head = format!(
                "{spliced}%define version(x) %{{undefine:{name}}}\n{}{package}Summary: x%{{version:y}}\n",
                generation("Version: 2")
            );
            for tail in &tails[..2] {
                let form = format!("{head}%description sub\n{tail}");
                let (changelog, package_hazard, include) = hazards(&spec(&form));
                assert!(
                    changelog || package_hazard || include,
                    "hazard for {form:?}"
                );
            }
            // Controls: a setter defined or redefined
            // unconditional after the generation, list entry,
            // or uncertain-index registration executes
            // certainly; an ordinary setter is untouched by
            // a generated tag; case-variant names rpm never
            // registers from a tag stand certain under a
            // spliced same-tag.
            for form in [
                format!(
                    "{}%{{nil}}Version: 2\n{}Summary: x%{{version:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    generation("Version: 2"),
                    setter("version")
                ),
                format!(
                    "{}{}Summary: x%{{SOURCE1:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    generation("Source1: a.tar.gz"),
                    setter("SOURCE1")
                ),
                format!(
                    "{}{}{}Summary: x%{{SOURCE1:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("SOURCE1"),
                    generation("Source1: a.tar.gz"),
                    setter("SOURCE1")
                ),
                format!(
                    "%sourcelist\n%{{?condflag:a.tar.gz}}\n{package}{}Summary: x%{{SOURCE0:y}}\n{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("SOURCE0")
                ),
                format!(
                    "%if 0%{{?condflag}}\nSource5: a.tar.gz\n%endif\nSource: b.tar.gz\n{}Summary: x%{{SOURCE0:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("SOURCE0")
                ),
                format!(
                    "{spliced}{}{}Summary: x%{{setter:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("setter"),
                    generation("Version: 2")
                ),
                format!(
                    "{}%{{nil}}Version: 2\nSummary: x%{{Version:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("Version")
                ),
                format!(
                    "{}%{{nil}}Source0: a.tar.gz\nSummary: x%{{source0:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("source0")
                ),
                format!(
                    "{}%{{nil}}Source0: a.tar.gz\nSummary: x%{{Source0:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("Source0")
                ),
                format!(
                    "{}%{{nil}}Source0: a.tar.gz\nSummary: x%{{SOURCE00:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("SOURCE00")
                ),
                format!(
                    "{spliced}{}{}%if 0\nSummary: x%{{foo}}\n%endif\nSummary: x%{{version:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("version"),
                    "%define foo \\\nVersion: 2\n"
                ),
                format!(
                    "{}Summary: x%{{unknownmacro}}\n{}Summary: x%{{setter:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("setter"),
                    setter("setter")
                ),
            ] {
                assert_eq!(hazards(&spec(&form)), (false, false, false), "{form:?}");
            }
        }
    }

    #[test]
    fn uncertain_setter_ordering_and_level_provenance() {
        // rpmspec 4.20.1: plain %nil/%verbose produce no
        // text and constructs after them still expand, so
        // generation or an unknown invocation after them
        // spends the exemption exactly as the brace forms
        // do; only %dnl makes the rest inert. A definition
        // executed inside the same expansion as the
        // generation or uncertain-entry event that may
        // replace it earns no exemption from that event.
        // Replacement provenance is carried by the level
        // it taints and by the target below the stack: the
        // %package transition does not spend it, and a
        // redefinition above it does not clear the level
        // a pop or restart resurfaces.
        for name in ["buildroot", "_builddir", "_buildrootdir"] {
            let package = "%package sub\nSummary: sub\n";
            let pop = format!("%undefine {name}\n");
            let tails = [
                format!("%{{!?{name}:%include file}}\n"),
                format!("%{{?{name}:%include file}}\n"),
                format!("%{{{name}}} %include file\n"),
                format!("%{{{name}}}%dnl\n%include file\n"),
            ];
            let setter =
                |macro_name: &str| format!("%define {macro_name}(x) %{{global:{name} %{{nil}}}}\n");
            let foo = "%define foo \\\nVersion: 2\n";
            for head in [
                // Plain nil/verbose before generation or an
                // unknown invocation, every position.
                format!(
                    "%{{nil}}Name: demo\n{}{foo}Summary: x%nil %{{foo}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "%{{nil}}Name: demo\n{}{foo}Summary: x%verbose %{{foo}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{}{foo}%define wrap %nil %{{foo}}\nSummary: x%{{wrap}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{}{foo}# %nil %{{foo}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{}{foo}%define id(x) %1\nSummary: x%{{id:%nil %{{foo}}}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{}{foo}Summary: x%{{?condflag:%nil %{{foo}}}}\nSummary: x%{{version:y}}\n{package}{pop}",
                    setter("version")
                ),
                format!(
                    "{}Summary: x%nil %{{unknownmacro}}\nSummary: x%{{setter:y}}\n{package}{pop}",
                    setter("setter")
                ),
                format!(
                    "{}Summary: x%verbose %{{unknownmacro}}\nSummary: x%{{setter:y}}\n{package}{pop}",
                    setter("setter")
                ),
                // Define-then-generation/entry inside one
                // expansion, invoked after it.
                format!(
                    "{foo}%define id(x) %1\nSummary: x%{{id:%{{define:version(x) %{{global:{name} %{{nil}}}}}} %{{foo}}}}\nSummary: x%{{version:y}}\n{package}{pop}"
                ),
                format!(
                    "{foo}Summary: x%{{define:version(x) %{{global:{name} %{{nil}}}}}} %{{foo}}\nSummary: x%{{version:y}}\n{package}{pop}"
                ),
                format!(
                    "{foo}# %{{define:version(x) %{{global:{name} %{{nil}}}}}} %{{foo}}\nSummary: x%{{version:y}}\n{package}{pop}"
                ),
                format!(
                    "{foo}%define wrap %{{define:version(x) %{{global:{name} %{{nil}}}}}} %{{foo}}\nSummary: x%{{wrap}}\nSummary: x%{{version:y}}\n{package}{pop}"
                ),
                format!(
                    "%sourcelist\n%{{define:SOURCE0(x) %{{global:{name} %{{nil}}}}}}%{{?condflag:a.tar.gz}}\n{package}Summary: x%{{SOURCE0:y}}\n{pop}"
                ),
                format!(
                    "%patchlist\n%{{define:PATCH0(x) %{{global:{name} %{{nil}}}}}}%{{?condflag:a.patch}}\n{package}Summary: x%{{PATCH0:y}}\n{pop}"
                ),
                format!(
                    "%define gen \\\nSource0: a.tar.gz\n%sourcelist\n%{{define:SOURCE0(x) %{{global:{name} %{{nil}}}}}}%{{gen}}\n{package}Summary: x%{{SOURCE0:y}}\n{pop}"
                ),
                format!(
                    "Summary: x%{{define:setter(x) %{{global:{name} %{{nil}}}}}} %{{unknownmacro}}\nSummary: x%{{setter:y}}\n{package}{pop}"
                ),
                // Unknown after the defining invocation,
                // before the package transition spends it.
                format!(
                    "{}Summary: x%{{setter:y}}\nSummary: x%{{unknownmacro}}\n{package}{pop}",
                    setter("setter")
                ),
                format!("Summary: x%{{unknownmacro}}\n{package}{pop}"),
                // Ordinary setter redefined after an unknown
                // event, then popped or restart-popped to
                // the possibly-replaced level.
                format!(
                    "{}Summary: x%{{unknownmacro}}\n{}%undefine setter\nSummary: x%{{setter:y}}\n{package}{pop}",
                    setter("setter"),
                    setter("setter")
                ),
                format!(
                    "{}Summary: x%{{unknownmacro}}\n{}BuildArch: x86_64\n%undefine setter\n%undefine setter\nSummary: x%{{setter:y}}\n{package}{pop}",
                    setter("setter"),
                    setter("setter")
                ),
            ] {
                for (tail_index, tail) in tails.iter().enumerate() {
                    // Invocation inside %package: the pop
                    // removes the conditional setter level
                    // or the package level, never empty, so
                    // the glued tail is clean in both worlds.
                    if tail_index == 2
                        && (head.contains("Summary: sub\nSummary: x%{")
                            || head.starts_with("Summary: x%{unknownmacro}"))
                    {
                        continue;
                    }
                    let form = format!("{head}%description sub\n{tail}");
                    let (changelog, package_hazard, include) = hazards(&spec(&form));
                    assert!(
                        changelog || package_hazard || include,
                        "hazard for {form:?}"
                    );
                }
            }
            // Undefine direction for the ordering shapes.
            for head in [
                format!(
                    "%{{nil}}Name: demo\n%define version(x) %{{undefine:{name}}}\n{foo}Summary: x%nil %{{foo}}\n{package}Summary: x%{{version:y}}\n"
                ),
                format!(
                    "{foo}Summary: x%{{define:version(x) %{{undefine:{name}}}}} %{{foo}}\n{package}Summary: x%{{version:y}}\n"
                ),
            ] {
                for tail in &tails[..2] {
                    let form = format!("{head}%description sub\n{tail}");
                    let (changelog, package_hazard, include) = hazards(&spec(&form));
                    assert!(
                        changelog || package_hazard || include,
                        "hazard for {form:?}"
                    );
                }
            }
            // Controls: a definition on a later line than the
            // event stands certain; known class generation
            // after the invocation cannot replace the
            // ordinary target.
            for form in [
                format!(
                    "{foo}Summary: x%{{foo}}\n{}Summary: x%{{version:y}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("version")
                ),
                format!(
                    "{}Summary: x%{{setter:y}}\n{foo}Summary: x%{{foo}}\n{package}{pop}%description sub\n%{{!?{name}:%include file}}\n",
                    setter("setter")
                ),
            ] {
                assert_eq!(hazards(&spec(&form)), (false, false, false), "{form:?}");
            }
        }
    }

    #[test]
    fn registration_pop_replay_siblings() {
        for form in [
            "%undefine name\nName: demo\nBuildArch: x86_64\n%undefine name\n%description\n%{!?name:x} %include file\n",
            "%define name x\nName: demo\n%undefine name\n%undefine name\n%description\n%{!?name:x} %include file\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    #[test]
    fn untracked_pop_and_unnumbered_source_repeat_siblings() {
        for form in [
            "%undefine SOURCE1\nSource1: demo.tar.gz\nBuildArch: x86_64\n%undefine SOURCE1\n%description\n%{!?SOURCE1:%include file}\n",
            "%undefine foo\n%define foo x\nBuildArch: x86_64\n%undefine foo\n%description\n%{!?foo:%include file}\n",
            "Source: a.tar.gz\nSource: b.tar.gz\n%undefine SOURCE0\n%description\n%{!?SOURCE0:%include file}\n",
            "Source0: a.tar.gz\nSource: b.tar.gz\n%undefine SOURCE0\n%description\n%{!?SOURCE0:%include file}\n",
            "Patch0: a.patch\nPatch: b.patch\n%undefine PATCH0\n%description\n%{!?PATCH0:%include file}\n",
            "Source1: a.tar.gz\nSource: b.tar.gz\n%description\n%{!?SOURCE0:%include file}\n",
            "%sourcelist\na.tar.gz\n%description\n%{?SOURCE0:%include file}\n",
            "%patchlist\na.patch\n%description\n%{?PATCH0:%include file}\n",
            "%define SOURCE3 x\n%undefine SOURCE3\nSource2: a.tar.gz\n%ifarch i586\nSource5: b.tar.gz\n%endif\nSource: c.tar.gz\n%description\n%{?SOURCE3:%include file}\n",
            "%sourcelist\n%trace\n%description\n%{!?SOURCE0:%include file}\n",
            "%package sub\nSource: a.tar.gz\n%description sub\n%{?SOURCE0:%include file}\n",
            "Source%{nil}1: a.tar.gz\nSource: b.tar.gz\n%description\n%{!?SOURCE0:%include file}\n",
            "%define SOURCE5 x\n%undefine SOURCE5\nSource%{nil}5: a.tar.gz\n%description\n%{?SOURCE5:%include file}\n",
            "%define SOURCE1 x\n%undefine SOURCE1\n%sourcelist\n%verbose\na.tar.gz\n%description\n%{?SOURCE1:%include file}\n",
            "%define foo x\nBuildArch%{nil}: x86_64\n%undefine foo\n%description\n%{?foo:%include file}\n",
            "%define SOURCE5 x\n%undefine SOURCE5\nSource%{nil}5 : a.tar.gz\n%description\n%{?SOURCE5:%include file}\n",
            "%define SOURCE1 x\n%undefine SOURCE1\n%sourcelist\n%verbose\n%verbose\n%description\n%{?SOURCE1:%include file}\n",
            "%define SOURCE5 x\n%undefine SOURCE5\n%define foo 1\n%{?foo:Source5}: a.tar.gz\n%description\n%{?SOURCE5:%include file}\n",
            "%define SOURCE5 x\n%undefine SOURCE5\n%{nil}Source5: a.tar.gz\n%description\n%{?SOURCE5:%include file}\n",
            "%define SOURCE5 x\n%undefine SOURCE5\n%{expand:}Source5: a.tar.gz\n%description\n%{?SOURCE5:%include file}\n",
            "%description\n%{defined:zz:%include file}\n",
            "%description\n%{without:zz:%include file}\n",
            "%description\n%{nil}%{defined:zz:%include file}\n",
            "%define foo 1\n%description\n%{defined:%{?foo:zz:%include file}}\n",
            "%{defined:zz:Source: a.tar.gz}\n%description\n%{?SOURCE0:%include file}\n",
            "%define gen Source: a.tar.gz\n%gen\n%description\n%{?SOURCE0:%include file}\n",
            "%{nil}%{defined:zz:Source: a.tar.gz}\n%description\n%{?SOURCE0:%include file}\n",
            "%define gen \\\nSource: a.tar.gz\nSummary: s%{gen}\n%description\n%{?SOURCE0:%include file}\n",
            "%define gen \\\nSource: a.tar.gz\n%package other %{gen}\n%description\n%{?SOURCE0:%include file}\n",
            "%define gen \\\na.tar.gz\n%sourcelist %{gen}\n%description\n%{?SOURCE0:%include file}\n",
            "%define gen \\\na.tar.gz\n%description\n%sourcelist %{gen}\n%description\n%{?SOURCE0:%include file}\n",
            "%define gen \\\nSource: a.tar.gz\n%if 1 %{gen}\n%endif\n%description\n%{?SOURCE0:%include file}\n",
        ] {
            let (changelog, package, include) = hazards(&spec(form));
            assert!(changelog || package || include, "hazard for {form:?}");
        }
    }

    fn hazard_pair(hazard: &Option<Hazard>) -> Option<(HazardKind, &str)> {
        hazard
            .as_ref()
            .map(|hazard| (hazard.kind, hazard.construct.as_str()))
    }

    /// Assert the exact hazards (kind and construct, per
    /// target, plus the include flag) of one body line of
    /// `spec(form)`: presence-only assertions let taint
    /// mutants hide behind a hazard on another line or
    /// another target.
    fn assert_line_hazards(
        form: &str,
        offset: usize,
        changelog: Option<(HazardKind, &str)>,
        package: Option<(HazardKind, &str)>,
        include: bool,
    ) {
        let text = spec(form);
        let scan = scan_spec(&text);
        let line = &scan.lines[first_body_line() + offset];
        assert_eq!(
            hazard_pair(&line.hazards.changelog),
            changelog,
            "changelog hazard line {offset} of {form:?}"
        );
        assert_eq!(
            hazard_pair(&line.hazards.package),
            package,
            "package hazard line {offset} of {form:?}"
        );
        assert_eq!(
            line.hazards.include, include,
            "include flag line {offset} of {form:?}"
        );
    }

    type LineCase = (
        &'static str,
        usize,
        Option<(HazardKind, &'static str)>,
        Option<(HazardKind, &'static str)>,
        bool,
    );

    fn run_line_cases(cases: &[LineCase]) {
        for (form, offset, changelog, package, include) in cases {
            assert_line_hazards(form, *offset, *changelog, *package, *include);
        }
    }

    #[rustfmt::skip]
    #[test]
    fn analyse_exact_hazards() {
        // Header/midline analysis: empty and newline prefixes, escaped and spliced names, plain and brace forms.
        run_line_cases(&[
            ("%{nil} %if 0\n%package sub\n%endif\n", 0, Some((HazardKind::LiteralSection, "%if")), Some((HazardKind::LiteralSection, "%if")), false), // an-empty-directive
            ("%{nil} %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // an-empty-include
            ("%{nil} %changelog\n- x\n", 1, None, None, false), // an-empty-section-sp
            ("%{nil}%changelog\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // an-glued-section
            ("%define t %changelog\n%{nil}%t\n", 1, Some((HazardKind::SplicedName, "%changelog")), None, false), // an-glued-tainted
            ("%define e x\n%{e} %if 0\n%package sub\n%endif\n", 3, None, None, false), // an-nonempty-prefix
            ("x %{nil} %if 0\n%package sub\n%endif\n", 2, None, None, false), // an-text-prefix
            ("%%changelog\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // an-escaped-header
            ("Summary: %%changelog\n", 0, None, None, false), // an-escaped-midline
            ("- %%define flavor evil\n", 0, None, None, false), // an-escaped-bullet
            ("- %%package sub\n", 0, None, None, false), // an-escaped-bullet-pkg
            ("%changelog\n* Mon Jan 01 2024 A <a@b> - 1-1\n- %%define flavor evil\n", 2, None, None, false), // an-escaped-changelog
            ("%%package sub\n", 0, None, Some((HazardKind::SplicedName, "%package")), false), // an-escaped-pkg
            ("%%include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // an-escaped-include
            ("%%if 0\n%package sub\n%endif\n", 0, Some((HazardKind::SplicedName, "%if")), Some((HazardKind::SplicedName, "%if")), false), // an-escaped-directive
            ("%(echo hi)\n", 0, Some((HazardKind::Generation, "%(...)")), Some((HazardKind::Generation, "%(...)")), false), // an-shell-header
            ("Summary: %(echo hi)\n", 0, Some((HazardKind::Generation, "%(...)")), Some((HazardKind::Generation, "%(...)")), false), // an-shell-midline
            ("%{foo bar}\n", 0, Some((HazardKind::UnknownForm, "%{foo:...}")), Some((HazardKind::UnknownForm, "%{foo:...}")), false), // an-constructed
            ("Summary: %{foo bar}\n", 0, Some((HazardKind::UnknownForm, "%{foo:...}")), Some((HazardKind::UnknownForm, "%{foo:...}")), false), // an-constructed-mid
            ("%define m(x) %1\n%{m:%changelog}\n", 1, Some((HazardKind::LiteralSection, "%changelog")), None, false), // an-param-header
            ("%cha%{nil}ngelog\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // an-spliced
            ("%cha%{nil}ngelo\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // an-spliced-clean
            ("%nil%changelog\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // an-nil-glued
            ("%{?foo}%changelog\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // an-cond-glued
            ("%{discard:x}%package sub\n", 0, None, Some((HazardKind::SplicedName, "%package")), false), // an-discard-glued
            ("%define e x \\\n%{nil}\n%e %if 0\n%package sub\n%endif\n", 2, Some((HazardKind::LiteralSection, "%if")), Some((HazardKind::LiteralSection, "%if")), false), // an-newline-directive
            ("%define e x \\\n%{nil}\n%e%changelog\n- x\n", 2, Some((HazardKind::LiteralSection, "%changelog")), Some((HazardKind::LiteralSection, "%changelog")), false), // an-newline-section
            ("%define e x \\\n%{nil}\n%e %changelog\n- x\n", 2, Some((HazardKind::LiteralSection, "%changelog")), None, false), // an-newline-section-sp
            ("%define e x \\\n%{nil}\n%e %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // an-newline-include
            ("%define e x \\\n%{nil}\n%e%{?foo:%changelog}\n", 2, Some((HazardKind::LiteralSection, "%changelog")), None, false), // an-newline-brace-arg
            ("%define e x \\\n%{nil}\n%e%{nil:%changelog}\n", 2, None, None, false), // an-newline-nil-arg
            ("%define m(x) %1\n%define e x \\\n%{nil}\n%e%{m:%changelog}\n", 3, Some((HazardKind::LiteralSection, "%changelog")), None, false), // an-newline-defined-arg
            ("%define m(x) hello\n%define e x \\\n%{nil}\n%e%{m:%changelog}\n", 3, None, None, false), // an-newline-discard-arg
            ("%define e x \\\n%{nil}\n%e%{frobnicate:%changelog}\n", 2, Some((HazardKind::LiteralSection, "%changelog")), Some((HazardKind::UnknownForm, "%{frobnicate:...}")), false), // an-newline-unknown-arg
            ("Summary: x %dnl %changelog\n", 0, None, None, false), // an-dnl-mid
            ("%-%changelog\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // an-percent-minus
            ("%- %if 0\n%package sub\n%endif\n", 0, Some((HazardKind::LiteralSection, "%if")), Some((HazardKind::LiteralSection, "%if")), false), // an-percent-minus-sp
            ("Summary: %load f\n", 0, Some((HazardKind::Include, "%load")), None, true), // ap-load-mid
            ("Summary: %global t %(echo x)\n", 0, Some((HazardKind::Generation, "%(...)")), Some((HazardKind::Generation, "%(...)")), false), // ap-global-mid-gen
            ("%package %{lua:print(1)}\n", 0, Some((HazardKind::Generation, "%{lua:...}")), Some((HazardKind::Generation, "%{lua:...}")), false), // ap-section-arg-gen
            ("%changelog\n- x\n", 1, None, None, false), // ap-section-represented
            ("%if 1\n%description\ndemo\n%endif\n", 3, None, None, false), // ap-directive-represented
            ("%lua{print(1)}\n", 0, Some((HazardKind::Generation, "%{lua:...}")), Some((HazardKind::Generation, "%{lua:...}")), false), // ap-transform-brace-plain
            ("%define m(x) %{global:e %1}\nSummary: %m %changelog\n", 1, Some((HazardKind::LiteralSection, "%changelog")), None, false), // ap-defining-arg-mid
            ("%define m hello\nSummary: %m %changelog\n", 1, None, None, false), // ap-clean-arg-mid
            ("%define m(x) hello %1\n%m %changelog\n", 1, Some((HazardKind::LiteralSection, "%changelog")), None, false), // ap-header-arg-defined
            ("%frobnicate %changelog\n", 0, Some((HazardKind::LiteralSection, "%changelog")), None, false), // ap-header-arg-unknown
            ("%define s %{define:t %changelog}\n%s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // ab-define-body
            ("Summary: %{global:t %(echo x)}\n", 0, Some((HazardKind::Generation, "%(...)")), Some((HazardKind::Generation, "%(...)")), false), // ab-global-executed
            ("%description\n%{defined:foo:%changelog}\n", 1, Some((HazardKind::LiteralSection, "%changelog")), None, false), // ab-defined-colon-tail
            ("%description\n%{defined:%{foo}:%changelog}\n", 1, Some((HazardKind::UnknownForm, "%{defined:...}")), Some((HazardKind::UnknownForm, "%{defined:...}")), false), // ab-defined-weird-name
            ("Summary: %{expand:%include f}\n", 0, Some((HazardKind::Include, "%include")), None, true), // ab-transform-arg-include
            ("Summary: %{expand:%changelog}\n", 0, Some((HazardKind::Generation, "%{expand:...}")), None, false), // ab-transform-arg-section
            ("%{lower:HELLO}\n", 0, Some((HazardKind::Generation, "%{lower:...}")), Some((HazardKind::Generation, "%{lower:...}")), false), // ab-transform-header
            ("Summary: %{lower:HELLO}\n", 0, None, None, false), // ab-transform-mid-clean
            ("Summary: %{lua:print(1)}\n", 0, Some((HazardKind::Generation, "%{lua:...}")), Some((HazardKind::Generation, "%{lua:...}")), false), // ab-lua-mid
            ("Summary: %{frobnicate:x}\n", 0, Some((HazardKind::UnknownForm, "%{frobnicate:...}")), Some((HazardKind::UnknownForm, "%{frobnicate:...}")), false), // ab-unknown-mid
            ("Summary: %{frobnicate}\n", 0, None, None, false), // ab-unknown-noarg-mid
            ("Summary: %{Lower:HELLO}\n", 0, None, None, false), // ab-casevar-mid
        ]);
    }

    #[rustfmt::skip]
    #[test]
    fn body_effects_exact_hazards() {
        // Side-effect taint of a defined body, read off the comment invocation line: each construct form, both targets, accumulation in both orders, and the inert-argument counterparts.
        run_line_cases(&[
            ("%define s %define t %changelog\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-plain-def-cl
            ("%define s %define t %package sub\n# %s\n", 1, None, Some((HazardKind::TaintedInvocation, "%s")), false), // be-plain-def-pkg
            ("%define s %define t %include f\n# %s\n", 1, Some((HazardKind::Include, "%s")), None, true), // be-plain-def-inc
            ("%define s %global t %changelog\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-plain-global-cl
            ("%define s %undefine t\n# %s\n%description\n%{!?t:%include f}\n", 3, Some((HazardKind::Include, "%include")), None, true), // be-plain-undef
            ("%define s %dnl %changelog\n# %s\n", 1, None, None, false), // be-plain-dnl
            ("%define s %load f\n# %s\n", 1, Some((HazardKind::Include, "%s")), None, true), // be-plain-load
            ("%define s %(echo hi)\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), Some((HazardKind::TaintedInvocation, "%s")), false), // be-shell
            ("%define s %[1+1]\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), Some((HazardKind::TaintedInvocation, "%s")), false), // be-expr
            ("%define s %{define:t %changelog}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-brace-def-cl
            ("%define s %{define:t %package sub}\n# %s\n", 1, None, Some((HazardKind::TaintedInvocation, "%s")), false), // be-brace-def-pkg
            ("%define s %{global:t %(echo x)}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), Some((HazardKind::TaintedInvocation, "%s")), false), // be-brace-global-gen
            ("%define s %{global:t %changelog}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-brace-global-cl
            ("%define s %{undefine:t}\n# %s\n", 1, None, None, false), // be-brace-undef
            ("%define s %{load:f}\n# %s\n", 1, Some((HazardKind::Include, "%s")), None, true), // be-brace-load
            ("%define s %{nil:%{define:t %changelog}}\n# %s\n", 1, None, None, false), // be-nil-arg
            ("%define s %{dnl:%{define:t %changelog}}\n# %s\n", 1, None, None, false), // be-dnl-arg
            ("%define s %{verbose:%{define:t %changelog}}\n# %s\n", 1, None, None, false), // be-verbose-arg
            ("%define s %{echo:%{define:t %changelog}}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-echo-arg
            ("%define s %{defined:%{define:t %changelog}}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-defined-arg
            ("%define s %{with:%{define:t %changelog}}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-with-arg
            ("%define s %{lower:HELLO}\n# %s\n", 1, None, None, false), // be-lower
            ("%define s %{lua:print(1)}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), Some((HazardKind::TaintedInvocation, "%s")), false), // be-lua
            ("%define s %{getenv:HOME}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), Some((HazardKind::TaintedInvocation, "%s")), false), // be-getenv
            ("%define s %{frobnicate:x}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), Some((HazardKind::TaintedInvocation, "%s")), false), // be-unknown
            ("%define s %{Define:t %changelog}\n# %s\n", 1, None, None, false), // be-casevar
            ("%define s %{?foo:%{define:t %changelog}}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-cond-maybe
            ("%define foo 1\n%define s %{?foo:%{define:t %changelog}}\n# %s\n", 2, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-cond-defined
            ("%define s %{!?epoch:%{define:t %changelog}}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-cond-undef-neg
            ("%define foo 1\n%define s %{!?foo:%{define:t %changelog}}\n# %s\n", 2, None, None, false), // be-cond-defined-neg
            ("%define t %{define:u %changelog}\n%define s %{?t}\n# %s\n", 2, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-cond-noarg-tainted
            ("%define t %{define:u %changelog}\n%define s %t\n# %s\n", 2, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-plain-tainted
            ("%define t %{define:u %package sub}\n%define s %{t}\n# %s\n", 2, None, Some((HazardKind::TaintedInvocation, "%s")), false), // be-brace-noarg-tainted
            ("%define t() %{define:u %changelog}\n%define s %{t:x}\n# %s\n", 2, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-defined-arg-tainted
            ("%define t() hello %1\n%define s %{t:%changelog}\n# %s\n", 2, None, None, false), // be-defined-arg-clean
            ("%define s %{define:a %changelog} %{define:b %package sub}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), Some((HazardKind::TaintedInvocation, "%s")), false), // be-two-cl-pkg
            ("%define s %{define:b %package sub} %{define:a %changelog}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), Some((HazardKind::TaintedInvocation, "%s")), false), // be-two-pkg-cl
            ("%define s %{define:a %changelog} %{define:b %changelog}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-two-cl-cl
            ("%define s %{define:a %changelog} %{lower:X}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-cl-then-clean
            ("%define s %{lower:X} %{define:a %changelog}\n# %s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // be-clean-then-cl
            ("%define s(x) %{define:t %1}\n# %s %changelog\n", 1, Some((HazardKind::LiteralSection, "%changelog")), None, false), // be-param
        ]);
    }

    #[rustfmt::skip]
    #[test]
    fn comment_hazards_exact() {
        // Comment-line side effects: setter invocations through every expanding wrapper, inert wrappers clean.
        run_line_cases(&[
            ("%define s %{define:t %changelog}\n# %(echo %s)\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // ch-shell-setter
            ("%define s %{define:t %changelog}\n# %[ %s ]\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // ch-expr-setter
            ("# %load f\n", 0, Some((HazardKind::Include, "%load")), None, true), // ch-plain-load
            ("# %global t %(echo x)\n", 0, Some((HazardKind::Generation, "%(...)")), Some((HazardKind::Generation, "%(...)")), false), // ch-plain-global-gen
            ("# %global t %changelog\n", 0, None, None, false), // ch-plain-global-cl
            ("%define s %{define:t %changelog}\n# %dnl %s\n", 1, None, None, false), // ch-dnl-tail
            ("# %{global:t %(echo x)}\n", 0, Some((HazardKind::Generation, "%(...)")), Some((HazardKind::Generation, "%(...)")), false), // ch-brace-global
            ("# %{define:t %changelog}\n", 0, None, None, false), // ch-brace-define
            ("# %{load:f}\n", 0, Some((HazardKind::Include, "%{load:...}")), None, true), // ch-brace-load
            ("%define s %{define:t %changelog}\n# %{nil:%s}\n", 1, None, None, false), // ch-nil-arg
            ("%define s %{define:t %changelog}\n# %{echo:%s}\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // ch-echo-arg
            ("%define s %{define:t %changelog}\n# %{defined:%s}\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // ch-defined-arg
            ("%define s %{define:t %changelog}\n# %{lower:%s}\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // ch-lower-arg
            ("%define s %{define:t %changelog}\n# %{frobnicate:%s}\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // ch-unknown-arg
            ("%define s %{define:t %changelog}\n# %{?foo:%s}\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // ch-cond-maybe
            ("%define foo 1\n%define s %{define:t %changelog}\n# %{!?foo:%s}\n", 2, None, None, false), // ch-cond-defined-neg
            ("%define s %{define:t %changelog}\n# %{?s}\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // ch-cond-noarg
            ("%define m(x) hello\n%define s %{define:t %changelog}\n# %{m:%s}\n", 2, Some((HazardKind::TaintedInvocation, "%s")), None, false), // ch-defined-macro-arg
            ("%define m(x) %{global:e %1}\n# %{m:%changelog}\n", 1, Some((HazardKind::LiteralSection, "%changelog")), None, false), // ch-defining-macro-arg
            ("# %{define t %changelog}\n", 0, Some((HazardKind::Generation, "%{define...}")), Some((HazardKind::Generation, "%{define...}")), false), // ch-constructed-define
            ("# %{global t %changelog}\n", 0, Some((HazardKind::Generation, "%{global...}")), Some((HazardKind::Generation, "%{global...}")), false), // ch-constructed-global
            ("# %{load f}\n", 0, Some((HazardKind::Include, "%{load ...}")), None, true), // ch-constructed-load
            ("%define m(x) %{global:e %1}\n# %m %changelog\n", 1, Some((HazardKind::LiteralSection, "%changelog")), None, false), // ch-plain-defining-arg
            ("%define m hello\n# %m %changelog\n", 1, None, None, false), // ch-plain-clean-arg
            ("%define s %{define:t %changelog}\n# %{Echo:%s}\n", 1, None, None, false), // ch-casevar
        ]);
    }

    #[rustfmt::skip]
    #[test]
    fn dnl_continuation_exact_hazards() {
        // %dnl continuation lines: consumed section text, executed definitions and setters.
        run_line_cases(&[
            ("foo %dnl x \\\n%define e %{nil}\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // dnl-next-define
            ("foo %dnl x \\\n%load f\n", 0, Some((HazardKind::Include, "%load")), None, true), // dnl-next-load
            ("%define s %{define:t %changelog}\nfoo %dnl x \\\n%s\n", 1, Some((HazardKind::Generation, "%define")), None, false), // dnl-next-setter
            ("foo %dnl x \\\n%changelog\n- x\n", 2, None, None, false), // dnl-next-section
            (" %dnl x \\\n%if 0\n%package sub\n%endif\n", 0, Some((HazardKind::LiteralSection, "%if")), Some((HazardKind::LiteralSection, "%if")), false), // dnl-indented-next-if
            (" %dnl x \\\n%include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // dnl-indented-next-include
            (" %dnl x \\\n%define e %{nil}\n", 0, Some((HazardKind::Generation, "%define")), Some((HazardKind::Generation, "%define")), false), // dnl-indented-next-define
            ("Summary: x %define e y \\\n%changelog\n%e\n", 2, Some((HazardKind::TaintedInvocation, "%e")), None, false), // mid-define-cont
            ("Summary: x %dnl y \\\n%define e %{nil}\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // mid-dnl-cont-define
        ]);
    }

    #[rustfmt::skip]
    #[test]
    fn emptiness_exact_hazards() {
        // Can-be-empty judgements, probed by an include after an empty expansion plus whitespace, with non-empty counterparts.
        run_line_cases(&[
            ("%nil %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // em-plain-nil
            ("%echo %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // em-plain-echo
            ("%verbose %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // em-plain-verbose
            ("%{trace} %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // em-brace-trace
            ("%{dump} %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // em-brace-dump
            ("%description\n%{defined:foo} %include f\n", 1, None, None, false), // em-defined-plain
            ("%description\n%{defined:foo:bar} %include f\n", 1, None, None, false), // em-defined-colon
            ("%description\n%{defined:foo bar} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-defined-weird
            ("%description\n%{with:foo} %include f\n", 1, None, None, false), // em-with-plain
            ("%{lower:} %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // em-lower-empty
            ("%{lower:X} %include f\n", 0, Some((HazardKind::Generation, "%{lower:...}")), Some((HazardKind::Generation, "%{lower:...}")), false), // em-lower-nonempty
            ("%{lower:%{nil}} %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // em-lower-nil
            ("%{?foo:%{nil}} %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // em-cond-maybe-empty
            ("%{?foo:x} %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // em-cond-maybe-nonempty
            ("%define foo 1\n%{?foo:%{nil}} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-cond-defined-empty
            ("%define foo 1\n%{?foo:x} %include f\n", 1, None, None, false), // em-cond-defined-nonempty
            ("%{!?epoch:%{nil}} %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // em-cond-neg-undef-empty
            ("%define e %{nil}\n%{e} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-macro-empty
            ("%define e x\n%{e} %include f\n", 1, None, None, false), // em-macro-nonempty
            ("%if %{?x}\n%define e %{nil}\n%endif\n%{e} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // em-macro-cond-def
            ("%define e x\n%if %{?x}\n%define e %{nil}\n%endif\n%{e} %include f\n", 4, Some((HazardKind::Include, "%include")), None, true), // em-macro-two-bodies
            ("%define m(a) %*\n%{m:} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-param-star-empty
            ("%define m(a) %*\n%{m:x} %include f\n", 1, None, None, false), // em-param-star-nonempty
            ("%define m(a) %1\n%{m:} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-param-pos-empty
            ("%define m(a) %1\n%{m:x} %include f\n", 1, None, None, false), // em-param-pos-nonempty
            ("%define m(a) %{#}\n%{m:} %include f\n", 1, None, None, false), // em-param-hash
            ("%define m(a) %-a\n%{m:-a} %include f\n", 1, None, None, false), // em-param-opt
            ("%define m(a) %-a\n%{m:} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-param-opt-absent
            ("%define m(a:) %-a*\n%{m:-a x} %include f\n", 1, None, None, false), // em-param-optval
            ("%define m(a:) %-a*\n%{m:-a} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-param-optval-empty
            ("%define m(a) %-a\n%m -a %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-plain-param
            ("%define m(a) %*\n%m x %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-plain-param-nonempty
            ("%define e %{e}\n%{e} %include f\n", 1, None, None, false), // em-recursive
            ("%define e  \n%{e} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-ws-body
            ("%define e %dnl hi\n%{e} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-dnl-body
            ("%define e %{define:t x}\n%{e} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // em-define-body
            ("%{trace:x} %include f\n", 0, Some((HazardKind::UnknownForm, "%{trace:...}")), Some((HazardKind::UnknownForm, "%{trace:...}")), true), // cie-trace-arg
            ("%{dump:x} %include f\n", 0, Some((HazardKind::UnknownForm, "%{dump:...}")), Some((HazardKind::UnknownForm, "%{dump:...}")), true), // cie-dump-arg
            ("%{error:x} %include f\n", 0, None, None, false), // cie-error-arg
            ("%{discard:x} %include f\n", 0, None, None, false), // cie-discard-arg
            ("%description\n%{undefined:foo} %include f\n", 1, None, None, false), // cie-undefined-plain
            ("%description\n%{without:foo:bar} %include f\n", 1, None, None, false), // cie-without-colon
            ("%define e %{nil}\n%{?e} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // cie-cond-noarg-defined
            ("%define e x\n%{?e} %include f\n", 1, None, None, false), // cie-cond-noarg-nonempty
            ("%{?foo} %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // cie-cond-noarg-maybe
            ("%?foo %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // cie-plain-cond
            ("%!?foo %include f\n", 0, Some((HazardKind::Include, "%include")), None, true), // cie-plain-neg-cond
        ]);
    }

    #[rustfmt::skip]
    #[test]
    fn fragments_composition_exact_hazards() {
        // Composed section/directive/include names across fragments, macros, conditionals, and transforms.
        run_line_cases(&[
            ("%define f %change\n%f%{nil}log\n- x\n", 1, Some((HazardKind::SplicedName, "%changelog")), None, false), // frag-macro
            ("%define f change\n%%f%{nil}log\n", 1, None, None, false), // frag-macro2
            ("%{?foo:%change}log\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // frag-cond
            ("%{!?epoch:%change}log\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // frag-cond-neg
            ("%{lower:%CHANGE}log\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), Some((HazardKind::Generation, "%{lower:...}")), false), // frag-transform
            ("%define m(x) %1log\n%{m:%change}\n- x\n", 1, Some((HazardKind::TaintedInvocation, "%m")), None, false), // frag-param
            ("%define a %cha\n%define b nge\n%a%{b}log\n- x\n", 2, Some((HazardKind::SplicedName, "%changelog")), None, false), // frag-two-macros
            ("%define f %change\n%f%{nil}xyz\n", 1, None, None, false), // frag-clean
            ("%define f %pack\n%f%{nil}age sub\n", 1, None, Some((HazardKind::SplicedName, "%package")), false), // frag-pkg
            ("%define f %incl\n%f%{nil}ude f\n", 1, Some((HazardKind::Include, "%include")), None, true), // frag-include
            ("%define f %i\n%f%{nil}f 0\n%package sub\n%endif\n", 1, Some((HazardKind::SplicedName, "%if")), Some((HazardKind::SplicedName, "%if")), false), // frag-directive
            ("Summary: %cha%{nil}ngelog\n", 0, None, None, false), // frag-midline
            ("%define s %cha%{nil}ngelog\n%s\n- x\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // frag-body
            ("%CHA%{nil}NGELOG\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // comp-upper
            ("%Cha%{nil}ngeLog\n- x\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // comp-mixed
            ("%PACK%{nil}AGE sub\n", 0, None, Some((HazardKind::SplicedName, "%package")), false), // comp-pkg-upper
            (concat!("%IN%{nil}CL", "UDE f\n"), 0, Some((HazardKind::Include, "%include")), None, true), // comp-include-upper
            ("%I%{nil}F 0\n%package sub\n%endif\n", 0, Some((HazardKind::SplicedName, "%if")), Some((HazardKind::SplicedName, "%if")), false), // comp-directive-upper
            ("%define e x\n%{e}%cha%{nil}ngelog\n", 1, None, None, false), // comp-nonempty-prefix
            ("%{nil}%cha%{nil}ngelog\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // comp-empty-prefix
            ("%{nil}%{nil}%changelog\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // comp-two-empty
            ("%changelog\n- x\n", 1, None, None, false), // comp-literal-only
            ("%define e %changelog\n%e\n", 1, Some((HazardKind::TaintedInvocation, "%e")), None, false), // comp-single-macro
            ("%{frobnicate}%changelog\n", 0, Some((HazardKind::SplicedName, "%changelog")), None, false), // comp-unknown-glued
            ("%(echo x)%changelog\n", 0, Some((HazardKind::SplicedName, "%changelog")), Some((HazardKind::Generation, "%(...)")), false), // comp-shell-glued
            ("%{expand:%change}log\n", 0, Some((HazardKind::SplicedName, "%changelog")), Some((HazardKind::Generation, "%{expand:...}")), false), // frag-expand
            ("%{quote:%change}log\n", 0, Some((HazardKind::SplicedName, "%changelog")), Some((HazardKind::Generation, "%{quote:...}")), false), // frag-quote
            ("%define m(x) %change\n%{m:x}log\n", 1, Some((HazardKind::SplicedName, "%changelog")), None, false), // frag-defined-macro-frag
            ("%define s %{?foo:%change}log\n%s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), None, false), // frag-body-cond
            ("%define s %{lower:%CHANGE}log\n%s\n", 1, Some((HazardKind::TaintedInvocation, "%s")), Some((HazardKind::TaintedInvocation, "%s")), false), // frag-body-transform
            ("%define a %cha\n%define b %a\n%b%{nil}ngelog\n", 2, Some((HazardKind::SplicedName, "%changelog")), None, false), // frag-nested-macro
            ("%define m(x) %*log\n%{m:%change}\n", 1, Some((HazardKind::TaintedInvocation, "%m")), None, false), // frag-param-star
            (concat!("%define m(a) %-al", "og\n%{m:-a}\n"), 1, Some((HazardKind::TaintedInvocation, "%m")), None, false), // frag-opt
        ]);
    }

    #[rustfmt::skip]
    #[test]
    fn must_empty_exact_hazards() {
        // Must-be-empty judgements, probed by identity transforms of a certainly-empty argument staying clean.
        run_line_cases(&[
            ("Summary: %{expand:%{define:e x}}\n", 0, None, None, false), // must-expand-def
            ("Summary: %{expand:%{undefine:e}}\n", 0, None, None, false), // must-expand-undef
            ("Summary: %{expand:%{nil}}\n", 0, None, None, false), // must-expand-nil
            ("Summary: %{expand:x}\n", 0, None, None, false), // must-expand-x
            ("%description\n%{lower:%{define:e x}} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // must-lower-def
            ("%description\n%{expand:%{?foo:%{nil}}}\n", 1, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), false), // must-cond-maybe
            ("%define e %{nil}\n%description\n%{expand:%{e}}\n", 2, None, None, false), // must-macro-clean
            ("%{nil}%dnl x \\\n%changelog\n- x\n", 0, Some((HazardKind::SplicedName, "%dnl")), Some((HazardKind::SplicedName, "%dnl")), false), // must-dnl-nil
            ("%define e %{nil}\n%{e}%dnl x \\\n%changelog\n- x\n", 1, Some((HazardKind::SplicedName, "%dnl")), Some((HazardKind::SplicedName, "%dnl")), false), // must-dnl-macro
            ("%{?foo}%dnl x \\\n%changelog\n- x\n", 0, Some((HazardKind::SplicedName, "%dnl")), Some((HazardKind::SplicedName, "%dnl")), false), // must-dnl-cond
            ("x%dnl y \\\n%changelog\n- x\n", 2, None, None, false), // must-dnl-text
            ("%{define:e x}%dnl y \\\n%changelog\n- x\n", 0, Some((HazardKind::SplicedName, "%dnl")), Some((HazardKind::SplicedName, "%dnl")), false), // must-dnl-define
            ("%define foo 1\n%description\n%{expand:%{?foo:%{nil}}}\n", 2, None, None, false), // must2-cond-defined
            ("%description\n%{expand:%{!?epoch:%{nil}}}\n", 1, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), false), // must2-cond-neg-undef
            ("%description\n%{expand:%{defined:foo bar}}\n", 1, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), false), // must2-defined-weird
            ("%description\n%{expand:%{defined:foo}}\n", 1, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), false), // must2-defined-plain
            ("%description\n%{expand:%{lower:%{nil}}}\n", 1, None, None, false), // must2-transform-nil
            ("%description\n%{expand:%{lower:X}}\n", 1, Some((HazardKind::Generation, "%{lower:...}")), Some((HazardKind::Generation, "%{lower:...}")), false), // must2-transform-x
            ("%define m(a) %*\n%description\n%{expand:%{m:}}\n", 2, None, None, false), // must2-param-star
            ("%define m(a) %*\n%description\n%{expand:%{m:x}}\n", 2, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), false), // must2-param-star-x
            ("%define m(a) %-a\n%description\n%{expand:%{m:-a}}\n", 2, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), false), // must2-param-opt
            ("%define m(a) %-a\n%description\n%{expand:%{m:}}\n", 2, None, None, false), // must2-param-opt-absent
            ("%define e %dnl hi\n%description\n%{expand:%{e}}\n", 2, None, None, false), // must2-dnl-body
            ("%define e %define t x\n%description\n%{expand:%{e}}\n", 2, None, None, false), // must2-define-body
            ("%define e %{nil}\n%if %{?x}\n%define e x\n%endif\n%description\n%{expand:%{e}}\n", 5, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), false), // must2-two-bodies
            ("%define e %{e}\n%description\n%{expand:%{e}}\n", 2, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), false), // must2-recursive
        ]);
    }

    #[rustfmt::skip]
    #[test]
    fn newline_exact_hazards() {
        // Newline-ending bodies and wrappers putting a following include at a line start.
        run_line_cases(&[
            ("%define e x \\\n%{nil}\n%e %changelog\n", 2, Some((HazardKind::LiteralSection, "%changelog")), None, false), // nl-body-tail-empty
            ("%define e x \\\n%{nil}\n%{expand:%e} %changelog\n", 2, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), false), // nl-wrapper-expand
            ("%define e x \\\n%{nil}\n%{lower:%e} %changelog\n", 2, Some((HazardKind::Generation, "%{lower:...}")), Some((HazardKind::Generation, "%{lower:...}")), false), // nl-wrapper-lower
            ("%define e hello\n# %e %changelog\n", 1, None, None, false), // nl-comment-clean
            ("%define e x \\\n%{nil}\n# %{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // nl-comment-brace
            ("%define e x \\\n%{nil}\n# %{?foo:%e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // nl-comment-cond-arg
            ("%define e x \\\n%{nil}\n# %{nil:%e} %include f\n", 2, None, None, false), // nl-comment-nil-arg
            ("%define e x \\\n%{nil}\n%{expand:%e} %include f\n", 2, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), true), // nlw-expand-inc
            ("%define e x \\\n%{nil}\n%{lower:%e} %include f\n", 2, Some((HazardKind::Generation, "%{lower:...}")), Some((HazardKind::Generation, "%{lower:...}")), true), // nlw-lower-inc
            ("%define e x \\\n%{nil}\n%{upper:%e} %include f\n", 2, Some((HazardKind::Generation, "%{upper:...}")), Some((HazardKind::Generation, "%{upper:...}")), true), // nlw-upper-inc
            ("%define e x \\\n%{nil}\n%{quote:%e} %include f\n", 2, Some((HazardKind::Generation, "%{quote:...}")), Some((HazardKind::Generation, "%{quote:...}")), true), // nlw-quote-inc
            ("%define e x \\\n%{nil}\n%{url2path:%e} %include f\n", 2, Some((HazardKind::Generation, "%{url2path:...}")), Some((HazardKind::Generation, "%{url2path:...}")), true), // nlw-url2path-inc
            ("%define e x \\\n%{nil}\n%{basename:%e} %include f\n", 2, Some((HazardKind::Generation, "%{basename:...}")), Some((HazardKind::Generation, "%{basename:...}")), true), // nlw-basename-inc
            ("%define e x \\\n%{nil}\n%{?foo:%e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // nlw-cond-inc
            ("%define m(x) %1\n%define e x \\\n%{nil}\n%{m:%e} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // nlw-defined-param-inc
            ("%define m(x) hello\n%define e x \\\n%{nil}\n%{m:%e} %include f\n", 3, None, None, false), // nlw-defined-noparam-inc
            ("%define m(x) x \\\n%1\n%{m:%{nil}} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // nlw-param-empty-inc
            ("%define m(x) x \\\n%1\n%{m:y} %include f\n", 2, None, None, false), // nlw-param-text-inc
            ("%define m(x) x \\\n%1\n%m %{nil} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // nlw-plain-arg-inc
            ("%define e x \\\n%{nil}\n# %e %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // nhi-plain
            ("%define e x \\\n%{nil}\n# %{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // nhi-brace
            ("%define e x \\\n%{nil}\n# %{?foo:%e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // nhi-cond
            ("%define foo 1\n%define e x \\\n%{nil}\n# %{!?foo:%e} %include f\n", 3, None, None, false), // nhi-cond-neg-defined
            ("%define e x \\\n%{nil}\n# %{nil:%e} %include f\n", 2, None, None, false), // nhi-nil
            ("%define e x \\\n%{nil}\n# %{echo:%e} %include f\n", 2, None, None, false), // nhi-echo
            ("%define m(x) x \\\n%1\n# %{m:%{nil}} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // nhi-param
            ("%define e hello\n# %{e} %include f\n", 1, None, None, false), // nhi-clean
        ]);
    }

    #[rustfmt::skip]
    #[test]
    fn param_state_exact_hazards() {
        // Parametric invocation state: options, positionals, star, conditional options, plain form.
        run_line_cases(&[
            ("%define m(a) %*\n%{m:%{nil} %{nil}} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // ps-star-two
            ("%define m(a) %*\n%{m:x y} %include f\n", 1, None, None, false), // ps-star-two-text
            ("%define m(a) %*\n%{m:%{?foo}} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // ps-star-unknown
            ("%define m(a) %1\n%{m:%{?foo}} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // ps-pos-unknown
            ("%define m(ab) %-b\n%{m:-ab} %include f\n", 1, None, None, false), // ps-opt-combined
            ("%define m(a:) %-a*\n%{m:-ax} %include f\n", 1, None, None, false), // ps-opt-attached
            ("%define m(a:) %-a*\n%{m:-a} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // ps-opt-attached-empty
            ("%define m(a) %*\n%{m:-- x} %include f\n", 1, None, None, false), // ps-dashdash
            ("%define m(a) %*\n%{m:--} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // ps-dashdash-empty
            ("%define m(a) %1\n%{m:x -a} %include f\n", 1, None, None, false), // ps-permute
            ("%define m(a) %{?-a:%{nil}}\n%{m:-a} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // ps-cond-opt-present
            ("%define m(a) %{?-a:x}\n%{m:} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // ps-cond-opt-absent
            ("%define m(a) %{!?-a:x}\n%{m:-a} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // ps-cond-opt-neg-present
            ("%define m(a) %{!?-a:%{nil}}\n%{m:} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // ps-cond-opt-neg-absent
            ("%define m(a) %*\n%m x\n%description\ndemo\n", 3, None, None, false), // ps-plain-star
            ("%define m(a) %-a\n%m -a\n%description\ndemo\n", 3, None, None, false), // ps-plain-opt-empty
            ("%define m(a) %-a\n%define e %m -a\n%{e} %include f\n", 2, None, None, false), // pie-outer
            ("%define m(a) %*\n%define e %m x\n%{e} %include f\n", 2, None, None, false), // pie-outer-nonempty
            ("%define m(a) %-a\n%define e %m -a \\\n%{nil}\n%{e} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // pie-outer-suffix
            ("%define m(a) %-a\n%define e %m -a \\\nx\n%{e} %include f\n", 3, None, None, false), // pie-outer-suffix-text
            ("%define m(a) %{?-a:x}\n%{m:-a} %include f\n", 1, None, None, false), // cond-opt-present-x
            ("%define m(a) %{!?-a:x}\n%{m:} %include f\n", 1, None, None, false), // cond-opt-neg-absent-x
            ("%define m(a) %{?-a:x}\n%{m:%{?foo}} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // cond-opt-unknown
            ("%define m(a:) %-a*\n%{m:-a %{nil}} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // opt-val-nil
            ("%define m(a) %*\n%description\n%{expand:%{m:%{nil} %{nil}}}\n", 2, Some((HazardKind::Generation, "%{expand:...}")), Some((HazardKind::Generation, "%{expand:...}")), false), // star-must-two-nil
            ("%define m(a) %*\n%description\n%{expand:%{m:%{nil}}}\n", 2, None, None, false), // star-must-one-nil
            ("%define m(a) %1\n%description\n%{expand:%{m:%{nil}}}\n", 2, None, None, false), // pos-must-nil
        ]);
    }

    #[rustfmt::skip]
    #[test]
    fn register_side_effects_exact_hazards() {
        // Definitions and undefinitions that actually execute, probed by the definedness/emptiness of the name afterwards.
        run_line_cases(&[
            ("Summary: %(echo %{define:e %{nil}})\n%{e} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // rs-shell
            ("Summary: %[ %{define:e %{nil}} ]\n%{e} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // rs-expr
            ("%define e %{nil}\nSummary: x %undefine e\n%{!?e:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-plain-undef
            ("Summary: x %dnl %{define:e %{nil}}\n%{!?e:%include f}\n", 1, Some((HazardKind::Include, "%include")), None, true), // rs-plain-dnl
            ("%define e %{nil}\n%{undefine: e}\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-brace-undef-space
            ("%define e %{nil}\n%{undefine:e }\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-brace-undef-trail
            ("%define e %{nil}\n%{undefine:1e}\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-brace-undef-digit
            ("%define e %{nil}\n%if %{?x}\n%{undefine:e}\n%endif\n%{e} %include f\n%{!?e:%include f}\n", 5, Some((HazardKind::Include, "%include")), None, true), // rs-brace-undef-cond
            ("%{?foo:%{define:e %{nil}}}\n%{e} %include f\n%{!?e:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-cond-def-maybe
            ("%define foo 1\n%{?foo:%{define:e %{nil}}}\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-cond-def-defined
            ("%{!?epoch:%{define:e %{nil}}}\n%{e} %include f\n", 1, Some((HazardKind::Include, "%include")), None, true), // rs-cond-def-neg-undef
            ("%{nil:%{define:e %{nil}}}\n%{!?e:%include f}\n", 1, Some((HazardKind::Include, "%include")), None, true), // rs-nil-arg-def
            ("%{Define:e %{nil}}\n%{!?e:%include f}\n", 1, Some((HazardKind::Include, "%include")), None, true), // rs-casevar-def
            ("%define m(x) %{global:e %1}\n%{m:%{nil}}\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-param-def
            ("%define m(x) %define e %{nil}\n%m hi\n%{!?e:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-plain-param-local
            ("%define m(x) %global e %{nil}\n%m hi\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-plain-global-in-param
            ("%define m(x) %{global:e %1}\n%m %{nil}\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-defining-plain-arg
            ("%define m(x) %{global:e %1}\n%{m:%{nil}}\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // rs-defining-brace-arg
            ("Summary: x %define e %{nil} \\\n%changelog\n%{e} %include f\n", 2, Some((HazardKind::TaintedInvocation, "%e")), None, false), // rs-continuation
            ("%define s %define e %{nil}\n%s \\\n%changelog\n", 2, None, None, false), // rs-continuation2
        ]);
    }

    #[rustfmt::skip]
    #[test]
    fn registration_exact_hazards() {
        // Registration, undefine stack, source/patch indices, list entries, and branch certainty.
        run_line_cases(&[
            ("%define a %b\n%define b %{define:e %{nil}}\n%a\n%{e} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // dd-forward
            ("%define a %b\n%a\n%define b %{define:e %{nil}}\n%{!?e:%include f}\n", 3, Some((HazardKind::Include, "%include")), None, true), // dd-forward-clean
            ("%define b hello\n%define a %b\n%a\n%define b %{define:e %{nil}}\n%a\n%{e} %include f\n", 5, Some((HazardKind::Include, "%include")), None, true), // dd-redefine
            ("%define a %b\n%define b %a\n%a\n%description\ndemo\n", 4, None, None, false), // dd-cycle
            ("%define a %define e %{nil}\n%a\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // dd-plain-define-in-body
            ("%define a %load f\n%a\n", 1, Some((HazardKind::Include, "%a")), None, true), // dd-load-in-body
            ("%define e %{nil}\n%define e x\n%undefine e\n%{e} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // undefine-restore
            ("%define e %{nil}\n%undefine e\n%{!?e:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // undefine-gone
            ("%if %{?x}\n%define e %{nil}\n%endif\n%undefine e\n%{e} %include f\n%{!?e:%include f}\n", 5, Some((HazardKind::Include, "%include")), None, true), // undefine-cond-def
            ("%description\n%undefine name\n%{!?name:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // undefine-tag
            ("%undefine suse_version\n%{!?suse_version:%include f}\n", 1, Some((HazardKind::Include, "%include")), None, true), // undefine-config1
            ("%undefine _mandir\n%undefine _mandir\n%{?_mandir:%include f}\n%undefine _mandir\n%{!?_mandir:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // undefine-config3
            ("%undefine frobnicate\n%{?frobnicate:%include f}\n%{!?frobnicate:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // undefine-unknown
            ("%define e %changelog\n%if %{?x}\n%define e hello\n%endif\n%e\n", 4, Some((HazardKind::TaintedInvocation, "%e")), None, false), // register-cond-or
            ("%define e %changelog\n%define e hello\n%e\n%description\ndemo\n", 4, None, None, false), // register-replace
            ("%if 0\n%define e %{nil}\n%endif\n%{!?e:%include f}\n", 3, Some((HazardKind::Include, "%include")), None, true), // register-dead
            ("%define e x\n%if 0\n%define e %{nil}\n%endif\n%{e} %include f\n", 4, None, None, false), // register-dead-redef
            ("Source: a\nSource: b\n%description\n%{?SOURCE1:%include f}\n%{!?SOURCE2:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // src-next
            ("Source5: a\nSource: b\n%description\n%{?SOURCE6:%include f}\n", 3, Some((HazardKind::Include, "%include")), None, true), // src-numbered-then-next
            ("%if %{?x}\nSource: a\n%endif\nSource: b\n%description\n%{?SOURCE0:%include f}\n%{?SOURCE1:%include f}\n", 6, Some((HazardKind::Include, "%include")), None, true), // src-cond
            ("Patch: a\nPatch: b\n%description\n%{?PATCH1:%include f}\n", 3, Some((HazardKind::Include, "%include")), None, true), // patch-next
            ("%package sub\nSource: a\n%description sub\n%{?SOURCE0:%include f}\n", 3, Some((HazardKind::Include, "%include")), None, true), // src-in-package
            ("# foo %dnl x \\\n%changelog\n- x\n", 2, None, None, false), // comment-dnl-next
            ("# %define e x \\\n%changelog\n%e\n", 2, Some((HazardKind::TaintedInvocation, "%e")), None, false), // comment-define-cont
            ("# %global e %(echo x) \\\n%changelog\n", 0, Some((HazardKind::Generation, "%(...)")), Some((HazardKind::Generation, "%(...)")), false), // comment-global-cont
            ("%global e x \\\n%changelog\n", 0, Some((HazardKind::LiteralSection, "%changelog")), None, false), // global-cont
            ("%define e x \\\ny \\\n%changelog\n%e\n", 3, Some((HazardKind::TaintedInvocation, "%e")), None, false), // define-cont-chain
            ("%if %{?x}\nSource: a\n%endif\n%description\n%{?SOURCE0:%include f}\n%{!?SOURCE0:%include f}\n", 5, Some((HazardKind::Include, "%include")), None, true), // rnp-cond-src
            ("%sourcelist\n%if %{?x}\na.tar.gz\n%endif\n%description\n%{?SOURCE0:%include f}\n", 5, Some((HazardKind::Include, "%include")), None, true), // rnp-list-cond
            ("%sourcelist\n%if 0\na.tar.gz\n%endif\n%description\n%{!?SOURCE0:%include f}\n", 5, Some((HazardKind::Include, "%include")), None, true), // rnp-list-dead
            ("%sourcelist\na.tar.gz\n%description\nSource: b\n", 3, None, None, false), // rnp-src-after-list
            ("%if %{?x}\nPatch: a\n%endif\nPatch: b\n%description\n%{?PATCH0:%include f}\n%{?PATCH1:%include f}\n", 6, Some((HazardKind::Include, "%include")), None, true), // rnp-patch-cond
            ("%define e %{nil}\n%{undefine:e}\n%{!?e:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // und-brace
            ("%define e %{nil}\n%if %{?x}\n%undefine e\n%endif\n%{e} %include f\n%{!?e:%include f}\n", 5, Some((HazardKind::Include, "%include")), None, true), // und-plain-cond
            ("%define e %{nil}\n# %undefine e\n%{!?e:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // und-comment
            ("%define e %{nil}\n%if %{?x}\n# %undefine e\n%endif\n%{e} %include f\n", 4, Some((HazardKind::Include, "%include")), None, true), // und-comment-cond
            ("%define e %{nil}\n%if 0\n%undefine e\n%endif\n%{e} %include f\n", 4, Some((HazardKind::Include, "%include")), None, true), // und-dead
            ("%define _foo %{nil}\n%undefine _foo\n%{?_foo:%include f}\n%{!?_foo:%include f}\n", 3, Some((HazardKind::Include, "%include")), None, true), // und-underscore
            ("%undefine nil\n%{!?nil:%include f}\n", 1, Some((HazardKind::Include, "%include")), None, true), // und-builtin
            ("%undefine lower\n%undefine lower\n%{!?lower:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // und-transforming
            ("Epoch: 1\n%undefine epoch\n%{!?epoch:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // und-tag-registered
            ("Source0: a\n%undefine SOURCE0\n%{!?SOURCE0:%include f}\n", 2, Some((HazardKind::Include, "%include")), None, true), // und-source-registered
            ("%define b %{define:e %{nil}}\n%define a %{b}\n%a\n%{e} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // dd-brace
            ("%define b %{define:e %{nil}}\n%define a %{?b}\n%a\n%{e} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // dd-cond
            ("%define e %{nil}\n%define a %undefine e\n%a\n%{!?e:%include f}\n", 3, Some((HazardKind::Include, "%include")), None, true), // dd-undefine-in-body
            ("%define a %global e %{nil}\n%a\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // dd-global-in-body
            ("%define a hello\n%a\n%description\ndemo\n", 3, None, None, false), // dd-clean-body
            ("%define m(x) %{global:e %1}\n%{m:%{nil}}\n%{e} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // dd-arg-define
            ("%define a %{b}\n%{a} %include f\n%define b %{nil}\n%{a} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // ru-empty-before
            ("%define a %{b}\n%define b x\n%{a} %include f\n", 2, None, None, false), // ru-empty-after-nonempty
            ("%define a %b\n%a\n%define b %changelog\n%a\n", 3, None, None, false), // ru-taint-before
            ("%define a %cha\n%a%{nil}ngelog\n", 1, Some((HazardKind::SplicedName, "%changelog")), None, false), // ru-frag-before
            ("%sourcelist\n%warn hi\na.tar.gz\n%description\n%{?SOURCE0:%include f}\n%{!?SOURCE1:%include f}\n", 5, Some((HazardKind::Include, "%include")), None, true), // list-warn
            ("%sourcelist\n%dnl hi\na.tar.gz\n%description\n%{?SOURCE0:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // list-dnl
            ("%sourcelist\n%bcond_with foo\na.tar.gz\n%description\n%{?SOURCE0:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // list-bcond
            ("%sourcelist\n%bcond tests 1\na.tar.gz\n%description\n%{?SOURCE0:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // list-bcond-modern
            ("%bcond tests 1\nSource: a\n%description\n%{?SOURCE0:%include f}\n", 3, Some((HazardKind::Include, "%include")), None, true), // preamble-bcond-modern
            ("%sourcelist\n%trace hi\na.tar.gz\n%description\n%{?SOURCE0:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // list-trace-arg
            ("%sourcelist\n%nil hi\na.tar.gz\n%description\n%{?SOURCE0:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // list-nil-arg
            ("%sourcelist\n%undefine foo\na.tar.gz\n%description\n%{?SOURCE0:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // list-undefine
            ("%sourcelist\n%load f\na.tar.gz\n%description\n%{?SOURCE0:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // list-load
            ("%sourcelist\n%if 1\na.tar.gz\n%endif\n%description\n%{?SOURCE0:%include f}\n", 5, Some((HazardKind::Include, "%include")), None, true), // list-cond-directive
            ("%sourcelist\n%if 0\na.tar.gz\n%else\nb.tar.gz\n%endif\n%description\n%{?SOURCE0:%include f}\n", 7, Some((HazardKind::Include, "%include")), None, true), // list-else
            ("%define f a.tar.gz\n%sourcelist\n%f\n%description\n%{?SOURCE0:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // list-macro-entry
            ("%define f %{nil}\n%sourcelist\n%f\na.tar.gz\n%description\n%{?SOURCE0:%include f}\n%{!?SOURCE1:%include f}\n", 6, Some((HazardKind::Include, "%include")), None, true), // list-empty-macro-entry
            ("%define f %{?foo}\n%sourcelist\n%f\n%description\n%{?SOURCE0:%include f}\n%{!?SOURCE0:%include f}\n", 5, Some((HazardKind::Include, "%include")), None, true), // list-unc-entry2
            ("%if 1\n%define e %{nil}\n%else\n%define e x\n%endif\n%{e} %include f\n", 5, Some((HazardKind::Include, "%include")), None, true), // branch-else-dead
            ("%if 0\n%define e x\n%else\n%define e %{nil}\n%endif\n%{e} %include f\n", 5, Some((HazardKind::Include, "%include")), None, true), // branch-else-taken
            ("%if 0\n%define e x\n%elif 1\n%define e %{nil}\n%endif\n%{e} %include f\n", 5, Some((HazardKind::Include, "%include")), None, true), // branch-elif
            ("%if 1\n%if 0\n%define e x\n%endif\n%else\n%define e y\n%endif\n%{!?e:%include f}\n", 7, Some((HazardKind::Include, "%include")), None, true), // branch-nested-dead
            ("%if 1\n%endifx\n%package sub\n", 2, None, None, false), // depth-endif-rest
            ("%if 1\n%endif \n%package sub\n", 2, None, None, false), // depth-endif-sp
            ("%if 0\n%elsex\n%define e %{nil}\n%endif\n%{e} %include f\n", 4, None, None, false), // depth-else-rest
            ("Source: %{nil}\n%description\n%{SOURCE0} %include f\n", 2, Some((HazardKind::Include, "%include")), None, true), // src-body-empty
            ("Source: x\n%description\n%{SOURCE0} %include f\n", 2, None, None, false), // src-body-text
            ("Source: %{nil}\nSource: x\n%description\n%{SOURCE0} %include f\n%{SOURCE1} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // src-body-second
            ("Source5: %{nil}\nSource: x\n%description\n%{SOURCE5} %include f\n%{SOURCE6} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // src-body-numbered
            ("Patch: %{nil}\nPatch: x\n%description\n%{PATCH0} %include f\n%{PATCH1} %include f\n", 3, Some((HazardKind::Include, "%include")), None, true), // patch-body
            ("%if %{?x}\nSource: %{nil}\n%endif\nSource: x\n%description\n%{SOURCE0} %include f\n%{SOURCE1} %include f\n", 5, Some((HazardKind::Include, "%include")), None, true), // src-cond-body
            ("%sourcelist\n%{nil}\n%description\n%{SOURCE0} %include f\n", 3, None, None, false), // src-list-body
            ("%define f %{nil}\n%sourcelist\n%f\nx.tar.gz\n%description\n%{SOURCE0} %include f\n", 5, None, None, false), // src-list-entry-empty-macro
            ("%define f x.tar.gz\n%sourcelist\n%f\n%description\n%{SOURCE0} %include f\n", 4, None, None, false), // src-list-entry-text-macro
            ("%global e %{load:f}\n", 0, Some((HazardKind::Include, "%{load:...}")), None, true), // global-executed-include
            ("%global e x \\\n%changelog\n", 0, Some((HazardKind::LiteralSection, "%changelog")), None, false), // global-executed-cl
            ("%define e %(echo x)\n%description\ndemo\n", 2, None, None, false), // define-not-executed
            ("%global e %(echo x)\n", 0, Some((HazardKind::Generation, "%(...)")), Some((HazardKind::Generation, "%(...)")), false), // global-shell-line
            ("# %global e %(echo x)\n", 0, Some((HazardKind::Generation, "%(...)")), Some((HazardKind::Generation, "%(...)")), false), // comment-global-shell
            ("# %define e %(echo x)\n%description\ndemo\n", 2, None, None, false), // comment-define-shell
            ("%define e %{nil}\n%if 1\n# %undefine e\n%endif\n%{!?e:%include f}\n", 4, Some((HazardKind::Include, "%include")), None, true), // undefine-in-comment-cond-depth
            ("%if 0\n# %define e %{nil}\n%endif\n%{!?e:%include f}\n", 3, Some((HazardKind::Include, "%include")), None, true), // register-in-dead-comment
            ("Source%{nil}0: a\nSource: b\n%description\n%{SOURCE0} %include f\n%{SOURCE1} %include f\n", 4, None, None, false), // spliced-tag-src
            ("%description\n%{name} %include f\n", 1, None, None, false), // tag-body-name
            ("%description\n%{summary} %include f\n", 1, None, None, false), // tag-body-summary
            ("%description\n%{?buildroot:%include f}\n%{!?buildroot:%include f}\n", 1, Some((HazardKind::Include, "%include")), None, true), // build-time-after-section
            ("%{?buildroot:%include f}\n%{!?buildroot:%include f}\n", 1, Some((HazardKind::Include, "%include")), None, true), // build-time-in-preamble
        ]);
    }

    #[test]
    fn scan_spec_structure_exact() {
        // Sections are column-0, case-insensitive, and need
        // a separator; indented section names are body text
        // with no directive reading either.
        let text = spec(
            "%description\ndemo\n%package sub\nSummary: s\n%CHANGELOG\n- x\n%changelogx\n %package other\n\t%description\n",
        );
        let scan = scan_spec(&text);
        let sections: Vec<Option<&str>> = scan
            .lines
            .iter()
            .skip(first_body_line())
            .map(|line| line.section)
            .collect();
        assert_eq!(
            sections,
            vec![
                Some("description"),
                None,
                Some("package"),
                None,
                Some("changelog"),
                None,
                None,
                None,
                None,
            ]
        );
        assert_eq!(
            scan.lines[first_body_line() + 4].directive,
            Some(("CHANGELOG", ""))
        );
        assert_eq!(scan.lines[first_body_line() + 7].directive, None);
        assert_eq!(scan.lines[first_body_line() + 8].directive, None);
        assert_eq!(scan.package_headers, vec![PackagePresence::Present]);
        assert_eq!(scan.package_build_arch_conditional, vec![false]);
        assert!(!scan.build_arch_conditional);
        assert!(!scan.include_present);
        assert_eq!(scan.first_package_hazard(), None);

        // Conditional depth is the depth before each line;
        // %else/%elif keep it, %endif drops it, an unmatched
        // %endif is recorded without going negative, and a
        // lookalike directive changes nothing.
        let text = spec(
            "%if 1\n%package a\n%else\n%package b\n%endif\n%package c\n%endif\n%ifarch x86_64\n%package d\n%ifx 1\n%endifx\n",
        );
        let scan = scan_spec(&text);
        let depths: Vec<i32> = scan
            .lines
            .iter()
            .skip(first_body_line())
            .map(|line| line.conditional_depth)
            .collect();
        assert_eq!(depths, vec![0, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1]);
        assert_eq!(
            scan.package_headers,
            vec![
                PackagePresence::Present,
                PackagePresence::Absent,
                PackagePresence::Present,
                PackagePresence::Conditional
            ]
        );
        assert_eq!(scan.final_depth, 1);
        assert!(scan.unmatched_endif);

        // Line kinds: comment, %dnl, definition and its
        // continuation chain; %dnlx is an ordinary line.
        let text =
            spec("# hi\n%dnl gone\n%dnlx hi\n%define a b \\\ncont \\\nmore\n%global g h\nplain\n");
        let scan = scan_spec(&text);
        let kinds: Vec<LineKind> = scan
            .lines
            .iter()
            .skip(first_body_line())
            .map(|line| line.kind)
            .collect();
        assert_eq!(
            kinds,
            vec![
                LineKind::Comment,
                LineKind::Dnl,
                LineKind::Normal,
                LineKind::Definition,
                LineKind::DefinitionContinuation,
                LineKind::DefinitionContinuation,
                LineKind::Definition,
                LineKind::Normal,
            ]
        );
        assert_eq!(
            scan.lines[first_body_line() + 1].directive,
            Some(("dnl", " gone"))
        );
        assert_eq!(scan.lines[first_body_line() + 4].directive, None);
        assert_eq!(scan.lines[first_body_line() + 4].section, None);

        // BuildArch inside a conditional: the main package
        // before any %package, then per-package slots; a
        // VT/FF-indented %if still opens the conditional.
        let text = spec(
            "%if %{?x}\nBuildArch: noarch\n%endif\n%package sub\n%if %{?x}\nBuildArch: noarch\n%endif\n%package other\nBuildArch: x86_64\n",
        );
        let scan = scan_spec(&text);
        assert!(scan.build_arch_conditional);
        assert_eq!(scan.package_build_arch_conditional, vec![true, false]);
        for indent in ["\u{b}", "\u{c}"] {
            let text = spec(&format!("{indent}%if %{{?x}}\nBuildArch: noarch\n%endif\n"));
            assert!(scan_spec(&text).build_arch_conditional, "{indent:?}");
            let text = spec(&format!("{indent}%if %{{?x}}\n%package sub\n%endif\n"));
            assert_eq!(
                scan_spec(&text).package_headers,
                vec![PackagePresence::Conditional],
                "{indent:?}"
            );
        }
        let text = spec("BuildArch: noarch\n%package sub\nBuildArch: noarch\n");
        let scan = scan_spec(&text);
        assert!(!scan.build_arch_conditional);
        assert_eq!(scan.package_build_arch_conditional, vec![false]);

        // A %dnl-consumed %package is recorded at its
        // literal position and is not a package header; the
        // following literal header is.
        for (form, consumed) in [
            (
                "%description\nfoo %dnl x \\\n%package sub\nSummary: s\n%package other\n",
                vec![0],
            ),
            (
                "%package a\nSummary: s\nfoo %dnl x \\\n%package sub\n%package other\n",
                vec![1],
            ),
            ("# foo %dnl x \\\n%package sub\n%package other\n", vec![0]),
        ] {
            let text = spec(form);
            let scan = scan_spec(&text);
            assert_eq!(scan.consumed_package_positions, consumed, "{form:?}");
            assert_eq!(
                scan.package_headers.len(),
                if consumed == vec![1] { 2 } else { 1 },
                "{form:?}"
            );
        }

        // Include hazards name their construct per line;
        // midline and comment %include are inert, a brace
        // load is not.
        let text = spec("%include a\nSummary: x %include b\n# %include c\n%{load:d}\n");
        let scan = scan_spec(&text);
        assert!(scan.include_present);
        assert_eq!(
            hazard_pair(&scan.lines[first_body_line()].hazards.changelog),
            Some((HazardKind::Include, "%include"))
        );
        assert_eq!(
            hazard_pair(&scan.lines[first_body_line() + 1].hazards.changelog),
            None
        );
        assert_eq!(
            hazard_pair(&scan.lines[first_body_line() + 2].hazards.changelog),
            None
        );
        assert_eq!(
            hazard_pair(&scan.lines[first_body_line() + 3].hazards.changelog),
            Some((HazardKind::Include, "%{load:...}"))
        );
        assert!(scan.lines[first_body_line()].hazards.include);
        assert!(!scan.lines[first_body_line() + 1].hazards.include);

        // %sourcelist/%patchlist are sections; entries
        // register the next index (probed by body emptiness
        // in the registration cases).
        let text = spec("%sourcelist\na.tar.gz\n%patchlist\na.patch\n%description\ndemo\n");
        let scan = scan_spec(&text);
        assert_eq!(scan.lines[first_body_line()].section, Some("sourcelist"));
        assert_eq!(scan.lines[first_body_line() + 2].section, Some("patchlist"));
        assert_eq!(
            scan.lines[first_body_line() + 4].section,
            Some("description")
        );
    }

    #[test]
    fn scan_spec_sequence_exact() {
        // A judgement that referenced an undefined name is
        // not memoised: defining the inner name empty makes
        // the outer invocation empty afterwards, and only
        // afterwards.
        assert_line_hazards(
            "%define a %{b}\n%{a} %include f\n%define b %{nil}\n%{a} %include f\n",
            1,
            None,
            None,
            false,
        );
        assert_line_hazards(
            "%define a %{b}\n%{a} %include f\n%define b %{nil}\n%{a} %include f\n",
            3,
            Some((HazardKind::Include, "%include")),
            None,
            true,
        );
        // Source/patch indices advance in order and after a
        // numbered tag; each index keeps its own body.
        for form in [
            "Source: %{nil}\nSource: x\n%description\n%{SOURCE0} %include f\n%{SOURCE1} %include f\n",
            "Patch: %{nil}\nPatch: x\n%description\n%{PATCH0} %include f\n%{PATCH1} %include f\n",
        ] {
            assert_line_hazards(form, 3, Some((HazardKind::Include, "%include")), None, true);
            assert_line_hazards(form, 4, None, None, false);
        }
        assert_line_hazards(
            "Source5: %{nil}\nSource: x\n%description\n%{SOURCE5} %include f\n%{SOURCE6} %include f\n",
            3,
            Some((HazardKind::Include, "%include")),
            None,
            true,
        );
        assert_line_hazards(
            "Source5: %{nil}\nSource: x\n%description\n%{SOURCE5} %include f\n%{SOURCE6} %include f\n",
            4,
            None,
            None,
            false,
        );
        // A conditional first source still takes index 0
        // for the glued judgement: SOURCE1 either holds
        // the second source body or stands absent and
        // expands literal, never empty.
        assert_line_hazards(
            "%if %{?x}\nSource: %{nil}\n%endif\nSource: x\n%description\n%{SOURCE0} %include f\n%{SOURCE1} %include f\n",
            5,
            Some((HazardKind::Include, "%include")),
            None,
            true,
        );
        assert_line_hazards(
            "%if %{?x}\nSource: %{nil}\n%endif\nSource: x\n%description\n%{SOURCE0} %include f\n%{SOURCE1} %include f\n",
            6,
            None,
            None,
            false,
        );
        // Build-time names: undefined in the preamble,
        // defined after the first section.
        assert_line_hazards(
            "%{?buildroot:%include f}\n%{!?buildroot:%include f}\n",
            0,
            None,
            None,
            false,
        );
        assert_line_hazards(
            "%{?buildroot:%include f}\n%{!?buildroot:%include f}\n",
            1,
            Some((HazardKind::Include, "%include")),
            None,
            true,
        );
        assert_line_hazards(
            "%description\n%{?buildroot:%include f}\n%{!?buildroot:%include f}\n",
            1,
            Some((HazardKind::Include, "%include")),
            None,
            true,
        );
        assert_line_hazards(
            "%description\n%{?buildroot:%include f}\n%{!?buildroot:%include f}\n",
            2,
            None,
            None,
            false,
        );
        // The first package hazard is the first line's, in
        // file order, with its kind and construct.
        let text = spec("%define s %{define:t %package sub}\n# %s\n%{lua:print(1)}\n");
        let scan = scan_spec(&text);
        assert_eq!(
            scan.first_package_hazard(),
            Some(&Hazard {
                kind: HazardKind::TaintedInvocation,
                construct: "%s".to_owned(),
            })
        );
    }

    #[test]
    fn controls_stay_clean() {
        for form in [
            "%description\ndemo\n%changelog\n- old\n",
            "%define foo bar\nSummary: %{lower:HELLO} %{foo}\n%description\ndemo\n",
            "%define setter %{define:foo bar}\nSummary: demo %setter\n%description\ndemo\n",
            "Summary: %{defined:foo} %{with:bar}\n%description\ndemo\n",
            "%if 0\n%package sub\nSummary: sub\n%endif\n%description\ndemo\n",
            "%package sub\nSummary: sub\n%description sub\ndemo\n",
        ] {
            assert_eq!(hazards(&spec(form)), (false, false, false), "{form:?}");
        }
        let text = spec("%if 0\n%package sub\nSummary: sub\n%endif\n");
        let scan = scan_spec(&text);
        assert_eq!(scan.package_headers, vec![PackagePresence::Absent]);
    }
    #[test]
    fn arch_family_certainty_tracks_overrides() {
        let presence = |body: &str, arch: &str| {
            scan_spec_for_arch(&spec(body), Some(arch), &[]).package_headers
        };
        // An untouched family name keeps its standard
        // meaning in both directions.
        assert_eq!(
            presence("%ifarch %ix86\n%package sub\n%endif\n", "i686"),
            vec![PackagePresence::Present]
        );
        assert_eq!(
            presence("%ifarch %ix86\n%package sub\n%endif\n", "x86_64"),
            vec![PackagePresence::Absent]
        );
        assert_eq!(
            presence("%ifnarch %{ix86}\n%package sub\n%endif\n", "x86_64"),
            vec![PackagePresence::Present]
        );
        // An explicit definition or undefinition overrides
        // the family: certainty is unknown, never the
        // standard expansion and never a definite absence.
        for body in [
            "%undefine ix86\n%ifarch %ix86\n%package sub\n%endif\n",
            "%global ix86 s390x\n%ifarch %ix86\n%package sub\n%endif\n",
            "# %{global ix86 s390x}\n%ifarch %ix86\n%package sub\n%endif\n",
            "%{global ix86 s390x}\n%ifarch %ix86\n%package sub\n%endif\n",
            "%if %{?x}\n%global ix86 s390x\n%endif\n%ifarch %ix86\n%package sub\n%endif\n",
            // Continuation-split names override too.
            "%global \\\nix86 s390x\n%ifarch %ix86\n%package sub\n%endif\n",
            "%undefine \\\nix86\n%ifarch %ix86\n%package sub\n%endif\n",
            "# %{global-eg ix86 s390x}\n%ifarch %ix86\n%package sub\n%endif\n",
        ] {
            assert_eq!(
                presence(body, "i686"),
                vec![PackagePresence::Conditional],
                "{body:?}"
            );
        }
        // A caller-environment override seeded into the
        // scan judges the same way.
        let text = spec("%ifarch %ix86\n%package sub\n%endif\n");
        assert_eq!(
            scan_spec_for_arch(&text, Some("i686"), &["ix86".to_owned()]).package_headers,
            vec![PackagePresence::Conditional]
        );
        // A spliced preamble tag may restart the parse as
        // a BuildArch against an unseen arch: %ifarch
        // certainty against the old arch is unknown until
        // a literal BuildArch restarts it again.
        assert_eq!(
            presence(
                "BuildArch: x86_64\nPatch%{n}: file.patch\n%ifarch x86_64\n%package sub\n%endif\n",
                "x86_64"
            ),
            vec![PackagePresence::Conditional]
        );
        assert_eq!(
            presence(
                "Patch%{n}: file.patch\nBuildArch: x86_64\n%ifarch x86_64\n%package sub\n%endif\n",
                "aarch64"
            ),
            vec![PackagePresence::Present]
        );
        // A literal BuildArch after an arch conditional
        // restarts the parse and re-judges it against the
        // restart arch: the earlier conditional is
        // conditional, never the request arch's verdict.
        assert_eq!(
            presence(
                "%ifarch x86_64\n%package sub\n%endif\nBuildArch: noarch\n",
                "x86_64"
            ),
            vec![PackagePresence::Conditional]
        );
        // An infix-spliced restart tag judges the same.
        assert_eq!(
            presence(
                "%ifarch x86_64\n%package sub\n%endif\nBuild%{nil}Arch: noarch\n",
                "x86_64"
            ),
            vec![PackagePresence::Conditional]
        );
        // Shell and lua splices carry whitespace inside
        // the macro span: the tag name they splice is
        // still a possible BuildArch restart.
        for body in [
            "%ifarch x86_64\n%package sub\n%endif\n%(echo BuildArch): noarch\n",
            "%ifarch x86_64\n%package sub\n%endif\nBuild%(echo Arch): noarch\n",
            "%ifarch x86_64\n%package sub\n%endif\n%{lua: print(\"BuildArch\")}: noarch\n",
        ] {
            assert_eq!(
                presence(body, "x86_64"),
                vec![PackagePresence::Conditional],
                "{body:?}"
            );
        }
        // Expression splices carry whitespace and quotes
        // the span model does not bound: a construct the
        // shape check cannot bound fails closed as a
        // possible restart, never literal text judged
        // tag-shaped. The bare conditional form splices
        // the same way.
        for body in [
            "%ifarch x86_64\n%package sub\n%endif\n%[ \"BuildArch\" ]: noarch\n",
            "%ifarch x86_64\n%package sub\n%endif\n%[\"BuildArch\"]: noarch\n",
            "%ifarch x86_64\n%package sub\n%endif\nBuild%[ \"Arch\" ]: noarch\n",
            "%ifarch x86_64\n%package sub\n%endif\n%?tag: noarch\n",
        ] {
            assert_eq!(
                presence(body, "x86_64"),
                vec![PackagePresence::Conditional],
                "{body:?}"
            );
        }
        // Whitespace between a literal BuildArch and an
        // empty construct before the colon still restarts
        // once the construct expands away: the whitespace
        // alone does not make the line script text.
        for body in [
            "%ifarch x86_64\n%package sub\n%endif\nBuildArch %[ \"\" ]: noarch\n",
            "%ifarch x86_64\n%package sub\n%endif\nBuildArch %(true): noarch\n",
            "%ifarch x86_64\n%package sub\n%endif\nBuildArch %{nil}: noarch\n",
            "%ifarch x86_64\n%package sub\n%endif\nBuildArch %foo: noarch\n",
        ] {
            assert_eq!(
                presence(body, "x86_64"),
                vec![PackagePresence::Conditional],
                "{body:?}"
            );
        }
        // A whole-line construct emitting the tag carries
        // its colon inside the brace span, so no tag prefix
        // stands outside it: the literal BuildArch inside
        // still may restart the parse.
        for body in [
            "%ifarch x86_64\n%package sub\n%endif\n%{expand:BuildArch: noarch}\n",
            "%ifarch x86_64\n%package sub\n%endif\n%{lua: print(\"BuildArch: noarch\")}\n",
        ] {
            assert_eq!(
                presence(body, "x86_64"),
                vec![PackagePresence::Conditional],
                "{body:?}"
            );
        }
        // A definition carrying a URL is no restart tag:
        // the percent before the URL colon does not leave
        // the earlier conditional uncertain.
        assert_eq!(
            presence(
                "%ifarch x86_64\n%package sub\n%endif\n%global url https://example.com\n",
                "x86_64"
            ),
            vec![PackagePresence::Present]
        );
        // A definition whose value carries an expression
        // is still no restart tag: the literal head before
        // the construct is not tag-shaped, so the colon
        // inside the expression leaves certainty alone.
        assert_eq!(
            presence(
                "%ifarch x86_64\n%package sub\n%endif\n%global url %[ \"https://example.com\" ]\n",
                "x86_64"
            ),
            vec![PackagePresence::Present]
        );
        // A definition value spelling a tag emits
        // nothing: neither the plain global carrying an
        // expanded URL nor the braced global carrying a
        // literal BuildArch restarts the parse.
        for body in [
            "%ifarch x86_64\n%package sub\n%endif\n%global url %{expand:https://example.com}\n",
            "%ifarch x86_64\n%package sub\n%endif\n%{global foo BuildArch: noarch}\n",
        ] {
            assert_eq!(
                presence(body, "x86_64"),
                vec![PackagePresence::Present],
                "{body:?}"
            );
        }
        // Script and description text after the preamble
        // cannot restart it, tag-shaped or not.
        for body in [
            "%ifarch x86_64\n%package sub\n%endif\n%build\necho %{_target_cpu}: done\nPATH=%{bindir}:$PATH\nfoo%{bar}:baz\n",
            "%ifarch x86_64\n%package sub\n%endif\n%description\nfoo%{bar}: baz\n",
        ] {
            assert_eq!(
                presence(body, "x86_64"),
                vec![PackagePresence::Present],
                "{body:?}"
            );
        }
        // A spliced tag in a later package preamble still
        // may restart: only the earlier conditional loses
        // certainty.
        assert_eq!(
            presence(
                "%ifarch x86_64\n%package sub\n%endif\n%description\nx\n%package other\nBuild%{nil}Arch: noarch\n",
                "x86_64"
            ),
            vec![PackagePresence::Conditional, PackagePresence::Present]
        );
        // A definition in a %dnl discarded tail shadows
        // nothing: the standard family stands.
        assert_eq!(
            presence(
                "%dnl %global ix86 s390x\n%ifarch %ix86\n%package sub\n%endif\n",
                "i686"
            ),
            vec![PackagePresence::Present]
        );
        // An escaped %%undefine / %%{global with a
        // trailing backslash consumes no continuation:
        // the next directive stays visible and overrides.
        for body in [
            "%%undefine \\\n%global ix86 s390x\n%ifarch %ix86\n%package sub\n%endif\n",
            "%%{global a \\\n%global ix86 s390x\n%ifarch %ix86\n%package sub\n%endif\n",
        ] {
            assert_eq!(
                presence(body, "i686"),
                vec![PackagePresence::Conditional],
                "{body:?}"
            );
        }
    }

    #[test]
    fn definition_directives_recognise_every_complete_form() {
        let names = |line: &str| {
            definition_directives(line)
                .into_iter()
                .map(|directive| (directive.directive, directive.name, directive.value))
                .collect::<Vec<_>>()
        };
        // Several braced definitions on one comment line
        // each execute, whitespace-delimited included.
        assert_eq!(
            names("# %{global a one} %{global b two}"),
            vec![
                ("global", "a".to_owned(), "one".to_owned()),
                ("global", "b".to_owned(), "two".to_owned()),
            ]
        );
        assert_eq!(
            names("# %{global:ix86 s390x}"),
            vec![("global", "ix86".to_owned(), "s390x".to_owned())]
        );
        // A glued name is not a directive and does not
        // hide a real one after it.
        assert_eq!(
            names("# %globalize note %global ix86 s390x"),
            vec![("global", "ix86".to_owned(), "s390x".to_owned())]
        );
        assert!(names("%{globalize ix86}").is_empty());
        // `%%` is an escaped percent: the second percent
        // starts no directive, in either consumer's
        // recognition, and a real directive after the
        // pair still judges.
        assert!(names("# %%global abc_test_escaped plain").is_empty());
        assert!(names("%%{global ix86 s390x}").is_empty());
        assert_eq!(
            names("# %% note %global ix86 s390x"),
            vec![("global", "ix86".to_owned(), "s390x".to_owned())]
        );
        assert_eq!(definition_continuation_kind("%%global ix86 s390x"), None);
        // A %dnl discarded tail carries no definition, at
        // line start, in a comment, or after a complete
        // braced definition; a glued %dnlfoo and an
        // escaped %%dnl discard nothing.
        assert!(names("%dnl %global ix86 s390x").is_empty());
        assert!(names("# %dnl %global ix86 s390x").is_empty());
        assert_eq!(
            names("%{global a one} %dnl %global b two"),
            vec![("global", "a".to_owned(), "one".to_owned())]
        );
        assert_eq!(
            names("%dnlfoo %global ix86 s390x"),
            vec![("global", "ix86".to_owned(), "s390x".to_owned())]
        );
        assert_eq!(
            names("%%dnl %global ix86 s390x"),
            vec![("global", "ix86".to_owned(), "s390x".to_owned())]
        );
        // A plain definition body captures its tail: a
        // definition after %dnl in the body still counts,
        // as does one after a braced %dnl argument.
        assert_eq!(
            names("%define a %dnl %global b two")
                .into_iter()
                .map(|directive| directive.1)
                .collect::<Vec<_>>(),
            vec!["a".to_owned(), "b".to_owned()]
        );
        assert_eq!(
            names("%{?x:%dnl} %global b two"),
            vec![("global", "b".to_owned(), "two".to_owned())]
        );
        // A %dnl discards only its own line's tail: the
        // continuation line's definition still executes
        // in rpm, standalone, mid-text, indented, and in
        // a comment alike, and judges on its own line.
        // The same line's discarded tail stays discarded
        // (asserted above).
        let logical_names = |source: &str| {
            definition_logical_lines(source)
                .iter()
                .flat_map(|line| definition_directives(line))
                .map(|directive| directive.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            logical_names("%dnl %global ix86 \\\n%global b two\n"),
            vec!["b".to_owned()]
        );
        assert_eq!(
            logical_names("foo %dnl comment \\\n%global b two\n%global c three\n"),
            vec!["b".to_owned(), "c".to_owned()]
        );
        assert_eq!(
            logical_names("%description\nfoo %dnl comment \\\n%global probe_value defined\n"),
            vec!["probe_value".to_owned()]
        );
        assert_eq!(
            logical_names("# foo %dnl comment \\\n%global b two\n"),
            vec!["b".to_owned()]
        );
        // An undefine on the continuation line executes
        // too, and a definition after a %dnl on that line
        // itself stays in its discarded tail.
        assert_eq!(
            logical_names("foo %dnl comment \\\n%undefine b\n"),
            vec!["b".to_owned()]
        );
        assert_eq!(
            logical_names("foo %dnl comment \\\nbar %dnl %global b two\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            logical_names("foo %dnl comment \\\nbar \\\n%global c three\n"),
            vec!["c".to_owned()]
        );
        assert_eq!(
            logical_names("  %dnl comment \\\n%global b two\n"),
            vec!["b".to_owned()]
        );
        assert_eq!(
            logical_names("%{global a one} %dnl comment \\\n%global b two\n"),
            vec!["a".to_owned(), "b".to_owned()]
        );
        // Escaped and %dnl-discarded incomplete directives
        // consume no continuation; a real split undefine
        // does.
        assert!(!definition_may_continue("%%undefine \\"));
        assert!(!definition_may_continue("%%{global \\"));
        assert!(!definition_may_continue("%dnl %{global \\"));
        assert!(definition_may_continue("%undefine \\"));
        // CRLF: a backslash before CR is no continuation,
        // so the next line is not joined into the
        // definition; a plain LF continuation joins.
        assert_eq!(
            definition_logical_lines("%global ix86 \\\r\ns390x\n"),
            vec!["%global ix86 \\\r".to_owned(), "s390x".to_owned()]
        );
        assert_eq!(
            definition_logical_lines("%global ix86 \\\ns390x\n"),
            vec!["%global ix86 s390x".to_owned()]
        );
        assert!(names("%define_foo bar").is_empty());
        // Options and parametric specs are not the name.
        assert_eq!(
            names("%define -eg setter(x) body"),
            vec![("define", "setter".to_owned(), "body".to_owned())]
        );
        assert_eq!(
            names("%{undefine ix86}"),
            vec![("undefine", "ix86".to_owned(), String::new())]
        );
        // The braced glued-option spelling is a
        // definition too, comment lines included.
        assert_eq!(
            names("# %{global-eg ix86 s390x}"),
            vec![("global", "ix86".to_owned(), "s390x".to_owned())]
        );
        assert!(names("%{global-foo ix86}").is_empty());
        // A directive split by a continuation before its
        // name judges over the joined logical line.
        let logical = definition_logical_lines("%global \\\nix86 s390x\nName: demo\n");
        assert_eq!(
            logical
                .iter()
                .flat_map(|line| definition_directives(line))
                .map(|directive| directive.name)
                .collect::<Vec<_>>(),
            vec!["ix86".to_owned()]
        );
    }

    #[test]
    fn nested_dnl_does_not_stop_definition_continuation() {
        // A %dnl inside a shell/expression/brace capture is
        // stored text, not a discarded tail: a multiline
        // definition after the capture still consumes its
        // continuation (rpmspec 4.20.1 expands the exact
        // header's Summary to `hi` and defines probe_value).
        for line in [
            "Summary: %(echo hi %dnl) %{global probe_value start \\",
            "Summary: %(echo (hi) %dnl) %{global probe_value start \\",
            "Summary: %(echo %(echo hi) %dnl) %{global probe_value start \\",
            "Summary: %(echo %[1] %dnl) %{global probe_value start \\",
            "Summary: %[\"%dnl\"] %{global probe_value start \\",
            "Summary: %{echo:%dnl} %{global probe_value start \\",
            // Incomplete siblings after a nested %dnl.
            "%(echo %dnl) %{define \\",
            "%[\"%dnl\"] %{undefine \\",
            "%(echo %dnl) %undefine \\",
            // An unclosed capture still counts the stored
            // incomplete definition, as the other
            // continuation scanners do.
            "%(echo %dnl %{global probe_value start \\",
            // An escaped percent before a capture still
            // opens it; a split undefine stored in a
            // capture still counts, as in the sibling
            // scanners.
            "%%%(echo %dnl) %{global probe_value start \\",
            "%(echo %undefine \\",
        ] {
            assert!(definition_may_continue(line), "{line:?}");
        }
        // A top-level %dnl still discards its tail, capture
        // or not before it, and a complete braced definition
        // after a nested %dnl consumes nothing.
        for line in [
            "%dnl %{global probe_value start \\",
            "Summary: x %dnl %{global probe_value start \\",
            "%(echo hi) %dnl %{global probe_value start \\",
            "%[1] %dnl %{global probe_value start \\",
            "%{echo:hi} %dnl %{global probe_value start \\",
            "%(echo %dnl) %{global probe_value start}",
            // An escaped capture opener opens nothing:
            // the %dnl after it is top-level and discards.
            // Plain parentheses are literal text, not a
            // capture.
            "%%(echo %dnl) %{global probe_value start \\",
            "%%[echo %dnl] %{global probe_value start \\",
            "Summary: (echo %dnl) %{global probe_value start \\",
        ] {
            assert!(!definition_may_continue(line), "{line:?}");
        }
        // The sibling continuation scanners judge the exact
        // header the same way: it chains, joins, and the
        // joined definition registers; the nested %dnl is
        // not top-level and a definition inside a capture
        // is not a plain definition.
        let exact = "Summary: %(echo hi %dnl) %{global probe_value start \\";
        assert_eq!(
            definition_continuation_kind(exact),
            Some(ContinuationKind::Chain)
        );
        let logical = definition_logical_lines(&format!("{exact}\nend}}\n"));
        assert_eq!(
            logical,
            vec!["Summary: %(echo hi %dnl) %{global probe_value start end}".to_owned()]
        );
        assert_eq!(
            definition_directives(&logical[0])
                .into_iter()
                .map(|directive| (directive.name, directive.value))
                .collect::<Vec<_>>(),
            vec![("probe_value".to_owned(), "start end".to_owned())]
        );
        let scanner = test_scanner();
        assert!(!has_top_level_dnl(exact, false, &scanner));
        assert!(has_top_level_dnl("%(echo hi) %dnl x", false, &scanner));
        assert!(!has_plain_definition("%(echo %global x y)"));
        // Main scan, header and comment positions: the
        // continuation line is definition body, never a
        // section header.
        for form in [
            "Summary: %(echo hi %dnl) %{global probe_value start \\\n%changelog \\\nend}\n",
            "# %(echo hi %dnl) %{global probe_value start \\\n%changelog \\\nend}\n",
            "Summary: %[\"%dnl\"] %{global probe_value start \\\n%changelog \\\nend}\n",
        ] {
            let text = spec(form);
            let scan = scan_spec(&text);
            assert!(
                scan.lines
                    .iter()
                    .all(|line| line.section != Some("changelog")),
                "continuation body is not a section for {form:?}"
            );
            assert!(
                scan.lines.iter().any(|line| {
                    line.kind == LineKind::DefinitionContinuation
                        && line.text.starts_with("%changelog")
                }),
                "continuation line consumed for {form:?}"
            );
        }
    }

    #[test]
    fn nested_capture_brace_does_not_close_definition_continuation() {
        // The closing brace of a braced definition is the
        // one matching its opening brace: a nested brace
        // pair, or a brace inside a shell/expression
        // capture in its argument, does not complete it,
        // so the continuation line is still its body.
        for line in [
            "%{global probe_value %{nil} start \\",
            "%{global probe_value %(echo }) start \\",
            "%{global probe_value %[\"}\"] start \\",
            "%(echo %dnl) %{global probe_value %{nil} start \\",
            "%{global probe_value %(echo %{nil}) start \\",
        ] {
            assert!(definition_may_continue(line), "{line:?}");
            assert_eq!(
                definition_continuation_kind(line),
                Some(ContinuationKind::Chain),
                "{line:?}"
            );
        }
        // The matching close after the nested construct
        // completes the definition: it consumes nothing,
        // and its value is the whole argument, capture
        // braces included.
        for (line, value) in [
            ("%{global probe_value %{nil} start}", "%{nil} start"),
            ("%{global probe_value %(echo })}", "%(echo })"),
            ("%{global probe_value %[\"}\"]}", "%[\"}\"]"),
            ("%{global probe_value %(echo %{nil})}", "%(echo %{nil})"),
        ] {
            assert!(!definition_may_continue(line), "{line:?}");
            assert_eq!(
                definition_directives(line)
                    .into_iter()
                    .map(|directive| (directive.name, directive.value))
                    .collect::<Vec<_>>(),
                vec![("probe_value".to_owned(), value.to_owned())],
                "{line:?}"
            );
        }
        // Main scan: the continuation line of a definition
        // whose argument carries a nested brace is body,
        // never a section header.
        let text = spec("Summary: %{global probe_value %{nil} start \\\n%changelog \\\nend}\n");
        let scan = scan_spec(&text);
        assert!(
            scan.lines
                .iter()
                .all(|line| line.section != Some("changelog")),
            "continuation body is not a section"
        );
        assert!(
            scan.lines.iter().any(|line| {
                line.kind == LineKind::DefinitionContinuation && line.text.starts_with("%changelog")
            }),
            "continuation line consumed"
        );
    }

    #[test]
    fn capture_brace_is_text_for_top_level_judgement() {
        // A brace inside a shell/expression capture is
        // capture text: it neither opens a brace level
        // that hides a later top-level %dnl nor closes
        // the brace level the capture stands inside.
        for capture in ["%(echo {)", "%[\"{\"]"] {
            // The %dnl after the capture is top-level and
            // discards its tail in every scanner.
            let line = format!("{capture} %dnl %global b two");
            assert!(definition_directives(&line).is_empty(), "{line:?}");
            assert!(
                !definition_may_continue(&format!("{capture} %dnl %{{global probe_value start \\")),
                "{capture:?}"
            );
            assert_eq!(
                definition_continuation_kind(&format!("foo {capture} %dnl comment")),
                None,
                "{capture:?}"
            );
        }
        for capture in ["%(echo })", "%[\"}\"]"] {
            // The capture stands inside a brace level its
            // closing brace does not end: the %dnl is
            // stored text and the definition after it
            // still counts, in every scanner.
            let line = format!("%{{echo:{capture} %dnl %global b two}}");
            assert_eq!(
                definition_directives(&line)
                    .into_iter()
                    .map(|directive| directive.name)
                    .collect::<Vec<_>>(),
                vec!["b".to_owned()],
                "{line:?}"
            );
            assert!(
                definition_may_continue(&format!(
                    "%{{echo:{capture} %dnl %{{global probe_value start \\"
                )),
                "{capture:?}"
            );
            assert_eq!(
                definition_continuation_kind(&format!("foo %{{echo:{capture} %dnl comment")),
                None,
                "{capture:?}"
            );
        }
    }

    fn test_scanner() -> Scanner {
        Scanner::new()
    }

    fn all_taint() -> Taint {
        Taint {
            changelog: true,
            package: true,
            include: true,
            side_changelog: true,
            side_package: true,
            side_include: true,
            defines: true,
            newline_changelog: true,
            newline_package: true,
            newline_include: true,
            newline_ending: true,
        }
    }

    fn assert_all_taint(taint: &Taint) {
        assert!(taint.changelog && taint.package && taint.include);
        assert!(taint.side_changelog && taint.side_package && taint.side_include);
        assert!(taint.defines);
        assert!(taint.newline_changelog && taint.newline_package && taint.newline_include);
        assert!(taint.newline_ending);
    }

    #[test]
    fn taint_or_combines_every_field() {
        // Set-on-set stays set, set-on-clear and clear-on-set
        // both set: every field is a plain OR.
        let mut both = all_taint();
        both.or(all_taint());
        assert_all_taint(&both);
        let mut kept = all_taint();
        kept.or(Taint::default());
        assert_all_taint(&kept);
        let mut gained = Taint::default();
        gained.or(all_taint());
        assert_all_taint(&gained);
        let mut none = Taint::default();
        none.or(Taint::default());
        assert!(!none.changelog && !none.package && !none.include && !none.defines);
        assert!(!none.side_changelog && !none.newline_ending);
    }

    #[test]
    fn param_state_option_emptiness() {
        let mut present = HashMap::new();
        present.insert('a', Some(false));
        present.insert('b', Some(true));
        present.insert('c', None);
        let state = ParamState {
            parametric: true,
            positional_present: true,
            positional_empty: false,
            star_empty: false,
            options_present: present.clone(),
            options_unknown: false,
        };
        for check in [
            ParamState::option_can_empty as fn(&ParamState, char, bool) -> bool,
            ParamState::option_must_empty,
        ] {
            // Absent option: empty in both forms.
            assert!(check(&state, 'z', false));
            assert!(check(&state, 'z', true));
            // Flag: only the value form is empty.
            assert!(!check(&state, 'c', false));
            assert!(check(&state, 'c', true));
            // Valued option: empty only value-only with an
            // empty value; each half alone is not empty.
            assert!(!check(&state, 'a', true));
            assert!(!check(&state, 'b', false));
            assert!(check(&state, 'b', true));
        }
        // A plain body empties every option reference, even a
        // recorded present one; an unknown argument can empty
        // but never must.
        let plain = ParamState {
            parametric: false,
            options_present: present.clone(),
            ..ParamState::default()
        };
        assert!(plain.option_can_empty('a', true));
        assert!(plain.option_must_empty('a', true));
        let unknown = ParamState {
            parametric: true,
            options_present: present,
            options_unknown: true,
            ..ParamState::default()
        };
        assert!(unknown.option_can_empty('a', true));
        assert!(!unknown.option_must_empty('a', true));
        // Constructors.
        let no_arg = ParamState::no_argument(true);
        assert!(no_arg.parametric && no_arg.star_empty && !no_arg.positional_present);
        assert!(!ParamState::no_argument(false).star_empty);
        let unknown_arg = ParamState::unknown_argument();
        assert!(unknown_arg.parametric && unknown_arg.options_unknown);
        assert!(unknown_arg.positional_present && unknown_arg.positional_empty);
        assert!(!ParamState::plain_body().parametric);
    }

    #[test]
    fn parse_invocation_brace_forms() {
        // A value option after a flag takes the rest of the
        // cluster as its value.
        let (present, positional, unknown) = parse_invocation("ab:", Some("-abVAL"), true, true);
        assert_eq!(present.get(&'a'), Some(&None));
        assert_eq!(present.get(&'b'), Some(&Some("VAL".to_owned())));
        assert!(positional.is_empty() && !unknown);
        // A flag cluster followed by a non-letter is unknown.
        let (present, _, unknown) = parse_invocation("ab", Some("-ab1"), true, true);
        assert!(present.contains_key(&'a') && present.contains_key(&'b'));
        assert!(unknown);
        // An option outside the spec is unknown, not present.
        let (present, positional, unknown) = parse_invocation("a", Some("-z"), true, true);
        assert!(present.is_empty() && positional.is_empty() && unknown);
        // Empty and whitespace brace arguments are one
        // positional; `--` alone is none, `-- rest` one.
        let (_, positional, unknown) = parse_invocation("a", Some(""), true, true);
        assert_eq!(positional, vec![String::new()]);
        assert!(!unknown);
        let (_, positional, _) = parse_invocation("a", Some("  "), true, true);
        assert_eq!(positional, vec!["  ".to_owned()]);
        let (_, positional, _) = parse_invocation("a", Some("--"), true, true);
        assert!(positional.is_empty());
        let (_, positional, _) = parse_invocation("a", Some("--  rest here"), true, true);
        assert_eq!(positional, vec!["rest here".to_owned()]);
        // A non-option argument is one positional whole, and
        // an expansion in it makes options unknown unless it
        // is a known-empty form.
        let (_, positional, unknown) = parse_invocation("a", Some("one two"), true, true);
        assert_eq!(positional, vec!["one two".to_owned()]);
        assert!(!unknown);
        let (_, _, unknown) = parse_invocation("a", Some("%{foo}"), true, true);
        assert!(unknown);
        let (_, _, unknown) = parse_invocation("a", Some("%{nil}"), true, true);
        assert!(!unknown);
        let (present, positional, unknown) = parse_invocation("a", None, true, true);
        assert!(present.is_empty() && positional.is_empty() && !unknown);
    }

    #[test]
    fn parse_invocation_plain_forms() {
        // Attached value after a flag in one token.
        let (present, positional, unknown) =
            parse_invocation("ab:", Some("-abVAL pos"), false, true);
        assert_eq!(present.get(&'a'), Some(&None));
        assert_eq!(present.get(&'b'), Some(&Some("VAL".to_owned())));
        assert_eq!(positional, vec!["pos".to_owned()]);
        assert!(!unknown);
        // Separate value token: an expansion value is unknown,
        // a known-empty spelling is not.
        let (present, _, unknown) = parse_invocation("a:", Some("-a %foo"), false, true);
        assert_eq!(present.get(&'a'), Some(&Some("%foo".to_owned())));
        assert!(unknown);
        for empty in ["%{nil}", "%nil"] {
            let (_, _, unknown) = parse_invocation("a:", Some(&format!("-a {empty}")), false, true);
            assert!(!unknown, "{empty}");
        }
        // `--` stops option parsing; options permute past
        // positionals; a repeated option keeps its last value.
        let (present, positional, _) = parse_invocation("a:b", Some("pos -b -- -a x"), false, true);
        assert_eq!(present.get(&'b'), Some(&None));
        assert!(!present.contains_key(&'a'));
        assert_eq!(
            positional,
            vec!["pos".to_owned(), "-a".to_owned(), "x".to_owned()]
        );
        let (present, _, _) = parse_invocation("a:", Some("-a one -a two"), false, true);
        assert_eq!(present.get(&'a'), Some(&Some("two".to_owned())));
        // A lone dash and a dash-digit token are positionals,
        // even when the spec names the digit.
        let (present, positional, unknown) = parse_invocation("1", Some("- -1"), false, true);
        assert!(present.is_empty() && !unknown);
        assert_eq!(positional, vec!["-".to_owned(), "-1".to_owned()]);
        // An unknown option token stays positional.
        let (present, positional, _) = parse_invocation("a", Some("-z pos"), false, true);
        assert!(present.is_empty());
        assert_eq!(positional, vec!["-z".to_owned(), "pos".to_owned()]);
    }

    #[test]
    fn empty_prefix_dnl_forms() {
        let scanner = test_scanner();
        // Must-empty and can-empty prefixes before %dnl.
        assert!(empty_prefix_dnl("%nil%dnl", &scanner, true));
        assert!(empty_prefix_dnl("%nil%dnl", &scanner, false));
        assert!(empty_prefix_dnl(" %nil %dnl", &scanner, true));
        assert!(empty_prefix_dnl("%?foo%dnl", &scanner, false));
        assert!(!empty_prefix_dnl("%?foo%dnl", &scanner, true));
        assert!(empty_prefix_dnl("%verbose%dnl", &scanner, false));
        assert!(!empty_prefix_dnl("%verbose%dnl", &scanner, true));
        // No prefix construct, no %dnl, and a non-empty prefix
        // are all false; text ending at a construct is false.
        assert!(!empty_prefix_dnl("%dnl", &scanner, false));
        assert!(!empty_prefix_dnl("%nil", &scanner, false));
        assert!(!empty_prefix_dnl("", &scanner, false));
        assert!(!empty_prefix_dnl("%foo%dnl", &scanner, false));
        assert!(!empty_prefix_dnl("x%dnl", &scanner, false));
        // A word after %nil is not skipped; the name after
        // %undefine is, underscores included.
        assert!(!empty_prefix_dnl("%nil x%dnl", &scanner, false));
        assert!(empty_prefix_dnl("%undefine foo %dnl", &scanner, false));
        assert!(empty_prefix_dnl("%undefine _foo %dnl", &scanner, false));
        assert!(!empty_prefix_dnl("%undefine foo-bar %dnl", &scanner, false));
    }

    #[test]
    fn glued_dnl_emptiness_forms() {
        let scanner = test_scanner();
        // Uncertain: can-empty but not must-empty before %dnl.
        assert!(uncertain_glued_dnl("%?foo%dnl", &scanner));
        assert!(uncertain_glued_dnl("%nil%?foo%dnl", &scanner));
        assert!(!uncertain_glued_dnl("%nil%dnl", &scanner));
        assert!(!uncertain_glued_dnl("%dnl", &scanner));
        assert!(!uncertain_glued_dnl("%foo%dnl", &scanner));
        assert!(!uncertain_glued_dnl("%?foo", &scanner));
        assert!(!uncertain_glued_dnl("x%?foo%dnl", &scanner));
        // Must-empty glued sequence.
        assert!(must_empty_glued_dnl("%nil%dnl", &scanner));
        assert!(must_empty_glued_dnl("%nil%nil%dnl", &scanner));
        assert!(!must_empty_glued_dnl("%dnl", &scanner));
        assert!(!must_empty_glued_dnl("%?foo%dnl", &scanner));
        assert!(!must_empty_glued_dnl("%foo%dnl", &scanner));
        assert!(!must_empty_glued_dnl("%nil", &scanner));
        assert!(!must_empty_glued_dnl(" %nil%dnl", &scanner));
    }

    #[test]
    fn conditional_option_forms() {
        // Value, letter, and consumed length are exact,
        // including a nested brace in the value.
        assert_eq!(
            conditional_option("%{?-a:value}rest", true),
            Some(('a', "value".to_owned(), 12, false))
        );
        assert_eq!(
            conditional_option("%{?-a:value}rest", false),
            Some(('a', String::new(), 12, false))
        );
        assert_eq!(
            conditional_option("%{?-a:v{inner}w}rest", true),
            Some(('a', "v{inner}w".to_owned(), 16, false))
        );
        // Negated spellings expand exactly when absent.
        for form in ["%{!-a:v}", "%{!?-a:v}", "%{?!-a:v}"] {
            assert_eq!(
                conditional_option(form, false).map(|(_, value, _, _)| value),
                Some("v".to_owned()),
                "{form}"
            );
            assert_eq!(
                conditional_option(form, true).map(|(_, value, _, _)| value),
                Some(String::new()),
                "{form}"
            );
        }
        // No value, or an empty one: the positive form
        // expands to the option as passed when present
        // and to nothing when absent; the negated form
        // expands to nothing either way (rpmspec 4.20.1).
        for form in ["%{?-a}", "%{?-a:}"] {
            assert_eq!(
                conditional_option(form, true).map(|(_, value, _, _)| value),
                Some("-a".to_owned()),
                "{form}"
            );
            assert_eq!(
                conditional_option(form, false).map(|(_, value, _, _)| value),
                Some(String::new()),
                "{form}"
            );
        }
        for form in ["%{!-a}", "%{!-a:}", "%{!?-a}", "%{?!-a}"] {
            assert_eq!(
                conditional_option(form, false).map(|(_, value, _, _)| value),
                Some(String::new()),
                "{form}"
            );
        }
        // Not conditional option forms.
        for form in ["%{?a:v}", "%{-a:v}", "%{?-a:v", "%{?-1:v}", "plain"] {
            assert_eq!(conditional_option(form, true), None, "{form}");
        }
        // Narrowed bound: every suffix but none, a
        // colon value, or whitespace is refused.
        for form in [
            "%{?-a*}",
            "%{?-a*:}",
            "%{?-a*:yes}",
            "%{?-a**}",
            "%{!?-a*}",
            "%{?!-a*:yes}",
            "%{!-a*}",
            "%{?-a+}",
            "%{?-a1}",
        ] {
            assert_eq!(conditional_option(form, true), None, "{form}");
            assert_eq!(conditional_option(form, false), None, "{form}");
        }
        assert_eq!(
            conditional_option("%{?-a }", true).map(|(_, value, _, _)| value),
            Some("-a".to_owned())
        );
        assert_eq!(
            conditional_option("%{?-a \t}", true).map(|(_, value, _, _)| value),
            Some("-a".to_owned())
        );
        // Only a literal space first character is the
        // modelled suffix: tab, CR, FF, VT, and LF
        // first characters refuse (rpmspec 4.20.1
        // expands them to nothing, option present or
        // not, positive or negated).
        for form in [
            "%{?-a\t}",
            "%{?-a\r}",
            "%{?-a\u{c}}",
            "%{?-a\u{b}}",
            "%{?-a\n}",
            "%{?-a\t }",
            "%{!?-a\t}",
            "%{?!-a\r}",
            "%{!-a\t}",
        ] {
            assert_eq!(conditional_option(form, true), None, "{form:?}");
            assert_eq!(conditional_option(form, false), None, "{form:?}");
        }
    }

    #[test]
    fn body_has_param_ref_forms() {
        for body in [
            "%-a",
            "%{-a}",
            "%{?-a:v}",
            "%{!?-a:v}",
            "%{?!-a:v}",
            "%{!-a:v}",
            "%*",
            "%{#}",
            "%{*}",
            "%1",
            "%9",
            "%{3}",
            "%0",
            "text %2 more",
        ] {
            assert!(body_has_param_ref(body), "{body}");
        }
        for body in ["", "plain", "%foo", "%{foo}", "100% done", "%-"] {
            // "%-" alone still contains the option prefix.
            assert_eq!(body_has_param_ref(body), body == "%-", "{body}");
        }
    }

    #[test]
    fn macro_name_forms() {
        for name in ["foo", "_foo", "foo1_", "_", "F2"] {
            assert!(is_macro_name(name), "{name}");
        }
        for name in ["", "1foo", "foo-bar", "foo bar", "foo.bar"] {
            assert!(!is_macro_name(name), "{name}");
        }
    }

    #[test]
    fn skip_lines_forms() {
        // Inert: one continuation line only.
        assert_eq!(skip_inert_lines("abc\ndef\n", 0), 3);
        assert_eq!(skip_inert_lines("abc\\\ndef\nghi\n", 0), 8);
        assert_eq!(skip_inert_lines("abc\\\ndef", 0), 8);
        assert_eq!(skip_inert_lines("abc", 1), 3);
        assert_eq!(skip_inert_lines("xxabc\ndef", 2), 5);
        let text = format!("{}a\\\nb\nc", "x".repeat(10));
        assert_eq!(skip_inert_lines(&text, 10), 14);
        // Definition: every continuation line chains.
        assert_eq!(skip_definition_lines("abc\ndef", 0), 3);
        assert_eq!(skip_definition_lines("abc\\\ndef\nghi", 0), 8);
        assert_eq!(skip_definition_lines("abc\\\ndef\\\nghi\nj", 0), 13);
        assert_eq!(skip_definition_lines("abc", 0), 3);
        assert_eq!(skip_definition_lines("\\\ndef\nghi", 0), 5);
        assert_eq!(skip_definition_lines("xxab\\\nc\nghi\n", 2), 7);
        assert_eq!(skip_definition_lines("xxxxxabc\ndef", 5), 8);
        let text = format!("{}abc\\{}\ndef\nghi", "x".repeat(5), "y".repeat(20));
        // The first line from start does not continue once the
        // padding is part of it.
        assert_eq!(skip_definition_lines(&text, 5), 5 + 3 + 1 + 20);
    }

    #[test]
    fn has_top_level_dnl_forms() {
        let scanner = test_scanner();
        // Column-0 %dnl does not consume; indented or mid-text
        // does; a must-empty glued prefix does not.
        assert!(!has_top_level_dnl("%dnl", false, &scanner));
        assert!(has_top_level_dnl("%dnl", true, &scanner));
        assert!(has_top_level_dnl("x%dnl", false, &scanner));
        assert!(has_top_level_dnl(" %dnl", false, &scanner));
        assert!(!has_top_level_dnl("%nil%dnl", false, &scanner));
        assert!(has_top_level_dnl("%?foo%dnl", false, &scanner));
        // A definition before the %dnl owns the continuation.
        assert!(!has_top_level_dnl("%define x %dnl", false, &scanner));
        assert!(!has_top_level_dnl("%global x %dnl", false, &scanner));
        // Previous construct not glued from column 0: the %dnl
        // is mid-text and consumes.
        assert!(has_top_level_dnl("x%nil%dnl", false, &scanner));
        assert!(has_top_level_dnl("%nil x%dnl", false, &scanner));
        assert!(!has_top_level_dnl("plain text", false, &scanner));
    }

    #[test]
    fn parse_construct_forms() {
        // Trailing and escaped percents, at an offset.
        let construct = parse_construct("abc%", 3);
        assert_eq!(construct.end, 4);
        assert!(matches!(construct.kind, ConstructKind::Other));
        let construct = parse_construct("abc%%x", 3);
        assert_eq!(construct.end, 5);
        assert!(matches!(construct.kind, ConstructKind::Escaped));
        let construct = parse_construct("abc%-a", 3);
        assert_eq!(construct.end, 5);
        assert!(matches!(construct.kind, ConstructKind::Other));
        // Shell and expression forms keep their spelling and
        // stop at the matching close, nesting included.
        let construct = parse_construct("%(a(b)c)tail", 0);
        assert_eq!(construct.end, 8);
        assert!(matches!(
            construct.kind,
            ConstructKind::ShellOrExpr {
                construct: "%(...)"
            }
        ));
        let construct = parse_construct("%[1+2]tail", 0);
        assert_eq!(construct.end, 6);
        assert!(matches!(
            construct.kind,
            ConstructKind::ShellOrExpr {
                construct: "%[...]"
            }
        ));
        assert_eq!(parse_construct("%(unclosed", 0).end, 10);
        // Brace parameter references.
        for form in ["%{*}", "%{#}", "%{1}", "%{-a}", "%{-a*}"] {
            let construct = parse_construct(form, 0);
            assert_eq!(construct.end, form.len(), "{form}");
            assert!(
                matches!(construct.kind, ConstructKind::Parameter { value: None }),
                "{form}"
            );
        }
        let construct = parse_construct("%{?-a:v}", 0);
        assert!(matches!(
            construct.kind,
            ConstructKind::Parameter { value: Some("v") }
        ));
        // A two-digit brace form is constructed, not a
        // parameter.
        let construct = parse_construct("%{12}", 0);
        assert!(matches!(construct.kind, ConstructKind::Constructed));
        // Brace names, conditional and argument forms.
        let construct = parse_construct("%{?foo:bar}tail", 0);
        assert_eq!(construct.end, 11);
        assert!(matches!(
            construct.kind,
            ConstructKind::Brace {
                name: "foo",
                conditional: true,
                argument: Some("bar")
            }
        ));
        let construct = parse_construct("%{foo bar}", 0);
        assert!(matches!(
            construct.kind,
            ConstructKind::Brace {
                name: "foo",
                conditional: false,
                argument: Some("bar")
            }
        ));
        let construct = parse_construct("%{define x y}", 0);
        assert!(matches!(construct.kind, ConstructKind::Constructed));
        assert_eq!(parse_construct("%{foo", 0).end, 5);
        // Plain names, conditional prefixes, underscore start.
        let construct = parse_construct("%_foo rest", 0);
        assert_eq!(construct.end, 5);
        assert!(matches!(
            construct.kind,
            ConstructKind::Plain { name: "_foo" }
        ));
        let construct = parse_construct("x%?foo rest", 1);
        assert_eq!(construct.end, 6);
        assert!(matches!(
            construct.kind,
            ConstructKind::Plain { name: "foo" }
        ));
        let construct = parse_construct("%1", 0);
        assert_eq!(construct.end, 1);
        assert!(matches!(construct.kind, ConstructKind::Other));
    }

    #[test]
    fn provided_macro_adoption_probes() {
        // rpm-provided transforming kinds the local lists
        // missed judge from the shared model: clean midline
        // argument passes, header position and a section in
        // the argument refuse as generation, and the
        // newline-capable macrobody refuses midline.
        run_line_cases(&[
            ("Summary: %{exists:foo}\n", 0, None, None, false),
            ("Summary: %{len:foo}\n", 0, None, None, false),
            ("Summary: %{shescape:foo bar}\n", 0, None, None, false),
            (
                "%{exists:foo}\n",
                0,
                Some((HazardKind::Generation, "%{exists:...}")),
                Some((HazardKind::Generation, "%{exists:...}")),
                false,
            ),
            (
                "Summary: %{exists:%changelog}\n",
                0,
                Some((HazardKind::Generation, "%{exists:...}")),
                None,
                false,
            ),
            (
                "Summary: %{macrobody:foo}\n",
                0,
                Some((HazardKind::Generation, "%{macrobody:...}")),
                Some((HazardKind::Generation, "%{macrobody:...}")),
                false,
            ),
            ("Summary: %{getconfdir}\n", 0, None, None, false),
            // Never-empty transforms refuse in header
            // position even with an empty argument: the
            // output is text (`0`, two quotes, `.`), not
            // an empty expansion.
            (
                "%{len:}\n",
                0,
                Some((HazardKind::Generation, "%{len:...}")),
                Some((HazardKind::Generation, "%{len:...}")),
                false,
            ),
            (
                "%{exists:}\n",
                0,
                Some((HazardKind::Generation, "%{exists:...}")),
                Some((HazardKind::Generation, "%{exists:...}")),
                false,
            ),
            (
                "%{shescape:}\n",
                0,
                Some((HazardKind::Generation, "%{shescape:...}")),
                Some((HazardKind::Generation, "%{shescape:...}")),
                false,
            ),
            (
                "%{basename:}\n",
                0,
                Some((HazardKind::Generation, "%{basename:...}")),
                Some((HazardKind::Generation, "%{basename:...}")),
                false,
            ),
            // A never-empty entry registers its sourcelist
            // index: SOURCE0 stands defined after it.
            (
                "%sourcelist\n%{len:}\n%description\n%{?SOURCE0:%include file}\n",
                3,
                Some((HazardKind::Include, "%include")),
                None,
                true,
            ),
        ]);
        // A literal-space suffix on a brace option reference
        // is a parameter form (rpm drops the suffix), not a
        // constructed name.
        for form in ["%{-a foo}", "%{?-a foo}"] {
            let construct = parse_construct(form, 0);
            assert_eq!(construct.end, form.len(), "{form}");
            assert!(
                matches!(construct.kind, ConstructKind::Parameter { value: None }),
                "{form}"
            );
        }
        // An unconditional brace include is no invocation in
        // rpm: the shared model refuses its interior, so the
        // scan reads it as the unknown form, never a pass.
        let construct = parse_construct("%{include:file}", 0);
        assert!(matches!(construct.kind, ConstructKind::Constructed));
    }

    #[test]
    fn provided_macro_partition_differential() {
        // The scan policy selections over the shared
        // provided-macro classification, pinned exact: a
        // model repin adding a kind fails here and is
        // judged for this scan, never silently joining a
        // pass set by its expansion fact alone.
        let names = |select: fn(&str) -> bool| {
            let mut selected: Vec<&str> = ProvidedMacroKind::iter()
                .map(|kind| kind.name())
                .filter(|name| select(name))
                .collect();
            selected.sort_unstable();
            selected
        };
        assert_eq!(
            names(non_text_provided),
            [
                "defined",
                "dnl",
                "echo",
                "error",
                "nil",
                "undefined",
                "verbose",
                "warn",
                "with",
                "without"
            ]
        );
        assert_eq!(
            names(transforming_provided),
            [
                "basename",
                "dirname",
                "exists",
                "expand",
                "expr",
                "getconfdir",
                "getenv",
                "gsub",
                "len",
                "lower",
                "lua",
                "macrobody",
                "quote",
                "rep",
                "reverse",
                "rpmversion",
                "shescape",
                "shrink",
                "sub",
                "suffix",
                "upper",
                "url2path"
            ]
        );
        assert_eq!(
            names(newline_provided),
            ["expr", "getenv", "lua", "macrobody"]
        );
        // Empty-iff-argument transforms: the never-empty
        // kinds (exists, len, shescape, rpmversion,
        // getconfdir, basename, dirname, url2path) are
        // transforming but never judged empty through an
        // empty argument.
        assert_eq!(
            names(transforming_empty_with_argument),
            [
                "expand",
                "expr",
                "getenv",
                "gsub",
                "lower",
                "lua",
                "macrobody",
                "quote",
                "rep",
                "reverse",
                "shrink",
                "sub",
                "suffix",
                "upper"
            ]
        );
        // Every provided kind is in exactly one policy
        // class or the unknown-form remainder (definition,
        // load, dump, trace, getncpus, u2p, uncompress,
        // P, S), and discard is the one local non-text name.
        for kind in ProvidedMacroKind::iter() {
            assert!(
                !(non_text_provided(kind.name()) && transforming_provided(kind.name())),
                "{}",
                kind.name()
            );
            assert!(provided_macro(kind.name()), "{}", kind.name());
        }
        assert!(non_text_provided("discard"));
        assert!(!transforming_provided("discard"));
        assert!(!provided_macro("frobnicate"));
    }

    #[test]
    fn spec_model_classification_differential() {
        // The composed-target enumeration is the shared
        // model's, reconciled only for `%end` and the
        // `%bcond` family: pin the exact set so a model
        // repin adding a kind is judged here, never
        // silently widening or narrowing the refusal set.
        let mut targets: Vec<&str> = target_names().collect();
        targets.sort_unstable();
        assert_eq!(
            targets,
            [
                "build",
                "changelog",
                "check",
                "clean",
                "conf",
                "define",
                "description",
                "dnl",
                "elif",
                "elifarch",
                "elifos",
                "else",
                "endif",
                "files",
                "filetrigger",
                "filetriggerin",
                "filetriggerpostun",
                "filetriggerun",
                "generate_buildrequires",
                "global",
                "if",
                "ifarch",
                "ifnarch",
                "ifnos",
                "ifos",
                "include",
                "install",
                "load",
                "package",
                "patchlist",
                "post",
                "posttrans",
                "postun",
                "postuntrans",
                "pre",
                "prep",
                "pretrans",
                "preun",
                "preuntrans",
                "sepolicy",
                "sourcelist",
                "transfiletrigger",
                "transfiletriggerin",
                "transfiletriggerpostun",
                "transfiletriggerun",
                "trigger",
                "triggerin",
                "triggerpostun",
                "triggerprein",
                "triggerun",
                "undefine",
                "verifyscript",
            ]
        );
        // Every composed target classifies pointwise by
        // the shared model, under its canonical name.
        for target in section_targets() {
            assert_eq!(section_header(target), Some(target), "{target}");
            assert_eq!(
                section_header(&target.to_ascii_uppercase()),
                Some(target),
                "{target} case-insensitive"
            );
        }
        for target in directive_targets() {
            assert!(is_directive_target(target), "{target}");
            assert!(
                is_directive_target(&target.to_ascii_uppercase()),
                "{target} case-insensitive refusal"
            );
            assert!(is_directive_target_exact(target), "{target} exact");
        }
        // Exact matching: a token that merely starts with
        // a section name opens nothing, and `%verify` is
        // a `%files` directive, not a section.
        for name in ["preparation", "filetriggerfoo", "filetrigger-foo", "verify"] {
            assert_eq!(section_header(name), None, "{name}");
        }
        assert_eq!(section_header("Package"), Some("package"));
        assert_eq!(section_header("ChangeLog"), Some("changelog"));
        // `%end` closes a `%lua` block: the model
        // classifies it a section kind, this scan's
        // section formation excludes it.
        assert_eq!(section_header("end"), None);
        assert_eq!(section_header("END"), None);
        // The directive reconciliation: `%load`
        // classifies in the model, the
        // `%bcond` family is a model parser directive
        // that is no target here, and a case-variant
        // directive refuses case-insensitively while the
        // exact reading keeps it an unknown invocation.
        assert!(is_directive_target("load"));
        assert!(is_directive_target_exact("load"));
        for name in ["bcond", "bcond_with", "bcond_without"] {
            assert!(!is_directive_target(name), "{name}");
            assert!(!is_directive_target_exact(name), "{name} exact");
        }
        assert!(is_directive_target("IF"));
        assert!(is_directive_target("DEFINE"));
        assert!(!is_directive_target_exact("IF"));
        assert!(!is_directive_target_exact("DEFINE"));
        // Converse: neighbouring names the model does not
        // classify as conditional/parser targets here are
        // no directive target under either reading, so a
        // model repin adding a kind cannot slip a name
        // past the composition enumeration unnoticed.
        for name in ["trace", "dump", "end"] {
            assert!(!is_directive_target(name), "{name}");
            assert!(!is_directive_target_exact(name), "{name} exact");
        }
        // Literal conditional classification is the model
        // kind, exact-case: openers, branches, and the
        // closer partition the conditional names the
        // depth formation and the in-body exclusion judge
        // by, and no neighbouring name is a conditional.
        for name in ["if", "ifarch", "ifnarch", "ifos", "ifnos"] {
            assert!(
                conditional_kind(name).is_some_and(|kind| kind.is_opener()),
                "{name} opener"
            );
        }
        for name in ["elif", "elifarch", "elifos", "else"] {
            assert!(
                conditional_kind(name).is_some_and(|kind| kind.is_branch()),
                "{name} branch"
            );
        }
        assert!(
            conditional_kind("endif").is_some_and(|kind| kind.is_closer()),
            "endif closer"
        );
        // `%elifnarch` / `%elifnos` are not conditional
        // branches in rpm or obs-build; the model does not
        // classify them and neither does this scan.
        for name in [
            "elifnarch",
            "elifnos",
            "IF",
            "If",
            "iffoo",
            "define",
            "load",
            "bcond",
            "changelog",
            "end",
            "trace",
            "dump",
        ] {
            assert_eq!(conditional_kind(name), None, "{name} not conditional");
        }
        // The parser-directive reading likewise: the
        // definition family, the `%bcond` family,
        // `%include`, `%load`, and `%dnl` classify; a
        // case variant do not.
        for name in [
            "define",
            "global",
            "undefine",
            "bcond",
            "bcond_with",
            "bcond_without",
            "include",
            "load",
            "dnl",
        ] {
            assert!(parser_directive_kind(name).is_some(), "{name} parser");
        }
        for name in ["DEFINE", "if", "changelog"] {
            assert_eq!(parser_directive_kind(name), None, "{name} not parser");
        }
    }

    #[test]
    fn spec_model_span_differential() {
        // The shared model's span contract against the
        // plain brace counting it replaces: a balanced
        // quote is inert, a backslash escapes the next
        // character, and plain delimiters count against
        // the nearest enclosing macro frame. The refusal
        // outcome is preserved: each form still refuses
        // as generation where it stands.
        let construct = parse_construct("%{lua:print(\"} \")}", 0);
        assert_eq!(construct.end, 18);
        assert!(construct.closed);
        assert!(matches!(
            construct.kind,
            ConstructKind::Brace {
                name: "lua",
                argument: Some("print(\"} \")"),
                ..
            }
        ));
        let construct = parse_construct("%{lua:print('} ')}", 0);
        assert_eq!(construct.end, 18);
        assert!(matches!(
            construct.kind,
            ConstructKind::Brace { name: "lua", .. }
        ));
        let construct = parse_construct(r"%{a:\}b}", 0);
        assert_eq!(construct.end, 8);
        assert!(matches!(
            construct.kind,
            ConstructKind::Brace {
                name: "a",
                argument: Some(r"\}b"),
                ..
            }
        ));
        // Shell nesting inside a brace argument: the
        // document span ends at the brace after the shell
        // form, the trailing brace is literal text.
        let construct = parse_construct("%{expand:${x:-%(echo })}}", 0);
        assert_eq!(construct.end, 24);
        assert!(matches!(
            construct.kind,
            ConstructKind::Brace { name: "expand", .. }
        ));
        // A quoted closer inside a shell form closes
        // nothing; an unterminated span runs to the end
        // of the text, unclosed.
        assert_eq!(parse_construct("%(echo ')')tail", 0).end, 11);
        let construct = parse_construct("%{foo", 0);
        assert_eq!(construct.end, 5);
        assert!(!construct.closed);
        let construct = parse_construct("%(unclosed", 0);
        assert_eq!(construct.end, 10);
        assert!(!construct.closed);
        // Refusal preserved at scan level: quoted-brace
        // Lua refuses at header and midline positions,
        // and the escaped-brace unknown form refuses.
        for form in [
            "%{lua:print(\"} \")}\n",
            "Summary: %{lua:print('} ')}\n",
            "%{a:\\}b}\n",
        ] {
            let (changelog, package, _) = hazards(&spec(form));
            assert!(changelog && package, "refusal preserved for {form:?}");
        }
        // A conditional option value carrying a quoted
        // closer keeps the whole value, by the same span.
        let construct = parse_construct("%{?-a:\"}\"}", 0);
        assert!(matches!(
            construct.kind,
            ConstructKind::Parameter {
                value: Some("\"}\"")
            }
        ));
        // An exotic-fallback boundary is no exact
        // boundary: the construct is the unknown form,
        // unclosed, and refuses as such.
        let repeated = "'{'".repeat(100);
        let text = format!("%{{expand:{repeated}'}} ; echo '}}");
        let construct = parse_construct(&text, 0);
        assert!(!construct.closed);
        assert!(matches!(construct.kind, ConstructKind::Constructed));
    }

    #[test]
    fn spliced_tag_line_span_differential() {
        assert!(spliced_tag_line("%{?foo:bar}: value"));
        assert!(spliced_tag_line("Patch%{n}: file.patch"));
        assert!(!spliced_tag_line("Name: value"));
        // A colon inside a quoted brace argument is
        // argument text; the tag colon after the span is
        // the spliced one.
        assert!(!spliced_tag_line("Summary: %{lua:print(\"a:b\")}"));
        assert!(spliced_tag_line("%{lua:print(\"}\")}: value"));
        // A colon inside a shell form still counts, as
        // under plain brace counting.
        assert!(spliced_tag_line("Foo%(a:b): value"));
        assert!(spliced_tag_line("Foo%(a:b) value"));
        // An exotic-fallback span covering the colon
        // fails closed as spliced.
        let repeated = "'{'".repeat(100);
        let line = format!("Patch%{{expand:{repeated}'}} ; echo '}}: x");
        assert!(spliced_tag_line(&line));
    }

    #[test]
    fn dnl_continuation_hazard_forms() {
        // A consumed literal %package records its position in
        // literal header order and is not itself a hazard.
        let mut scanner = test_scanner();
        scanner.literal_package_headers = 3;
        scanner.consumed_package_positions = vec![0];
        let hazards = dnl_continuation_hazards("%package sub", false, "%dnl", &mut scanner);
        assert_eq!(scanner.consumed_package_positions, vec![0, 4]);
        assert_eq!(hazards, Hazards::default());
        // A load on the consumed line includes, in any case
        // spelling the directive reader lowercases.
        let mut scanner = test_scanner();
        let hazards = dnl_continuation_hazards("%Load file", false, "%dnl", &mut scanner);
        assert!(hazards.include);
        assert_eq!(
            hazards.changelog,
            Some(Hazard {
                kind: HazardKind::Include,
                construct: "%load".to_owned()
            })
        );
        assert_eq!(hazards.package, None);
        // An indented %dnl does not guard a following directive.
        let mut scanner = test_scanner();
        let hazards = dnl_continuation_hazards("%if 0", true, " %dnl", &mut scanner);
        assert!(!hazards.include);
        assert_eq!(
            hazards.changelog,
            Some(Hazard {
                kind: HazardKind::LiteralSection,
                construct: "%if".to_owned()
            })
        );
        assert_eq!(hazards.package, hazards.changelog);
        // Brace and midline plain definitions on the consumed
        // line execute.
        for next in ["%{define:x y}", "echo %define x y"] {
            let mut scanner = test_scanner();
            let hazards = dnl_continuation_hazards(next, false, "%dnl", &mut scanner);
            assert_eq!(
                hazards.changelog,
                Some(Hazard {
                    kind: HazardKind::Generation,
                    construct: "%define".to_owned()
                }),
                "{next}"
            );
            assert_eq!(hazards.package, hazards.changelog, "{next}");
            assert!(!hazards.include, "{next}");
        }
        // A tainted invocation anywhere on the next line counts
        // for exactly its tainted target, with no include.
        let mut scanner = test_scanner();
        scanner.tainted.insert(
            "evil".to_owned(),
            Taint {
                changelog: true,
                ..Taint::default()
            },
        );
        let hazards = dnl_continuation_hazards("%evil", true, " %dnl", &mut scanner);
        assert_eq!(
            hazards.changelog,
            Some(Hazard {
                kind: HazardKind::TaintedInvocation,
                construct: "%evil".to_owned()
            })
        );
        assert_eq!(hazards.package, None);
        assert!(!hazards.include);
        // Empty next line is clean.
        let mut scanner = test_scanner();
        assert_eq!(
            dnl_continuation_hazards("", true, " %dnl", &mut scanner),
            Hazards::default()
        );
        // A literal section header is represented, not a
        // hazard; indented or glued spellings are hazards.
        let mut scanner = test_scanner();
        assert_eq!(
            dnl_continuation_hazards("%changelog", true, " %dnl", &mut scanner),
            Hazards::default()
        );
        for next in [" %changelog", "%changelog-foo"] {
            let mut scanner = test_scanner();
            let hazards = dnl_continuation_hazards(next, true, " %dnl", &mut scanner);
            assert_eq!(
                hazards.changelog,
                Some(Hazard {
                    kind: HazardKind::LiteralSection,
                    construct: "%changelog".to_owned()
                }),
                "{next}"
            );
            assert_eq!(hazards.package, None, "{next}");
        }
        // A composed section name on the next line refuses as
        // a spliced name.
        let mut scanner = test_scanner();
        let hazards =
            dnl_continuation_hazards("%cha%{nil}nge%{nil}log", true, " %dnl", &mut scanner);
        assert_eq!(
            hazards.changelog,
            Some(Hazard {
                kind: HazardKind::SplicedName,
                construct: "%changelog".to_owned()
            })
        );
        assert_eq!(hazards.package, None);
    }

    #[test]
    fn scan_comment_forms() {
        // A transforming builtin in a comment refuses only
        // when its argument carries a definition the scan
        // cannot name; a non-transforming brace form with a
        // define word and a clean Lua form stay clean.
        let mut scanner = test_scanner();
        assert_eq!(
            scanner.scan_comment("# %{lua:print(1)}"),
            Hazards::default()
        );
        let mut scanner = test_scanner();
        assert_eq!(scanner.scan_comment("# %{foo:define}"), Hazards::default());
        let mut scanner = test_scanner();
        let hazards = scanner.scan_comment("# %{lua:rpm.define('x')}");
        assert_eq!(
            hazards.changelog,
            Some(Hazard {
                kind: HazardKind::Generation,
                construct: "%{lua:...}".to_owned()
            })
        );
        assert_eq!(hazards.package, hazards.changelog);
        assert!(!hazards.include);
        // A brace load in a comment includes.
        let mut scanner = test_scanner();
        let hazards = scanner.scan_comment("# %{load:file}");
        assert!(hazards.include);
        assert_eq!(
            hazards.changelog,
            Some(Hazard {
                kind: HazardKind::Include,
                construct: "%{load:...}".to_owned()
            })
        );
        // A comment undefine at depth 0 pops; inside a
        // conditional it only opens definedness.
        let mut scanner = test_scanner();
        assert_eq!(scanner.scan_comment("# %undefine foo"), Hazards::default());
        assert_eq!(scanner.underlying_pops.get("foo"), Some(&1));
        assert!(!scanner.maybe_names.contains("foo"));
        let mut scanner = test_scanner();
        scanner.depth = 1;
        assert_eq!(scanner.scan_comment("# %undefine foo"), Hazards::default());
        assert_eq!(scanner.underlying_pops.get("foo"), None);
        assert!(scanner.maybe_names.contains("foo"));
    }

    #[test]
    fn literal_continuation_model_boundary() {
        // The shared model's literal continuation standing
        // against this scan's, per physical line. Agreement
        // where the literal reading decides; divergence
        // exactly where expansion policy decides, which is
        // why formation stays here (docs/design.md).
        let standing = |text: &str| -> (Vec<usize>, Vec<usize>) {
            let document = opensuse_spec_model::document::parse_document(text);
            let literal = document
                .lines
                .iter()
                .filter(|line| line.continued)
                .map(|line| line.number)
                .collect();
            let scanned = scan_spec(text)
                .lines
                .iter()
                .enumerate()
                .filter(|(_, line)| line.kind == LineKind::DefinitionContinuation)
                .map(|(index, _)| index + 1)
                .collect();
            (literal, scanned)
        };
        for text in [
            // Definition chains, at the line start, in a
            // comment, and mid-text.
            "Name: d\n%define x a \\\nb \\\nc\n",
            "Name: d\n# %define x a \\\nbody\n",
            "Name: d\nSummary: s %define x a \\\nbody\n",
            // Consuming %dnl mid-text, indented, and in a
            // comment; a column-0 %dnl consumes nothing.
            "Name: d\nSummary: s %dnl \\\nbody\n",
            "Name: d\n %dnl \\\nbody\n",
            "Name: d\n# x %dnl \\\nbody\n",
            "Name: d\n%dnl \\\nbody\n",
            // A continued section spelling is body text
            // under both readings.
            "Name: d\n%define x a \\\n%changelog\n- old\n",
        ] {
            let (literal, scanned) = standing(text);
            assert_eq!(literal, scanned, "{text:?}");
        }
        // A glued %dnl records no literal continuation:
        // consumption depends on whether the preceding
        // construct expands to text. The scan judges it:
        // a certainly-empty prefix does not consume, an
        // unknown name is literal text and consumes
        // cleanly, and a definedness-dependent prefix
        // refuses as a spliced name either way.
        let (literal, scanned) = standing("Name: d\n%{nil}%dnl \\\nbody\n");
        assert_eq!(literal, Vec::<usize>::new());
        assert_eq!(scanned, Vec::<usize>::new());
        assert!(hazards("Name: d\n%{nil}%dnl \\\nbody\n").0);
        let (literal, scanned) = standing("Name: d\n%frobnicate%dnl \\\nbody\n");
        assert_eq!(literal, Vec::<usize>::new());
        assert_eq!(scanned, vec![3]);
        assert!(!hazards("Name: d\n%frobnicate%dnl \\\nbody\n").0);
        for text in [
            "Name: d\n%{?foo}%dnl \\\nbody\n",
            "Name: d\n%define foo 1\n%{?foo}%dnl \\\nbody\n",
        ] {
            let (literal, _) = standing(text);
            assert_eq!(literal, Vec::<usize>::new(), "{text:?}");
            assert!(hazards(text).0, "{text:?}");
        }
        // Standing agrees in a dead branch; registration
        // is scan-only judgement the literal reading does
        // not carry: a dead definition taints nothing, a
        // live one refuses at invocation.
        let dead = "Name: d\n%if 0\n%define x %changelog \\\nstill body\n%endif\n%x\n";
        let (literal, scanned) = standing(dead);
        assert_eq!(literal, scanned);
        assert!(!hazards(dead).0);
        assert!(hazards("Name: d\n%define x %changelog\n%x\n").0);
    }
}
