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
//!   its output is that text transformed.
//! - A section name spliced around an invocation
//!   (`%change%{nil}log`) is the section it expands to.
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

use std::collections::{HashMap, HashSet};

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
    pub package_headers: Vec<bool>,
    /// Conditional depth at end of file.
    pub final_depth: i32,
    /// An `%endif` with no matching conditional was seen.
    pub unmatched_endif: bool,
}

impl SpecScan<'_> {
    /// The first hazard that can introduce a package the
    /// summary cannot represent, if any.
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
}

/// Section names rpm treats as boundaries, matched
/// case-insensitively as rpm matches them. `%verify` is a
/// `%files` directive, not a section; `%verifyscript` and
/// the legacy trigger forms are sections.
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

/// Directive names whose spliced spelling is unmodelled:
/// rpm recognises some of them after expansion (`%if`,
/// `%include`) and errors on others (`%define`), so every
/// spliced directive refuses instead of guessing.
const DIRECTIVES: &[&str] = &[
    "define", "global", "undefine", "include", "load", "dnl", "if", "ifarch", "ifnarch", "ifos",
    "ifnos", "else", "endif",
];

/// Builtins that produce no text: their argument, where rpm
/// expands it at all, is scanned for side effects. `nil`,
/// `dnl`, and `verbose` do not expand their argument.
const NON_TEXT_BUILTINS: &[&str] = &[
    "nil",
    "dnl",
    "verbose",
    "defined",
    "undefined",
    "with",
    "without",
    "echo",
    "warn",
    "error",
];

/// Builtins known to transform text. This list only decides
/// whether a midline form with a clean argument may pass: a
/// transforming builtin missing from it refuses midline as
/// an unknown form, and every form on or off the list
/// refuses in header position, so the failure mode of an
/// incomplete list is over-refusal, never a bypass.
const TRANSFORMING_BUILTINS: &[&str] = &[
    "expand", "lua", "expr", "reverse", "quote", "lower", "upper", "shrink", "url2path", "sub",
    "gsub", "rep", "basename", "dirname", "suffix", "getenv",
];

/// Transforming builtins whose output can carry a newline
/// the argument does not contain.
const NEWLINE_BUILTINS: &[&str] = &["lua", "expr", "getenv"];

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
struct Scanner {
    tainted: HashMap<String, Taint>,
    defined: HashSet<String>,
    depth: i32,
}

pub(crate) fn scan_spec(source: &str) -> SpecScan<'_> {
    let physical: Vec<&str> = source.lines().collect();
    let mut scanner = Scanner {
        tainted: HashMap::new(),
        defined: HashSet::new(),
        depth: 0,
    };
    let mut lines = Vec::with_capacity(physical.len());
    let mut include_present = false;
    let mut package_headers = Vec::new();
    let mut unmatched_endif = false;
    let mut in_continuation = false;
    let mut index = 0;
    while index < physical.len() {
        let text = physical[index];
        index += 1;
        let trimmed = text.trim_start();
        let depth_before = scanner.depth;
        let directive = directive_name(trimmed);
        let section = directive.and_then(|(name, rest)| {
            (rest.is_empty() || rest.starts_with(char::is_whitespace))
                .then(|| {
                    SECTION_HEADERS
                        .iter()
                        .find(|header| header.eq_ignore_ascii_case(name))
                        .copied()
                })
                .flatten()
        });
        if in_continuation {
            in_continuation = definition_continues(text);
            lines.push(ScannedLine {
                text,
                kind: LineKind::DefinitionContinuation,
                directive,
                section,
                conditional_depth: depth_before,
                hazards: Hazards::default(),
            });
            continue;
        }
        if trimmed.starts_with('#') {
            let hazards = scanner.scan_comment(trimmed);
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
        if matches!(directive, Some(("dnl", rest)) if rest.is_empty() || rest.starts_with(char::is_whitespace))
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
        if let Some(definition) = macro_definition(trimmed) {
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
            let hazards = if definition.global {
                // A %global body expands at definition time:
                // side effects and newline generation in it
                // happen whether or not the name is invoked.
                scanner.register_side_effects(&logical, true);
                scanner.analyse(&logical, Position::Midline)
            } else {
                Hazards::default()
            };
            scanner.register(&definition.name, &logical, depth_before > 0);
            in_continuation = definition_continues(text);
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
        if let Some(name) = macro_undefinition(trimmed) {
            if depth_before == 0 {
                scanner.tainted.remove(&name);
                scanner.defined.remove(&name);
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
        // Brace definitions anywhere in the line register
        // before its invocations are judged, so a definition
        // and its invocation on one line refuse together.
        scanner.register_side_effects(trimmed, depth_before > 0);
        let hazards = scanner.analyse(trimmed, Position::Header { represented: true });
        include_present |= hazards.include;
        if section == Some("package") {
            package_headers.push(depth_before > 0);
        }
        match directive {
            Some((name, rest))
                if matches!(name, "if" | "ifarch" | "ifnarch" | "ifos" | "ifnos")
                    && (rest.is_empty() || rest.starts_with(char::is_whitespace)) =>
            {
                scanner.depth += 1;
            }
            Some(("endif", rest)) if rest.is_empty() || rest.starts_with(char::is_whitespace) => {
                if scanner.depth == 0 {
                    unmatched_endif = true;
                } else {
                    scanner.depth -= 1;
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
    SpecScan {
        lines,
        include_present,
        package_headers,
        final_depth: scanner.depth,
        unmatched_endif,
    }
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

struct Definition<'a> {
    name: String,
    body: &'a str,
    global: bool,
}

/// A `%define` / `%global` line: the macro name and its
/// body. Parametric forms carry the body after the
/// parameter list.
fn macro_definition(trimmed: &str) -> Option<Definition<'_>> {
    let (global, rest) =
        [("%global", true), ("%define", false)]
            .iter()
            .find_map(|(keyword, global)| {
                trimmed
                    .strip_prefix(keyword)
                    .filter(|rest| rest.starts_with(char::is_whitespace))
                    .map(|rest| (*global, rest))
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
    Some(Definition {
        name: name.to_owned(),
        body,
        global,
    })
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

/// One `%` construct in analysed text.
struct Construct<'a> {
    /// Byte range end in the analysed text.
    end: usize,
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
    /// `%{...}` whose name is itself constructed.
    Constructed,
    /// A `%` forming no construct (`%1`, `%-`, a trailing
    /// `%`): literal or a parameter reference.
    Other,
}

/// Parse the construct at `start`, where `text[start]` is
/// `%`. Returns `None` only at end of text.
fn parse_construct(text: &str, start: usize) -> Construct<'_> {
    let bytes = text.as_bytes();
    let other = Construct {
        end: start + 1,
        kind: ConstructKind::Other,
    };
    let Some(&next) = bytes.get(start + 1) else {
        return other;
    };
    match next {
        b'%' => Construct {
            end: start + 2,
            kind: ConstructKind::Escaped,
        },
        b'(' | b'[' => {
            let (open, close, construct) = if next == b'(' {
                (b'(', b')', "%(...)")
            } else {
                (b'[', b']', "%[...]")
            };
            let mut depth = 0usize;
            let mut index = start + 1;
            while index < bytes.len() {
                match bytes[index] {
                    b if b == open => depth += 1,
                    b if b == close => {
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
            Construct {
                end: index,
                kind: ConstructKind::ShellOrExpr { construct },
            }
        }
        b'{' => {
            let mut depth = 0usize;
            let mut index = start + 1;
            while index < bytes.len() {
                match bytes[index] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                index += 1;
            }
            let inner_end = index.min(text.len());
            let end = if index < bytes.len() {
                index + 1
            } else {
                text.len()
            };
            let inner = &text[start + 2..inner_end];
            let (conditional, inner) = if let Some(rest) = inner.strip_prefix("!?") {
                (true, rest)
            } else if let Some(rest) = inner.strip_prefix('?') {
                (true, rest)
            } else {
                (false, inner)
            };
            let name_end = inner
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(inner.len());
            let (name, tail) = inner.split_at(name_end);
            if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
                return Construct {
                    end,
                    kind: ConstructKind::Constructed,
                };
            }
            let argument = if tail.is_empty() {
                None
            } else if let Some(arg) = tail.strip_prefix(':') {
                Some(arg)
            } else if tail.starts_with(char::is_whitespace) {
                Some(tail.trim_start())
            } else {
                return Construct {
                    end,
                    kind: ConstructKind::Constructed,
                };
            };
            Construct {
                end,
                kind: ConstructKind::Brace {
                    name,
                    conditional,
                    argument,
                },
            }
        }
        _ => {
            let rest = &text[start + 1..];
            let rest = rest
                .strip_prefix("!?")
                .or_else(|| rest.strip_prefix('?'))
                .unwrap_or(rest);
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            let name = &rest[..end];
            if name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
                Construct {
                    end: text.len() - rest.len() + end,
                    kind: ConstructKind::Plain { name },
                }
            } else {
                other
            }
        }
    }
}

/// Whether `name` is a case-variant of a known builtin:
/// inert literal text in rpm, where builtin names are
/// case-sensitive and section names are not.
fn case_variant_builtin(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    name != lowered
        && (NON_TEXT_BUILTINS.contains(&lowered.as_str())
            || TRANSFORMING_BUILTINS.contains(&lowered.as_str())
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
    } else if DIRECTIVES
        .iter()
        .any(|directive| directive.eq_ignore_ascii_case(name))
    {
        // A spliced directive threatens both consumers: its
        // expansion is a directive neither models.
        Some(None)
    } else {
        None
    }
}

impl Scanner {
    /// Register a definition's taint. A conditional
    /// definition may or may not take effect, so its taint
    /// ORs with whatever stands; an unconditional one
    /// replaces.
    fn register(&mut self, name: &str, body: &str, conditional: bool) {
        let hazards = self.analyse(body, Position::Body);
        let taint = Taint {
            changelog: hazards.changelog.is_some(),
            package: hazards.package.is_some(),
            include: hazards.include,
        };
        if conditional {
            let entry = self.tainted.entry(name.to_owned()).or_default();
            entry.changelog |= taint.changelog;
            entry.package |= taint.package;
            entry.include |= taint.include;
        } else {
            self.tainted.insert(name.to_owned(), taint);
        }
        self.defined.insert(name.to_owned());
    }

    /// Register brace definitions and undefinitions anywhere
    /// in `text`, descending into construct arguments except
    /// where rpm does not expand them. Definitions inside a
    /// conditional value or a generation argument may or may
    /// not execute, so they OR their taint.
    fn register_side_effects(&mut self, text: &str, conditional: bool) {
        let mut index = 0;
        while index < text.len() {
            if text.as_bytes()[index] != b'%' {
                index += 1;
                continue;
            }
            let construct = parse_construct(text, index);
            if let ConstructKind::Brace {
                name,
                conditional: is_conditional,
                argument,
            } = construct.kind
            {
                match (name, argument) {
                    ("define" | "global", Some(argument)) => {
                        if let Some((defined, body)) = brace_definition(argument) {
                            if name == "global" {
                                self.register_side_effects(body, true);
                            }
                            self.register(&defined, body, conditional || is_conditional);
                        }
                    }
                    ("undefine", Some(argument)) => {
                        let name = argument.trim();
                        if !conditional
                            && !is_conditional
                            && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                        {
                            self.tainted.remove(name);
                            self.defined.remove(name);
                        }
                    }
                    _ => {
                        if let Some(argument) = argument
                            && !matches!(
                                name,
                                "nil"
                                    | "dnl"
                                    | "verbose"
                                    | "defined"
                                    | "undefined"
                                    | "with"
                                    | "without"
                            )
                            && !case_variant_builtin(name)
                        {
                            self.register_side_effects(argument, true);
                        }
                    }
                }
            }
            index = construct.end.max(index + 1);
        }
    }

    /// A comment line: invocations are inert, definition
    /// side effects persist. A generation construct carrying
    /// a definition the scan cannot name (a Lua
    /// `rpm.define`) and a `%{load:...}` refuse naming the
    /// construct.
    fn scan_comment(&mut self, trimmed: &str) -> Hazards {
        let mut hazards = Hazards::default();
        let body = trimmed[1..].trim_start();
        if let Some(definition) = macro_definition(body) {
            let conditional = self.depth > 0;
            self.register(&definition.name, definition.body, conditional);
            return hazards;
        }
        if let Some(name) = macro_undefinition(body) {
            if self.depth == 0 {
                self.tainted.remove(&name);
                self.defined.remove(&name);
            }
            return hazards;
        }
        let conditional = self.depth > 0;
        self.register_side_effects(trimmed, conditional);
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
                } else if TRANSFORMING_BUILTINS.contains(&name)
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

    /// Analyse text in a position, returning its hazards.
    fn analyse(&self, text: &str, position: Position) -> Hazards {
        let mut hazards = Hazards::default();
        let mut index = 0;
        let mut first = true;
        while index < text.len() {
            if text.as_bytes()[index] != b'%' {
                if !text.as_bytes()[index].is_ascii_whitespace() {
                    first = false;
                }
                index += 1;
                continue;
            }
            let at_header = matches!(position, Position::Header { .. }) && first;
            let construct = parse_construct(text, index);
            let rest = &text[construct.end..];
            match construct.kind {
                ConstructKind::Escaped => {
                    // `%%section` is literal text on a line,
                    // but in a body or an argument it expands
                    // to the section when invoked or rescanned.
                    if position.counts_anywhere() {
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
                    self.analyse_brace(
                        &mut hazards,
                        name,
                        conditional,
                        argument,
                        position,
                        at_header,
                    );
                    // An empty brace form glued to a section
                    // name (`%{?foo}%changelog`) likewise.
                    if at_header
                        && (conditional || matches!(name, "nil" | "dnl" | "verbose"))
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

    /// A plain `%name` invocation or directive.
    fn analyse_plain(
        &self,
        hazards: &mut Hazards,
        name: &str,
        rest: &str,
        position: Position,
        at_header: bool,
    ) {
        let counts = at_header || position.counts_anywhere();
        if !counts {
            return;
        }
        // A literal section header on its own line is
        // represented; the same name in an argument, a
        // conditional value, or a body is a section only
        // expansion can put there.
        if SECTION_HEADERS
            .iter()
            .any(|header| header.eq_ignore_ascii_case(name))
        {
            let represented = matches!(position, Position::Header { represented: true })
                && at_header
                && (rest.is_empty() || rest.starts_with(char::is_whitespace));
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
        if TRANSFORMING_BUILTINS.contains(&name) && rest.starts_with('{') {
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
        // The argument of a header-position invocation can
        // be placed at a header by the macro body. A defined
        // macro's argument is judged in full; an unknown
        // one's clean transforming forms are argument text.
        if at_header && rest.starts_with(char::is_whitespace) {
            let argument = rest.trim_start();
            if !argument.is_empty() {
                let argument_position = if self.defined.contains(name) {
                    Position::Argument
                } else {
                    Position::ArgumentLite
                };
                hazards.merge(self.analyse(argument, argument_position));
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
        argument: Option<&str>,
        position: Position,
        at_header: bool,
    ) {
        if case_variant_builtin(name) {
            return;
        }
        if conditional {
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
                if position == Position::Body
                    && let Some((_, body)) = brace_definition(argument)
                {
                    hazards.merge(self.analyse(body, Position::Body));
                }
            }
            ("undefine", _) => {}
            ("load", Some(_)) => {
                hazards.add_include("%{load:...}".to_owned());
            }
            _ if NON_TEXT_BUILTINS.contains(&name) => {
                // nil/dnl/verbose do not expand their
                // argument; defined/undefined take a name;
                // echo/warn/error expand theirs as text.
                if matches!(name, "echo" | "warn" | "error")
                    && let Some(argument) = argument
                {
                    hazards.merge(self.analyse(argument, Position::Midline));
                }
            }
            _ if argument.is_none() => {
                if at_header || position.counts_anywhere() {
                    self.add_taint_hazards(hazards, name);
                }
            }
            _ if self.defined.contains(name) => {
                // A parametric invocation of a tracked macro:
                // its taint and its argument both count.
                if at_header || position.counts_anywhere() {
                    self.add_taint_hazards(hazards, name);
                }
                if let Some(argument) = argument {
                    let argument_position = if at_header || position.counts_anywhere() {
                        Position::Argument
                    } else {
                        Position::Midline
                    };
                    hazards.merge(self.analyse(argument, argument_position));
                }
            }
            _ if TRANSFORMING_BUILTINS.contains(&name) => {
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
                if at_header
                    || position.generation_counts_anywhere()
                    || NEWLINE_BUILTINS.contains(&name)
                {
                    hazards.add_both(HazardKind::Generation, construct);
                }
            }
            _ => {
                // An unknown brace form with an argument is
                // unmodelled generation, never literal text.
                hazards.add_both(HazardKind::UnknownForm, format!("%{{{name}:...}}"));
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

/// A brace definition argument (`name body`, parametric
/// forms included): the defined name and its body.
fn brace_definition(argument: &str) -> Option<(String, &str)> {
    let argument = argument.trim_start();
    let end = argument
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(argument.len());
    let (name, tail) = argument.split_at(end);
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
