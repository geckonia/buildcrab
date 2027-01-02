//! Spec declaration extraction.
//!
//! Parsing is delegated to the `rpm-spec` crate. Macro expansion,
//! conditional evaluation, and Lua stay with `rpmbuild` in the
//! prepared root: values are rendered with macros preserved
//! verbatim, and every conditional branch contributes its
//! declarations, so the summary is the union a solver must
//! consider rather than the expansion for one target.
//!
//! Constructs the summary cannot represent fail closed as
//! [`BackendError::Unsupported`] naming the construct. What
//! can introduce a package the parser AST does not surface --
//! generation by mechanism, spliced names, macro taint,
//! comment-line definitions, an include anywhere -- is
//! decided by the shared whole-file scan in
//! [`crate::rpm::scan`], not by literal checks here: Lua macro
//! forms in declaration values (`%{lua:...}` and the Lua-backed
//! `%{gsub ...}` / `%{rep ...}` / `%{sub ...}` builtins), bare
//! macro statements in declaration position whose expansion
//! is not modelled as runtime metadata or a stored definition
//! below, conflicting
//! scalar values across conditional branches, `NoSource:` /
//! `NoPatch:` exclusions whose number is a macro, the declarative
//! `BuildSystem:` / `BuildOption:` tags, which generate build
//! scripts and dependencies, `ExclusiveOS:` /
//! `ExcludeOS:` restrictions the Linux target violates,
//! and per-subpackage `Version:` / `Release:` /
//! `Epoch:` values. `BuildPreReq:` is the legacy
//! `BuildRequires:`
//! alias and is modelled as such. The legacy `=>`/`=<`
//! dependency spellings stock rpm normalises are converted
//! through the shared typed grammar before parsing; a
//! spelling that grammar cannot read fails closed as
//! before. Lua inside shell sections is
//! not declaration input; `rpmbuild` executes it at build time.

use buildcrab_core::backend::{BackendError, Dependency};
use opensuse_spec_model::capability::{DependencyTag, RichDependency, split_dependency_list};
use opensuse_spec_model::document::{macro_spans, parse_tag_line};
use opensuse_spec_model::spec::{
    TagNumber, is_macro_name, is_rpm_whitespace, is_separator_whitespace, numbered_tag_definition,
    parse_macro_definition_argument, skip_define_options,
};
use rpm_spec::ast::{
    BoolDep, BuildScriptKind, ConditionalMacro, DepAtom, DepExpr, MacroDefKind, MacroKind,
    MacroRef, PackageName, PreambleContent, PreambleItem, Section, SpecItem, Tag, TagValue, Text,
    TextSegment, VerOp,
};
use rpm_spec::parse_result::{Severity, codes};

use crate::rpm::macro_families::{
    MacroFamilyInputs, STORED_DEFINITION_MACROS, argument_refs, is_family_name, is_python_flavor,
    modelled_path_token, parse_flavor_list, python_generated_packages,
};
use crate::rpm::scan::{LineKind, conditional_kind, modelled_pkg_config_value, section_header};

/// One declared source input (`Source0:`, `Patch0:`, `%sourcelist`
/// entry, `%include`, …), macros unexpanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecInput {
    pub label: String,
    pub value: String,
}

/// One subpackage declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecPackage {
    /// Resolved name: relative `%package` suffixes are joined to
    /// the main name, macros preserved.
    pub name: String,
    /// `BuildArch:` values in declaration order.
    pub build_arch: Vec<String>,
    /// A `BuildArch:` value sits inside a conditional, so the
    /// package may also build for the architecture it would
    /// carry without that branch: the values are possibilities,
    /// not the one architecture.
    pub build_arch_conditional: bool,
    /// The `%package` itself sits inside a conditional, so the
    /// package may not exist for a given target at all. Kept
    /// separate from `build_arch_conditional`: an agreeing
    /// conditional `BuildArch:` still leaves existence
    /// ambiguous.
    pub conditional: bool,
}

/// Declaration-relevant summary of a spec file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecSummary {
    pub name: String,
    pub version: String,
    pub release: String,
    pub epoch: Option<String>,
    /// Modelled literal `%flavor` definition value: exactly
    /// one unconditional `%define`/`%global flavor <literal>`
    /// before the `Name:` tag and no other flavor definition
    /// construct anywhere in the spec. Any other shape is
    /// `None`, and macro-bearing package names then fail
    /// closed instead of deriving from a guessed flavor.
    pub flavor: Option<String>,
    /// Modelled literal definitions: every unconditional
    /// `%define`/`%global <name> <literal>` before the
    /// `Name:` tag that is the only definition construct
    /// for its name in the spec, under the same bound as
    /// the modelled flavor. A package name segment
    /// `%{<name>}` expands from here; anything outside
    /// the bound is absent and fails closed.
    pub defines: Vec<(String, String)>,
    /// `BuildArch:` values in declaration order.
    pub build_arch: Vec<String>,
    /// A main-package `BuildArch:` value sits inside a
    /// conditional, so the package may also build for the
    /// requested architecture: the values are possibilities,
    /// not the one architecture.
    pub build_arch_conditional: bool,
    /// `ExclusiveArch:` values in declaration order.
    pub exclusive_arch: Vec<String>,
    /// `ExcludeArch:` values in declaration order.
    pub exclude_arch: Vec<String>,
    /// `BuildRequires:` entries from every conditional branch.
    /// Rich dependencies stay one opaque entry (`(a or b)`);
    /// resolving them is the solver's job.
    pub build_requires: Vec<Dependency>,
    /// `BuildConflicts:` entries, same rendering as
    /// [`SpecSummary::build_requires`].
    pub build_conflicts: Vec<Dependency>,
    /// Sources, patches, list entries, and includes, in order.
    pub inputs: Vec<SpecInput>,
    /// Source numbers named by `NoSource:` (excluded from the
    /// source package, still build inputs).
    pub excluded_sources: Vec<u32>,
    /// Patch numbers named by `NoPatch:`.
    pub excluded_patches: Vec<u32>,
    /// Subpackage declarations, in declaration order.
    pub packages: Vec<SpecPackage>,
    /// A `%generate_buildrequires` section is present: the full
    /// build-requires set is only known after running it.
    pub dynamic_build_requires: bool,
    /// An `%include` is present anywhere it can take
    /// effect, from the shared whole-file scan: included
    /// declarations are not in this summary, so consumers
    /// that predict from it refuse on this flag.
    pub include_present: bool,
    /// Names the spec defines or undefines anywhere
    /// (comment lines included, where rpm expands
    /// macros): a restriction spelled through one of
    /// these names expands to the spec's own value, not
    /// a standard family.
    pub defined_macros: Vec<String>,
    /// Non-fatal parser diagnostics, code and position only.
    /// Parser message text is never carried: it can echo recipe
    /// text verbatim.
    pub warnings: Vec<String>,
}

impl SpecSummary {
    /// Package name with the modelled segments expanded:
    /// `%{?flavor:-%{flavor}}`, `%{flavor}`, and `%{?flavor}`
    /// against the modelled flavor definition, modelled
    /// literal defines, and `%{name}`/`%name` against the
    /// expanded main name.
    /// Detection of those exact segments only, never general
    /// macro evaluation: any other macro segment, or a flavor
    /// segment with no modelled definition, fails closed as
    /// [`BackendError::Unsupported`]. The summary is public, so
    /// the flavor is checked against the same literal-only
    /// grammar the parser models before substitution, and a
    /// literal name is grammar-checked as it stands: a
    /// hand-built summary never expands a macro-bearing flavor
    /// into a package name.
    pub fn expanded_package_name(&self, name: &str) -> Result<String, BackendError> {
        self.expanded_package_name_inner(name, true)
    }

    fn expanded_package_name_inner(
        &self,
        name: &str,
        allow_name_segment: bool,
    ) -> Result<String, BackendError> {
        if !name.contains('%') {
            validate_literal_scalar("package name", name, package_name_grammar()).map_err(
                |_| {
                    BackendError::Unsupported(
                        "package name does not form a package name; refusing".into(),
                    )
                },
            )?;
            return Ok(name.to_owned());
        }
        let mut expanded = String::new();
        let mut rest = name;
        while let Some(index) = rest.find('%') {
            expanded.push_str(&rest[..index]);
            rest = &rest[index..];
            // A modelled literal define segment `%{<name>}`:
            // the name is an identifier and the summary
            // carries its one modelled literal value.
            let define_segment = rest
                .strip_prefix("%{")
                .and_then(|after| after.split_once('}'))
                .filter(|(ident, _)| {
                    !ident.is_empty()
                        && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
                .and_then(|(ident, after)| {
                    self.defines
                        .iter()
                        .find(|(name, _)| name == ident)
                        .map(|(_, value)| (after, value.clone()))
                });
            // The main-name segment, braced or bare: a
            // subpackage named through `%{name}` (the podman
            // `%package -n %{name}sh` shape) expands from the
            // main name, itself expanded without the segment
            // so a recursive main name fails closed.
            let name_segment = rest
                .strip_prefix("%{name}")
                .or_else(|| {
                    rest.strip_prefix("%name").filter(|after| {
                        !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                    })
                })
                .map(|after| {
                    let value = if allow_name_segment {
                        self.expanded_package_name_inner(&self.name, false).ok()
                    } else {
                        None
                    };
                    (after, value)
                });
            let (segment, prefix, value) =
                if let Some(after) = rest.strip_prefix("%{?flavor:-%{flavor}}") {
                    (after, "-", self.flavor.clone())
                } else if let Some(after) = rest.strip_prefix("%{flavor}") {
                    (after, "", self.flavor.clone())
                } else if let Some(after) = rest.strip_prefix("%{?flavor}") {
                    (after, "", self.flavor.clone())
                } else if let Some((after, value)) = name_segment {
                    (after, "", value)
                } else if let Some((after, value)) = define_segment {
                    (after, "", Some(value))
                } else {
                    return Err(BackendError::Unsupported(
                        "package name carries macros outside the modelled flavor forms; \
                         expected artifact names cannot be derived without expansion"
                            .into(),
                    ));
                };
            let Some(value) = value else {
                return Err(BackendError::Unsupported(
                    "package name carries macros outside the modelled flavor forms; \
                     expected artifact names cannot be derived without expansion"
                        .into(),
                ));
            };
            validate_flavor_literal(&value).map_err(|_| {
                BackendError::Unsupported(
                    "modelled flavor definition is not a literal; expected artifact \
                     names cannot be derived without expansion"
                        .into(),
                )
            })?;
            expanded.push_str(prefix);
            expanded.push_str(&value);
            rest = segment;
        }
        expanded.push_str(rest);
        validate_literal_scalar("package name", &expanded, package_name_grammar()).map_err(
            |_| {
                BackendError::Unsupported(
                    "modelled flavor expansion does not form a package name; refusing".into(),
                )
            },
        )?;
        Ok(expanded)
    }

    /// Main package name followed by subpackage names.
    pub fn package_names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.name.as_str())
            .chain(self.packages.iter().map(|package| package.name.as_str()))
    }
}

#[derive(Default)]
struct Partial {
    name: Option<String>,
    version: Option<String>,
    release: Option<String>,
    epoch: Option<String>,
    build_arch: Vec<String>,
    build_arch_conditional: bool,
    /// Conditional nesting depth of the item being walked.
    conditional_depth: usize,
    exclusive_arch: Vec<String>,
    exclude_arch: Vec<String>,
    exclusive_os: Vec<String>,
    exclude_os: Vec<String>,
    build_requires: Vec<Dependency>,
    build_conflicts: Vec<Dependency>,
    inputs: Vec<SpecInput>,
    excluded_sources: Vec<u32>,
    excluded_patches: Vec<u32>,
    /// Subpackages before the main name is known: whether the
    /// declared argument is relative to the main name, the
    /// argument, its `BuildArch:` values, whether a value is
    /// conditional, and whether the `%package` itself is.
    packages: Vec<(bool, String, Vec<String>, bool, bool)>,
    dynamic_build_requires: bool,
    macro_definitions: Vec<MacroDefinition>,
    /// Literal definition bodies in walk order, for the
    /// python family inputs a spec defines itself
    /// (`pythons`, `primary_python`, `skip_<flavor>`):
    /// name, body, whether the definition is conditional,
    /// and whether it is an undefine.
    family_definitions: Vec<(String, String, bool, bool)>,
    /// A bare `%python_subpackages` statement: whether it
    /// sits inside a conditional, and how many family
    /// definitions preceded it.
    python_subpackages: Option<(bool, usize, bool)>,
    /// A main `BuildArch:` after the statement: generated
    /// packages precede it and do not inherit it.
    build_arch_after_python_subpackages: bool,
    /// A `%{?sle15_python_module_pythons}` stored-definition
    /// statement before any `%python_subpackages`: how many
    /// family definitions preceded it. Its expansion
    /// defines `%pythons`, so derivation refuses caller
    /// flavor inputs after it.
    sle15_pythons_at: Option<usize>,
    includes: usize,
    source_list: usize,
    patch_list: usize,
}

/// The modelled flavor definition value, when the spec
/// carries exactly one: an unconditional
/// `%define flavor <literal>` or `%global flavor <literal>`
/// line before the `Name:` tag, with no other flavor
/// definition construct anywhere in the file. The definition
/// must precede `Name:` because rpm expands the tag where it
/// stands; a later, conditional, repeated, comment-line, or
/// brace-form or option-bearing (`%define -e`/`-g`)
/// definition, an `%undefine`, an include, a load,
/// Lua, or any generation hazard leaves the flavor unmodelled
/// (`None`) rather than guessed. An escaped percent pair is
/// literal text, never a construct: a `%%define flavor ...`
/// mention in a comment or the changelog leaves the modelled
/// definition in force, as rpm expands it. Escaped text a
/// rescan reaches is a construct again -- `%{expand:...}`
/// rescans its expansion and an expanding definition body
/// (`%global`, `%define -e`/`-g`) expands at definition
/// time -- so where either is present the scan
/// stays raw and every mention counts. A dispatched
/// multibuild flavor reaches this shape through
/// `@BUILD_FLAVOR@` substitution before parsing, so the value
/// read here is the value rpmbuild expands.
fn modelled_literal_define(
    source: &str,
    scan: &crate::rpm::scan::SpecScan<'_>,
    define_name: &str,
) -> Option<String> {
    // Construct tails after a single `%`, in one pass that
    // consumes `%%` pairs as the literal percent they are: an
    // odd percent run ends in a real construct, an even run
    // is literal text throughout.
    let constructs: Vec<&str> = {
        let mut tails = Vec::new();
        let mut rest = source;
        while let Some(index) = rest.find('%') {
            let after = &rest[index + 1..];
            if let Some(after) = after.strip_prefix('%') {
                rest = after;
            } else {
                tails.push(after);
                rest = after;
            }
        }
        tails
    };
    // Whether a definition construct names `flavor`, and
    // whether its body expands at definition time
    // (`%global`, or `%define` with `-e`/`-g`): an
    // option-bearing definition counts like the plain
    // form, in every spelling rpm accepts.
    let named = |tail: &str, construct: &str| -> Option<(bool, bool)> {
        let after = tail.strip_prefix(construct)?;
        // The keyword must end at a delimiter: a glued
        // name (`%defineflavor`, `%{globalize ...}`) is an
        // ordinary macro, never a definition.
        if !after.starts_with(|c: char| is_separator_whitespace(c) || c == ':' || c == '-') {
            return None;
        }
        let after = after.trim_start_matches(|c: char| is_separator_whitespace(c) || c == ':');
        let options = skip_define_options(after);
        let (after, expand, global) = (options.rest, options.expand, options.global);
        let name_len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        Some((
            &after[..name_len] == define_name,
            construct.contains("global") || expand || global,
        ))
    };
    // A flavor definition separated by form feed, CR, or
    // VT is malformed in rpm (separator is space/tab
    // only): refuse rather than derive past it, even
    // beside a well-formed definition.
    let malformed_flavor = constructs.iter().any(|tail| {
        [
            "define",
            "global",
            "undefine",
            "{define",
            "{global",
            "{undefine",
        ]
        .iter()
        .any(|construct| {
            let Some(after) = tail.strip_prefix(construct) else {
                return false;
            };
            if !after.starts_with(|c: char| is_rpm_whitespace(c) || c == ':' || c == '-') {
                return false;
            }
            let after = after.strip_prefix(':').unwrap_or(after);
            // The malformed separator may sit past a
            // space/tab run or the define options.
            let after = after.trim_start_matches(is_separator_whitespace);
            let after = skip_define_options(after).rest;
            let after = after.trim_start_matches(is_separator_whitespace);
            if !after.starts_with(|c: char| is_rpm_whitespace(c) && !is_separator_whitespace(c)) {
                return false;
            }
            let after = after.trim_start_matches(is_rpm_whitespace);
            let after = skip_define_options(after).rest;
            let name_len = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            &after[..name_len] == define_name
        })
    });
    if malformed_flavor {
        return None;
    }
    // A rescan can reach escaped text anywhere in the file,
    // so its presence keeps the raw substring scan: mentions
    // count exactly as they did before escaped pairs were
    // distinguished. The modelled flavor line itself is not
    // a rescan of anything else.
    let rescan = constructs.iter().any(|tail| {
        tail.starts_with("{expand")
            || ["define", "global", "{define", "{global"]
                .iter()
                .any(|construct| named(tail, construct) == Some((false, true)))
    });
    let present = |construct: &str| {
        if rescan {
            source.contains(construct)
        } else {
            constructs
                .iter()
                .any(|tail| tail.starts_with(&construct[1..]))
        }
    };
    if scan.include_present
        || scan
            .lines
            .iter()
            .any(|line| line.hazards.package.is_some() || line.hazards.changelog.is_some())
        || present("%dnl")
        || present("%{lua")
        || present("%lua")
        || present("%{load")
        || present("%load")
    {
        return None;
    }
    // Every flavor definition construct in the file, in any
    // position: plain and brace define/global/undefine forms
    // naming `flavor`. The modelled line is the only one.
    let definitions = if rescan {
        let mut definitions = 0usize;
        for construct in [
            "%define",
            "%global",
            "%undefine",
            "%{define",
            "%{global",
            "%{undefine",
        ] {
            let mut rest = source;
            while let Some(index) = rest.find(construct) {
                let after = &rest[index + construct.len()..];
                if !after.starts_with(|c: char| is_separator_whitespace(c) || c == ':' || c == '-')
                {
                    rest = &rest[index + construct.len()..];
                    continue;
                }
                let after =
                    after.trim_start_matches(|c: char| is_separator_whitespace(c) || c == ':');
                let after = skip_define_options(after).rest;
                let name_len = after
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(after.len());
                if &after[..name_len] == define_name {
                    definitions += 1;
                }
                rest = &rest[index + construct.len()..];
            }
        }
        definitions
    } else {
        constructs
            .iter()
            .filter(|tail| {
                [
                    "define",
                    "global",
                    "undefine",
                    "{define",
                    "{global",
                    "{undefine",
                ]
                .iter()
                .any(|construct| named(tail, construct).is_some_and(|(is_flavor, _)| is_flavor))
            })
            .count()
    };
    if definitions != 1 {
        return None;
    }
    let lines: Vec<&str> = source.lines().collect();
    if lines.len() != scan.lines.len() {
        return None;
    }
    // The main Name tag in the preamble, and the modelled
    // definition line before it.
    let mut flavor = None;
    for (index, line) in lines.iter().enumerate() {
        let scanned = &scan.lines[index];
        if scanned.section.is_some() {
            return None;
        }
        let trimmed = line.trim();
        let mut tokens = trimmed
            .split(is_separator_whitespace)
            .filter(|token| !token.is_empty());
        if let (Some("%define" | "%global"), Some(name), Some(value), None) =
            (tokens.next(), tokens.next(), tokens.next(), tokens.next())
            && name == define_name
        {
            if scanned.conditional_depth != 0 || validate_flavor_literal(value).is_err() {
                return None;
            }
            flavor = Some(value.to_owned());
        }
        // A Name tag: identifier, optional space, colon.
        let tag_len = trimmed
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(trimmed.len());
        if trimmed[..tag_len].eq_ignore_ascii_case("name")
            && trimmed[tag_len..].trim_start().starts_with(':')
        {
            if scanned.conditional_depth != 0 {
                return None;
            }
            // Generation or a continuation before Name can
            // redefine the flavor or consume the definition
            // line; neither is modelled. An escaped `%%{` is
            // literal text, not generation.
            if lines[..index].iter().any(|line| {
                line_continues(line)
                    || if rescan {
                        line.contains("%{")
                    } else {
                        unescaped_brace(line)
                    }
            }) {
                return None;
            }
            return flavor;
        }
    }
    None
}

/// Every modelled literal definition in the spec: candidate
/// names come from unconditional `%define`/`%global` lines
/// before the `Name:` tag, and each candidate is judged by
/// the same bound as the modelled flavor, so a repeated,
/// conditional, or hazard-shadowed definition is absent.
fn modelled_literal_defines(
    source: &str,
    scan: &crate::rpm::scan::SpecScan<'_>,
) -> Vec<(String, String)> {
    let mut candidates: Vec<String> = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim();
        let mut tokens = trimmed
            .split(is_separator_whitespace)
            .filter(|token| !token.is_empty());
        match (tokens.next(), tokens.next(), tokens.next(), tokens.next()) {
            (Some("%define" | "%global"), Some(name), Some(_), None)
                if is_macro_name(name) && !candidates.iter().any(|c| c == name) =>
            {
                candidates.push(name.to_owned());
            }
            _ => {}
        }
        let tag_len = trimmed
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(trimmed.len());
        if trimmed[..tag_len].eq_ignore_ascii_case("name")
            && trimmed[tag_len..].trim_start().starts_with(':')
        {
            break;
        }
    }
    candidates
        .into_iter()
        .filter_map(|name| modelled_literal_define(source, scan, &name).map(|value| (name, value)))
        .collect()
}

/// Whether a line carries an unescaped `%{` generation
/// construct, consuming `%%` pairs as literal percent.
fn unescaped_brace(line: &str) -> bool {
    let mut rest = line;
    while let Some(index) = rest.find('%') {
        let after = &rest[index + 1..];
        if after.starts_with('{') {
            return true;
        }
        rest = after.strip_prefix('%').unwrap_or(after);
    }
    false
}

/// The modelled flavor value grammar: a literal package-name
/// segment, no macro segment at all. The parser models only
/// this shape, and a summary built without [`parse_spec`] is
/// held to it wherever the flavor is consumed, so a
/// macro-bearing flavor never expands into a package or file
/// name. `validate_literal_scalar` alone accepts well-formed
/// macro segments, which is exactly what a flavor must not
/// carry.
pub(crate) fn validate_flavor_literal(flavor: &str) -> Result<(), BackendError> {
    if flavor.contains('%') {
        return Err(BackendError::InvalidRecipe(
            "flavor must be a literal; macros are not modelled".into(),
        ));
    }
    validate_literal_scalar("flavor", flavor, package_name_grammar())
}

/// Dependency tags whose values carry dependency
/// expressions: the single source for the nesting bound,
/// the non-ASCII guard, and the legacy-spelling
/// conversion, so an alias (`prereq`) cannot reach one
/// reader and miss another. The legacy conversion is in
/// the operator, not the tag; [`DependencyTag::from_name`]
/// still decides the zypp spellings each tag reads.
const DEPENDENCY_TAGS: &[&str] = &[
    "buildrequires",
    "buildprereq",
    "requires",
    "prereq",
    "provides",
    "conflicts",
    "buildconflicts",
    "obsoletes",
    "recommends",
    "suggests",
    "supplements",
    "enhances",
    "orderwithrequires",
];

fn is_dependency_tag(name: &str) -> bool {
    DEPENDENCY_TAGS
        .iter()
        .any(|tag| tag.eq_ignore_ascii_case(name))
}

/// Whether `line` opens a dependency tag value, in plain
/// (`Requires:`) and qualified (`Requires(post):`,
/// `Requires.x86_64:`) forms. With `require_colon` the
/// colon must stand after the qualifiers, so a dependency
/// word without it (`Requires(foo) prose`) is not a value;
/// without it a qualifier opener alone counts, the
/// nesting bound's over-approximation: it refuses
/// recursion the parser might reach, never less.
fn is_dependency_tag_line(line: &str, require_colon: bool) -> bool {
    let trimmed = line.trim_start();
    let tag_end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(trimmed.len());
    if !is_dependency_tag(&trimmed[..tag_end]) {
        return false;
    }
    let mut rest = trimmed[tag_end..].trim_ascii_start();
    loop {
        if let Some(after) = rest.strip_prefix('(') {
            if !require_colon {
                return true;
            }
            // A nested qualifier closes at its matching
            // paren, not the first one: the parser reads
            // `Requires((post)):` as a dependency value,
            // so the guard must read it as one too. An
            // unbalanced nested qualifier still carries
            // the close-and-colon the parser reads the
            // value after; no close at all opens nothing.
            let mut depth = 1usize;
            let mut close = None;
            for (index, c) in after.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(index);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(close) = close else {
                return after
                    .find(')')
                    .is_some_and(|index| after[index..].contains(':'));
            };
            rest = after[close + 1..].trim_ascii_start();
        } else if let Some(after) = rest.strip_prefix('.') {
            let arch_end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .unwrap_or(after.len());
            if arch_end == 0 {
                return false;
            }
            rest = after[arch_end..].trim_ascii_start();
        } else {
            break;
        }
    }
    rest.starts_with(':')
}

/// Whether a declaration line continues onto the next:
/// a trailing backslash, with any trailing whitespace
/// after it trimmed before the check. The nesting
/// bound and the modelled-define guard share this one
/// shape, so a line the counting loop treats as
/// continued is continued in both. The dependency
/// continuation sites trim ASCII the same way; the
/// text-value continuation stays exact-backslash,
/// matching rpm, where backslash plus space does not
/// continue.
fn line_continues(line: &str) -> bool {
    line.trim_end().ends_with('\\')
}

/// Whether nesting in `source` passes the bound the
/// parser recursion is refused at: macro nesting,
/// conditional nesting, or rich-dependency parentheses
/// past 512.
///
/// Macro depth is the shared model's span depth: a
/// quoted, escaped, or mismatched closer closes nothing
/// there, so it cannot cancel a nested opener the way
/// plain counting let it. An exotic-fallback span
/// (`exact` false) only reads longer, so its counted
/// depth never under-reads the nesting; the fallback
/// boundary is never trusted to close a span early.
/// Plain counting stays as a floor under the model
/// depth: the parser recurses on escaped openers
/// (`\%{`, `\%(`) and on the `%[...]` expression form,
/// and the model spans neither -- a backslash-escaped
/// opener opens no span and the model spans only the
/// brace and paren forms -- so dropping the floor would
/// accept nesting the parser overflows on. The floor is
/// the pre-model counting unchanged and the counted
/// depth is the greater of the two readings, so the
/// guard refuses everything it refused before and the
/// quoted/escaped/mismatched-closer nesting plain
/// counting under-read.
///
/// Conditional depth is the model classification,
/// exact-case: `%iffoo` and `%IF` open nothing the
/// parser recurses on, and `%endiffoo` closes nothing,
/// where prefix counting let it cancel real nesting.
/// The dependency-parenthesis count is a conservative
/// over-approximation, independent of exact parser
/// classification: a line that could carry a dependency
/// counts unless a proven section shape ends declaration
/// position, and a trigger-like header counts from its
/// first `--` however the separator is glued. The
/// parenthesis count itself stays plain:
/// rich-dependency parentheses have no model counterpart.
fn nesting_past_bound(source: &str) -> bool {
    // The plain-counting floor (see above): `%{`, `%(`,
    // and `%[` open, `%%` is a literal percent, any
    // closer decrements.
    let mut depth = 0usize;
    let mut plain_depth = 0usize;
    let bytes = source.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b"%"[0]
            && matches!(bytes.get(index + 1), Some(b'{') | Some(b'(') | Some(b'['))
        {
            depth += 1;
            plain_depth = plain_depth.max(depth);
            if plain_depth > 512 {
                return true;
            }
            index += 2;
        } else if bytes[index] == b"%"[0] && bytes.get(index + 1) == Some(&b"%"[0]) {
            index += 2;
        } else if matches!(bytes[index], b'}' | b')' | b']') {
            depth = depth.saturating_sub(1);
            index += 1;
        } else {
            index += 1;
        }
    }
    let model_depth = macro_spans(source)
        .iter()
        .map(|span| span.depth + 1)
        .max()
        .unwrap_or(0);
    if model_depth > 512 {
        return true;
    }
    let mut if_depth = 0usize;
    let mut max_if_depth = 0usize;
    for line in source.lines() {
        let line = line.trim_start();
        let Some(rest) = line.strip_prefix('%') else {
            continue;
        };
        let word_end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        match conditional_kind(&rest[..word_end]) {
            Some(kind) if kind.is_opener() => {
                if_depth += 1;
                max_if_depth = max_if_depth.max(if_depth);
                if max_if_depth > 512 {
                    return true;
                }
            }
            Some(kind) if kind.is_closer() => {
                if_depth = if_depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    // The parser recurses on rich-dependency parentheses in
    // a dependency tag value, across the lines that value
    // spans, and in a trigger header dependency after its
    // separator, on that line alone: the scriptlet body
    // after it is not dependency input. Count cumulative
    // depth from a dependency tag in declaration position
    // (preamble or `%package` body) until it closes;
    // description, comment, and changelog text is not
    // parser recursion and does not count.
    //
    // The bound over-approximates rather than mirroring
    // parser classification. Only a proven section shape
    // (`proven_section_open`) ends declaration counting:
    // a header the parser does not open -- case variant,
    // punctuation/VT/FF delimiter, arguments a section
    // does not take, a bare form it reads as a macro
    // statement -- leaves the following dependency
    // counting, as does a section line a declaration
    // continuation consumes. A line that could open a
    // package preamble resumes counting whatever its
    // shape. A trigger-like header counts parentheses
    // from its first `--` substring, glued separator
    // included, whether or not it opens a section.
    // Over-refusing an exotic shape past the bound is
    // acceptable; under-counting crashes the parser.
    let mut paren_depth = 0usize;
    let mut in_declaration = true;
    let mut counting = false;
    let mut depth = 0usize;
    let mut continued = false;
    for line in source.lines() {
        if trigger_like(line)
            && let Some(index) = line.find("--")
        {
            let mut trigger_depth = 0usize;
            for byte in line[index..].bytes() {
                match byte {
                    b'(' => trigger_depth += 1,
                    b')' => trigger_depth = trigger_depth.saturating_sub(1),
                    _ => {}
                }
                if trigger_depth > 512 {
                    return true;
                }
            }
        }
        if !continued && could_open_package(line) {
            in_declaration = true;
            counting = false;
            depth = 0;
        } else if !continued && proven_section_open(line) {
            in_declaration = false;
            counting = false;
            depth = 0;
        } else {
            if !counting
                && in_declaration
                && !line.trim_start().starts_with('#')
                && is_dependency_tag_line(line, false)
            {
                counting = true;
                depth = 0;
            }
            if counting {
                for byte in line.bytes() {
                    match byte {
                        b'(' => depth += 1,
                        b')' => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                    paren_depth = paren_depth.max(depth);
                    if paren_depth > 512 {
                        return true;
                    }
                }
                if depth == 0 && !line_continues(line) {
                    counting = false;
                }
            }
        }
        // A trailing backslash in declaration position
        // (trailing whitespace after it trimmed, the same
        // predicate the counting loop uses) continues the
        // line, so the next line is continuation text and
        // opens no section; in a section body it does
        // not, and a following package header still opens.
        continued = in_declaration && line_continues(line);
    }
    false
}

/// Whether `line` is a trigger-like header for the
/// nesting bound: a `%` directive whose name starts with
/// a trigger section name, case-insensitively, whatever
/// follows it. The bound counts such a line from its
/// first `--`; a form the parser drops over-refuses past
/// the bound rather than under-counting a glued form it
/// reads.
fn trigger_like(line: &str) -> bool {
    let Some(rest) = line.trim_start().strip_prefix('%') else {
        return false;
    };
    ["trigger", "filetrigger", "transfiletrigger"]
        .iter()
        .any(|name| {
            rest.get(..name.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(name))
        })
}

/// Whether `line` could open a `%package` preamble for
/// the nesting bound: any `%package`-prefixed directive,
/// case-insensitively. Resuming declaration counting on
/// a form the parser drops over-refuses past the bound;
/// missing a form it reads would hide the following
/// dependency behind section prose.
fn could_open_package(line: &str) -> bool {
    line.trim_start()
        .strip_prefix('%')
        .and_then(|rest| rest.get(.."package".len()))
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("package"))
}

/// Whether a section-header argument token is a plain
/// token the proven shapes carry: no whitespace,
/// parentheses, or continuation backslash.
fn plain_section_token(token: &str) -> bool {
    !token.is_empty()
        && !token
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '(' | ')' | '\\'))
}

/// Whether flag/positional section arguments are a proven
/// shape: each flag in `flags` at most once with a plain
/// value, and at most one plain positional token, never
/// after `-n` (the parser drops that shape).
fn section_flag_args_open(tokens: &[&str], flags: &[&str]) -> bool {
    let mut positional = false;
    let mut seen_n = false;
    let mut seen_flags: Vec<&str> = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let token = tokens[index];
        if flags.contains(&token) {
            if seen_flags.contains(&token) {
                return false;
            }
            seen_flags.push(token);
            seen_n |= token == "-n";
            let Some(value) = tokens.get(index + 1) else {
                return false;
            };
            if !plain_section_token(value) {
                return false;
            }
            index += 2;
        } else if token.starts_with('-') || positional || seen_n || !plain_section_token(token) {
            return false;
        } else {
            positional = true;
            index += 1;
        }
    }
    true
}

/// Whether `line` is a section header in a shape the
/// parser provably opens, ending declaration position
/// for the nesting bound: column-0 exact-case name
/// (section headers are column-0 only; an indented
/// header is body text, as `scan.rs` models), space/tab
/// delimiter (a glued `-token` only where the parser
/// reads it as the subpackage), and the argument shapes
/// each section family opens on. Every other header --
/// indented, case variant, punctuation/VT/FF delimiter,
/// arguments a no-argument section does not take, the
/// bare `%trigger`/`%filetrigger`/`%transfiletrigger`/
/// `%verifyscript` forms the parser reads as macro
/// statements, and `%package` -- opens nothing here,
/// and declaration counting runs through it.
fn proven_section_open(line: &str) -> bool {
    let Some(rest) = line.strip_prefix('%') else {
        return false;
    };
    let name_end = rest
        .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
        .unwrap_or(rest.len());
    let (name, after) = rest.split_at(name_end);
    if name.is_empty() {
        return false;
    }
    let tokens: Vec<&str> = if after.is_empty() || after.chars().all(is_separator_whitespace) {
        Vec::new()
    } else if after.starts_with(is_separator_whitespace) {
        after
            .split(is_separator_whitespace)
            .filter(|token| !token.is_empty())
            .collect()
    } else if after.starts_with('-') && matches!(name, "description" | "files" | "sepolicy") {
        vec![after]
    } else {
        return false;
    };
    match name {
        // No-argument sections open only bare.
        "prep"
        | "generate_buildrequires"
        | "conf"
        | "build"
        | "install"
        | "check"
        | "clean"
        | "changelog"
        | "sourcelist"
        | "patchlist" => tokens.is_empty(),
        // Subpackage sections: bare, one plain token, or
        // `-n` with its token.
        "description" | "sepolicy" => match tokens.as_slice() {
            [] => true,
            [token] => !token.starts_with("-n") && plain_section_token(token),
            ["-n", token] => plain_section_token(token),
            _ => false,
        },
        "files" => section_flag_args_open(&tokens, &["-n", "-f"]),
        "pre" | "post" | "preun" | "postun" | "pretrans" | "posttrans" | "preuntrans"
        | "postuntrans" => section_flag_args_open(&tokens, &["-n", "-p"]),
        // Trigger sections: scriptlet arguments before a
        // standalone `--` separator, or bare of separator.
        "triggerin"
        | "triggerprein"
        | "triggerun"
        | "triggerpostun"
        | "filetriggerin"
        | "filetriggerun"
        | "filetriggerpostun"
        | "transfiletriggerin"
        | "transfiletriggerun"
        | "transfiletriggerpostun" => {
            let head = match tokens.iter().position(|token| *token == "--") {
                Some(index) => &tokens[..index],
                None => &tokens[..],
            };
            section_flag_args_open(head, &["-n", "-p"])
        }
        _ => false,
    }
}

/// Parse a spec file into its declaration summary. Macros are
/// preserved, never expanded.
pub fn parse_spec(source: &str) -> Result<SpecSummary, BackendError> {
    parse_spec_for_arch(source, None)
}

/// Parse judging deterministic arch/OS conditionals
/// against the request arch: a `%package` under a guard
/// certainly taken for the target stands present, under
/// a guard certainly not taken it is absent, and only a
/// guard the scan cannot judge stays conditional.
pub fn parse_spec_for_arch(
    source: &str,
    request_arch: Option<&str>,
) -> Result<SpecSummary, BackendError> {
    parse_spec_for_arch_and_overrides(source, request_arch, &[])
}

/// Parse with explicit macro-family inputs (the python
/// flavor build set) from the caller's macro environment.
/// Without them `%python_subpackages` derives only from a
/// literal `%pythons` definition in the spec itself, and
/// otherwise refuses: the subpackage set is never guessed.
pub fn parse_spec_with_macro_inputs(
    source: &str,
    inputs: &MacroFamilyInputs,
) -> Result<SpecSummary, BackendError> {
    parse_spec_inner(source, None, &[], inputs)
}

/// [`parse_spec_for_arch`] with the macro names the
/// caller's environment defines or undefines, so an
/// arch-family token in a conditional naming one is not
/// judged by its standard expansion.
pub(crate) fn parse_spec_for_arch_and_overrides(
    source: &str,
    request_arch: Option<&str>,
    overridden_names: &[String],
) -> Result<SpecSummary, BackendError> {
    parse_spec_inner(
        source,
        request_arch,
        overridden_names,
        &MacroFamilyInputs::default(),
    )
}

pub(crate) fn parse_spec_for_arch_and_inputs(
    source: &str,
    request_arch: Option<&str>,
    overridden_names: &[String],
    inputs: &MacroFamilyInputs,
) -> Result<SpecSummary, BackendError> {
    parse_spec_inner(source, request_arch, overridden_names, inputs)
}

fn parse_spec_inner(
    source: &str,
    request_arch: Option<&str>,
    overridden_names: &[String],
    inputs: &MacroFamilyInputs,
) -> Result<SpecSummary, BackendError> {
    // Dependency atoms with non-ASCII characters panic
    // rpm-spec's byte-index slicing; refuse before it.
    // Covers every dependency tag, qualified forms, and
    // backslash-continued values.
    let mut dep_continued = false;
    for line in source.lines() {
        let is_dep = dep_continued || is_dependency_tag_line(line, true);
        if is_dep && !line.is_ascii() {
            return Err(BackendError::InvalidRecipe(
                "spec dependency contains non-ASCII characters; refusing".into(),
            ));
        }
        dep_continued = is_dep && line.trim_ascii_end().ends_with('\\');
        let trigger = line
            .trim_ascii_start()
            .strip_prefix('%')
            .is_some_and(|rest| {
                let word_end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                section_header(&rest[..word_end]).is_some_and(|section| section.contains("trigger"))
            });
        if trigger && !line.is_ascii() {
            return Err(BackendError::InvalidRecipe(
                "spec dependency contains non-ASCII characters; refusing".into(),
            ));
        }
    }
    let scan = crate::rpm::scan::scan_spec_for_arch(source, request_arch, overridden_names);
    refuse_declaration_grammar_gaps(source, &scan)?;
    // The parser recurses on nested constructs; refuse
    // pathological nesting before it can overflow.
    if nesting_past_bound(source) {
        return Err(BackendError::Unsupported(
            "unsupported construct: macro nesting past 512".into(),
        ));
    }
    let normalized = normalize_legacy_dependency_spellings(source, &scan);
    let (normalized, family_placeholders) =
        project_family_dependencies(&normalized, &scan, overridden_names)?;
    let result = rpm_spec::parser::parse_str(&normalized);
    // The parser cannot represent a conditional branch or
    // closer inside a section body (`%else` after `%post`
    // scriptlets): it reports the conditional unterminated
    // at exactly those directive lines. The scan judges
    // conditional structure over the whole file and the
    // summary is the union over branches, so a projection
    // blanking only those scan-proven directive lines
    // (line count preserved) carries the same declaration.
    // Any other parser error, or a projection that still
    // errors, keeps the original refusal.
    // Diagnostic byte spans name the text the parser
    // read: the projected text when the reparse stands
    // (blanked directive lines shift later offsets), the
    // normalized text otherwise. Line numbers agree.
    let mut projected_text = None;
    let mut result = result;
    for projected in conditional_directive_projection(&normalized, &scan, &result, overridden_names)
    {
        let reparsed = rpm_spec::parser::parse_str(&projected);
        if !reparsed
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity != Severity::Warning)
        {
            projected_text = Some(projected);
            result = reparsed;
            break;
        }
    }
    let diagnostic_text = projected_text.as_deref().unwrap_or(&normalized);
    // A bare `%lua{...}` statement in declaration position is not
    // modelled by the parser AST: it surfaces as a line the parser
    // could not recognize at the top level or inside a `%package`
    // body, and it can declare anything, so it fails closed by
    // name. The same text inside a shell, description, or
    // changelog body is section content the parser consumes, not
    // declaration input, and never reaches this check. A bare
    // `%lua` line is a macro statement and fails closed in
    // `walk_items` with every other bare statement.
    for diagnostic in &result.diagnostics {
        if matches!(
            diagnostic.code.as_deref(),
            Some(codes::W_LINE_NOT_RECOGNIZED | codes::W_LINE_NOT_RECOGNIZED_IN_PACKAGE)
        ) && diagnostic
            .span
            .as_ref()
            .and_then(|span| diagnostic_text.get(span.start_byte..span.end_byte))
            .is_some_and(is_lua_statement)
        {
            return Err(BackendError::Unsupported(
                "unsupported construct: %lua statement; declaration does not evaluate Lua".into(),
            ));
        }
    }
    let mut warnings: Vec<(Option<String>, Option<usize>, String)> = Vec::new();
    let mut errors = Vec::new();
    for diagnostic in &result.diagnostics {
        let line = diagnostic_line(diagnostic);
        match diagnostic.severity {
            Severity::Warning => warnings.push((
                diagnostic.code.clone(),
                diagnostic
                    .span
                    .as_ref()
                    .map(|span| span.start_line as usize),
                line,
            )),
            // An unknown future severity fails closed as an
            // error, never a downgraded warning.
            _ => errors.push(line),
        }
    }
    if !errors.is_empty() {
        return Err(BackendError::InvalidRecipe(errors.join("; ")));
    }

    let mut partial = Partial::default();
    walk_items(
        &result.spec.items,
        &mut partial,
        &normalized,
        overridden_names,
    )?;
    // Restore projected family invocations verbatim: the
    // summary dependency is the written construct, the
    // placeholder was only the parser-facing atom.
    for dependency in partial
        .build_requires
        .iter_mut()
        .chain(partial.build_conflicts.iter_mut())
    {
        for (placeholder, original) in &family_placeholders {
            dependency.name = dependency.name.replace(placeholder, original);
            if let Some(constraint) = &mut dependency.constraint {
                *constraint = constraint.replace(placeholder, original);
            }
        }
    }
    refuse_unmodelled_python_subpackages(source, &scan, partial.python_subpackages.is_some())?;
    // OS restrictions accumulate across repeated tags;
    // membership is case-insensitive as rpm judges it.
    let names_linux = |values: &[String]| {
        values
            .iter()
            .any(|value| value.eq_ignore_ascii_case("linux"))
    };
    if !partial.exclusive_os.is_empty() && !names_linux(&partial.exclusive_os) {
        return Err(BackendError::Unsupported(
            "unsupported construct: ExclusiveOS: tag excludes the Linux target OS".into(),
        ));
    }
    if names_linux(&partial.exclude_os) {
        return Err(BackendError::Unsupported(
            "unsupported construct: ExcludeOS: tag excludes the Linux target OS".into(),
        ));
    }

    // A modelled bare statement inside a `%package` body is
    // a line the parser AST drops with a warning; the model
    // above judges the source line, so that warning is not
    // carried. A modelled top-level `%ldconfig_scriptlets`
    // statement is dropped the same way and likewise not
    // carried. A family invocation the parser drops as a
    // bare statement anywhere else is in the wrong
    // position for its family and refuses instead of
    // standing warning-only. Every other warning stands.
    let mut carried_warnings = Vec::new();
    for (code, line_number, warning) in warnings {
        let statement = line_number
            .and_then(|line| normalized.lines().nth(line.saturating_sub(1)))
            .and_then(bare_statement_from_line);
        let modelled_package_statement = code.as_deref()
            == Some(codes::W_LINE_NOT_RECOGNIZED_IN_PACKAGE)
            && statement.as_ref().is_some_and(|statement| {
                modelled_bare_statement(
                    &mut partial,
                    &normalized,
                    statement,
                    overridden_names,
                    true,
                )
            });
        let modelled_ldconfig = code.as_deref() == Some(codes::W_LINE_NOT_RECOGNIZED)
            && statement.as_ref().is_some_and(|statement| {
                modelled_ldconfig_statement(statement, &normalized, overridden_names)
            });
        if !modelled_package_statement && !modelled_ldconfig {
            if matches!(
                code.as_deref(),
                Some(codes::W_LINE_NOT_RECOGNIZED | codes::W_LINE_NOT_RECOGNIZED_IN_PACKAGE)
            ) && let Some(statement) = &statement
                && is_family_name(&statement.name)
            {
                return Err(BackendError::Unsupported(format!(
                    "unsupported construct: %{} invocation outside its modelled \
                     placement; refusing",
                    statement.name
                )));
            }
            carried_warnings.push(warning);
        }
    }
    let warnings = carried_warnings;

    let mut missing = Vec::new();
    for (tag, value) in [
        ("Name", &partial.name),
        ("Version", &partial.version),
        ("Release", &partial.release),
    ] {
        if value.is_none() {
            missing.push(tag);
        }
    }
    if !missing.is_empty() {
        return Err(BackendError::InvalidRecipe(format!(
            "missing required tag(s): {}",
            missing.join(", ")
        )));
    }
    // The missing-tag check above returned unless all three are
    // present; destructure instead of defaulting, so a future
    // edit to that check cannot silently empty an identity.
    let (Some(name), Some(version), Some(release)) =
        (partial.name, partial.version, partial.release)
    else {
        return Err(BackendError::InvalidRecipe(
            "missing required tag(s): Name, Version, Release".into(),
        ));
    };
    for (tag, value) in [
        ("Name", &name),
        ("Version", &version),
        ("Release", &release),
    ] {
        if !path_safe_token(value) {
            return Err(BackendError::InvalidRecipe(format!(
                "{tag} must be a single path-safe token"
            )));
        }
    }

    // The parser AST does not wrap sections in the conditional
    // that guards them once a section body has started: a
    // `%package` after `%description` under `%if` reaches the
    // summary unconditional, while rpmspec excludes the package
    // entirely. A literal conditional-depth scan over the
    // source marks those packages conditional; rpm conditionals
    // apply in description, shell, and changelog bodies alike,
    // so the scan is whole-file. A literal `%package` a
    // consuming `%dnl` guards is surfaced by the AST and not
    // built by stock: the scan records its literal position
    // and exactly that package drops, as the changelog stamp
    // already ignores it.
    let literal_headers = scan.package_headers.len() + scan.consumed_package_positions.len();
    // The AST surfaces a consumed header in declaration
    // position and not in a section body: either every
    // consumed header is present and drops by position, or
    // none is and the real headers line up alone.
    let consumed_surfaced = partial.packages.len() == literal_headers;
    if !consumed_surfaced && partial.packages.len() != scan.package_headers.len() {
        // A literal header the AST does not surface (a
        // case-variant `%Package`, a conditional header after
        // `%files`) is a package rpmspec builds and the summary
        // cannot represent; predicting without it looks for the
        // wrong artifacts.
        return Err(BackendError::Unsupported(
            "unsupported construct: %package declaration in a form \
             the summary cannot represent; refusing"
                .into(),
        ));
    }
    let mut declared_packages = Vec::new();
    let mut conditional_headers = scan.package_headers.iter();
    let mut build_arch_headers = scan.package_build_arch_conditional.iter();
    for (position, (relative, declared, build_arch, mut build_arch_conditional, mut conditional)) in
        partial.packages.into_iter().enumerate()
    {
        if consumed_surfaced && scan.consumed_package_positions.contains(&position) {
            continue;
        }
        if let Some(presence) = conditional_headers.next() {
            use crate::rpm::scan::PackagePresence;
            match presence {
                // Certainly absent for the target: the
                // package drops like a consumed header,
                // consuming its BuildArch slot so later
                // packages keep their own.
                PackagePresence::Absent => {
                    build_arch_headers.next();
                    continue;
                }
                PackagePresence::Present => conditional = false,
                PackagePresence::Conditional => conditional = true,
            }
        }
        // The parser AST likewise misses a VT/FF-indented %if
        // guarding a BuildArch: the literal scan marks those
        // architectures conditional.
        if let Some(header_conditional) = build_arch_headers.next() {
            // The scan judges guard certainty; the AST
            // depth alone would re-mark a certainly-taken
            // guard conditional.
            build_arch_conditional = *header_conditional;
        }
        declared_packages.push((
            relative,
            declared,
            build_arch,
            build_arch_conditional,
            conditional,
        ));
    }

    let mut packages = Vec::new();
    for (relative, declared, build_arch, build_arch_conditional, conditional) in declared_packages {
        let resolved = if relative {
            format!("{name}-{declared}")
        } else {
            declared
        };
        if resolved == name || packages.iter().any(|p: &SpecPackage| p.name == resolved) {
            return Err(BackendError::InvalidRecipe("duplicate package name".into()));
        }
        packages.push(SpecPackage {
            name: resolved,
            build_arch,
            build_arch_conditional,
            conditional,
        });
    }

    validate_exclusions(
        &partial.inputs,
        &partial.excluded_sources,
        &partial.excluded_patches,
    )?;

    if let Some((conditional, definitions_before, name_seen)) = partial.python_subpackages {
        if !name_seen || partial.build_arch_after_python_subpackages {
            return Err(BackendError::Unsupported(
                "unsupported construct: %python_subpackages before Name: or                  BuildArch: after it; refusing"
                    .into(),
            ));
        }
        derive_python_subpackages(
            source,
            &name,
            &partial.family_definitions,
            &partial.build_arch,
            partial.build_arch_conditional,
            &mut packages,
            conditional,
            definitions_before,
            inputs,
            overridden_names,
            partial.sle15_pythons_at,
        )?;
    }

    if let Some(hazard) = scan
        .lines
        .iter()
        .filter(|line| !modelled_stored_definition_line(line.text))
        .find_map(|line| line.hazards.package.as_ref())
    {
        return Err(BackendError::Unsupported(format!(
            "unsupported construct: {} can introduce a %package \
             declaration the summary cannot represent; refusing",
            hazard.construct
        )));
    }

    let mut defined_macros: Vec<String> = partial
        .macro_definitions
        .iter()
        .map(|definition| definition.name.clone())
        .collect();
    // Every complete definition directive in the source,
    // comment lines included, through the shared
    // recognition: the whitespace-delimited braced forms
    // count, and a glued name (`%globalize`) is not a
    // definition of the name after it.
    for line in crate::rpm::scan::definition_logical_lines(source) {
        for directive in crate::rpm::scan::definition_directives(&line) {
            if !defined_macros.contains(&directive.name) {
                defined_macros.push(directive.name);
            }
        }
    }
    Ok(SpecSummary {
        name,
        version,
        release,
        epoch: partial.epoch,
        flavor: modelled_literal_define(source, &scan, "flavor"),
        defines: modelled_literal_defines(source, &scan),
        build_arch: partial.build_arch,
        // The scan judges guard certainty for the target;
        // AST depth alone re-marks certainly-taken guards.
        build_arch_conditional: scan.build_arch_conditional,
        exclusive_arch: partial.exclusive_arch,
        exclude_arch: partial.exclude_arch,
        build_requires: partial.build_requires,
        build_conflicts: partial.build_conflicts,
        inputs: partial.inputs,
        excluded_sources: partial.excluded_sources,
        excluded_patches: partial.excluded_patches,
        packages,
        dynamic_build_requires: partial.dynamic_build_requires,
        defined_macros,
        include_present: scan.include_present,
        warnings,
    })
}

/// The parser projections for conditional branches
/// inside section bodies, in the order to try them:
/// blank exactly the `%else`/`%elif`/`%endif` lines the
/// parser reported unterminated (E0002), when the scan
/// proves each is a conditional branch or closer inside
/// a balanced conditional. A modelled
/// `%ldconfig_scriptlets` statement line inside a
/// conditional is reported the same way, its scriptlet
/// sections unrepresentable there; it projects to a
/// placeholder definition the parser carries as a
/// conditional body item, keeping the branch and closer
/// lines, and the blanking projection stands as the
/// fallback for a branch the parser still cannot carry.
/// Line count and endings are preserved, so positions
/// still name the written line. Anything else is no
/// projection and the original parser refusal stands; a
/// projection that still errors likewise.
fn conditional_directive_projection(
    normalized: &str,
    scan: &crate::rpm::scan::SpecScan<'_>,
    result: &rpm_spec::parse_result::ParseResult,
    overridden_names: &[String],
) -> Vec<String> {
    if scan.final_depth != 0 || scan.unmatched_endif {
        return Vec::new();
    }
    let mut blank = Vec::new();
    let mut ldconfig = Vec::new();
    for diagnostic in &result.diagnostics {
        if diagnostic.severity == Severity::Warning {
            continue;
        }
        if diagnostic.code.as_deref() != Some(codes::E_UNTERMINATED_CONDITIONAL) {
            return Vec::new();
        }
        let Some(line) = diagnostic
            .span
            .as_ref()
            .map(|span| span.start_line as usize)
        else {
            return Vec::new();
        };
        let Some(scanned) = line.checked_sub(1).and_then(|index| scan.lines.get(index)) else {
            return Vec::new();
        };
        let branch_or_closer = scanned.directive.is_some_and(|(directive, _)| {
            matches!(
                directive,
                "else" | "elif" | "elifarch" | "elifnarch" | "elifos" | "elifnos" | "endif"
            )
        }) && scanned.conditional_depth > 0;
        let ldconfig_statement = scanned.conditional_depth > 0
            && normalized
                .lines()
                .nth(line - 1)
                .and_then(bare_statement_from_line)
                .is_some_and(|statement| {
                    modelled_ldconfig_statement(&statement, normalized, overridden_names)
                });
        if ldconfig_statement {
            ldconfig.push(line);
        } else if branch_or_closer {
            blank.push(line);
        } else {
            return Vec::new();
        }
    }
    if blank.is_empty() && ldconfig.is_empty() {
        return Vec::new();
    }
    let mut placeholder = "__buildcrab_ldconfig_scriptlets".to_owned();
    while normalized.contains(&placeholder) {
        placeholder.push('_');
    }
    let project = |blank: &[usize]| {
        let mut projected = String::with_capacity(normalized.len());
        for (index, line) in normalized.split_inclusive('\n').enumerate() {
            let ending = if line.ends_with("\r\n") {
                "\r\n"
            } else if line.ends_with('\n') {
                "\n"
            } else {
                ""
            };
            if ldconfig.contains(&(index + 1)) {
                projected.push_str(&format!("%define {placeholder} 1{ending}"));
            } else if blank.contains(&(index + 1)) {
                projected.push_str(ending);
            } else {
                projected.push_str(line);
            }
        }
        projected
    };
    if ldconfig.is_empty() {
        vec![project(&blank)]
    } else {
        vec![project(&[]), project(&blank)]
    }
}

/// Derive the subpackages a bare `%python_subpackages`
/// generates, from explicit flavor inputs only. Each
/// family input (`pythons`, `primary_python`,
/// `skip_<flavor>`) is judged by its final state before
/// the statement: the last unconditional definition or
/// undefine before it stands, a definition after it
/// changes nothing at the statement, and only an input
/// the spec leaves untouched before the statement falls
/// back to the caller's inputs. A conditional definition
/// or undefine after the last unconditional one, a
/// guard or comment-line construct the walk cannot
/// represent, a caller skip the inputs do not account
/// for and the spec state before the statement does not
/// settle, and a stored-definition statement that
/// defines `%pythons` ahead of caller inputs all
/// refuse. No flavor list, a macro-bearing definition,
/// another literal `%package` (whose per-flavor
/// duplication is outside the model), or a main name
/// outside the flavor-prefix shape likewise refuses
/// naming the construct instead of guessing the set.
#[allow(clippy::too_many_arguments)]
fn derive_python_subpackages(
    source: &str,
    main_name: &str,
    family_definitions: &[(String, String, bool, bool)],
    build_arch: &[String],
    build_arch_conditional: bool,
    packages: &mut Vec<SpecPackage>,
    conditional: bool,
    definitions_before: usize,
    inputs: &MacroFamilyInputs,
    overridden_names: &[String],
    sle15_pythons_at: Option<usize>,
) -> Result<(), BackendError> {
    let refuse = |reason: &str| {
        BackendError::Unsupported(format!(
            "unsupported construct: %python_subpackages {reason}; refusing"
        ))
    };
    if !packages.is_empty() {
        return Err(refuse(
            "beside a literal %package, whose per-flavor duplication is not modelled",
        ));
    }
    // Every definition construct naming a family input
    // must be one the walk surfaced: guard definitions
    // register as conditional and undefines register as
    // undefines, while a comment-line construct surfaces
    // nowhere and refuses by count. Changelog text is
    // not macro-expanded and carries no construct.
    let constructs = definition_constructs(source);
    let mut input_names: Vec<&str> = vec!["pythons", "primary_python"];
    for (name, _, _, _) in &constructs {
        if name.starts_with("skip_") && !input_names.contains(&name.as_str()) {
            input_names.push(name);
        }
    }
    for name in input_names {
        let captured = family_definitions
            .iter()
            .filter(|(defined, _, _, _)| defined == name)
            .count();
        if constructs
            .iter()
            .filter(|(defined, _, _, _)| defined == name)
            .count()
            != captured
        {
            return Err(refuse(
                "with a pythons or skip definition the summary cannot represent",
            ));
        }
    }
    let before = &family_definitions[..definitions_before];
    // The final state of one family input before the
    // statement: `None` when the spec leaves it to the
    // caller, the standing definition body, or an
    // undefine that clears the caller value too. A
    // conditional construct after the last unconditional
    // one leaves the state open and refuses; one before
    // it is overwritten either way.
    enum InputState {
        Caller,
        Defined(usize, String),
        Undefined(usize),
    }
    let final_state = |name: &str| -> Result<InputState, BackendError> {
        let mut state = InputState::Caller;
        let mut conditional_after = false;
        for (index, (defined, body, conditional, undefine)) in before.iter().enumerate() {
            if defined != name {
                continue;
            }
            if *conditional {
                conditional_after = true;
            } else {
                conditional_after = false;
                state = if *undefine {
                    InputState::Undefined(index)
                } else {
                    InputState::Defined(index, body.trim().to_owned())
                };
            }
        }
        if conditional_after {
            return Err(refuse(
                "with a conditional pythons or skip definition the summary cannot represent",
            ));
        }
        Ok(state)
    };
    // A caller-environment skip the inputs do not account
    // for is settled only by the spec state before the
    // statement: a definition or undefine after it leaves
    // the caller state standing at the statement, neither
    // honoured nor proven absent.
    for name in overridden_names {
        if name.starts_with("skip_")
            && !inputs.accounted_skip_names().contains(name)
            && matches!(final_state(name)?, InputState::Caller)
        {
            return Err(refuse(
                "with a caller skip definition the flavor inputs do not account for",
            ));
        }
    }
    let pythons_state = final_state("pythons")?;
    // The stored-definition statement defines `%pythons`
    // where it stands: only a spec definition or undefine
    // after it (and before the statement) stands
    // effective over it.
    if let Some(at) = sle15_pythons_at
        && !matches!(
            &pythons_state,
            InputState::Defined(index, _) | InputState::Undefined(index) if *index >= at
        )
    {
        return Err(refuse(
            "after a stored-definition statement that defines pythons",
        ));
    }
    let pythons = match pythons_state {
        InputState::Defined(_, value) => parse_flavor_list(&value)
            .ok_or_else(|| refuse("with a non-literal pythons definition"))?,
        InputState::Undefined(_) => {
            return Err(refuse("without explicit python flavor inputs"));
        }
        InputState::Caller => {
            let pythons = inputs
                .pythons()
                .ok_or_else(|| refuse("without explicit python flavor inputs"))?;
            if parse_flavor_list(&pythons.join(" ")).as_deref() != Some(pythons) {
                return Err(refuse("with invalid python flavor inputs"));
            }
            pythons.to_vec()
        }
    };
    let primary = match final_state("primary_python")? {
        InputState::Defined(_, value) => Some(value),
        InputState::Undefined(_) => None,
        InputState::Caller => inputs.primary_python().map(str::to_owned),
    };
    if primary
        .as_deref()
        .is_some_and(|primary| !is_python_flavor(primary))
    {
        return Err(refuse("with a non-flavor primary_python definition"));
    }
    let mut skipped: Vec<String> = Vec::new();
    let mut skip_names: Vec<&str> = Vec::new();
    for (name, _, _, _) in before {
        if name.starts_with("skip_") && !skip_names.contains(&name.as_str()) {
            skip_names.push(name);
        }
    }
    for name in skip_names {
        if let InputState::Defined(_, _) = final_state(name)?
            && let Some(flavor) = name.strip_prefix("skip_")
            && is_python_flavor(flavor)
            && !skipped.iter().any(|f| f == flavor)
        {
            skipped.push(flavor.to_owned());
        }
    }
    for flavor in inputs.skipped_flavors() {
        if !is_python_flavor(flavor) {
            return Err(refuse("with invalid python flavor inputs"));
        }
        // An accounted caller skip stands only where the
        // spec state before the statement leaves it: a
        // spec undefine clears it, a spec definition
        // already excludes the flavor above.
        if matches!(final_state(&format!("skip_{flavor}"))?, InputState::Caller)
            && !skipped.contains(flavor)
        {
            skipped.push(flavor.clone());
        }
    }
    let generated = python_generated_packages(main_name, &pythons, primary.as_deref())
        .ok_or_else(|| refuse("for a main package name outside the python flavor shape"))?;
    for name in generated {
        let flavor = name
            .split_once('-')
            .map_or(name.as_str(), |(flavor, _)| flavor);
        if skipped.iter().any(|skip| skip == flavor) {
            continue;
        }
        packages.push(SpecPackage {
            name,
            build_arch: build_arch.to_vec(),
            build_arch_conditional,
            conditional,
        });
    }
    Ok(())
}

/// Split a trigger header at its standalone `--`
/// separator: the token stands on a space/tab boundary
/// before it (or the line start) and space/tab/VT/FF
/// whitespace after it (or the line end), as the parser
/// reads the header, so a tab- or VT-separated
/// dependency reads like a space-separated one and glued
/// text (`dep--dep`, `--dep`, `dep--`) is capability
/// text, never the separator. The head carries the
/// separator and the whitespace after it as written; the
/// value is empty when the separator ends the line.
fn split_trigger_dependency(body: &str) -> Option<(&str, &str)> {
    for (index, _) in body.match_indices("--") {
        let before_ok = index == 0 || matches!(body.as_bytes()[index - 1], b' ' | b'\t');
        let after = index + 2;
        let after_ok = after == body.len()
            || matches!(body.as_bytes()[after], b' ' | b'\t' | b'\x0b' | b'\x0c');
        if before_ok && after_ok {
            let value_start = body[after..]
                .find(|c: char| !matches!(c, ' ' | '\t' | '\u{b}' | '\u{c}'))
                .map_or(body.len(), |offset| after + offset);
            return Some((&body[..value_start], &body[value_start..]));
        }
    }
    None
}

/// Rewrite legacy `=>`/`=<` dependency spellings to the
/// `>=`/`<=` stock rpm normalises them to, through the
/// shared typed grammar: each affected entry is parsed
/// with [`RichDependency::parse_tagged`] under its tag
/// and rendered from the typed tree, never token-filtered
/// text. A macro-bearing entry records as the typed
/// macro-capability node, its name and EVR atoms
/// unexpanded and the bound normalised. Entries without
/// a legacy spelling keep their written form, and a
/// value the grammar cannot read is left untouched so
/// the parser refuses it exactly as before. Only
/// declaration position is rewritten: the main preamble and
/// `%package` preambles, plus trigger header dependencies
/// after `--`. Section bodies, comments, and definitions
/// keep their text. Line count is preserved, so parser
/// positions still name the written line.
fn normalize_legacy_dependency_spellings(
    source: &str,
    scan: &crate::rpm::scan::SpecScan<'_>,
) -> String {
    if !source.contains("=>") && !source.contains("=<") {
        return source.to_owned();
    }
    let physical: Vec<&str> = source.split_inclusive('\n').collect();
    if physical.len() != scan.lines.len() {
        return source.to_owned();
    }
    let mut out = String::with_capacity(source.len());
    let mut declaration = true;
    let mut index = 0;
    while index < physical.len() {
        let scanned = &scan.lines[index];
        if let Some(section) = scanned.section {
            declaration = section == "package";
        }
        let line = physical[index];
        let body = line.trim_end_matches(['\n', '\r']);
        let ending = &line[body.len()..];
        // A trigger header carries its dependency after
        // `--`; the scriptlet body after it is not
        // declaration input.
        if scanned
            .section
            .is_some_and(|section| section.contains("trigger"))
            && let Some((head, value)) = split_trigger_dependency(body)
            && let Some(rendered) = normalize_dependency_value(DependencyTag::Other, value)
        {
            out.push_str(head);
            out.push_str(&rendered);
            out.push_str(ending);
            index += 1;
            continue;
        }
        if !declaration || scanned.kind != LineKind::Normal {
            out.push_str(line);
            index += 1;
            continue;
        }
        // Join backslash continuations into one logical
        // tag line; consumed lines become blank so line
        // numbers hold.
        let mut logical = body.to_owned();
        let mut consumed = 0;
        while logical.trim_ascii_end().ends_with('\\') && index + consumed + 1 < physical.len() {
            let trimmed = logical.trim_ascii_end();
            logical.truncate(trimmed.len() - 1);
            consumed += 1;
            logical.push_str(physical[index + consumed].trim_end_matches(['\n', '\r']));
        }
        let rewritten = parse_tag_line(&logical).and_then(|tag| {
            if tag.number != TagNumber::Bare || !is_dependency_tag(tag.name) {
                return None;
            }
            let rendered =
                normalize_dependency_value(DependencyTag::from_name(tag.name), tag.value)?;
            let mut line = logical[..tag.value_span.start].to_owned();
            line.push_str(&rendered);
            Some(line)
        });
        match rewritten {
            Some(line) => {
                out.push_str(&line);
                out.push_str(ending);
                for _ in 0..consumed {
                    out.push('\n');
                }
                index += consumed + 1;
            }
            None => {
                out.push_str(line);
                index += 1;
            }
        }
    }
    out
}

/// Render one dependency tag value with its legacy
/// spellings converted, or `None` when the value carries
/// none or the typed grammar cannot read an affected
/// entry.
fn normalize_dependency_value(tag: DependencyTag, value: &str) -> Option<String> {
    // Stock rpm reads the legacy spellings only as
    // whitespace-delimited operator tokens: `glued=>3`
    // is a literal capability name, never a bound.
    let legacy = |text: &str| {
        text.split_whitespace()
            .any(|token| token == "=>" || token == "=<")
    };
    if !legacy(value) {
        return None;
    }
    let mut rendered = Vec::new();
    let entries = split_dependency_list(value);
    let last = entries.len().saturating_sub(1);
    for (index, entry) in entries.into_iter().enumerate() {
        if legacy(&entry) {
            rendered.push(RichDependency::parse_tagged(tag, &entry)?.to_string());
        } else if entry.trim().is_empty() {
            // A trailing comma names no further
            // dependency, as the modern spelling reads;
            // an empty segment anywhere else is
            // malformed and refuses.
            if index != last {
                return None;
            }
        } else {
            rendered.push(entry);
        }
    }
    if rendered.is_empty() {
        return None;
    }
    Some(rendered.join(", "))
}

/// Project modelled dependency-family invocations in
/// declaration dependency values to placeholder atoms.
/// The parser's dependency grammar splits a parametric
/// invocation at its argument whitespace, mangling the
/// capability and warning on the unclosed brace; the
/// family model has already judged the invocation a
/// single dependency text, so the parser sees one atom
/// and the summary restores the written construct.
/// Only declaration position is projected, mirroring the
/// legacy-spelling pass, with backslash continuations
/// joined into the logical tag line and trigger-header
/// dependencies after `--` projected the same way. A
/// family name defined or overridden before the use, an
/// argument outside the family grammar, or an inner
/// reference whose expansion is not a modelled token
/// refuses: the parser-mangled atom is never accepted
/// warning-only. A definition after the use does not
/// shadow the family at the use.
fn project_family_dependencies(
    source: &str,
    scan: &crate::rpm::scan::SpecScan<'_>,
    overridden_names: &[String],
) -> Result<(String, Vec<(String, String)>), BackendError> {
    let physical: Vec<&str> = source.split_inclusive('\n').collect();
    if physical.len() != scan.lines.len() {
        return Ok((source.to_owned(), Vec::new()));
    }
    let constructs = definition_constructs(source);
    let mut placeholders: Vec<(String, String)> = Vec::new();
    let mut out = String::with_capacity(source.len());
    let mut declaration = true;
    let mut index = 0;
    let mut offset = 0usize;
    while index < physical.len() {
        let scanned = &scan.lines[index];
        if let Some(section) = scanned.section {
            declaration = section == "package";
        }
        let line = physical[index];
        let body = line.trim_end_matches(['\n', '\r']);
        let ending = &line[body.len()..];
        // A trigger header carries its dependency after
        // `--`; the scriptlet body after it is not
        // declaration input.
        if scanned
            .section
            .is_some_and(|section| section.contains("trigger"))
            && let Some((head, value)) = split_trigger_dependency(body)
        {
            match project_family_value(
                value,
                source,
                &constructs,
                offset,
                overridden_names,
                &mut placeholders,
            )? {
                Some(projected) => {
                    out.push_str(head);
                    out.push_str(&projected);
                    out.push_str(ending);
                }
                None => out.push_str(line),
            }
            offset += line.len();
            index += 1;
            continue;
        }
        if !declaration || scanned.kind != LineKind::Normal {
            out.push_str(line);
            offset += line.len();
            index += 1;
            continue;
        }
        // Join backslash continuations into one logical
        // tag line; consumed lines become blank so line
        // numbers hold, as in the legacy-spelling pass.
        let mut logical = body.to_owned();
        let mut consumed = 0;
        while logical.trim_ascii_end().ends_with('\\') && index + consumed + 1 < physical.len() {
            let trimmed = logical.trim_ascii_end();
            logical.truncate(trimmed.len() - 1);
            consumed += 1;
            logical.push_str(physical[index + consumed].trim_end_matches(['\n', '\r']));
        }
        let projected = match parse_tag_line(&logical) {
            Some(tag) if tag.number == TagNumber::Bare && is_dependency_tag(tag.name) => {
                project_family_value(
                    tag.value,
                    source,
                    &constructs,
                    offset,
                    overridden_names,
                    &mut placeholders,
                )?
                .map(|value| {
                    let mut line = logical[..tag.value_span.start].to_owned();
                    line.push_str(&value);
                    line
                })
            }
            _ => None,
        };
        match projected {
            Some(line) => {
                out.push_str(&line);
                out.push_str(ending);
                for _ in 0..consumed {
                    out.push('\n');
                }
                for consumed_line in &physical[index..=index + consumed] {
                    offset += consumed_line.len();
                }
                index += consumed + 1;
            }
            None => {
                out.push_str(line);
                offset += line.len();
                index += 1;
            }
        }
    }
    Ok((out, placeholders))
}

/// Whether an inner reference in a family argument
/// expands to a single modelled token, judged against
/// the definition constructs before the use: the last
/// construct for the name decides, an undefine leaves
/// it a system value, a literal one-token body whose
/// own references are likewise safe stands, and a
/// caller-overridden, parametric, multi-line, or
/// family/builtin name refuses. No construct before
/// the use is a system or tag value (`%{name}`).
fn family_inner_ref_safe(
    name: &str,
    constructs: &[(String, &'static str, String, usize)],
    use_offset: usize,
    overridden_names: &[String],
    visited: &mut Vec<String>,
) -> bool {
    if visited.iter().any(|seen| seen == name)
        || overridden_names.iter().any(|overridden| overridden == name)
    {
        return false;
    }
    let Some((_, keyword, tail, _)) = constructs
        .iter()
        .rev()
        .find(|(defined, _, _, offset)| defined == name && *offset < use_offset)
    else {
        return !is_family_name(name)
            && !matches!(
                name,
                "define"
                    | "global"
                    | "undefine"
                    | "lua"
                    | "load"
                    | "include"
                    | "expand"
                    | "expr"
                    | "dnl"
            );
    };
    if *keyword == "undefine" {
        return true;
    }
    let body = tail.trim();
    if body.starts_with('(') {
        return false;
    }
    if body.is_empty() {
        return true;
    }
    if !modelled_path_token(body) {
        return false;
    }
    visited.push(name.to_owned());
    let safe = argument_refs(body).iter().all(|inner| {
        family_inner_ref_safe(inner, constructs, use_offset, overridden_names, visited)
    });
    visited.pop();
    safe
}

/// One dependency value with each modelled family
/// invocation replaced by its placeholder atom, `None`
/// when the value carries none, and a refusal when it
/// carries one the projection cannot represent. A
/// scriptlet, stored-definition, or subpackage family
/// invocation in dependency position is outside its
/// modelled placement: its expansion is shell, a
/// definition, or package declarations, never dependency
/// text, and the parser would mangle the construct into
/// atoms the summary must not carry warning-only.
fn project_family_value(
    value: &str,
    source: &str,
    constructs: &[(String, &'static str, String, usize)],
    use_offset: usize,
    overridden_names: &[String],
    placeholders: &mut Vec<(String, String)>,
) -> Result<Option<String>, BackendError> {
    // A bare scriptlet/stored/subpackage family name in
    // dependency position (`%systemd_post demo.service`)
    // splits at its argument the same way and refuses;
    // a bare dependency family name stands as written.
    {
        let mut rest = value;
        while let Some(index) = rest.find('%') {
            let after = &rest[index + 1..];
            if let Some(after) = after.strip_prefix('%') {
                rest = after;
                continue;
            }
            let name_len = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let name = &after[..name_len];
            if is_family_name(name) && !crate::rpm::macro_families::is_dependency_family(name) {
                return Err(BackendError::Unsupported(format!(
                    "unsupported construct: %{name} invocation in dependency \
                     position the summary cannot represent; refusing"
                )));
            }
            rest = &after[name_len..];
        }
    }
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    let mut projected = false;
    while let Some(start) = rest.find("%{") {
        let tail = &rest[start + 2..];
        // Balanced-brace span of the whole construct.
        let mut depth = 0usize;
        let mut end = None;
        for (offset, byte) in rest[start..].bytes().enumerate() {
            match byte {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(start + offset + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else { break };
        let construct = &rest[start..end];
        // An escaped percent pair is literal text.
        let escaped = rest[..start]
            .bytes()
            .rev()
            .take_while(|b| *b == b'%')
            .count()
            % 2
            == 1;
        let conditional_name = tail
            .strip_prefix("!?")
            .or_else(|| tail.strip_prefix("?!"))
            .or_else(|| tail.strip_prefix('?'));
        let name_tail = conditional_name.unwrap_or(tail);
        let name_len = name_tail
            .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
            .unwrap_or(name_tail.len());
        let name = &name_tail[..name_len];
        if !escaped
            && !crate::rpm::macro_families::is_dependency_family(name)
            && is_family_name(name)
        {
            return Err(BackendError::Unsupported(format!(
                "unsupported construct: %{{{name}}} invocation in dependency \
                 position the summary cannot represent; refusing"
            )));
        }
        if escaped || !crate::rpm::macro_families::is_dependency_family(name) {
            out.push_str(&rest[..end]);
            rest = &rest[end..];
            continue;
        }
        let argument = construct[2 + name_len..construct.len() - 1].trim();
        let inner_safe = argument_refs(argument).iter().all(|inner| {
            family_inner_ref_safe(
                inner,
                constructs,
                use_offset,
                overridden_names,
                &mut Vec::new(),
            )
        });
        if conditional_name.is_some()
            || overridden_names.iter().any(|overridden| overridden == name)
            || constructs
                .iter()
                .any(|(defined, _, _, offset)| defined == name && *offset < use_offset)
            || !crate::rpm::macro_families::modelled_parametric(name, argument)
            || !inner_safe
        {
            return Err(BackendError::Unsupported(format!(
                "unsupported construct: %{{{name}}} dependency invocation \
                 the summary cannot represent; refusing"
            )));
        }
        let mut placeholder = format!("%{{__buildcrab_family_{}}}", placeholders.len());
        while source.contains(&placeholder) {
            placeholder.insert(placeholder.len() - 1, '_');
        }
        out.push_str(&rest[..start]);
        out.push_str(&placeholder);
        placeholders.push((placeholder, construct.to_owned()));
        projected = true;
        rest = &rest[end..];
    }
    if !projected {
        return Ok(None);
    }
    out.push_str(rest);
    Ok(Some(out))
}

/// A `%python_subpackages` invocation in declaration
/// position anywhere but the one modelled top-level bare
/// statement refuses: inside a `%package` body, with an
/// argument, in a tag value, or a second statement all
/// generate a set the summary did not derive, and a
/// parser warning is not a refusal. A mention that
/// cannot declare packages is inert and stands: comment
/// and `%dnl` text, changelog text (not macro-expanded),
/// an escaped percent pair, a stored `%define` body
/// (its invocation site is judged against the body), and
/// a mention embedded in a section body line, whose
/// expansion is description, shell, or file-list text.
/// A bare invocation shape opening a section-body line
/// keeps the refusal: between sections that shape is a
/// statement, not body text. A negated-conditional form
/// in a comment can execute where rpm expands comment
/// macros and likewise refuses.
fn refuse_unmodelled_python_subpackages(
    source: &str,
    scan: &crate::rpm::scan::SpecScan<'_>,
    modelled: bool,
) -> Result<(), BackendError> {
    let mut occurrences = 0usize;
    let mut exact = false;
    let mut section: Option<&str> = None;
    // Whether the definition body being read expands at
    // definition time (`%global`, `%define -e`/`-g`), so
    // a mention in it or its continuations executes.
    let mut definition_expands = false;
    for (line, scanned) in source.lines().zip(&scan.lines) {
        if let Some(current) = scanned.section {
            section = Some(current);
        }
        if section == Some("changelog") && scanned.section.is_none() {
            continue;
        }
        let trimmed = line.trim();
        match scanned.kind {
            LineKind::Dnl => continue,
            LineKind::Comment => {
                if (line.contains("%{!?") || line.contains("%{?!"))
                    && line.contains("python_subpackages")
                {
                    occurrences += 1;
                    exact = false;
                }
                continue;
            }
            LineKind::Definition => {
                definition_expands = trimmed.starts_with("%global")
                    || trimmed.starts_with("%{global")
                    || (trimmed.starts_with("%define")
                        && trimmed
                            .split_ascii_whitespace()
                            .skip(1)
                            .take_while(|token| token.starts_with('-'))
                            .any(|token| token.contains(['e', 'g', 'f'])));
                if !definition_expands {
                    continue;
                }
            }
            LineKind::DefinitionContinuation => {
                if !definition_expands {
                    continue;
                }
            }
            LineKind::Normal => {}
        }
        // A mention embedded in a section body line cannot
        // declare packages; the bare shape opening the
        // line, a section header line, and declaration or
        // `%package` position keep the refusal below.
        let bare_shape = trimmed.starts_with("%python_subpackages")
            || trimmed.starts_with("%{python_subpackages")
            || trimmed.starts_with("%{?python_subpackages")
            || trimmed.starts_with("%{!?python_subpackages")
            || trimmed.starts_with("%{?!python_subpackages");
        if scanned.section.is_none()
            && section.is_some_and(|current| current != "package")
            && !bare_shape
            && scanned.kind == LineKind::Normal
        {
            continue;
        }
        let mut rest = line;
        while let Some(index) = rest.find('%') {
            let after = &rest[index + 1..];
            if let Some(after) = after.strip_prefix('%') {
                rest = after;
                continue;
            }
            let tail = after.strip_prefix('{').unwrap_or(after);
            let tail = tail
                .strip_prefix("!?")
                .or_else(|| tail.strip_prefix("?!"))
                .or_else(|| tail.strip_prefix('?'))
                .unwrap_or(tail);
            let name_len = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(tail.len());
            let name = &tail[..name_len];
            if name == "dnl" {
                break;
            }
            if name == "python_subpackages" {
                occurrences += 1;
                exact = trimmed == "%python_subpackages" || trimmed == "%{python_subpackages}";
            }
            rest = &tail[name_len..];
        }
    }
    if occurrences == 0 || (occurrences == 1 && exact && modelled) {
        return Ok(());
    }
    Err(BackendError::Unsupported(
        "unsupported construct: %python_subpackages outside the modelled \
         top-level bare statement; refusing"
            .into(),
    ))
}

/// One parser diagnostic as code and position. The parser's
/// message and notes are never carried: they embed recipe text
/// verbatim (an unrecognized line, a tag value, a dependency
/// expression), and a recipe value can carry credentials. The
/// stable code names the construct; the span locates it.
fn diagnostic_line(diagnostic: &rpm_spec::parse_result::Diagnostic) -> String {
    let code = diagnostic
        .code
        .as_deref()
        .filter(|code| {
            code.strip_prefix("rpmspec/").is_some_and(|rest| {
                rest.len() == 5
                    && matches!(rest.as_bytes()[0], b'E' | b'W')
                    && rest[1..].bytes().all(|b| b.is_ascii_digit())
            })
        })
        .unwrap_or("spec parser diagnostic");
    match &diagnostic.span {
        Some(span) => format!(
            "{code} at line {}, column {}",
            span.start_line, span.start_column
        ),
        None => code.to_owned(),
    }
}

/// A `%lua` statement head: the macro name is exactly `lua`, so
/// `%luarocks_build` and friends are ordinary macros, not Lua.
fn is_lua_statement(text: &str) -> bool {
    text.trim_start()
        .strip_prefix("%lua")
        .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
}

/// Every `NoSource:` / `NoPatch:` number must name a declared
/// `SourceN:` / `PatchN:` input (the bare `Source:` / `Patch:`
/// forms are number 0). `%sourcelist` / `%patchlist` entries carry
/// no numbers and satisfy no exclusion, as `rpmbuild` reports it.
/// The exclusion set drives the `.src.rpm` / `.nosrc.rpm` artifact
/// name, so an unmatched number is refused, never predicted from.
pub(crate) fn validate_exclusions(
    inputs: &[SpecInput],
    excluded_sources: &[u32],
    excluded_patches: &[u32],
) -> Result<(), BackendError> {
    let declared = |prefix: &str| -> Result<Vec<u32>, BackendError> {
        inputs
            .iter()
            .map(|input| input_number(&input.label, prefix))
            .collect::<Result<Vec<_>, _>>()
            .map(|numbers| numbers.into_iter().flatten().collect())
    };
    for (tag, prefix, excluded) in [
        ("NoSource", "Source", excluded_sources),
        ("NoPatch", "Patch", excluded_patches),
    ] {
        let declared = declared(prefix)?;
        for number in excluded {
            if !declared.contains(number) {
                return Err(BackendError::InvalidRecipe(format!(
                    "{tag}: {number} has no matching {prefix}{number}: declaration"
                )));
            }
        }
    }
    Ok(())
}

/// Every summary input label is a kind the parser emits:
/// `Source`/`Patch` with an optional number, `Icon`, or a
/// numbered `include`/`sourcelist`/`patchlist` entry. A
/// hand-built summary carrying any other label refuses:
/// declaration generates its own input names (`recipe`,
/// `baselibs:<config>`, the `#count` union suffix), and a
/// summary label colliding with one would declare duplicate
/// input names. The label itself is never echoed: it is
/// summary data, not a construct name.
pub(crate) fn validate_input_labels(inputs: &[SpecInput]) -> Result<(), BackendError> {
    let numbered = |label: &str, prefix: &str| {
        label
            .strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    };
    for input in inputs {
        let label = &input.label;
        let parser_kind = label == "Icon"
            || input_number(label, "Source")?.is_some()
            || input_number(label, "Patch")?.is_some()
            || numbered(label, "include")
            || numbered(label, "sourcelist")
            || numbered(label, "patchlist");
        if !parser_kind {
            return Err(BackendError::InvalidRecipe(
                "input label is not a parser-emitted kind in spec summary".into(),
            ));
        }
    }
    Ok(())
}

/// Number of a `SourceN` / `PatchN` input label (bare is 0),
/// `None` for another kind, judged by the spec model's
/// numbered-tag grammar. A macro number, junk suffix, or
/// out-of-range number fails closed; the label is a token,
/// not a line, so whitespace or a colon in it is malformed.
pub(crate) fn input_number(label: &str, prefix: &str) -> Result<Option<u32>, BackendError> {
    if !label.starts_with(prefix) {
        return Ok(None);
    }
    let malformed =
        || BackendError::InvalidRecipe(format!("malformed {prefix} input label in spec summary"));
    if label.chars().any(|c| c.is_whitespace() || c == ':') {
        return Err(malformed());
    }
    match numbered_tag_definition(&format!("{label}:"), prefix).map(|tag| tag.number) {
        Some(TagNumber::Bare) => Ok(Some(0)),
        Some(TagNumber::Numbered(digits)) => digits.parse().map(Some).map_err(|_| malformed()),
        Some(TagNumber::Macro) | None => Err(malformed()),
    }
}

fn path_safe_token(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '/')
}

/// Literal grammar of a scalar identity value, checked on the
/// literal segments only: macro segments stay unexpanded for
/// `rpmbuild`, so their contents are not judged here. Package
/// names take alphanumerics and `-._+`, and an absolute name does
/// not start with `-`, `.`, or `+`; version and release take
/// alphanumerics and `._+^~` (no `-` or `:`); epoch is digits.
#[derive(Clone, Copy)]
pub(crate) enum ScalarGrammar {
    PackageName { absolute: bool },
    VersionRelease,
    Epoch,
}

impl ScalarGrammar {
    fn allows(self, c: char) -> bool {
        match self {
            ScalarGrammar::PackageName { .. } => {
                c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '+')
            }
            ScalarGrammar::VersionRelease => {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '^' | '~')
            }
            ScalarGrammar::Epoch => c.is_ascii_digit(),
        }
    }
}

fn validate_scalar_text(
    tag: &str,
    text: &Text,
    grammar: ScalarGrammar,
) -> Result<(), BackendError> {
    let mut first = true;
    for segment in &text.segments {
        match segment {
            TextSegment::Literal(literal) => {
                let literal = literal.trim();
                if first
                    && matches!(grammar, ScalarGrammar::PackageName { absolute: true })
                    && literal.starts_with(['-', '.', '+'])
                {
                    return Err(BackendError::InvalidRecipe(format!(
                        "{tag} must not start with '-', '.', or '+'"
                    )));
                }
                if literal.chars().any(|c| !grammar.allows(c)) {
                    return Err(BackendError::InvalidRecipe(format!(
                        "illegal character in {tag}"
                    )));
                }
                if !literal.is_empty() {
                    first = false;
                }
            }
            TextSegment::Macro(_) => first = false,
            _ => {
                return Err(BackendError::Unsupported(
                    "unknown text segment; refusing to drop it".into(),
                ));
            }
        }
    }
    Ok(())
}

/// The same grammar for an already-rendered value (a summary
/// built without [`parse_spec`]): the value must be non-empty,
/// every literal segment must satisfy the grammar, and every
/// macro segment must be a well-formed macro form whose contents
/// stay unexpanded for `rpmbuild`. Lua macro forms fail closed
/// exactly as they do in a parsed declaration value, so a macro
/// segment never bypasses the literal checks around it.
pub(crate) fn validate_literal_scalar(
    tag: &str,
    value: &str,
    grammar: ScalarGrammar,
) -> Result<(), BackendError> {
    if value.is_empty() {
        return Err(BackendError::InvalidRecipe(format!(
            "{tag} must not be empty"
        )));
    }
    let mut rest = value;
    let mut first = true;
    while !rest.is_empty() {
        if let Some(macro_rest) = rest.strip_prefix('%') {
            rest = validate_macro_segment(tag, macro_rest)?;
            first = false;
            continue;
        }
        let end = rest.find('%').unwrap_or(rest.len());
        let literal = &rest[..end];
        if first
            && matches!(grammar, ScalarGrammar::PackageName { absolute: true })
            && literal.starts_with(['-', '.', '+'])
        {
            return Err(BackendError::InvalidRecipe(format!(
                "{tag} must not start with '-', '.', or '+'"
            )));
        }
        if literal.chars().any(|c| !grammar.allows(c)) {
            return Err(BackendError::InvalidRecipe(format!(
                "illegal character in {tag}"
            )));
        }
        first = false;
        rest = &rest[end..];
    }
    Ok(())
}

/// One macro segment of a rendered scalar value, given the text
/// after its `%`. Returns the text after the segment. The forms
/// are the ones `render_macro` produces; anything else is refused
/// rather than guessed at.
fn validate_macro_segment<'a>(tag: &str, rest: &'a str) -> Result<&'a str, BackendError> {
    let invalid = || BackendError::InvalidRecipe(format!("malformed macro segment in {tag}"));
    // `%%` is a literal percent, which no scalar grammar allows.
    if rest.starts_with('%') {
        return Err(BackendError::InvalidRecipe(format!(
            "illegal character '%' in {tag}"
        )));
    }
    for (open, close) in [('{', '}'), ('(', ')'), ('[', ']')] {
        if let Some(body) = rest.strip_prefix(open) {
            let mut depth = 1usize;
            for (index, c) in body.char_indices() {
                if c == open {
                    depth += 1;
                } else if c == close {
                    depth -= 1;
                    if depth == 0 {
                        if open == '{' {
                            let name = macro_name(&body[..index]).ok_or_else(invalid)?;
                            if matches!(name, "lua" | "gsub" | "rep" | "sub") {
                                return Err(BackendError::Unsupported(format!(
                                    "unsupported construct: %{{{name}:...}} (Lua) in a \
                                     declaration value; declaration does not evaluate Lua"
                                )));
                            }
                        }
                        return Ok(&body[index + c.len_utf8()..]);
                    }
                }
            }
            return Err(invalid());
        }
    }
    // A plain macro reference, optionally conditional: `%name`,
    // `%?name`, `%!?name`.
    let name = rest
        .strip_prefix("!?")
        .or_else(|| rest.strip_prefix('?'))
        .unwrap_or(rest);
    let end = name
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(name.len());
    if end == 0 {
        return Err(invalid());
    }
    if matches!(&name[..end], "gsub" | "rep" | "sub") {
        return Err(BackendError::Unsupported(format!(
            "unsupported construct: %{} (Lua) in a declaration value; \
             declaration does not evaluate Lua",
            &name[..end]
        )));
    }
    Ok(&name[end..])
}

/// The macro name at the head of a `%{...}` body, past an optional
/// conditional marker.
fn macro_name(body: &str) -> Option<&str> {
    let body = body
        .strip_prefix("!?")
        .or_else(|| body.strip_prefix('?'))
        .unwrap_or(body);
    let end = body
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(body.len());
    (end > 0).then(|| &body[..end])
}

pub(crate) fn package_name_grammar() -> ScalarGrammar {
    ScalarGrammar::PackageName { absolute: true }
}

pub(crate) fn version_release_grammar() -> ScalarGrammar {
    ScalarGrammar::VersionRelease
}

pub(crate) fn epoch_grammar() -> ScalarGrammar {
    ScalarGrammar::Epoch
}

/// Validate one scalar tag value: grammar on its literal
/// segments, then the rendered value for the summary. A numeric
/// value (`Version: 1` parsed as a number) is digits by shape.
fn scalar_value(
    item: &PreambleItem,
    tag: &str,
    grammar: ScalarGrammar,
) -> Result<String, BackendError> {
    if let TagValue::Text(text) = &item.value {
        validate_scalar_text(tag, text, grammar)?;
    }
    text_value(item)
}

/// What a macro definition body can introduce when the macro
/// is invoked in declaration position. Only metadata and
/// include bodies are modelled for a bare invocation: runtime
/// metadata tags are package data `rpmbuild` owns, like the
/// literal tags in `walk_preamble`, and an include is
/// represented by the scan flag consumers refuse on. A value
/// body is a stored definition, modelled for a
/// conditional-define guard and for reference from a metadata
/// body, never for a bare invocation, where the value text
/// would land as a declaration line. Every other body is
/// unmodelled and a bare invocation of it fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MacroClass {
    /// Metadata tag lines; the macro names the values
    /// reference, checked against their definitions at
    /// invocation.
    Metadata(Vec<String>),
    /// A single-line value; referenced macro names, as
    /// above, and whether the body generates its value
    /// (shell or a parametric invocation), so a reference
    /// from a metadata body refuses while a stored
    /// definition referencing it is modelled.
    Value(Vec<String>, bool),
    Include,
    Other,
    Undefine,
}

#[derive(Debug, Clone)]
struct MacroDefinition {
    name: String,
    class: MacroClass,
    /// The definition sits inside a conditional, so it may
    /// not execute for a given target.
    conditional: bool,
    /// A conditional-define guard: the definition executes
    /// only when the name is not already defined, so a
    /// predefined expansion is the other possibility.
    guard: bool,
}

/// System macros whose bare invocation expands to runtime
/// metadata only. A definition of either name in the spec
/// must itself be metadata, and an undefine refuses, so the
/// name alone never carries an unmodelled expansion.
const METADATA_SYSTEM_MACROS: &[&str] = &["perl_requires", "systemd_requires"];

/// Metadata tags a modelled macro body may carry: the
/// runtime dependency and descriptive tags `walk_preamble`
/// leaves to `rpmbuild`. Declaration tags are absent: a body
/// carrying one is unmodelled, not silently dropped.
const METADATA_TAGS: &[&str] = &[
    "requires",
    "provides",
    "conflicts",
    "obsoletes",
    "recommends",
    "suggests",
    "supplements",
    "enhances",
    "orderwithrequires",
    "summary",
    "license",
    "group",
    "url",
];

/// Macro segments in a rendered definition body.
#[derive(Default)]
struct BodySegments {
    refs: Vec<String>,
    shell: bool,
    parametric: bool,
    /// A definition, Lua, load, include, or generation
    /// construct: expansion can perform a side effect or
    /// produce text the body does not show.
    side_effect: bool,
    invalid: bool,
}

fn scan_body_segments(body: &str, segments: &mut BodySegments) {
    let mut rest = body;
    while let Some(index) = rest.find('%') {
        rest = &rest[index + 1..];
        if let Some(after) = rest.strip_prefix('%') {
            rest = after;
            continue;
        }
        if let Some(after) = rest.strip_prefix('(') {
            segments.shell = true;
            let mut depth = 1usize;
            let mut end = None;
            for (offset, c) in after.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(offset + c.len_utf8());
                            break;
                        }
                    }
                    _ => {}
                }
            }
            match end {
                Some(end) => {
                    // Macros in the command expand before the
                    // shell runs, so a definition or load
                    // there is a side effect like anywhere
                    // else; the shell output itself is the
                    // stored value.
                    scan_body_segments(&after[..end - 1], segments);
                    rest = &after[end..];
                }
                None => {
                    segments.invalid = true;
                    return;
                }
            }
            continue;
        }
        if rest.starts_with('[') {
            segments.invalid = true;
            return;
        }
        if let Some(inner) = rest.strip_prefix('{') {
            let mut depth = 1usize;
            let mut end = None;
            for (offset, c) in inner.char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(offset);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = end else {
                segments.invalid = true;
                return;
            };
            scan_braced_segment(&inner[..end], segments);
            rest = &inner[end + 1..];
            continue;
        }
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let name = &rest[..end];
        if !is_macro_name(name) {
            segments.invalid = true;
            return;
        }
        if matches!(
            name,
            "define"
                | "global"
                | "undefine"
                | "lua"
                | "load"
                | "include"
                | "expand"
                | "if"
                | "ifarch"
                | "ifos"
                | "elif"
                | "else"
                | "endif"
        ) || section_header(name).is_some()
            || is_family_name(name)
        {
            segments.side_effect = true;
        } else {
            segments.refs.push(name.to_owned());
        }
        rest = &rest[end..];
    }
}

fn scan_braced_segment(inner: &str, segments: &mut BodySegments) {
    let (conditional, rest) = if let Some(rest) = inner
        .strip_prefix("!?")
        .or_else(|| inner.strip_prefix("?!"))
    {
        (true, rest)
    } else if let Some(rest) = inner.strip_prefix('?') {
        (true, rest)
    } else {
        (false, inner)
    };
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(rest.len());
    let name = &rest[..end];
    if !is_macro_name(name) {
        segments.invalid = true;
        return;
    }
    let tail = &rest[end..];
    if tail.is_empty() {
        if matches!(
            name,
            "define" | "global" | "undefine" | "lua" | "load" | "include" | "expand"
        ) || is_family_name(name)
        {
            segments.side_effect = true;
        } else if !inner.starts_with("!?") && !inner.starts_with("?!") {
            // `%{name}` and `%{?name}` expand the body;
            // `%{!?name}` and `%{?!name}` expand to nothing.
            segments.refs.push(name.to_owned());
        }
        return;
    }
    if let Some(value) = tail.strip_prefix(':') {
        if conditional {
            // A conditional value with no macro of its own
            // expands to that literal text or to nothing; the
            // named body does not expand.
            if value.contains('%') || value.contains('\n') {
                segments.invalid = true;
            }
        } else {
            // `%{define:...}`, `%{lua:...}`, `%{expand:...}`,
            // and every other builtin form.
            segments.side_effect = true;
        }
        return;
    }
    if tail.starts_with([' ', '\t']) {
        if matches!(
            name,
            "define" | "global" | "undefine" | "lua" | "load" | "include" | "expand"
        ) || is_family_name(name)
        {
            segments.side_effect = true;
            return;
        }
        segments.parametric = true;
        segments.refs.push(name.to_owned());
        scan_body_segments(tail, segments);
        return;
    }
    segments.invalid = true;
}

/// Classify one definition body. The body is rendered text
/// with macros preserved, never expanded.
fn classify_macro_body(body: &str) -> MacroClass {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return MacroClass::Value(Vec::new(), false);
    }
    let mut segments = BodySegments::default();
    scan_body_segments(trimmed, &mut segments);
    if segments.invalid {
        return MacroClass::Other;
    }
    if !trimmed.contains('\n')
        && ["%include", "%load"].iter().any(|construct| {
            trimmed
                .strip_prefix(construct)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t', ':', '{']))
        })
    {
        return MacroClass::Include;
    }
    if segments.side_effect {
        return MacroClass::Other;
    }
    // Metadata lines under the model's tag grammar; a
    // numbered spelling never widens into a metadata tag.
    let metadata = !segments.shell
        && !segments.parametric
        && trimmed.lines().all(|line| {
            let line = line.trim().trim_end_matches('\\').trim();
            // rpm tag whitespace is space/tab (VT/FF too); the
            // model trims Unicode whitespace, so an exotic
            // separator before the colon fails closed here.
            !line
                .split(':')
                .next()
                .unwrap_or(line)
                .chars()
                .any(|c| c.is_whitespace() && !matches!(c, ' ' | '\t' | '\u{b}' | '\u{c}'))
                && parse_tag_line(line).is_some_and(|tag| {
                    tag.indent == 0
                        && tag.number == TagNumber::Bare
                        && !tag.value.is_empty()
                        && METADATA_TAGS
                            .iter()
                            .any(|m| m.eq_ignore_ascii_case(tag.name))
                })
        });
    if metadata {
        return MacroClass::Metadata(segments.refs);
    }
    if !trimmed.contains('\n') {
        let generation =
            (segments.shell || segments.parametric) && !modelled_pkg_config_value(trimmed);
        return MacroClass::Value(segments.refs, generation);
    }
    MacroClass::Other
}

/// Parse a definition text after its keyword by the spec
/// model's definition-argument grammar; options are skipped
/// for `%define` and `%global` alike, as before, and junk
/// glued to the name is no body separator and refuses.
fn parse_definition_text(text: &str) -> Option<(String, String)> {
    let argument = text.trim_start_matches([' ', '\t', ':']);
    let definition = parse_macro_definition_argument(argument, false)?;
    if definition.options.is_none()
        && !definition.body.is_empty()
        && !argument
            .get(..argument.len() - definition.body.len())
            .is_some_and(|before| before.ends_with([' ', '\t']))
    {
        return None;
    }
    Some((definition.name.to_owned(), definition.body.to_owned()))
}

/// Every definition construct in the source, as the
/// defined name, the keyword, the text after the name on
/// the construct line, and the construct's byte offset.
/// The walk tracks definitions it surfaces; a construct
/// it does not surface (in a comment, a section body, or
/// a later redefinition) is a definition the invocation
/// model has not seen, so the counts are compared before
/// a bare invocation is modelled, and a use is judged
/// against the constructs before it alone. Escaped
/// percent pairs are literal text unless a rescan
/// construct can reach them.
fn definition_constructs(source: &str) -> Vec<(String, &'static str, String, usize)> {
    // Changelog text is not macro-expanded: a definition
    // spelled there is a mention, not a construct.
    let changelog_at = {
        let mut offset = 0usize;
        let mut found = source.len();
        for line in source.split_inclusive('\n') {
            let trimmed = line.trim();
            if trimmed == "%changelog"
                || trimmed
                    .strip_prefix("%changelog")
                    .is_some_and(|rest| rest.starts_with([' ', '\t']))
            {
                found = offset;
                break;
            }
            offset += line.len();
        }
        found
    };
    let rescan =
        source.contains("%{expand") || source.contains("%global") || source.contains("%{global");
    let mut constructs = Vec::new();
    let mut rest = source;
    while let Some(index) = rest.find('%') {
        let offset = source.len() - rest.len() + index;
        let after = &rest[index + 1..];
        if !rescan && let Some(after) = after.strip_prefix('%') {
            rest = after;
            continue;
        }
        rest = after;
        for keyword in ["define", "global", "undefine"] {
            let Some(tail) = after.strip_prefix(keyword).or_else(|| {
                after
                    .strip_prefix('{')
                    .and_then(|braced| braced.strip_prefix(keyword))
            }) else {
                continue;
            };
            if tail.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let tail = tail.trim_start_matches([' ', '\t', ':']);
            let tail = skip_define_options(tail).rest;
            let end = tail
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(tail.len());
            if end > 0 && offset < changelog_at {
                let line = tail[end..].lines().next().unwrap_or("");
                constructs.push((tail[..end].to_owned(), keyword, line.to_owned(), offset));
            }
        }
    }
    constructs
}

fn source_definition_constructs(source: &str, name: &str) -> Vec<String> {
    definition_constructs(source)
        .into_iter()
        .filter(|(defined, _, _, _)| defined == name)
        .map(|(_, _, tail, _)| tail)
        .collect()
}

/// Referenced macro names in a modelled body resolve to a
/// value definition or to no definition in the spec (a
/// system value macro). A reference to a metadata, include,
/// unmodelled, or undefined-in-the-spec macro, or to a
/// definition the walk has not seen, refuses: its expansion
/// lands inside the modelled text.
fn modelled_refs(
    partial: &Partial,
    source: &str,
    refs: &[String],
    visited: &mut Vec<String>,
    allow_generation: bool,
) -> bool {
    refs.iter().all(|name| {
        if visited.contains(name) {
            return false;
        }
        let definitions: Vec<&MacroDefinition> = partial
            .macro_definitions
            .iter()
            .filter(|definition| &definition.name == name)
            .collect();
        if definitions.is_empty() {
            return source_definition_constructs(source, name).is_empty();
        }
        if source_definition_constructs(source, name).len() != definitions.len() {
            return false;
        }
        definitions
            .iter()
            .all(|definition| match &definition.class {
                MacroClass::Value(inner, generation) => {
                    if *generation && !allow_generation {
                        return false;
                    }
                    visited.push(name.clone());
                    let modelled = modelled_refs(partial, source, inner, visited, allow_generation);
                    visited.pop();
                    modelled
                }
                _ => false,
            })
    })
}

/// One bare macro statement, from the parser AST at the top
/// level or from a source line the parser drops inside a
/// `%package` body.
struct BareStatement {
    name: String,
    conditional: ConditionalMacro,
    /// Parametric arguments, when present.
    args: Option<String>,
    /// The conditional value after the colon, when present.
    with_value: Option<String>,
    /// A `%{define:...}` / `%{global:...}` / `%{undefine:...}`
    /// form, or a plain definition keyword in a package body.
    definition_keyword: bool,
    /// A form the model does not represent: shell, expression,
    /// Lua, another builtin, or a malformed name.
    unmodelled_form: bool,
}

fn bare_statement_from_macro(mac: &MacroRef) -> BareStatement {
    let definition_keyword = matches!(mac.name.as_str(), "define" | "global" | "undefine")
        && matches!(mac.kind, MacroKind::Builtin(_));
    let unmodelled_form = !is_macro_name(&mac.name)
        || !matches!(
            mac.kind,
            MacroKind::Plain | MacroKind::Braced | MacroKind::Parametric
        ) && !definition_keyword;
    let args = if mac.args.is_empty() {
        None
    } else {
        match mac
            .args
            .iter()
            .map(render_text)
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(args) => Some(args.join(" ")),
            Err(_) => {
                return BareStatement {
                    name: mac.name.clone(),
                    conditional: mac.conditional,
                    args: None,
                    with_value: None,
                    definition_keyword,
                    unmodelled_form: true,
                };
            }
        }
    };
    let with_value = match &mac.with_value {
        None => None,
        Some(value) => match render_text(value) {
            Ok(value) => Some(value),
            Err(_) => {
                return BareStatement {
                    name: mac.name.clone(),
                    conditional: mac.conditional,
                    args,
                    with_value: None,
                    definition_keyword,
                    unmodelled_form: true,
                };
            }
        },
    };
    BareStatement {
        name: mac.name.clone(),
        conditional: mac.conditional,
        args,
        with_value,
        definition_keyword,
        unmodelled_form,
    }
}

/// Parse one source line as a bare macro statement, for a
/// line inside a `%package` body the parser AST drops. The
/// whole trimmed line must be the one construct.
fn bare_statement_from_line(line: &str) -> Option<BareStatement> {
    let line = line.trim();
    if let Some(inner) = line
        .strip_prefix("%{")
        .and_then(|rest| rest.strip_suffix('}'))
    {
        if !balanced_construct(line) {
            return None;
        }
        let (conditional, rest) = if let Some(rest) = inner
            .strip_prefix("!?")
            .or_else(|| inner.strip_prefix("?!"))
        {
            (ConditionalMacro::IfNotDefined, rest)
        } else if let Some(rest) = inner.strip_prefix('?') {
            (ConditionalMacro::IfDefined, rest)
        } else {
            (ConditionalMacro::None, inner)
        };
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let name = &rest[..end];
        if !is_macro_name(name) {
            return None;
        }
        let tail = &rest[end..];
        let definition_keyword = matches!(name, "define" | "global" | "undefine");
        let (args, with_value, unmodelled_form) = if tail.is_empty() {
            (None, None, false)
        } else if let Some(value) = tail.strip_prefix(':') {
            if definition_keyword {
                (Some(value.to_owned()), None, false)
            } else {
                (None, Some(value.to_owned()), false)
            }
        } else if tail.starts_with([' ', '\t']) {
            (Some(tail.trim().to_owned()), None, false)
        } else {
            (None, None, true)
        };
        return Some(BareStatement {
            name: name.to_owned(),
            conditional,
            args,
            with_value,
            definition_keyword,
            unmodelled_form,
        });
    }
    let rest = line.strip_prefix('%')?;
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(rest.len());
    let name = &rest[..end];
    if !is_macro_name(name) {
        return None;
    }
    let tail = rest[end..].trim();
    Some(BareStatement {
        name: name.to_owned(),
        conditional: ConditionalMacro::None,
        args: (!tail.is_empty()).then(|| tail.to_owned()),
        with_value: None,
        definition_keyword: matches!(name, "define" | "global" | "undefine"),
        unmodelled_form: false,
    })
}

/// Whether the trimmed line is exactly one balanced
/// `%{...}` construct.
fn balanced_construct(line: &str) -> bool {
    let mut depth = 0usize;
    for (index, c) in line.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && index + c.len_utf8() != line.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0 && line.ends_with('}')
}

/// Whether a bare statement is a modelled
/// `%ldconfig_scriptlets` invocation: no conditional
/// guard, an argument in the family grammar, inner
/// references no definition construct or caller override
/// shadows, and the family name itself neither defined
/// in the spec nor overridden by the caller.
fn modelled_ldconfig_statement(
    statement: &BareStatement,
    source: &str,
    overridden_names: &[String],
) -> bool {
    if statement.name != "ldconfig_scriptlets"
        || statement.conditional != ConditionalMacro::None
        || statement.with_value.is_some()
        || overridden_names.iter().any(|name| name == &statement.name)
        || !source_definition_constructs(source, &statement.name).is_empty()
    {
        return false;
    }
    let argument = statement.args.as_deref().unwrap_or("");
    crate::rpm::macro_families::modelled_parametric(&statement.name, argument)
        && argument_refs(argument).iter().all(|inner| {
            !is_family_name(inner)
                && !overridden_names.iter().any(|name| name == inner)
                && source_definition_constructs(source, inner).is_empty()
        })
}

/// Whether a bare statement is modelled, registering a
/// definition it performs. Anything else fails closed at
/// the caller naming the macro.
fn modelled_bare_statement(
    partial: &mut Partial,
    source: &str,
    statement: &BareStatement,
    overridden_names: &[String],
    in_package_body: bool,
) -> bool {
    if statement.unmodelled_form {
        return false;
    }
    // A definition form stores a body; it declares nothing
    // until invoked, and the invocation is judged against
    // the registered class.
    if statement.definition_keyword {
        if statement.conditional != ConditionalMacro::None || statement.with_value.is_some() {
            return false;
        }
        let Some(text) = &statement.args else {
            return false;
        };
        if statement.name == "undefine" {
            let name = text.trim();
            if !is_macro_name(name) {
                return false;
            }
            partial.family_definitions.push((
                name.to_owned(),
                String::new(),
                partial.conditional_depth > 0,
                true,
            ));
            partial.macro_definitions.push(MacroDefinition {
                name: name.to_owned(),
                class: MacroClass::Undefine,
                conditional: partial.conditional_depth > 0,
                guard: false,
            });
            return true;
        }
        let Some((name, body)) = parse_definition_text(text) else {
            return false;
        };
        partial.family_definitions.push((
            name.clone(),
            body.clone(),
            partial.conditional_depth > 0,
            false,
        ));
        partial.macro_definitions.push(MacroDefinition {
            name,
            class: classify_macro_body(&body),
            conditional: partial.conditional_depth > 0,
            guard: false,
        });
        return true;
    }
    if let Some(value) = &statement.with_value {
        if statement.args.is_some() {
            return false;
        }
        let value = value.trim();
        // A conditional-define guard defines its own name
        // when the name is not already defined. The stored
        // body must carry no side-effect construct: a
        // `%global` body expands at definition time, and a
        // nested definition, Lua, load, or include there
        // could redefine a modelled name unseen.
        if statement.conditional == ConditionalMacro::IfNotDefined
            && let Some(rest) = value
                .strip_prefix("%define")
                .or_else(|| value.strip_prefix("%global"))
            && rest.starts_with([' ', '\t', '-'])
        {
            let Some((name, body)) = parse_definition_text(rest) else {
                return false;
            };
            if name != statement.name {
                return false;
            }
            let class = classify_macro_body(&body);
            let refs = match &class {
                MacroClass::Metadata(refs) | MacroClass::Value(refs, _) => refs,
                _ => return false,
            };
            if !modelled_refs(partial, source, refs, &mut Vec::new(), true) {
                return false;
            }
            // The guard definition is a family definition
            // too, conditional by construction: derivation
            // refuses a guard-defined pythons or skip
            // instead of ignoring the construct.
            partial
                .family_definitions
                .push((name.clone(), body.clone(), true, false));
            partial.macro_definitions.push(MacroDefinition {
                name,
                class,
                conditional: true,
                guard: true,
            });
            return true;
        }
        // A conditional value that is metadata tag lines, or
        // empty, expands to runtime metadata or to nothing.
        if value.is_empty() {
            return true;
        }
        return match classify_macro_body(value) {
            MacroClass::Metadata(refs) => {
                modelled_refs(partial, source, &refs, &mut Vec::new(), false)
            }
            _ => false,
        };
    }
    // Modelled macro families at the top level. A name the
    // spec defines keeps its own expansion and falls
    // through to the generic judgement below; a caller
    // override of the family name refuses, since the
    // expansion is then not the family's.
    if !in_package_body
        && !partial
            .macro_definitions
            .iter()
            .any(|definition| definition.name == statement.name)
        && source_definition_constructs(source, &statement.name).is_empty()
    {
        // `%ldconfig_scriptlets` at the top level generates
        // scriptlet sections, never a package: the one
        // scriptlet family whose modelled placement is a
        // bare statement, with its `-n <package>` argument.
        if statement.name == "ldconfig_scriptlets" {
            return modelled_ldconfig_statement(statement, source, overridden_names);
        }
        if statement.args.is_some() {
            return false;
        }
        if statement.name == "python_subpackages" && statement.conditional == ConditionalMacro::None
        {
            if overridden_names.iter().any(|name| name == &statement.name)
                || partial.python_subpackages.is_some()
            {
                return false;
            }
            partial.python_subpackages = Some((
                partial.conditional_depth > 0,
                partial.family_definitions.len(),
                partial.name.is_some(),
            ));
            return true;
        }
        if STORED_DEFINITION_MACROS.contains(&statement.name.as_str())
            && matches!(
                statement.conditional,
                ConditionalMacro::None | ConditionalMacro::IfDefined
            )
        {
            if statement.name == "sle15_python_module_pythons"
                && partial.python_subpackages.is_none()
                && partial.sle15_pythons_at.is_none()
            {
                partial.sle15_pythons_at = Some(partial.family_definitions.len());
            }
            return !overridden_names.iter().any(|name| name == &statement.name);
        }
    }
    // A bare invocation. Arguments can land in the body, so a
    // parametric invocation is unmodelled.
    if statement.args.is_some() {
        return false;
    }
    if statement.conditional == ConditionalMacro::IfNotDefined {
        // `%{!?name}` without a value expands to nothing.
        return true;
    }
    let definitions: Vec<MacroDefinition> = partial
        .macro_definitions
        .iter()
        .filter(|definition| definition.name == statement.name)
        .cloned()
        .collect();
    let constructs = source_definition_constructs(source, &statement.name);
    if constructs.len() > definitions.len() {
        // A definition the walk has not seen may not execute
        // before the invocation at all (a comment, a `%dnl`
        // line, a section body, or a later definition), so
        // the invocation expansion is unproven whatever body
        // the construct carries.
        return false;
    }
    if definitions.iter().any(|definition| {
        matches!(
            definition.class,
            MacroClass::Value(_, _) | MacroClass::Other | MacroClass::Undefine
        )
    }) {
        return false;
    }
    for definition in &definitions {
        if let MacroClass::Metadata(refs) = &definition.class
            && !modelled_refs(partial, source, refs, &mut Vec::new(), false)
        {
            return false;
        }
    }
    if METADATA_SYSTEM_MACROS.contains(&statement.name.as_str()) {
        return true;
    }
    if definitions.is_empty() {
        return false;
    }
    // An unconditional invocation needs a definition that
    // certainly executes: a conditional or guard definition
    // leaves the undefined or predefined expansion open. A
    // conditional invocation expands to nothing when the
    // name is undefined, and every definition it can reach
    // is metadata or include above.
    statement.conditional == ConditionalMacro::IfDefined
        || definitions
            .iter()
            .any(|definition| !definition.conditional && !definition.guard)
}

/// Whether one source line is a modelled stored definition:
/// a conditional-define guard whose value defines its own
/// name with a metadata or value body carrying no side-effect
/// construct, or a plain or brace definition of a modelled
/// pkg-config value. The scan hazards the generation in such
/// a body as header text; the expansion is a stored
/// definition, so consumers that refuse on scan hazards
/// model the line instead. A guard the walk judges
/// additionally checks the referenced definitions.
pub(crate) fn modelled_stored_definition_line(line: &str) -> bool {
    if let Some(statement) = bare_statement_from_line(line)
        && statement.definition_keyword
        && statement.conditional == ConditionalMacro::None
        && let Some(text) = &statement.args
        && let Some((_, body)) = parse_definition_text(text)
        && modelled_pkg_config_value(&body)
    {
        return true;
    }
    let trimmed = line.trim();
    for keyword in ["%define", "%global"] {
        if let Some(rest) = trimmed.strip_prefix(keyword)
            && rest.starts_with([' ', '\t', '-'])
            && let Some((_, body)) = parse_definition_text(rest)
            && modelled_pkg_config_value(&body)
        {
            return true;
        }
    }
    let Some(statement) = bare_statement_from_line(line) else {
        return false;
    };
    if statement.unmodelled_form
        || statement.definition_keyword
        || statement.args.is_some()
        || statement.conditional != ConditionalMacro::IfNotDefined
    {
        return false;
    }
    let Some(value) = &statement.with_value else {
        return false;
    };
    let value = value.trim();
    let Some(rest) = value
        .strip_prefix("%define")
        .or_else(|| value.strip_prefix("%global"))
    else {
        return false;
    };
    if !rest.starts_with([' ', '\t', '-']) {
        return false;
    }
    let Some((name, body)) = parse_definition_text(rest) else {
        return false;
    };
    name == statement.name
        && matches!(
            classify_macro_body(&body),
            MacroClass::Metadata(_) | MacroClass::Value(_, _)
        )
}

/// Declaration-position grammar the parser does not
/// represent refuses instead of being rewritten or
/// refused whole-spec:
///
/// - The `%{?!name:...}` conditional spelling rpm accepts
///   beside `%{!?name:...}`: the parser drops or mangles
///   it, so a declaration carrying it fails closed naming
///   the spelling. Section bodies keep their text: the
///   line there is section content rpmbuild expands, not
///   a statement the summary carries.
/// - Non-ASCII whitespace in declaration separator
///   position (before a tag colon, or on a directive
///   line): not a separator rpm recognises, and the
///   parser invents tags/defines from it. In tag values
///   and section bodies it is text rpm accepts.
fn refuse_declaration_grammar_gaps(
    source: &str,
    scan: &crate::rpm::scan::SpecScan<'_>,
) -> Result<(), BackendError> {
    let lines: Vec<&str> = source.split_inclusive('\n').collect();
    if lines.len() != scan.lines.len() {
        // The scan and the source disagree on line shape;
        // judge nothing rather than misjudge a body line.
        return Ok(());
    }
    let non_ascii_ws = |text: &str| {
        text.chars()
            .any(|c| c.is_whitespace() && !is_rpm_whitespace(c))
    };
    let negated = || {
        BackendError::Unsupported(
            "unsupported construct: %{?!name:...} conditional spelling in \
             declaration position; the parser does not represent it"
                .into(),
        )
    };
    let separator = || {
        BackendError::InvalidRecipe(
            "spec declaration contains non-ASCII whitespace in separator \
             position; refusing"
                .into(),
        )
    };
    // Tag values that are free text: non-ASCII whitespace
    // there is text rpm accepts. Every other declaration
    // value is tokens the parser would split on it where
    // rpm does not.
    const TEXT_TAGS: &[&str] = &[
        "summary",
        "group",
        "license",
        "url",
        "vendor",
        "packager",
        "distribution",
        "buildroot",
        "prefix",
        "docdir",
        "bugurl",
        "disturl",
        "vcs",
    ];
    let mut declaration = true;
    let mut in_list = false;
    let mut text_continuation = false;
    for (line, scanned) in lines.iter().zip(&scan.lines) {
        if let Some(section) = scanned.section {
            // A section header is token position whole-line:
            // `%package <NBSP>devel` invents a subpackage
            // rpm does not declare.
            let header = line.split(" #").next().unwrap_or(line);
            if non_ascii_ws(header) {
                return Err(separator());
            }
            declaration = matches!(section, "package" | "sourcelist" | "patchlist");
            in_list = matches!(section, "sourcelist" | "patchlist");
            continue;
        }
        if !declaration {
            continue;
        }
        if in_list
            && line
                .trim_ascii_start()
                .strip_prefix('%')
                .is_some_and(|rest| {
                    let word: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    matches!(
                        word.as_str(),
                        "dnl"
                            | "define"
                            | "global"
                            | "undefine"
                            | "if"
                            | "ifarch"
                            | "ifnarch"
                            | "ifos"
                            | "ifnos"
                            | "elif"
                            | "elifarch"
                            | "elifos"
                            | "else"
                            | "endif"
                            | "include"
                            | "echo"
                            | "warn"
                            | "error"
                            | "load"
                            | "dump"
                            | "trace"
                            | "bcond"
                            | "bcond_with"
                            | "bcond_without"
                            | "package"
                            | "description"
                            | "files"
                            | "changelog"
                            | "prep"
                            | "build"
                            | "install"
                            | "check"
                            | "clean"
                            | "sourcelist"
                            | "patchlist"
                    )
                })
        {
            // The parser carries directive lines in a list
            // section as list entries; refuse instead of
            // staging them as sources or patches.
            return Err(BackendError::Unsupported(
                "unsupported construct: directive line in %sourcelist/%patchlist; \
                 the parser carries it as a list entry"
                    .into(),
            ));
        }
        match scanned.kind {
            LineKind::Dnl => continue,
            LineKind::Comment => {
                // Comment text is inert, but a definition
                // spelled through the unrepresented
                // conditional can execute where rpm expands
                // comment macros; that shape refuses.
                if line.contains("%{?!")
                    && ["%define", "%global", "%undefine"]
                        .iter()
                        .any(|word| line.contains(word))
                {
                    return Err(negated());
                }
                continue;
            }
            LineKind::DefinitionContinuation => {
                if line.contains("%{?!") {
                    return Err(negated());
                }
                continue;
            }
            _ => {}
        }
        if line.contains("%{?!") {
            return Err(negated());
        }
        let trimmed = line.trim_ascii_start();
        let separator_area = if let Some(rest) = trimmed
            .strip_prefix("%define")
            .or_else(|| trimmed.strip_prefix("%global"))
            .or_else(|| trimmed.strip_prefix("%undefine"))
            .filter(|rest| rest.starts_with([' ', '\t', '-']))
        {
            // Directive and name are separator position;
            // the value after them is text.
            let name_area = skip_define_options(rest).rest.trim_ascii_start();
            let name_end = name_area
                .find([' ', '\t'])
                .map_or(line.len(), |index| line.len() - name_area.len() + index);
            &line[..name_end]
        } else if trimmed.starts_with("%{") {
            // A bare conditional statement: separator
            // position ends at its colon, the body is text.
            line.split_once(':').map_or(*line, |(before, _)| before)
        } else if trimmed.starts_with('%') {
            line
        } else {
            match line.split_once(':') {
                Some((before, _))
                    if TEXT_TAGS.iter().any(|tag| {
                        before
                            .trim()
                            .split('(')
                            .next()
                            .is_some_and(|name| name.eq_ignore_ascii_case(tag))
                    }) =>
                {
                    before
                }
                _ => line,
            }
        };
        if !text_continuation && non_ascii_ws(separator_area) {
            return Err(separator());
        }
        // A backslash-continued text value stays text.
        text_continuation = line.trim_end_matches(['\n', '\r']).ends_with('\\')
            && separator_area.len() < line.len();
    }
    Ok(())
}

fn walk_items(
    items: &[SpecItem],
    partial: &mut Partial,
    source: &str,
    overridden_names: &[String],
) -> Result<(), BackendError> {
    for item in items {
        match item {
            SpecItem::Preamble(preamble) => walk_preamble(preamble, None, partial)?,
            SpecItem::Section(section) => walk_section(section, partial)?,
            SpecItem::Conditional(block) => {
                partial.conditional_depth += 1;
                let walked = (|| {
                    for branch in &block.branches {
                        walk_items(&branch.body, partial, source, overridden_names)?;
                    }
                    if let Some(otherwise) = &block.otherwise {
                        walk_items(otherwise, partial, source, overridden_names)?;
                    }
                    Ok(())
                })();
                partial.conditional_depth -= 1;
                walked?;
            }
            // Macro definitions are expansion input for
            // rpmbuild, not declaration data; the body class
            // is registered so a bare invocation of the name
            // is judged against it. Build toggles likewise.
            SpecItem::MacroDef(definition) => {
                let body = render_text(&definition.body)?;
                if matches!(
                    definition.kind,
                    MacroDefKind::Define | MacroDefKind::Global | MacroDefKind::Undefine
                ) {
                    partial.family_definitions.push((
                        definition.name.clone(),
                        body.clone(),
                        partial.conditional_depth > 0,
                        matches!(definition.kind, MacroDefKind::Undefine),
                    ));
                }
                let class = match definition.kind {
                    MacroDefKind::Define | MacroDefKind::Global => classify_macro_body(&body),
                    MacroDefKind::Undefine => MacroClass::Undefine,
                    _ => MacroClass::Other,
                };
                partial.macro_definitions.push(MacroDefinition {
                    name: definition.name.clone(),
                    class,
                    conditional: partial.conditional_depth > 0,
                    guard: false,
                });
            }
            SpecItem::BuildCondition(_) => {}
            SpecItem::Include(include) => {
                let label = format!("include{}", partial.includes);
                partial.includes += 1;
                let value = input_value(&include.path)?;
                partial.inputs.push(SpecInput { label, value });
            }
            SpecItem::Statement(statement) => {
                if !modelled_bare_statement(
                    partial,
                    source,
                    &bare_statement_from_macro(statement),
                    overridden_names,
                    false,
                ) {
                    return Err(BackendError::Unsupported(format!(
                        "bare top-level macro statement not supported: %{}",
                        statement.name
                    )));
                }
            }
            SpecItem::Comment(_) | SpecItem::Blank => {}
            _ => {
                return Err(BackendError::Unsupported(
                    "unknown spec item; refusing to drop it".into(),
                ));
            }
        }
    }
    Ok(())
}

fn walk_section(section: &Section, partial: &mut Partial) -> Result<(), BackendError> {
    match section {
        Section::Package {
            name_arg, content, ..
        } => {
            let (relative, declared) = match name_arg {
                PackageName::Relative(text) => {
                    validate_scalar_text(
                        "%package name",
                        text,
                        ScalarGrammar::PackageName { absolute: false },
                    )?;
                    (true, render_text(text)?.trim().to_owned())
                }
                PackageName::Absolute(text) => {
                    validate_scalar_text(
                        "%package name",
                        text,
                        ScalarGrammar::PackageName { absolute: true },
                    )?;
                    (false, render_text(text)?.trim().to_owned())
                }
                _ => {
                    return Err(BackendError::Unsupported(
                        "unknown %package name form".into(),
                    ));
                }
            };
            if !path_safe_token(&declared) {
                return Err(BackendError::InvalidRecipe(
                    "%package name must be a single path-safe token".into(),
                ));
            }
            let index = partial.packages.len();
            // A `%package` inside a conditional may not exist
            // for a given target at all; existence is recorded
            // separately from any conditional `BuildArch:`.
            let conditional = partial.conditional_depth > 0;
            partial
                .packages
                .push((relative, declared, Vec::new(), false, conditional));
            walk_preamble_content(content, Some(index), partial)
        }
        Section::BuildScript { kind, .. } => {
            match kind {
                BuildScriptKind::GenerateBuildRequires => {
                    partial.dynamic_build_requires = true;
                }
                BuildScriptKind::Prep
                | BuildScriptKind::Conf
                | BuildScriptKind::Build
                | BuildScriptKind::Install
                | BuildScriptKind::Check
                | BuildScriptKind::Clean => {}
                _ => {
                    return Err(BackendError::Unsupported(
                        "unknown build script section; refusing to drop it".into(),
                    ));
                }
            }
            Ok(())
        }
        Section::SourceList { entries, .. } => {
            for entry in entries {
                let label = format!("sourcelist{}", partial.source_list);
                partial.source_list += 1;
                let value = input_value(entry)?;
                partial.inputs.push(SpecInput { label, value });
            }
            Ok(())
        }
        Section::PatchList { entries, .. } => {
            for entry in entries {
                let label = format!("patchlist{}", partial.patch_list);
                partial.patch_list += 1;
                let value = input_value(entry)?;
                partial.inputs.push(SpecInput { label, value });
            }
            Ok(())
        }
        // Description, files, scriptlets, triggers, changelog,
        // verify, and sepolicy bodies are rpmbuild/rpm input at
        // build and install time, not declaration data. A
        // section form this summary does not know fails closed
        // instead of being dropped with them.
        Section::Description { .. }
        | Section::Files { .. }
        | Section::Scriptlet(_)
        | Section::Trigger(_)
        | Section::FileTrigger(_)
        | Section::Verify { .. }
        | Section::Changelog { .. }
        | Section::Sepolicy { .. } => Ok(()),
        _ => Err(BackendError::Unsupported(
            "unknown spec section; refusing to drop it".into(),
        )),
    }
}

fn walk_preamble_content(
    content: &[PreambleContent],
    package: Option<usize>,
    partial: &mut Partial,
) -> Result<(), BackendError> {
    for item in content {
        match item {
            PreambleContent::Item(preamble) => walk_preamble(preamble, package, partial)?,
            PreambleContent::Conditional(block) => {
                partial.conditional_depth += 1;
                let walked = (|| {
                    for branch in &block.branches {
                        walk_preamble_content(&branch.body, package, partial)?;
                    }
                    if let Some(otherwise) = &block.otherwise {
                        walk_preamble_content(otherwise, package, partial)?;
                    }
                    Ok(())
                })();
                partial.conditional_depth -= 1;
                walked?;
            }
            PreambleContent::Comment(_) | PreambleContent::Blank => {}
            _ => {
                return Err(BackendError::Unsupported(
                    "unknown preamble item; refusing to drop it".into(),
                ));
            }
        }
    }
    Ok(())
}

fn text_value(item: &PreambleItem) -> Result<String, BackendError> {
    match &item.value {
        TagValue::Text(text) => Ok(render_text(text)?.trim().to_owned()),
        TagValue::Number(number) => Ok(number.to_string()),
        _ => Err(BackendError::InvalidRecipe(
            "tag value has an unexpected shape".into(),
        )),
    }
}

/// One declared input value. Rendering joins literal segments
/// verbatim, so an escaped `%%{name}` renders to the same
/// summary text as the macro `%{name}`; the segment shape is
/// the only record of which was declared, and the escaped form
/// is literal percent text that must not expand, so an input
/// carrying it in a literal segment fails closed here. A
/// percent-encoded octet (`%2e`) is literal URL text, not an
/// escaped macro, and stays.
fn input_value(text: &Text) -> Result<String, BackendError> {
    let value = render_text(text)?.trim().to_owned();
    let escaped = text.segments.iter().any(|segment| {
        matches!(
            segment,
            TextSegment::Literal(literal)
                if literal.contains("%{")
                    || literal
                        .as_bytes()
                        .windows(2)
                        .any(|pair| pair[0] == b'%'
                            && (pair[1].is_ascii_alphabetic() || pair[1] == b'_'))
        )
    });
    if escaped {
        return Err(BackendError::Unsupported(
            "macro source input is not supported; an escaped macro does not expand".into(),
        ));
    }
    Ok(value)
}

fn input_text_value(item: &PreambleItem) -> Result<String, BackendError> {
    match &item.value {
        TagValue::Text(text) => input_value(text),
        TagValue::Number(number) => Ok(number.to_string()),
        _ => Err(BackendError::InvalidRecipe(
            "tag value has an unexpected shape".into(),
        )),
    }
}

fn arch_values(tag: &str, item: &PreambleItem) -> Result<Vec<String>, BackendError> {
    let values: Vec<String> = match &item.value {
        TagValue::ArchList(texts) => texts
            .iter()
            .map(|text| Ok(render_text(text)?.trim().to_owned()))
            .collect::<Result<_, BackendError>>()?,
        TagValue::Text(text) => render_text(text)?
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
        _ => {
            return Err(BackendError::InvalidRecipe(
                "architecture tag value has an unexpected shape".into(),
            ));
        }
    };
    if values.is_empty() || values.iter().any(|value| value.is_empty()) {
        return Err(BackendError::InvalidRecipe(format!("Empty tag: {tag}:")));
    }
    Ok(values)
}

fn dependencies(tag: &str, item: &PreambleItem) -> Result<Vec<Dependency>, BackendError> {
    match &item.value {
        TagValue::Dep(dep) => Ok(vec![dependency(dep)?]),
        TagValue::Text(text) => {
            // The parser falls back to text for shapes it does not
            // model, and for tags it does not know are dependency
            // tags (`BuildPreReq:`). The rendered value goes back
            // through the parser's own dependency-list splitter and
            // expression parser, so constraints and rich forms keep
            // their meaning; a slice that does not parse fails
            // closed instead of being tokenized by guesswork.
            let rendered = render_text(text)?;
            if rendered.trim().is_empty() {
                return Err(BackendError::InvalidRecipe(format!("Empty tag: {tag}:")));
            }
            let state = rpm_spec::parser::ParserState::new();
            rpm_spec::parser::preamble::split_dep_list(rendered.trim())
                .iter()
                .map(|slice| {
                    let dep =
                        rpm_spec::parser::deps::parse_dep_expr(&state, slice).map_err(|()| {
                            BackendError::InvalidRecipe(format!("{tag}: dependency does not parse"))
                        })?;
                    dependency(&dep)
                })
                .collect()
        }
        _ => Err(BackendError::InvalidRecipe(
            "dependency tag value has an unexpected shape".into(),
        )),
    }
}

/// A scalar tag seen again with the same value is the union of
/// conditional branches agreeing; a different value is an
/// alternative the summary cannot represent, because one artifact
/// name cannot carry both and choosing a branch is conditional
/// evaluation, which stays with `rpmbuild`.
fn set_scalar(slot: &mut Option<String>, tag: &str, value: String) -> Result<(), BackendError> {
    match slot {
        None => *slot = Some(value),
        Some(existing) if *existing == value => {}
        Some(_) => {
            return Err(BackendError::Unsupported(format!(
                "conflicting {tag} values; \
                 declaration does not evaluate conditionals"
            )));
        }
    }
    Ok(())
}

/// One `NoSource:` / `NoPatch:` exclusion. A macro number is
/// unresolved without expansion and fails closed; a literal
/// non-number is an invalid recipe, as `rpmbuild` reports it.
fn exclusion(tag: &str, item: &PreambleItem, excluded: &mut Vec<u32>) -> Result<(), BackendError> {
    let value = text_value(item)?;
    // Digits only: a sign is a bad number, as rpmbuild reports
    // it. An out-of-range digit string is a bad number too,
    // never a silently dropped exclusion.
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return match value.parse() {
            Ok(number) => {
                excluded.push(number);
                Ok(())
            }
            Err(_) => Err(BackendError::InvalidRecipe(format!("{tag}: bad number"))),
        };
    }
    if value.contains('%') {
        return Err(BackendError::Unsupported(format!(
            "{tag}: value carries macros; the exclusion cannot be \
             resolved without expansion"
        )));
    }
    Err(BackendError::InvalidRecipe(format!("{tag}: bad number")))
}

/// The tag name as `rpmbuild` reports it, for error messages.
/// Named explicitly, never by `Debug`: a future tag variant
/// carrying a payload must not echo it into an error.
fn tag_name(tag: &Tag) -> String {
    match tag {
        Tag::Source(Some(number)) => format!("Source{number}"),
        Tag::Source(None) => "Source".into(),
        Tag::Patch(Some(number)) => format!("Patch{number}"),
        Tag::Patch(None) => "Patch".into(),
        Tag::NoSource(number) => format!("NoSource{number}"),
        Tag::NoPatch(number) => format!("NoPatch{number}"),
        Tag::Other(name) => name.clone(),
        Tag::Name => "Name".into(),
        Tag::Version => "Version".into(),
        Tag::Release => "Release".into(),
        Tag::Summary => "Summary".into(),
        Tag::License => "License".into(),
        Tag::URL => "URL".into(),
        Tag::Group => "Group".into(),
        Tag::Epoch => "Epoch".into(),
        Tag::Icon => "Icon".into(),
        Tag::Requires => "Requires".into(),
        Tag::BuildRequires => "BuildRequires".into(),
        Tag::Provides => "Provides".into(),
        Tag::Conflicts => "Conflicts".into(),
        Tag::Obsoletes => "Obsoletes".into(),
        Tag::Recommends => "Recommends".into(),
        Tag::Suggests => "Suggests".into(),
        Tag::Supplements => "Supplements".into(),
        Tag::Enhances => "Enhances".into(),
        Tag::BuildConflicts => "BuildConflicts".into(),
        Tag::OrderWithRequires => "OrderWithRequires".into(),
        Tag::BuildArch => "BuildArch".into(),
        Tag::ExclusiveArch => "ExclusiveArch".into(),
        Tag::ExcludeArch => "ExcludeArch".into(),
        Tag::ExclusiveOS => "ExclusiveOS".into(),
        Tag::ExcludeOS => "ExcludeOS".into(),
        Tag::BuildRoot => "BuildRoot".into(),
        Tag::Distribution => "Distribution".into(),
        Tag::Vendor => "Vendor".into(),
        Tag::Packager => "Packager".into(),
        Tag::AutoReq => "AutoReq".into(),
        Tag::AutoProv => "AutoProv".into(),
        Tag::AutoReqProv => "AutoReqProv".into(),
        Tag::Prefix => "Prefix".into(),
        Tag::Prefixes => "Prefixes".into(),
        Tag::BugURL => "BugURL".into(),
        Tag::ModularityLabel => "ModularityLabel".into(),
        Tag::VCS => "VCS".into(),
        _ => "unknown tag".into(),
    }
}

/// A preamble tag with no value: `rpmbuild` rejects every empty
/// tag, declaration-relevant or not, so an empty tag is never a
/// silent no-op in the summary.
fn tag_value_empty(item: &PreambleItem) -> bool {
    fn text_empty(text: &Text) -> bool {
        text.segments.iter().all(|segment| match segment {
            TextSegment::Literal(literal) => literal.trim().is_empty(),
            _ => false,
        })
    }
    match &item.value {
        TagValue::Text(text) => text_empty(text),
        TagValue::ArchList(texts) => texts.iter().all(text_empty),
        _ => false,
    }
}

fn walk_preamble(
    item: &PreambleItem,
    package: Option<usize>,
    partial: &mut Partial,
) -> Result<(), BackendError> {
    if tag_value_empty(item) {
        return Err(BackendError::InvalidRecipe(format!(
            "Empty tag: {}:",
            tag_name(&item.tag)
        )));
    }
    // A qualifier or language on a declaration tag changes what
    // the tag declares (`Name(en):`, `BuildRequires(meta):`);
    // the summary carries no qualifier, so it fails closed
    // naming the tag. Qualified metadata (`Summary(ru):`,
    // `Requires(post):`) stays rpmbuild's, below.
    let declaration_tag = matches!(
        item.tag,
        Tag::Name
            | Tag::Version
            | Tag::Release
            | Tag::Epoch
            | Tag::BuildArch
            | Tag::ExclusiveArch
            | Tag::ExcludeArch
            | Tag::ExclusiveOS
            | Tag::ExcludeOS
            | Tag::BuildRequires
            | Tag::BuildConflicts
            | Tag::Source(_)
            | Tag::Patch(_)
            | Tag::Icon
            | Tag::NoSource(_)
            | Tag::NoPatch(_)
    ) || matches!(
        &item.tag,
        Tag::Other(name)
            if name.eq_ignore_ascii_case("BuildPreReq")
                || name.eq_ignore_ascii_case("BuildSystem")
                || name.eq_ignore_ascii_case("BuildOption")
                || name.eq_ignore_ascii_case("NoSource")
                || name.eq_ignore_ascii_case("NoPatch")
    );
    if declaration_tag && (!item.qualifiers.is_empty() || item.lang.is_some()) {
        return Err(BackendError::Unsupported(format!(
            "unsupported construct: qualified {}: tag; declaration \
             does not carry tag qualifiers",
            tag_name(&item.tag)
        )));
    }
    match &item.tag {
        Tag::Name if package.is_none() => set_scalar(
            &mut partial.name,
            "Name",
            scalar_value(item, "Name", ScalarGrammar::PackageName { absolute: true })?,
        )?,
        Tag::Version if package.is_none() => set_scalar(
            &mut partial.version,
            "Version",
            scalar_value(item, "Version", ScalarGrammar::VersionRelease)?,
        )?,
        Tag::Release if package.is_none() => set_scalar(
            &mut partial.release,
            "Release",
            scalar_value(item, "Release", ScalarGrammar::VersionRelease)?,
        )?,
        Tag::Epoch if package.is_none() => set_scalar(
            &mut partial.epoch,
            "Epoch",
            scalar_value(item, "Epoch", ScalarGrammar::Epoch)?,
        )?,
        // Identity tags inside a `%package` body are not the main
        // package's: a second `Name:` is a duplicate `rpmbuild`
        // rejects, and a subpackage `Version:` / `Release:` /
        // `Epoch:` changes that package's artifact names, which
        // the summary's single identity cannot represent.
        Tag::Name => {
            return Err(BackendError::InvalidRecipe(
                "Name: tag inside a %package body duplicates the main package name".into(),
            ));
        }
        Tag::Version | Tag::Release | Tag::Epoch => {
            return Err(BackendError::Unsupported(format!(
                "unsupported construct: {}: tag inside a %package body; declaration \
                 carries one package identity",
                tag_name(&item.tag)
            )));
        }
        Tag::BuildArch => {
            let arches = arch_values("BuildArch", item)?;
            let conditional = partial.conditional_depth > 0;
            match package {
                Some(index) => {
                    partial.packages[index].2.extend(arches);
                    partial.packages[index].3 |= conditional;
                }
                None => {
                    if partial.python_subpackages.is_some() {
                        partial.build_arch_after_python_subpackages = true;
                    }
                    partial.build_arch.extend(arches);
                    partial.build_arch_conditional |= conditional;
                }
            }
        }
        Tag::ExclusiveArch if package.is_none() => partial
            .exclusive_arch
            .extend(arch_values("ExclusiveArch", item)?),
        Tag::ExcludeArch if package.is_none() => partial
            .exclude_arch
            .extend(arch_values("ExcludeArch", item)?),
        // The target OS is Linux: restrictions accumulate
        // across repeated tags as rpm appends them, and
        // the accumulated list is judged after the walk.
        // A macro value cannot be verified and refuses.
        Tag::ExclusiveOS | Tag::ExcludeOS => {
            let tag = tag_name(&item.tag);
            let values = arch_values(&tag, item)?;
            if values.iter().any(|value| value.contains('%')) {
                return Err(BackendError::Unsupported(format!(
                    "unsupported construct: {tag}: tag carries macros; the OS \
                     restriction cannot be verified without expansion"
                )));
            }
            match item.tag {
                Tag::ExclusiveOS => partial.exclusive_os.extend(values),
                _ => partial.exclude_os.extend(values),
            }
        }
        Tag::BuildRequires => partial
            .build_requires
            .extend(dependencies("BuildRequires", item)?),
        Tag::BuildConflicts => partial
            .build_conflicts
            .extend(dependencies("BuildConflicts", item)?),
        // The legacy `BuildRequires:` alias.
        Tag::Other(name) if name.eq_ignore_ascii_case("BuildPreReq") => partial
            .build_requires
            .extend(dependencies("BuildPreReq", item)?),
        // The declarative buildsystem generates the build scripts
        // and dependencies from the source; the summary cannot
        // represent the generated declaration, and marking the
        // build-requires dynamic would still hide the generated
        // scripts, so it fails closed by name.
        Tag::Other(name)
            if name.eq_ignore_ascii_case("BuildSystem")
                || name.eq_ignore_ascii_case("BuildOption") =>
        {
            return Err(BackendError::Unsupported(format!(
                "unsupported construct: {name}: tag; the declarative buildsystem \
                 generates build scripts and dependencies declaration cannot represent"
            )));
        }
        Tag::Source(number) => partial.inputs.push(SpecInput {
            label: match number {
                Some(number) => format!("Source{number}"),
                None => "Source".into(),
            },
            value: input_text_value(item)?,
        }),
        Tag::Patch(number) => partial.inputs.push(SpecInput {
            label: match number {
                Some(number) => format!("Patch{number}"),
                None => "Patch".into(),
            },
            value: input_text_value(item)?,
        }),
        Tag::Icon => partial.inputs.push(SpecInput {
            label: "Icon".into(),
            value: input_text_value(item)?,
        }),
        Tag::NoSource(number) => partial.excluded_sources.push(*number),
        Tag::NoPatch(number) => partial.excluded_patches.push(*number),
        // The parser surfaces NoSource/NoPatch as verbatim tags
        // with the number as the value.
        Tag::Other(name) if name.eq_ignore_ascii_case("NoSource") => {
            exclusion("NoSource", item, &mut partial.excluded_sources)?;
        }
        Tag::Other(name) if name.eq_ignore_ascii_case("NoPatch") => {
            exclusion("NoPatch", item, &mut partial.excluded_patches)?;
        }
        // Every other known tag (Summary, License, Requires, …)
        // is package metadata rpmbuild owns, not declaration
        // data. `ExclusiveArch:` / `ExcludeArch:` inside a
        // `%package` body land here too: rpmbuild ignores them
        // there, so the summary is accurate without them. A tag
        // form this summary does not know fails closed instead
        // of being dropped with the metadata.
        Tag::Summary
        | Tag::License
        | Tag::URL
        | Tag::Group
        | Tag::Requires
        | Tag::Provides
        | Tag::Conflicts
        | Tag::Obsoletes
        | Tag::Recommends
        | Tag::Suggests
        | Tag::Supplements
        | Tag::Enhances
        | Tag::OrderWithRequires
        | Tag::BuildRoot
        | Tag::Distribution
        | Tag::Vendor
        | Tag::Packager
        | Tag::AutoReq
        | Tag::AutoProv
        | Tag::AutoReqProv
        | Tag::Prefix
        | Tag::Prefixes
        | Tag::BugURL
        | Tag::ModularityLabel
        | Tag::VCS
        | Tag::ExclusiveArch
        | Tag::ExcludeArch
        | Tag::Other(_) => {}
        _ => {
            return Err(BackendError::Unsupported(
                "unknown preamble tag; refusing to drop it".into(),
            ));
        }
    }
    Ok(())
}

fn dependency(dep: &DepExpr) -> Result<Dependency, BackendError> {
    match dep {
        DepExpr::Atom(atom) => Ok(Dependency {
            name: atom_name(atom)?,
            constraint: atom
                .constraint
                .as_ref()
                .map(|constraint| {
                    Ok::<_, BackendError>(format!(
                        "{} {}",
                        ver_op(constraint.op)?,
                        render_evr(&constraint.evr)?
                    ))
                })
                .transpose()?,
        }),
        DepExpr::Rich(_) => Ok(Dependency {
            name: render_dep(dep)?,
            constraint: None,
        }),
        _ => Err(BackendError::Unsupported(
            "unknown dependency expression".into(),
        )),
    }
}

fn atom_name(atom: &DepAtom) -> Result<String, BackendError> {
    let name = render_text(&atom.name)?.trim().to_owned();
    if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(BackendError::InvalidRecipe(
            "dependency name must be a single token".into(),
        ));
    }
    Ok(match &atom.arch {
        Some(arch) => format!("{name}({})", render_text(arch)?.trim()),
        None => name,
    })
}

fn render_dep(dep: &DepExpr) -> Result<String, BackendError> {
    match dep {
        DepExpr::Atom(atom) => {
            let mut rendered = atom_name(atom)?;
            if let Some(constraint) = &atom.constraint {
                rendered.push_str(&format!(
                    " {} {}",
                    ver_op(constraint.op)?,
                    render_evr(&constraint.evr)?
                ));
            }
            Ok(rendered)
        }
        DepExpr::Rich(rich) => render_rich(rich),
        _ => Err(BackendError::Unsupported(
            "unknown dependency expression".into(),
        )),
    }
}

fn render_rich(rich: &BoolDep) -> Result<String, BackendError> {
    fn join(deps: &[DepExpr], separator: &str) -> Result<String, BackendError> {
        if deps.is_empty() {
            return Err(BackendError::InvalidRecipe(
                "rich dependency must not be empty".into(),
            ));
        }
        let parts = deps.iter().map(render_dep).collect::<Result<Vec<_>, _>>()?;
        Ok(format!("({})", parts.join(separator)))
    }
    match rich {
        BoolDep::And(deps) => join(deps, " and "),
        BoolDep::Or(deps) => join(deps, " or "),
        BoolDep::With(deps) => join(deps, " with "),
        BoolDep::Without { left, right } => Ok(format!(
            "({} without {})",
            render_dep(left)?,
            render_dep(right)?
        )),
        BoolDep::If {
            cond,
            then,
            otherwise,
        } => Ok(match otherwise {
            Some(otherwise) => format!(
                "({} if {} else {})",
                render_dep(then)?,
                render_dep(cond)?,
                render_dep(otherwise)?
            ),
            None => format!("({} if {})", render_dep(then)?, render_dep(cond)?),
        }),
        BoolDep::Unless {
            cond,
            then,
            otherwise,
        } => Ok(match otherwise {
            Some(otherwise) => format!(
                "({} unless {} else {})",
                render_dep(then)?,
                render_dep(cond)?,
                render_dep(otherwise)?
            ),
            None => format!("({} unless {})", render_dep(then)?, render_dep(cond)?),
        }),
        _ => Err(BackendError::Unsupported("unknown rich dependency".into())),
    }
}

fn render_evr(evr: &rpm_spec::ast::EVR) -> Result<String, BackendError> {
    let version = render_text(&evr.version)?.trim().to_owned();
    if version.is_empty() {
        return Err(BackendError::InvalidRecipe(
            "dependency constraint version must not be empty".into(),
        ));
    }
    let mut rendered = String::new();
    if let Some(epoch) = evr.epoch {
        rendered.push_str(&format!("{epoch}:"));
    }
    rendered.push_str(&version);
    if let Some(release) = &evr.release {
        let release = render_text(release)?.trim().to_owned();
        if release.is_empty() {
            return Err(BackendError::InvalidRecipe(
                "dependency constraint release must not be empty".into(),
            ));
        }
        rendered.push_str(&format!("-{release}"));
    }
    Ok(rendered)
}

fn ver_op(op: VerOp) -> Result<&'static str, BackendError> {
    Ok(match op {
        VerOp::Lt => "<",
        VerOp::Le => "<=",
        VerOp::Eq => "=",
        VerOp::Ge => ">=",
        VerOp::Gt => ">",
        VerOp::Ne => "!=",
        _ => {
            return Err(BackendError::Unsupported(
                "unknown dependency version operator".into(),
            ));
        }
    })
}

/// Render text with macro references preserved, never expanded.
/// Lua forms fail closed: declaration does not evaluate Lua.
pub fn render_text(text: &Text) -> Result<String, BackendError> {
    let mut rendered = String::new();
    for segment in &text.segments {
        match segment {
            TextSegment::Literal(literal) => rendered.push_str(literal),
            TextSegment::Macro(mac) => rendered.push_str(&render_macro(mac)?),
            _ => {
                return Err(BackendError::Unsupported(
                    "unknown text segment; refusing to drop it".into(),
                ));
            }
        }
    }
    Ok(rendered)
}

fn render_macro(mac: &MacroRef) -> Result<String, BackendError> {
    if matches!(mac.kind, MacroKind::Lua) || matches!(mac.name.as_str(), "gsub" | "rep" | "sub") {
        return Err(BackendError::Unsupported(format!(
            "unsupported construct: %{{{}:...}} (Lua) in a declaration value; \
             declaration does not evaluate Lua",
            mac.name
        )));
    }
    let conditional = match mac.conditional {
        ConditionalMacro::None => "",
        ConditionalMacro::IfDefined => "?",
        ConditionalMacro::IfNotDefined => "!?",
        _ => {
            return Err(BackendError::Unsupported(
                "unknown macro conditional form".into(),
            ));
        }
    };
    let args: Vec<String> = mac.args.iter().map(render_text).collect::<Result<_, _>>()?;
    let with_value = mac.with_value.as_ref().map(render_text).transpose()?;
    Ok(match &mac.kind {
        MacroKind::Plain => {
            if args.is_empty() {
                format!("%{}{}", conditional, mac.name)
            } else {
                format!("%{}{} {}", conditional, mac.name, args.join(" "))
            }
        }
        MacroKind::Shell => format!("%({})", args.join(" ")),
        MacroKind::Expr if mac.name.is_empty() => format!("%[{}]", args.join(" ")),
        MacroKind::Builtin(_) | MacroKind::Expr => {
            format!("%{{{conditional}{}:{}}}", mac.name, args.join(":"))
        }
        MacroKind::Braced | MacroKind::Parametric => {
            let mut rendered = format!("%{{{conditional}{}", mac.name);
            if !args.is_empty() {
                rendered.push(' ');
                rendered.push_str(&args.join(" "));
            } else if matches!(mac.kind, MacroKind::Parametric) {
                // A parametric spelling with only trailing
                // whitespace (`%{name\t}`) is not the exact
                // braced form; rendering it as `%{name}` would
                // let exact-segment consumers expand a form
                // rpmbuild leaves literal.
                rendered.push(' ');
            }
            if let Some(with_value) = &with_value {
                rendered.push(':');
                rendered.push_str(with_value);
            }
            rendered.push('}');
            rendered
        }
        _ => {
            return Err(BackendError::Unsupported(
                "unknown macro form; refusing to drop it".into(),
            ));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEMO: &str = "\
%global flavor plain
Name:           demo%{?flavor:-%{flavor}}
Version:        1.2
Release:        3%{?dist}
Epoch:          2
Summary:        Demo
License:        MIT
Source0:        https://example.invalid/%{name}-%{version}.tar.gz
Patch0:         fix.patch
BuildArch:      noarch
ExclusiveArch:  x86_64 aarch64
BuildRequires:  gcc >= 12
BuildRequires:  pkgconfig(foo) < 2:1.0-1
BuildRequires:  ((alpha or beta) and gamma >= 2)
%if 0%{?with_docs}
BuildRequires:  docs-tool
%else
BuildRequires:  plain-tool
%endif

%description
Demo.

%package devel
Summary: Devel

%package -n standalone
BuildArch: noarch

%prep
%autosetup

%generate_buildrequires
echo gcc

%files
/usr/bin/demo
";

    #[test]
    fn vt_indented_conditional_build_arch_is_conditional() {
        for indent in ["\u{b}", "\u{c}"] {
            let spec = format!(
                "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n%package sub\nSummary: sub\n{indent}%if 0\nBuildArch: noarch\n%endif\n%description\ndemo\n"
            );
            let summary = parse_spec(&spec).unwrap();
            assert!(
                summary.packages[0].build_arch_conditional,
                "indent {indent:?}"
            );
        }
    }

    #[test]
    fn dnl_consumed_package_and_dependency_paren_bounds() {
        // A literal %package a consuming %dnl guards is not
        // built: the summary drops exactly it.
        for form in [
            "%description\nfoo %dnl x \\\n%package sub\nSummary: sub\n",
            "# foo %dnl x \\\n%package sub\nSummary: sub\n%description\ndemo\n",
            "%description\ndemo\n  %dnl x \\\n%package sub\nSummary: sub\n",
        ] {
            let spec =
                format!("Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n{form}");
            let summary = parse_spec(&spec).unwrap();
            assert!(summary.packages.is_empty(), "{form:?}");
        }
        // Rich-dependency depth accumulates across the lines
        // the value spans and refuses past the bound.
        let mut spec = String::from(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\nRecommends(post): ",
        );
        for _ in 0..60 {
            spec.push_str(&"(".repeat(100));
            spec.push_str("foo \\\n");
        }
        spec.push_str("%description\ndemo\n");
        assert!(parse_spec(&spec).is_err());
        // Dependency words and parentheses in description or
        // comment text are not parser recursion.
        let parens = "(".repeat(600);
        for form in [
            format!("%description\nRequires: {parens}foo\n"),
            format!("# Recommends: {parens}foo\n%description\ndemo\n"),
        ] {
            let spec =
                format!("Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n{form}");
            assert!(parse_spec(&spec).is_ok(), "{form:?}");
        }
    }

    #[test]
    fn expanded_package_name_expands_main_name_segment() {
        // The podman shape: %package -n %{name}sh names the
        // subpackage through the main name.
        let summary = parse_spec(
            "Name: podman\nVersion: 1\nRelease: 1\n%package -n %{name}sh\nSummary: sh\n%description -n %{name}sh\nsh\n",
        )
        .unwrap();
        assert_eq!(
            summary.expanded_package_name("%{name}sh").unwrap(),
            "podmansh"
        );
        assert_eq!(
            summary.expanded_package_name("%name-sh").unwrap(),
            "podman-sh"
        );
        // A main name that is itself the name segment cannot
        // recurse: it fails closed.
        let mut recursive = summary.clone();
        recursive.name = "%{name}".into();
        assert!(recursive.expanded_package_name("%{name}sh").is_err());
    }

    #[test]
    fn modelled_literal_define_expands_package_name() {
        // Real specs version library subpackages through a
        // literal define before Name: (libjq%{jq_soversion}).
        let summary = parse_spec(
            "%define soversion 1\nName: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n%package -n libdemo%{soversion}\nSummary: lib\n",
        )
        .unwrap();
        assert_eq!(summary.defines, [("soversion".to_owned(), "1".to_owned())]);
        assert_eq!(
            summary
                .expanded_package_name("libdemo%{soversion}")
                .unwrap(),
            "libdemo1"
        );
        // A repeated definition is outside the modelled
        // bound: no value is derived.
        let summary = parse_spec(
            "%define soversion 1\n%define soversion 2\nName: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n%package -n libdemo%{soversion}\nSummary: lib\n",
        )
        .unwrap();
        assert!(summary.defines.is_empty());
        assert!(
            summary
                .expanded_package_name("libdemo%{soversion}")
                .is_err()
        );
    }

    #[test]
    fn flavor_separator_is_space_or_tab_only() {
        // Form feed / CR / VT after the definition keyword
        // or before the value is not a definition
        // separator in rpm: no flavor is derived.
        for sep in ["\u{c}", "\r", "\u{b}"] {
            for form in [
                format!(
                    "%define{sep}flavor evil\nName: demo%{{?flavor:-%{{flavor}}}}\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n"
                ),
                format!(
                    "%global{sep}flavor evil\nName: demo%{{?flavor:-%{{flavor}}}}\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n"
                ),
                format!(
                    "%define flavor{sep}evil\nName: demo%{{?flavor:-%{{flavor}}}}\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n"
                ),
                format!(
                    "%define flavor plain\n%define{sep}flavor evil\nName: demo%{{?flavor:-%{{flavor}}}}\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n"
                ),
                format!(
                    "%define flavor plain\n%define {sep}flavor evil\nName: demo%{{?flavor:-%{{flavor}}}}\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n"
                ),
                format!(
                    "%define flavor plain\n%define -e{sep}flavor evil\nName: demo%{{?flavor:-%{{flavor}}}}\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n"
                ),
                format!(
                    "%define flavor plain\n%undefine {sep}flavor\nName: demo%{{?flavor:-%{{flavor}}}}\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n"
                ),
            ] {
                // Refusing the spec outright is the
                // same fail-closed outcome.
                if let Ok(summary) = parse_spec(&form) {
                    assert_eq!(summary.flavor, None, "separator {sep:?} form {form:?}");
                }
            }
        }
    }

    #[test]
    fn parses_declaration_without_expanding_macros() {
        let summary = parse_spec(DEMO).unwrap();
        assert_eq!(summary.name, "demo%{?flavor:-%{flavor}}");
        assert_eq!(summary.flavor.as_deref(), Some("plain"));
        assert_eq!(summary.version, "1.2");
        assert_eq!(summary.release, "3%{?dist}");
        assert_eq!(summary.epoch.as_deref(), Some("2"));
        assert_eq!(summary.build_arch, ["noarch"]);
        assert_eq!(summary.exclusive_arch, ["x86_64", "aarch64"]);
        assert_eq!(
            summary.build_requires,
            [
                Dependency {
                    name: "gcc".into(),
                    constraint: Some(">= 12".into())
                },
                Dependency {
                    name: "pkgconfig(foo)".into(),
                    constraint: Some("< 2:1.0-1".into())
                },
                Dependency {
                    name: "((alpha or beta) and gamma >= 2)".into(),
                    constraint: None
                },
                // Both conditional branches contribute.
                Dependency {
                    name: "docs-tool".into(),
                    constraint: None
                },
                Dependency {
                    name: "plain-tool".into(),
                    constraint: None
                },
            ]
        );
        assert_eq!(
            summary.inputs,
            [
                SpecInput {
                    label: "Source0".into(),
                    value: "https://example.invalid/%{name}-%{version}.tar.gz".into()
                },
                SpecInput {
                    label: "Patch0".into(),
                    value: "fix.patch".into()
                },
            ]
        );
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            [
                "demo%{?flavor:-%{flavor}}",
                "demo%{?flavor:-%{flavor}}-devel",
                "standalone"
            ]
        );
        assert_eq!(summary.packages[1].build_arch, ["noarch"]);
        assert!(summary.dynamic_build_requires);
        assert!(summary.warnings.is_empty());
    }

    #[test]
    fn legacy_dependency_spellings_normalise() {
        // Stock rpm accepts the old SUSE `=>`/`=<` spellings
        // and normalises them to `>=`/`<=` in the header.
        // Every dependency tag reads them, qualified forms
        // and rich operands included; the summary carries
        // the normalised bound, never the legacy spelling.
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\
             BuildRequires: glibc => 2.3, helper =< 2.0\n\
             BuildConflicts: oldthing =< 1\n\
             Requires: glibc => 2.3\nRequires(post): helper =< 2.0\n\
             PreReq: prep => 1\nProvides: demo-api => 1\n\
             Conflicts: other =< 3\nObsoletes: ancient =< 0.9\n\
             Recommends: rec => 1\nSuggests: sug =< 2\n\
             Supplements: sup => 1\nEnhances: enh =< 1\n\
             OrderWithRequires: ord => 1\n\
             %package sub\nSummary: sub\nRequires: subdep => 4\n",
        )
        .unwrap();
        assert_eq!(
            summary.build_requires,
            [
                Dependency {
                    name: "glibc".into(),
                    constraint: Some(">= 2.3".into())
                },
                Dependency {
                    name: "helper".into(),
                    constraint: Some("<= 2.0".into())
                },
            ]
        );
        assert_eq!(
            summary.build_conflicts,
            [Dependency {
                name: "oldthing".into(),
                constraint: Some("<= 1".into())
            }]
        );
        // Rich operands, glued spellings, continuations,
        // and trigger headers read the same conversion.
        for (label, spec) in [
            (
                "rich",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: (alpha => 1 or beta =< 2)\n",
            ),
            (
                "trailing-comma",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: glibc => 2.3,\n",
            ),
            (
                "glued",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: glued=>3\n",
            ),
            (
                "cont",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: a => 1, \\\n  b =< 2\n",
            ),
            (
                "supp",
                "Name: demo\nVersion: 1\nRelease: 1\nSupplements: packageand(one:two), sup => 1\n",
            ),
            (
                "desc",
                "Name: demo\nVersion: 1\nRelease: 1\n%description\ndemo\nRequires: prose => x\n",
            ),
            (
                "trig",
                "Name: demo\nVersion: 1\nRelease: 1\n%triggerin -- trig => 1\necho hi\n",
            ),
            (
                "trig-tab",
                "Name: demo\nVersion: 1\nRelease: 1\n%triggerin\t--\ttrig => 1\necho hi\n",
            ),
            (
                "trig-mixed",
                "Name: demo\nVersion: 1\nRelease: 1\n%triggerin \t--\t trig =< 2\necho hi\n",
            ),
            (
                "trig-sub-tab",
                "Name: demo\nVersion: 1\nRelease: 1\n%triggerin -n sub\t--\ttrig => 1\necho hi\n",
            ),
            (
                "filetrig-tab",
                "Name: demo\nVersion: 1\nRelease: 1\n%filetriggerin\t--\ttrig => 1\necho hi\n",
            ),
            (
                "trig-vt-after",
                "Name: demo\nVersion: 1\nRelease: 1\n%triggerin --\u{b}trig => 1\necho hi\n",
            ),
            (
                "trig-ff-after",
                "Name: demo\nVersion: 1\nRelease: 1\n%triggerin --\u{c}trig =< 2\necho hi\n",
            ),
            (
                "chg",
                "Name: demo\nVersion: 1\nRelease: 1\n%changelog\n* Wed Dec 31 2026 D <d@e.invalid> - 1-1\n- Requires: prose => x\n",
            ),
            (
                "desc-trig",
                "Name: demo\nVersion: 1\nRelease: 1\n%description\ndemo\n%triggerin -- trig => 1\necho hi\n",
            ),
            (
                "trig-chg",
                "Name: demo\nVersion: 1\nRelease: 1\n%triggerin -- trig => 1\necho hi\n%changelog\n* Wed Dec 31 2026 D <d@e.invalid> - 1-1\n- x\n",
            ),
            (
                "supp-desc",
                "Name: demo\nVersion: 1\nRelease: 1\nSupplements: packageand(one:two), sup => 1\n%description\ndemo\n",
            ),
            (
                "full-br",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: (alpha => 1 or beta =< 2), \\\n  continued =< 4\n",
            ),
            (
                "desc-hyphen",
                "Name: demo\nVersion: 1\nRelease: 1\n%description\ndemo\nRequires: prose => not-a-dependency\n",
            ),
            (
                "chg-hyphen",
                "Name: demo\nVersion: 1\nRelease: 1\n%changelog\n* Wed Dec 31 2026 D <d@e.invalid> - 1-1\n- Requires: prose => not-a-dependency\n",
            ),
        ] {
            assert!(
                parse_spec(spec).is_ok(),
                "{label}: {:?}",
                parse_spec(spec).err()
            );
        }
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\
             BuildRequires: (alpha => 1 or beta =< 2), \\\n\
               continued =< 4\n\
             Supplements: packageand(one:two), sup => 1\n\
             %description\ndemo\nRequires: prose => not-a-dependency\n\
             %triggerin -- trig => 1\necho hi\n\
             %changelog\n* Wed Dec 31 2026 Demo <demo@example.invalid> - 1-1\n\
             - Requires: prose => not-a-dependency\n",
        )
        .unwrap();
        assert_eq!(
            summary.build_requires,
            [
                Dependency {
                    name: "(alpha >= 1 or beta <= 2)".into(),
                    constraint: None
                },
                Dependency {
                    name: "continued".into(),
                    constraint: Some("<= 4".into())
                },
            ]
        );
        // A legacy spelling the typed grammar cannot read
        // still fails closed, never silently dropped.
        assert!(
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: glibc =>\n").is_err()
        );
    }

    #[test]
    fn macro_legacy_dependency_spellings_normalise() {
        // Macro-bearing legacy spellings convert through
        // the typed grammar like literal ones: the macro
        // atoms stay unexpanded and the bound normalises,
        // so the summary reads exactly as the modern
        // spelling of the same dependency. Every
        // dependency tag reads them, qualified forms and
        // the BuildPreReq alias included.
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\
             BuildRequires: %{name}-devel => %{version}, helper =< %{ver}\n\
             BuildPreReq: prep => %{ver}\n\
             BuildConflicts: oldthing =< %{ver}\n\
             Requires: glibc => %{ver}\nRequires(post): %{helper} =< 2.0\n\
             PreReq: prep => %{ver}\nProvides: %{name} => %{version}\n\
             Conflicts: other =< %{ver}\nObsoletes: ancient =< %{ver}\n\
             Recommends: rec => %{ver}\nSuggests: sug =< %{ver}\n\
             Supplements: sup => %{ver}\nEnhances: enh =< %{ver}\n\
             OrderWithRequires: ord => %{ver}\n\
             %package sub\nSummary: sub\nRequires: subdep => %{ver}\n",
        )
        .unwrap();
        assert_eq!(
            summary.build_requires,
            [
                Dependency {
                    name: "%{name}-devel".into(),
                    constraint: Some(">= %{version}".into())
                },
                Dependency {
                    name: "helper".into(),
                    constraint: Some("<= %{ver}".into())
                },
                Dependency {
                    name: "prep".into(),
                    constraint: Some(">= %{ver}".into())
                },
            ]
        );
        assert_eq!(
            summary.build_conflicts,
            [Dependency {
                name: "oldthing".into(),
                constraint: Some("<= %{ver}".into())
            }]
        );
        // The legacy and modern spellings of one macro
        // dependency summarise identically.
        let legacy = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\n\
             BuildRequires: %{name}-devel => %{version}, helper =< %{ver}\n",
        )
        .unwrap();
        let modern = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\n\
             BuildRequires: %{name}-devel >= %{version}, helper <= %{ver}\n",
        )
        .unwrap();
        assert_eq!(legacy.build_requires, modern.build_requires);
        // Rich operands, continuations, trigger headers,
        // and the macro atom shapes the grammar records
        // read the same conversion.
        for (label, spec) in [
            (
                "rich",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: (%{a} => %{v} or beta =< 2)\n",
            ),
            (
                "cont",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: %{a} => %{v}, \\\n  b =< %{w}\n",
            ),
            (
                "mixed",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: glibc => 2.3, %{name} =< %{version}, plain >= 1\n",
            ),
            (
                "trailing-comma",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: %{name} => %{version},\n",
            ),
            (
                "trig",
                "Name: demo\nVersion: 1\nRelease: 1\n%triggerin -- %{trig} => %{ver}\necho hi\n",
            ),
            (
                "filetrig",
                "Name: demo\nVersion: 1\nRelease: 1\n%filetriggerin -- %{trig} =< %{ver}\necho hi\n",
            ),
            (
                "cond-evr",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: foo => 1.0%{?dist}\n",
            ),
            (
                "epoch",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: foo =< %{epoch}:%{version}\n",
            ),
            (
                "cond-epoch",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: foo => %{?epoch:%{epoch}:}1.0\n",
            ),
            (
                "plain-macro",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: %name => %version\n",
            ),
            (
                "pkgconfig",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: pkgconfig(%{foo}) => %{ver}\n",
            ),
            (
                "path",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: /usr/%{libdir}/foo => 1\n",
            ),
            (
                "arch-qualified",
                "Name: demo\nVersion: 1\nRelease: 1\nRequires.x86_64: %{name} => %{version}\n",
            ),
            (
                "tab",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: %{name}\t=>\t%{version}\n",
            ),
            (
                "alternative",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: %{name} => %{version} | other\n",
            ),
            (
                "bindir-path",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: %{bindir}/foo => 1\n",
            ),
            (
                "space-list",
                "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: %{name} => %{version} extra\n",
            ),
            (
                "supp",
                "Name: demo\nVersion: 1\nRelease: 1\nSupplements: packageand(one:two), sup => %{ver}\n",
            ),
        ] {
            assert!(
                parse_spec(spec).is_ok(),
                "{label}: {:?}",
                parse_spec(spec).err()
            );
        }
        // A macro spelling the typed grammar cannot read
        // still fails closed, never silently dropped: a
        // conditional construct alone, a dangling bound,
        // and tag-converting spellings with a macro
        // operand.
        for spec in [
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: %{?foo:bar} => 1\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: foo => %{?ver}\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: %{name} =>\n",
            "Name: demo\nVersion: 1\nRelease: 1\nProvides: locale(%{foo}:de) => 1\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSupplements: packageand(%{a}:%{b}) => 1\n",
            // An expression or shell atom is a declaration hazard
            // the summary cannot represent, in the modern
            // spelling as in the legacy one.
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: foo => %[%{major} + 1]\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: foo >= %[%{major} + 1]\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: foo => %(echo 1)\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: foo >= %(echo 1)\n",
        ] {
            assert!(parse_spec(spec).is_err(), "{spec:?}");
        }
    }

    #[test]
    fn trigger_dependency_split_boundaries() {
        // The separator is the standalone `--` token on
        // space/tab boundaries, at either line end too,
        // with VT/FF whitespace read after it as the
        // parser reads it; glued dashes are capability
        // text, and VT/FF before the separator opens no
        // dependency the parser recurses on.
        for (body, split) in [
            ("-- dep => 1", Some(("-- ", "dep => 1"))),
            ("%triggerin --", Some(("%triggerin --", ""))),
            ("%triggerin\t--\t", Some(("%triggerin\t--\t", ""))),
            (
                "%triggerin\t--\tdep => 1",
                Some(("%triggerin\t--\t", "dep => 1")),
            ),
            (
                "%triggerin \t--\t dep =< 2",
                Some(("%triggerin \t--\t ", "dep =< 2")),
            ),
            (
                "%triggerin dep--dep -- real => 1",
                Some(("%triggerin dep--dep -- ", "real => 1")),
            ),
            (
                "%triggerin --\u{b}dep => 1",
                Some(("%triggerin --\u{b}", "dep => 1")),
            ),
            (
                "%triggerin --\u{c}\t dep =< 2",
                Some(("%triggerin --\u{c}\t ", "dep =< 2")),
            ),
            ("%triggerin --\u{b}", Some(("%triggerin --\u{b}", ""))),
            ("%triggerin\u{b}-- dep => 1", None),
            ("%triggerin\u{c}-- dep => 1", None),
            ("%triggerin dep--dep => 1", None),
            ("%triggerin --dep => 1", None),
            ("%triggerin dep-- => 1", None),
            ("%triggerin --- dep => 1", None),
            ("%triggerin dep => 1", None),
        ] {
            assert_eq!(split_trigger_dependency(body), split, "{body:?}");
        }
    }

    #[test]
    fn dependency_tag_line_qualified_forms() {
        // One tag list, plain and qualified forms: every
        // alias reads the same, the colon decides a value,
        // and the nesting reading counts a qualifier
        // opener alone.
        assert!(is_dependency_tag("PreReq"));
        assert!(!is_dependency_tag("Summary"));
        for line in [
            "Requires: foo",
            "requires(post): foo",
            "Requires (post) : foo",
            "PreReq: foo",
            "prereq(post): foo",
            "Requires.x86_64: foo",
            "Requires(post).x86_64: foo",
            "Requires.x86_64(post): foo",
            "Requires((post)): foo",
            "Requires((post): foo",
            "  BuildPreReq:\tfoo",
        ] {
            assert!(is_dependency_tag_line(line, true), "{line:?}");
        }
        for line in [
            "Requires(foo) prose",
            "Requires.x86_64 prose",
            "Requiresfoo: foo",
            "Requires2: foo",
            "Requires(post: foo",
            "Summary: foo",
            "# Requires: foo",
        ] {
            assert!(!is_dependency_tag_line(line, true), "{line:?}");
        }
        assert!(is_dependency_tag_line("Requires(post) prose", false));
        assert!(is_dependency_tag_line("Requires.x86_64(post) prose", false));
        assert!(!is_dependency_tag_line("Requires.x86_64 prose", false));
    }

    #[test]
    fn conditional_package_after_description_is_marked() {
        // rpmspec excludes the guarded package; the parser AST
        // reaches it unconditional, so the summary marks
        // existence conditional from the source scan.
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\n\
             %description\ndemo\n\n%package plain\nSummary: plain\n\
             %description plain\nplain\n\n\
             %if 0\n%package sub\nSummary: sub\n%description sub\nsub\n%endif\n\n%files\n",
        )
        .unwrap();
        // The %if 0 package is certainly absent and drops.
        assert_eq!(summary.packages.len(), 1);
        assert!(!summary.packages[0].conditional);
    }

    #[test]
    fn unrepresented_package_declarations_refuse() {
        // Packages the parser AST does not surface cannot be
        // summarised: a case-variant header, a conditional
        // header after %files, and a macro-generated header
        // refuse naming the form instead of predicting
        // main-only artifacts.
        for spec in [
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\n\
             %description\ndemo\n%Package sub\nSummary: sub\n%description sub\nsub\n\
             %files\n%files sub\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\n\
             %description\ndemo\n%files\n%if 1\n%package sub\nSummary: sub\n\
             %description sub\nsub\n%endif\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\
             %define subpkg %package sub\n\n%description\ndemo\n%subpkg\nSummary: sub\n",
        ] {
            let error = parse_spec(spec).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{spec:?}: {error}"
            );
        }
        // A clean definition ending in backslash+space does not
        // continue, so the %if after it still guards the
        // package.
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\n\
             %description\ndemo\n%define clean x\\ \n%if 0\n%package sub\n\
             Summary: sub\n%description sub\nsub\n%endif\n\n%files\n",
        )
        .unwrap();
        assert!(summary.packages.is_empty());
    }

    #[test]
    fn lua_in_declaration_fails_closed() {
        for source in [
            "Name: demo\nVersion: %{lua:print(1)}\nRelease: 1\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: %{gsub foo bar baz}\n",
            "%lua{print(1)}\nName: demo\nVersion: 1\nRelease: 1\n",
        ] {
            let error = parse_spec(source).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{source:?}: {error}"
            );
        }
    }

    #[test]
    fn lua_in_shell_section_is_rpmbuild_input() {
        // A `%lua` block's output is script text rpm does not
        // rescan as spec structure; a `%{lua:...}` form's
        // output is rescanned in every section, so it can
        // declare a package the summary cannot represent and
        // refuses wherever it sits.
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\n\n%build\n%lua\nprint(1)\n%end\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%build\n%luarocks_build\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%description\n%lua mentioned\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%changelog\n* Mon Jan 01 2024 x - 1-1\n- %lua fix\n",
        ] {
            let summary = parse_spec(source).unwrap();
            assert_eq!(summary.name, "demo", "{source:?}");
        }
        // Declaration position and rescanned generation fail
        // closed: top level, inside a `%package` body, and
        // `%{lua:...}` in a shell section.
        for source in [
            "%lua\nprint(1)\n%end\nName: demo\nVersion: 1\nRelease: 1\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\n%lua{print(1)}\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%build\n%{lua:print(1)}\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%build\necho %{lua:print(1)}\n",
        ] {
            let error = parse_spec(source).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{source:?}: {error}"
            );
        }
    }

    #[test]
    fn declaration_tags_are_modelled_or_fail_closed() {
        // BuildPreReq is the legacy BuildRequires alias, in the
        // main preamble and in a subpackage body alike.
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nBuildPreReq: gcc >= 12, make\n\n%package devel\nBuildPreReq: docs-tool\n",
        )
        .unwrap();
        assert_eq!(
            summary.build_requires,
            [
                Dependency {
                    name: "gcc".into(),
                    constraint: Some(">= 12".into())
                },
                Dependency {
                    name: "make".into(),
                    constraint: None
                },
                Dependency {
                    name: "docs-tool".into(),
                    constraint: None
                },
            ]
        );
        assert!(!summary.dynamic_build_requires);
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\nBuildSystem: meson\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildOption: foo\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveOS: windows\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExcludeOS: linux\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nExcludeOS: linux\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nVersion: 2\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nEpoch: 3\n",
        ] {
            let error = parse_spec(source).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{source:?}: {error}"
            );
        }
        assert!(
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nName: other\n")
                .is_err()
        );
    }

    #[test]
    fn spec_refusal_narrowing_and_os_judgement() {
        // ExclusiveOS/ExcludeOS satisfied by the Linux target
        // accept; restrictions excluding Linux refuse.
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveOS: linux\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveOS: windows linux\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExcludeOS: windows\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nExclusiveOS: linux\n",
        ] {
            parse_spec(source).unwrap();
        }
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveOS: windows\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExcludeOS: linux\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveOS: %{_target_os}\n",
        ] {
            assert!(parse_spec(source).is_err(), "{source:?}");
        }
        // Non-ASCII whitespace in section bodies and tag
        // values is text rpm accepts; in declaration
        // separator position it still refuses.
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: hello\u{a0}world\n\n%description\nhello\u{a0}world\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\n\n%changelog\n* Mon Jan 01 2024 a - 1-1\n- hello\u{a0}world\n",
            "# hello\u{a0}world\nName: demo\nVersion: 1\nRelease: 1\nSummary: x\n",
        ] {
            parse_spec(source).unwrap();
        }
        for source in [
            "Na\u{a0}me: demo\nVersion: 1\nRelease: 1\nSummary: x\n",
            "%define\u{a0}flavor plain\nName: demo\nVersion: 1\nRelease: 1\nSummary: x\n",
        ] {
            assert!(parse_spec(source).is_err(), "{source:?}");
        }
        // The %{?!name:...} spelling in declaration position
        // refuses instead of being rewritten; in a section
        // body it is section content.
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\n%{?!flavor:%global flavor plain}\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\nSource0: demo%{?!flavor:-plain}.tar.gz\n",
        ] {
            let error = parse_spec(source).unwrap_err();
            assert!(error.to_string().contains("%{?!"), "{error}");
        }
        parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\n\n%description\n%{?!flavor:plain}\n",
        )
        .unwrap();
        // OS membership is case-insensitive and repeated
        // tags accumulate.
        parse_spec("Name: demo\nVersion: 1\nRelease: 1\nExclusiveOS: Linux\n").unwrap();
        parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveOS: windows\nExclusiveOS: linux\n",
        )
        .unwrap();
        assert!(parse_spec("Name: demo\nVersion: 1\nRelease: 1\nExcludeOS: LINUX\n").is_err());
        // Token-position non-ASCII whitespace refuses;
        // sourcelist entries are declaration.
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveOS: windows\u{a0}linux\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\n\n%package \u{a0}devel\nSummary: y\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\n\n%sourcelist\ndemo%{?!flavor:-plain}.tar.gz\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\n\n%sourcelist\n%dnl a comment\ndemo.tar.gz\n",
            "%define -e greeting\u{a0}hello\nName: demo\nVersion: 1\nRelease: 1\nSummary: x\n",
        ] {
            assert!(parse_spec(source).is_err(), "{source:?}");
        }
        parse_spec(
            "%define greeting hello\u{a0}world\nName: demo\nVersion: 1\nRelease: 1\nSummary: x\n",
        )
        .unwrap();
        parse_spec("# %{?!flavor:plain}\nName: demo\nVersion: 1\nRelease: 1\nSummary: x\n")
            .unwrap();
    }

    #[test]
    fn empty_tags_fail() {
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires:\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildConflicts: \n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildArch:\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch:\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveOS:\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0:\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSummary:\n",
            "Name: demo\nVersion: 1\nRelease: 1\nEpoch:\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch:\n",
        ] {
            let error = parse_spec(source).unwrap_err();
            assert!(
                matches!(error, BackendError::InvalidRecipe(_)),
                "{source:?}: {error}"
            );
        }
    }

    #[test]
    fn illegal_package_names_fail() {
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package -n bad@name\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package bad@name\n",
            "Name: bad@name\nVersion: 1\nRelease: 1\n",
            "Name: -demo\nVersion: 1\nRelease: 1\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package -n .hidden\n",
        ] {
            let error = parse_spec(source).unwrap_err();
            assert!(
                matches!(error, BackendError::InvalidRecipe(_)),
                "{source:?}: {error}"
            );
        }
        // Legal punctuation and macro-bearing names still parse;
        // the macro contents are expansion input, not literal name.
        let summary = parse_spec(
            "Name: libstdc++\nVersion: 1\nRelease: 1\n\n%package -n python3.11-devel\n\n%package %{flavor}\n",
        )
        .unwrap();
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            ["libstdc++", "python3.11-devel", "libstdc++-%{flavor}"]
        );
    }

    #[test]
    fn illegal_scalar_values_fail() {
        for source in [
            "Name: demo\nVersion: 1@2\nRelease: 1\n",
            "Name: demo\nVersion: 1-2\nRelease: 1\n",
            "Name: demo\nVersion: 1\nRelease: 1@2\n",
            "Name: demo\nVersion: 1\nRelease: 1\nEpoch: x\n",
        ] {
            assert!(parse_spec(source).is_err(), "{source:?}");
        }
        let summary =
            parse_spec("Name: demo\nVersion: 1~rc1^2\nRelease: 1%{?dist}\nEpoch: 2\n").unwrap();
        assert_eq!(summary.version, "1~rc1^2");
    }

    #[test]
    fn conflicting_scalar_values_fail_closed() {
        for source in [
            "Name: demo\n%if 0\nVersion: 2\n%else\nVersion: 3\n%endif\nRelease: 1\n",
            "%if 0\nName: aaa\n%else\nName: bbb\n%endif\nVersion: 1\nRelease: 1\n",
            "Name: demo\nVersion: 1\n%if 0\nRelease: 2\n%else\nRelease: 3\n%endif\n",
            "Name: demo\nVersion: 1\nRelease: 1\n%if 0\nEpoch: 1\n%else\nEpoch: 2\n%endif\n",
        ] {
            let error = parse_spec(source).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{source:?}: {error}"
            );
        }
        // Branches agreeing on the value union to that value.
        let summary =
            parse_spec("Name: demo\n%if 0\nVersion: 2\n%else\nVersion: 2\n%endif\nRelease: 1\n")
                .unwrap();
        assert_eq!(summary.version, "2");
    }

    #[test]
    fn unresolved_exclusions_fail_closed() {
        for source in [
            "%global idx 0\nName: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar\nNoSource: %{idx}\n",
            "%global idx 0\nName: demo\nVersion: 1\nRelease: 1\nPatch0: fix.patch\nNoPatch: %{idx}\n",
        ] {
            let error = parse_spec(source).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{source:?}: {error}"
            );
        }
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar\nNoSource: x\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar\nNoSource: +0\n",
        ] {
            assert!(parse_spec(source).is_err(), "{source:?}");
        }
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar\nNoSource: 0\n")
                .unwrap();
        assert_eq!(summary.excluded_sources, [0]);
        // The bare Source:/Patch: forms are number 0.
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nSource: demo.tar\nNoSource: 0\n")
                .unwrap();
        assert_eq!(summary.excluded_sources, [0]);
        // An exclusion naming no declared input is refused, and
        // list entries carry no numbers to exclude.
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar\nNoSource: 99\n",
            "Name: demo\nVersion: 1\nRelease: 1\nPatch0: fix.patch\nNoPatch: 99\n",
            "Name: demo\nVersion: 1\nRelease: 1\nNoSource: 0\n\n%sourcelist\ndemo.tar\n",
            "Name: demo\nVersion: 1\nRelease: 1\nNoPatch: 0\n\n%patchlist\nfix.patch\n",
        ] {
            assert!(parse_spec(source).is_err(), "{source:?}");
        }
    }

    #[test]
    fn parser_diagnostics_never_echo_recipe_text() {
        // A warning whose parser message embeds the tag value:
        // only code and position are carried.
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nAutoReq: s3cr3tvalue\n").unwrap();
        assert_eq!(summary.warnings.len(), 1, "{:?}", summary.warnings);
        assert!(
            summary.warnings[0].contains("rpmspec/W"),
            "{:?}",
            summary.warnings
        );
        assert!(
            !summary.warnings[0].contains("s3cr3tvalue"),
            "{:?}",
            summary.warnings
        );
        // An error diagnostic whose message embeds the whole
        // dependency expression.
        let error = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\n\
             BuildRequires: ((s3cr3tvalue or other)\n",
        )
        .unwrap_err();
        let message = error.to_string();
        assert!(!message.contains("s3cr3tvalue"), "{message}");
        assert!(message.contains("rpmspec/E"), "{message}");
        // An unrecognized line warns with its position, never
        // its text.
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\ns3cr3tvalue garbage\n").unwrap();
        assert!(
            summary
                .warnings
                .iter()
                .any(|warning| warning.contains("line 4")),
            "{:?}",
            summary.warnings
        );
        assert!(
            summary
                .warnings
                .iter()
                .all(|warning| !warning.contains("s3cr3tvalue")),
            "{:?}",
            summary.warnings
        );
    }

    #[test]
    fn declaration_errors_never_echo_values() {
        for source in [
            "Name: s3cr3tvalue/name\nVersion: 1\nRelease: 1\n",
            "Name: demo\nVersion: s3cr3tvalue1\nVersion: s3cr3tvalue2\nRelease: 1\n",
            "Name: demo\nVersion: 1\nRelease: 1\nEpoch: s3cr3tvalue\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar\nNoSource: s3cr3tvalue\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveOS: s3cr3tvalue\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires: s3cr3tvalue >=\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package s3cr3tvalue\n\n%package s3cr3tvalue\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package s3cr3tvalue/name\n",
        ] {
            let error = parse_spec(source).unwrap_err();
            let message = error.to_string();
            assert!(!message.contains("s3cr3tvalue"), "{message}");
        }
    }

    #[test]
    fn qualified_declaration_tags_fail_closed() {
        for source in [
            "Name(en): demo\nVersion: 1\nRelease: 1\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildRequires(meta): gcc\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0(en): demo.tar\n",
        ] {
            let error = parse_spec(source).unwrap_err();
            assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
        }
        // Qualified metadata stays rpmbuild's.
        parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\n\
             Summary(ru_RU.UTF-8): Demo\nRequires(post): /bin/sh\n",
        )
        .unwrap();
    }

    #[test]
    fn malformed_input_labels_fail_closed() {
        for label in ["Sourcefoo", "Patch1x", "Source99999999999999999999"] {
            let inputs = [SpecInput {
                label: label.into(),
                value: "demo.tar".into(),
            }];
            let error = validate_exclusions(&inputs, &[], &[]).unwrap_err();
            assert!(!error.to_string().contains("foo"), "{error}");
        }
        // Other input kinds carry no number and are not errors.
        let inputs = [SpecInput {
            label: "sourcelist0".into(),
            value: "demo.tar".into(),
        }];
        validate_exclusions(&inputs, &[], &[]).unwrap();
    }

    #[test]
    #[rustfmt::skip]
    fn spec_model_grammar_adoption_equivalence() {
        assert_eq!(input_number("Source", "Source").unwrap(), Some(0));
        assert_eq!(input_number("Patch12", "Patch").unwrap(), Some(12));
        assert_eq!(input_number("source0", "Source").unwrap(), None);
        for label in ["Sourcefoo", "Source%{n}", "Source4294967296", "Source0 ", "Source0: x"] {
            assert!(input_number(label, "Source").is_err(), "{label:?}");
        }
        for line in ["Requires: foo", "Requires(post): /bin/sh", "Summary (fr) : Demo"] {
            assert!(matches!(classify_macro_body(line), MacroClass::Metadata(_)), "{line:?}");
        }
        for line in ["Requires1: foo", "Requires%{n}: foo", "Requires:", "Name: demo",
            "Requires\u{a0}: foo", "Requires\u{a0}(post): foo", "Requires(post)\u{a0}: foo"] {
            assert!(!matches!(classify_macro_body(line), MacroClass::Metadata(_)), "{line:?}");
        }
        for (text, body) in [(" foo bar", "bar"), (":foo bar", "bar"), (" -e foo bar", "bar"),
            (" foo(x)bar", "bar"), (" foo", "")] {
            assert_eq!(parse_definition_text(text), Some(("foo".into(), body.into())), "{text:?}");
        }
        for text in [" foo!bar", " foo:bar", " foo-bar", " 1foo bar", " foo(x"] {
            assert_eq!(parse_definition_text(text), None, "{text:?}");
        }
    }

    #[test]
    fn missing_and_duplicate_declarations_fail() {
        assert!(parse_spec("Name: demo\n").is_err());
        assert!(
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\n\n%package devel\n")
                .is_err()
        );
        assert!(parse_spec("Name: de/mo\nVersion: 1\nRelease: 1\n").is_err());
    }

    #[test]
    fn generated_package_forms_refuse() {
        // Direct generation, spliced names, and macro bodies in
        // every spelling introduce a package the summary cannot
        // represent; predicting main-only is wrong, so parsing
        // refuses naming the construct.
        let head = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n";
        let tail = "\n%description\ndemo\n";
        for spec in [
            format!("{head}{tail}%{{expand:%%package sub}}\nSummary: sub\n"),
            format!("{head}{tail}%pack%{{nil}}age sub\nSummary: sub\n"),
            format!("{head}{tail}%{{quote:%package sub}}\nSummary: sub\n"),
            format!("{head}{tail}%{{lower:%PACKAGE sub}}\nSummary: sub\n"),
            format!("{head}{tail}%[\"%package sub\"]\nSummary: sub\n"),
            format!("{head}{tail}%(echo %%package sub)\nSummary: sub\n"),
            format!("{head}{tail}%{{?foo:%pack%{{nil}}age sub}}\nSummary: sub\n"),
            format!("{head}{tail}%{{shrink:%pack%{{nil}}age sub}}\nSummary: sub\n"),
            format!("{head}%define subpkg %pack%{{nil}}age sub\n{tail}%subpkg\nSummary: sub\n"),
            format!("{head}%define subpkg clean\\\n%package sub\n{tail}%subpkg\nSummary: sub\n"),
            format!("{head}{tail}demo %{{define:subpkg %package sub}}\n%subpkg\nSummary: sub\n"),
            format!(
                "{head}%define subpkg %package sub\n{tail}%{{expand:%%subpkg}}\nSummary: sub\n"
            ),
            format!("{head}# %{{define:subpkg %package sub}}\n{tail}%subpkg\nSummary: sub\n"),
            format!(
                "{head}# %{{lua:rpm.define(\"subpkg %package sub\")}}\n{tail}%subpkg\nSummary: sub\n"
            ),
            format!("{head}{tail}\n%build\n%{{expand:%%package sub}}\nSummary: sub\n"),
            format!("{head}{tail}\n%files\n%pack%{{nil}}age sub\nSummary: sub\n"),
            format!(
                "{head}%global x %{{lua:rpm.define(\"subpkg %package sub\")}}\n{tail}%subpkg\nSummary: sub\n"
            ),
            format!("{head}{tail}%{{frobnicate:%%package sub}}\nSummary: sub\n"),
            format!(
                "{head}%def%{{nil}}{} subpkg %package sub\n{tail}%subpkg\nSummary: sub\n",
                concat!("in", "e")
            ),
        ] {
            let error = parse_spec(&spec).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{spec:?}: {error}"
            );
        }
        // Inert or represented forms still parse: case-variant
        // builtins and %dnl definitions are literal in stock, a
        // midline transforming builtin in a tag value cannot
        // form a header, and an include is represented as an
        // input plus the include flag consumers refuse on.
        for spec in [
            format!("{head}{tail}%{{EXPAND:%%package sub}}\n"),
            format!("{head}%dnl %{{define:subpkg %package sub}}\n{tail}%subpkg\n"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: %{lower:HELLO}\nLicense: MIT\n\
             \n%description\ndemo\n"
                .to_owned(),
            format!("{head}%bcond_with foo\n%if %{{with foo}}\nBuildArch: noarch\n%endif\n{tail}"),
        ] {
            parse_spec(&spec).unwrap();
        }
        for spec in [
            format!("{head}%include other.specpart\n{tail}"),
            format!("{head}{tail}%include other.specpart\n"),
            format!("{head}{tail}\n%files\n%include other.specpart\n"),
            format!("{head}%if 1\n%include other.specpart\n%endif\n{tail}"),
            format!("{head}{tail}  %include other.specpart\n"),
            format!("{head}%define inc %include other.specpart\n{tail}%inc\n"),
            format!("{head}# %{{define:inc %include other.specpart}}\n{tail}%inc\n"),
        ] {
            let summary = parse_spec(&spec).unwrap();
            assert!(summary.include_present, "{spec:?}");
        }
        let summary = parse_spec(&format!("{head}{tail}")).unwrap();
        assert!(!summary.include_present);
    }
    const HEAD: &str = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n";

    fn preamble_item(tag: Tag, value: TagValue) -> PreambleItem {
        PreambleItem {
            tag,
            qualifiers: Vec::new(),
            lang: None,
            value,
            data: (),
        }
    }

    #[test]
    fn non_ascii_dependency_lines_refuse() {
        // Dependency values with non-ASCII characters refuse
        // before the parser, in plain, qualified, and
        // backslash-continued forms, and on trigger lines.
        for source in [
            format!("{HEAD}BuildRequires: café\n"),
            format!("{HEAD}Requires(post): café\n"),
            format!("{HEAD}BuildRequires: gcc \\\ncafé\n"),
            format!("{HEAD}%triggerin -- café\n"),
            format!("{HEAD}PreReq: café\n"),
            format!("{HEAD}PreReq(post): café\n"),
            format!("{HEAD}Requires.x86_64: café\n"),
            format!("{HEAD}%filetriggerin -- café\n"),
            format!("{HEAD}%transfiletriggerin\t--\tcafé\n"),
            format!("{HEAD}Requires((post)): café\n"),
        ] {
            let error = parse_spec(&source).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("spec dependency contains non-ASCII characters"),
                "{source:?}: {error}"
            );
        }
        // Every tag on the shared list guards, plain and
        // qualified, so no alias reaches the parser
        // unguarded.
        for tag in DEPENDENCY_TAGS {
            for source in [
                format!("{HEAD}{tag}: café\n"),
                format!("{HEAD}{tag}(post): café\n"),
                format!("{HEAD}{tag}.x86_64: café\n"),
            ] {
                let error = parse_spec(&source).unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("spec dependency contains non-ASCII characters"),
                    "{source:?}: {error}"
                );
            }
        }
        // Non-dependency text, a dependency word without its
        // colon, a continued non-dependency line, and an ASCII
        // trigger are not dependency input to that guard.
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: café\nLicense: MIT\n".to_owned(),
            format!("{HEAD}Requires(foo) café\n"),
            format!("{HEAD}PreReq(foo) café\n"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo \\\ncafé\nLicense: MIT\n".to_owned(),
            format!("{HEAD}BuildRequires: gcc\nCustom: café\n"),
            format!("{HEAD}\n%triggerin -- demo\n/bin/true\n"),
        ] {
            parse_spec(&source).unwrap();
        }
    }

    #[test]
    fn nesting_bounds_are_exact() {
        // Each bound refuses past 512 and accepts exactly 512:
        // macro nesting, conditional nesting, and rich
        // dependency parentheses.
        let at_bound = [
            format!("{HEAD}# {}{}\n", "%{".repeat(512), "}".repeat(512)),
            format!("{HEAD}{}{}", "%if 1\n".repeat(512), "%endif\n".repeat(512)),
            format!(
                "{HEAD}BuildRequires: {}foo{}\n",
                "(".repeat(512),
                ")".repeat(512)
            ),
            format!(
                "{HEAD}%triggerin -- {}foo >= 1{}\necho hi\n",
                "(".repeat(512),
                ")".repeat(512)
            ),
        ];
        for source in at_bound {
            // Conditional and rich-dependency nesting recurse
            // in the parser; a test thread stack is smaller
            // than the bound needs.
            std::thread::Builder::new()
                .stack_size(64 * 1024 * 1024)
                .spawn(move || parse_spec(&source).unwrap())
                .unwrap()
                .join()
                .unwrap();
        }
        let past_bound = [
            format!("{HEAD}# {}\n", "%{".repeat(513)),
            format!("{HEAD}%%\n# {}\n", "%{".repeat(513)),
            format!("{HEAD}{}", "%if 1\n".repeat(513)),
            format!(
                "{HEAD}BuildRequires: {}foo{}\n",
                "(".repeat(513),
                ")".repeat(513)
            ),
            // Parentheses accumulate across a continued
            // dependency value and across an unclosed one.
            format!("{HEAD}BuildRequires: foo \\\n{}bar\n", "(".repeat(600)),
            format!(
                "{HEAD}BuildRequires: {}foo\n{}bar\n",
                "(".repeat(300),
                "(".repeat(300)
            ),
            // A trigger header dependency recurses in the
            // parser like a tag value.
            format!(
                "{HEAD}%triggerin -- {}foo >= 1{}\necho hi\n",
                "(".repeat(513),
                ")".repeat(513)
            ),
        ];
        for source in &past_bound {
            let error = parse_spec(source).unwrap_err();
            assert!(
                error.to_string().contains("macro nesting past 512"),
                "{error}"
            );
        }
        // Escaped percents, closers, and parentheses outside a
        // dependency value in declaration position do not nest.
        for source in [
            format!("{HEAD}# {}\n", "%%{".repeat(600)),
            format!("{HEAD}# {}\n", "x%%{".repeat(600)),
            format!("{HEAD}# {}\n", "%a".repeat(600)),
            format!("{HEAD}# {}\n", "a{".repeat(600)),
            format!(
                "{HEAD}# {}{}{}\n",
                "%{".repeat(400),
                "%}".repeat(400),
                "%{".repeat(200)
            ),
            format!(
                "Name: demo\nVersion: 1\nRelease: 1\nSummary: {}foo\nLicense: MIT\n",
                "(".repeat(600)
            ),
            format!("{HEAD}BuildRequires: foo\nCustom: {}bar\n", "(".repeat(600)),
            format!(
                "{HEAD}\n%generate_buildrequires\nRequires: {}foo\n",
                "(".repeat(600)
            ),
            format!(
                "{HEAD}BuildRequires: {}foo{} {}bar{}\n",
                "(".repeat(300),
                ")".repeat(300),
                "(".repeat(300),
                ")".repeat(300)
            ),
            // Description prose does not nest, and neither
            // does a trigger scriptlet body. An indented
            // header opens no section (column-0 only), so
            // it is not prose here; see the nesting-bound
            // tests below.
            format!("{HEAD}%triggerin -- foo\necho {}\n", "(".repeat(600)),
        ] {
            parse_spec(&source).unwrap();
        }
    }

    #[test]
    fn trigger_header_nesting_bound() {
        // Every trigger header form counts its dependency
        // parentheses past the bound and stands at it: the
        // rich forms recurse in the parser, and the file,
        // transfile, and bare forms read the same header
        // shape, so no form is a leaf exemption.
        for section in [
            "trigger",
            "triggerin",
            "triggerprein",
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
        ] {
            let past = format!(
                "{HEAD}%{section} -- {}foo >= 1{}\necho hi\n",
                "(".repeat(513),
                ")".repeat(513)
            );
            assert!(nesting_past_bound(&past), "{section} past bound");
            let error = parse_spec(&past).unwrap_err();
            assert!(
                error.to_string().contains("macro nesting past 512"),
                "{section}: {error}"
            );
            let at = format!(
                "%{section} -- {}foo >= 1{}\n",
                "(".repeat(512),
                ")".repeat(512)
            );
            assert!(!nesting_past_bound(&at), "{section} at bound");
        }
        // Indented and case-variant headers, a subpackage
        // flag, and VT/FF whitespace after the separator
        // read the same dependency.
        for header in [
            "  %triggerin -- ",
            "\t%triggerun -- ",
            "%TriggerIn -- ",
            "%triggerin -n sub -- ",
            "%triggerin --\u{b}",
            "%triggerin --\u{c}",
        ] {
            let past = format!("{header}{}foo >= 1{}\n", "(".repeat(513), ")".repeat(513));
            assert!(nesting_past_bound(&past), "{header:?} past bound");
        }
        // Parentheses the parser does not recurse on do
        // not count: before the separator, with no
        // separator, and in the scriptlet body. An
        // indented `%description` opens no description
        // (section headers are column-0 only), and
        // neither does a VT before it, so the dependency
        // line after either still counts.
        for source in [
            format!(
                "%triggerin {}foo >= 1{} -- bar\n",
                "(".repeat(600),
                ")".repeat(600)
            ),
            format!(
                "%triggerin {}foo >= 1{}\n",
                "(".repeat(600),
                ")".repeat(600)
            ),
            format!("%triggerin -- foo\necho {}\n", "(".repeat(600)),
        ] {
            assert!(!nesting_past_bound(&source), "{source:.60?}");
        }
        for header in ["  %description", "\t%description", "\u{b}%description"] {
            assert!(
                nesting_past_bound(&format!("{header}\nRequires: {}foo\n", "(".repeat(513))),
                "{header:?} indented header counts"
            );
        }
    }

    #[test]
    fn nesting_bound_glued_trigger_and_section_formation() {
        // Glued separator forms read the same rich
        // dependency in the parser as the standalone
        // separator, so the count runs from the first
        // `--` on a trigger-like header line, never from
        // an exact separator split.
        for header in [
            "%triggerin --",
            "%triggerin --- ",
            "%triggerin ---- ",
            "%triggerin-- ",
            "%triggerin--",
            "%triggerin -n sub --",
            "%triggerprein --",
            "%triggerun --- ",
            "%triggerpostun --",
            "%filetriggerin --",
            "%transfiletriggerun --",
            "%triggerin.foo -- ",
            "%triggerin\u{b}-- ",
            "\u{b}%triggerin -- ",
            "%TriggerIn --",
        ] {
            let past = format!("{header}{}foo >= 1{}\n", "(".repeat(513), ")".repeat(513));
            assert!(nesting_past_bound(&past), "{header:?} past bound");
        }
        let at = format!(
            "%triggerin --{}foo >= 1{}\n",
            "(".repeat(512),
            ")".repeat(512)
        );
        assert!(!nesting_past_bound(&at), "glued at bound");
        let error = parse_spec(&format!(
            "{HEAD}%triggerin --{}foo >= 1{}\necho hi\n",
            "(".repeat(513),
            ")".repeat(513)
        ))
        .unwrap_err();
        assert!(
            error.to_string().contains("macro nesting past 512"),
            "{error}"
        );

        // A header the parser does not open ends no
        // declaration: punctuation/VT/FF delimiters, case
        // variants, arguments a no-argument section does
        // not take, bare forms the parser reads as macro
        // statements, argument shapes it drops, and
        // indented headers (column-0 only) all leave the
        // following dependency counting. A section line
        // a declaration continuation consumes -- backslash
        // alone or backslash plus trailing whitespace --
        // opens nothing either.
        for header in [
            "%description.foo",
            "%description:foo",
            "%description\u{b}foo",
            "%description\u{c}foo",
            "%DESCRIPTION",
            "%Description",
            "%FILES",
            "%files.foo",
            "%changelog.foo",
            "%prep.foo",
            "%prep -q",
            "%build -x",
            "%changelog sub",
            "%sourcelist sub",
            "%generate_buildrequires sub",
            "%verifyscript",
            "%trigger",
            "%filetrigger",
            "%transfiletrigger",
            "%description -n",
            "%description -nfoo",
            "%description-nfoo",
            "%sepolicy -nfoo",
            "%sepolicy-nfoo",
            "%description -n sub extra",
            "%description sub extra",
            "%description -- sub",
            "%files -- sub",
            "%pre -z",
            "%post -n sub extra",
            "%triggerin.foo -- foo\necho hi",
            "%TRIGGERIN -- foo\necho hi",
            "%triggerin -z -- foo\necho hi",
            "Summary: foo \\\n%description",
            "BuildRequires: foo \\\n%description",
            "# comment \\\n%description",
            "Summary: foo \\\n%triggerin -- bar\necho hi",
            // A backslash followed by trailing whitespace
            // continues the declaration line the same way,
            // so the consumed section line opens nothing.
            "Summary: foo \\ \n%description",
            "BuildRequires: foo \\ \t\n%description",
            "# comment \\  \n%description",
            "Summary: foo \\ \n%triggerin -- bar\necho hi",
            // Indented section headers are body text:
            // counting runs through them to the later
            // dependency.
            "  %description",
            "\t%description -n sub",
            " %prep",
            "\t%files -n sub",
            "  %changelog",
        ] {
            let past = format!("{header}\nRequires: {}foo\n", "(".repeat(513));
            assert!(nesting_past_bound(&past), "{header:?} past bound");
        }
        // Parentheses accumulate through a fake section
        // and a comment inside a continued dependency.
        let parens = "(".repeat(300);
        assert!(nesting_past_bound(&format!(
            "BuildRequires: {parens}foo \\\n%description.foo {parens}\n"
        )));
        assert!(nesting_past_bound(&format!(
            "BuildRequires: {parens}foo \\\n# {parens}\n"
        )));

        // Proven section shapes end declaration counting:
        // column-0 exact-case name, space/tab delimiter,
        // and the argument shapes the parser opens on.
        for header in [
            "%description",
            "%description sub",
            "%description -n sub",
            "%description-foo",
            "%description -foo",
            "%files -n sub",
            "%files -f list",
            "%files sub -f list",
            "%prep",
            "%build ",
            "%changelog",
            "%generate_buildrequires",
            "%pre -n sub -p /bin/sh",
            "%post sub",
            "%sepolicy sub",
            "%sourcelist",
            "%patchlist",
            "%triggerin -- foo\necho hi",
            "%triggerin -n sub -- foo\necho hi",
            "%filetriggerin -- /usr/bin/foo\necho hi",
        ] {
            let prose = format!("{header}\nRequires: {}foo\n", "(".repeat(600));
            assert!(!nesting_past_bound(&prose), "{header:?} prose");
        }
        // A line that could open a package preamble
        // resumes counting whatever its exact shape, so
        // a package form the parser reads cannot hide a
        // dependency behind description prose.
        for header in [
            "%package sub",
            "%package -z",
            "%package (((foo)))",
            "%package-foo",
        ] {
            let past = format!(
                "%description\nprose\n{header}\nRequires: {}foo\n",
                "(".repeat(513)
            );
            assert!(nesting_past_bound(&past), "{header:?} past bound");
        }
    }

    #[test]
    fn nesting_guard_model_differential() {
        // The guard against the model readings it is built
        // from: quoted, escaped, and mismatched closers
        // cancel nothing in the model span depth, so
        // nesting plain counting under-read refuses past
        // the bound and stands at it.
        for opener in ["%{x:'}'", "%{x:\\}", "%{x:)"] {
            let past = format!("# {}{}\n", opener.repeat(513), "}".repeat(513));
            assert!(nesting_past_bound(&past), "{opener} past bound");
            let at = format!("# {}{}\n", opener.repeat(512), "}".repeat(512));
            assert!(!nesting_past_bound(&at), "{opener} at bound");
        }
        // The plain-counting floor: escaped openers and
        // the `%[...]` form nest for the parser and open
        // no model span, so the guard refuses them past
        // the bound where the model depth alone reads
        // nothing.
        let escaped = format!("# {}{}\n", "\\%{x:".repeat(513), "}".repeat(513));
        assert!(
            opensuse_spec_model::document::macro_spans(&escaped).is_empty(),
            "escaped openers open no model span"
        );
        assert!(nesting_past_bound(&escaped), "escaped past bound");
        assert!(
            !nesting_past_bound(&format!("# {}{}\n", "\\%{x:".repeat(512), "}".repeat(512))),
            "escaped at bound"
        );
        assert!(nesting_past_bound(&format!(
            "# {}{}\n",
            "%[".repeat(513),
            "]".repeat(513)
        )));
        assert!(!nesting_past_bound(&format!(
            "# {}{}\n",
            "%[".repeat(512),
            "]".repeat(512)
        )));
        // Alternating bracket and brace nesting counts
        // cumulatively, as the parser recursion does.
        assert!(nesting_past_bound(&format!(
            "# {}{}\n",
            "%[ %{x:".repeat(257),
            "} ]".repeat(257)
        )));
        assert!(!nesting_past_bound(&format!(
            "# {}{}\n",
            "%[ %{x:".repeat(256),
            "} ]".repeat(256)
        )));
        // An exotic-fallback span is shallow nesting, not
        // past the bound: its boundary only reads longer,
        // so the counted depth never under-reads, and the
        // guard does not refuse a form the parser handles
        // at depth one.
        let repeated = "'{'".repeat(100);
        let exotic = format!("# %{{expand:{repeated}'}} ; echo '}}\n");
        assert!(
            opensuse_spec_model::document::macro_spans(&exotic)
                .iter()
                .any(|span| !span.exact),
            "exotic fallback span"
        );
        assert!(!nesting_past_bound(&exotic), "exotic shallow");
        // Conditional classification is exact: every
        // opener form and an indented opener count, a
        // case variant and a prefixed unknown open
        // nothing, `%endiffoo` closes nothing, and a
        // branch carries no depth.
        for opener in ["%if 1\n", "%ifarch x86_64\n", "%ifos linux\n", "  %if 1\n"] {
            assert!(nesting_past_bound(&opener.repeat(513)), "{opener:?} past");
            assert!(!nesting_past_bound(&opener.repeat(512)), "{opener:?} at");
        }
        for inert in ["%IF 1\n", "%iffoo 1\n", "%else\n", "%elif 1\n"] {
            assert!(!nesting_past_bound(&inert.repeat(600)), "{inert:?} inert");
        }
        assert!(nesting_past_bound(&"%if 1\n%endiffoo\n".repeat(513)));
        assert!(!nesting_past_bound(&"%if 1\n%endif\n".repeat(600)));
        // Section formation for the parenthesis count is
        // the proven parser shape: `%description` ends
        // declaration counting, a could-open `%package`
        // line resumes it, and `%end`/`%preparation` are
        // no section boundary, so counting runs through
        // them.
        let parens = "(".repeat(300);
        assert!(!nesting_past_bound(&format!(
            "BuildRequires: {parens}\n%description\nRequires: {parens}\n"
        )));
        assert!(nesting_past_bound(&format!(
            "%Package\nBuildRequires: {}\n",
            "(".repeat(513)
        )));
        for not_section in ["%end", "%preparation"] {
            assert!(
                nesting_past_bound(&format!(
                    "BuildRequires: {parens} \\\n{not_section}\n{parens}\n"
                )),
                "{not_section} no boundary"
            );
        }
        // Refusal preserved through `parse_spec` for the
        // model-depth and floor readings alike.
        for source in [
            format!("{HEAD}# {}{}\n", "%{x:'}'".repeat(513), "}".repeat(513)),
            format!("{HEAD}# {}{}\n", "\\%{x:".repeat(513), "}".repeat(513)),
        ] {
            let error = parse_spec(&source).unwrap_err();
            assert!(
                error.to_string().contains("macro nesting past 512"),
                "{error}"
            );
        }
    }

    #[test]
    fn conditional_package_merge_sources() {
        // The summary ORs the AST conditional flag with the
        // literal scan header flag. A conditional %package in
        // declaration position is a parser error, so it never
        // reaches the merge; after a section body the AST
        // surfaces the package unconditional and the scan
        // marks it. The two operands are never both true
        // through parse_spec.
        let error = parse_spec(&format!(
            "{HEAD}%if 0\n%package sub\nSummary: sub\n%endif\n"
        ))
        .unwrap_err();
        assert!(error.to_string().contains("rpmspec/E"), "{error}");
        let summary = parse_spec(&format!(
            "{HEAD}\n%description\ndemo\n%if 0\n%package sub\nSummary: sub\n%endif\n"
        ))
        .unwrap();
        assert!(summary.packages.is_empty());
    }

    #[test]
    fn modelled_tags_and_sections_are_carried() {
        let summary = parse_spec(&format!(
            "{HEAD}BuildConflicts: gcc < 12, make\nIcon: demo.png\n\
             Source: demo.tar\nPatch: fix.patch\nSource0: a.tar\nSource5: b.tar\n\
             NoSource0: 5\nPatch2: c.patch\nNoPatch2: 0\nCustomTag: 0\n"
        ))
        .unwrap();
        assert_eq!(
            summary.build_conflicts,
            [
                Dependency {
                    name: "gcc".into(),
                    constraint: Some("< 12".into())
                },
                Dependency {
                    name: "make".into(),
                    constraint: None
                },
            ]
        );
        assert_eq!(
            summary.inputs,
            [
                SpecInput {
                    label: "Icon".into(),
                    value: "demo.png".into()
                },
                SpecInput {
                    label: "Source".into(),
                    value: "demo.tar".into()
                },
                SpecInput {
                    label: "Patch".into(),
                    value: "fix.patch".into()
                },
                SpecInput {
                    label: "Source0".into(),
                    value: "a.tar".into()
                },
                SpecInput {
                    label: "Source5".into(),
                    value: "b.tar".into()
                },
                SpecInput {
                    label: "Patch2".into(),
                    value: "c.patch".into()
                },
            ]
        );
        // The numbered exclusion forms name their number in the
        // tag; an unknown tag is metadata, not an exclusion.
        assert_eq!(summary.excluded_sources, [0]);
        assert_eq!(summary.excluded_patches, [2]);

        let summary = parse_spec(&format!(
            "{HEAD}%include a.specpart\n%include b.specpart\n\n\
             %sourcelist\na.tar\nb.tar\n\n%patchlist\nx.patch\ny.patch\n"
        ))
        .unwrap();
        assert_eq!(
            summary
                .inputs
                .iter()
                .map(|input| input.label.as_str())
                .collect::<Vec<_>>(),
            [
                "include0",
                "include1",
                "sourcelist0",
                "sourcelist1",
                "patchlist0",
                "patchlist1"
            ]
        );

        let error = parse_spec(&format!("{HEAD}%foo\n")).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("bare top-level macro statement not supported: %foo"),
            "{error}"
        );
    }

    #[test]
    fn bare_macro_statements_modelled_metadata_and_guards() {
        // Conditional-define guards in the represented
        // spelling, a value guard whose macro is used as a
        // %files path, and the system metadata macros expand
        // to runtime metadata or a stored value: none of them
        // declares build inputs, packages, or identity, so
        // the summary carries the literal declaration and no
        // parser warning for the modelled lines.
        for spec in [
            format!(
                "%{{!?_udevrulesdir: %global _udevrulesdir %(pkg-config --variable=udevdir udev)/rules.d }}\n{HEAD}%{{?systemd_requires}}\n%files\n%{{_udevrulesdir}}/90-demo.rules\n"
            ),
            format!("{HEAD}%systemd_requires\n"),
            format!("{HEAD}%{{systemd_requires}}\n"),
            format!("{HEAD}%{{?perl_requires}}\n"),
            format!("{HEAD}%define demo_requires() Requires: demo-lib\n%demo_requires\n"),
            format!(
                "{HEAD}%define demo_requires() Requires: demo-lib \\\nProvides: demo-abi\n%{{demo_requires}}\n"
            ),
            format!("{HEAD}%{{define:demo_requires Requires: demo-lib}}\n%{{?demo_requires}}\n"),
            format!("{HEAD}%{{?with_demo:Requires: demo-lib}}\n"),
            format!(
                "{HEAD}%package sub\nSummary: sub\n%{{?systemd_requires}}\nBuildArch: noarch\n"
            ),
            format!(
                "{HEAD}%package sub\nSummary: sub\n%{{!?_unitdir: %global _unitdir /usr/lib/systemd/system }}\nBuildArch: noarch\n"
            ),
            format!(
                "{HEAD}%if 1\n%define demo_requires() Requires: demo-lib\n%endif\n%{{?demo_requires}}\n"
            ),
            format!(
                "%global _unitdir %(pkg-config --variable=systemdsystemunitdir systemd)\n{HEAD}%files\n%{{_unitdir}}/demo.service\n"
            ),
            format!("{HEAD}%if 1\n%{{?systemd_requires}}\n%endif\n"),
            format!(
                "{HEAD}%package sub\nSummary: sub\n%define demo_requires() Requires: demo-lib\n%demo_requires\n"
            ),
            format!(
                "{HEAD}%define demo_lib demo-lib\n%define demo_requires() Requires: %{{demo_lib}}\n%demo_requires\n"
            ),
            format!(
                "{HEAD}%define demo_dir %(echo /usr/lib)\n%{{!?other_dir:%global other_dir %{{demo_dir}}/demo}}\n"
            ),
        ] {
            let summary = parse_spec(&spec).unwrap();
            assert_eq!(summary.name, "demo", "{spec:?}");
            assert!(
                summary.warnings.is_empty(),
                "{spec:?}: {:?}",
                summary.warnings
            );
        }
        let summary = parse_spec(&format!(
            "%{{!?perl_requires:%define perl_requires() Requires: perl = %{{perl_version}}}}\n{HEAD}BuildRequires: perl\n%{{perl_requires}}\n"
        ))
        .unwrap();
        assert_eq!(
            summary.build_requires,
            [Dependency {
                name: "perl".into(),
                constraint: None
            }]
        );
    }

    #[test]
    fn bare_macro_statements_unmodelled_expansions_refuse() {
        // A bare statement whose expansion the summary cannot
        // prove is runtime metadata or a stored definition
        // fails closed: unknown and package-generating
        // macros, generation forms, declaration tags in a
        // definition or conditional value, arguments, and a
        // modelled name redefined or undefined in the spec.
        for spec in [
            format!("{HEAD}%python_subpackages\n"),
            format!("{HEAD}%{{expand:Requires: demo-lib}}\n"),
            format!("{HEAD}%{{lua:print(1)}}\n"),
            format!("{HEAD}%(echo Requires: demo-lib)\n"),
            format!("{HEAD}%define demo_deps() BuildRequires: demo-lib\n%demo_deps\n"),
            format!(
                "{HEAD}%{{!?demo_deps:%define demo_deps() BuildRequires: demo-lib}}\n%demo_deps\n"
            ),
            format!("{HEAD}%{{?with_demo:BuildRequires: demo-lib}}\n"),
            format!("{HEAD}%define demo_deps() Requires: %(echo demo-lib)\n%demo_deps\n"),
            format!("{HEAD}%define demo_deps() Requires: %{{demo_lib arg}}\n%demo_deps\n"),
            format!(
                "{HEAD}%define demo_deps() Requires: demo-lib\n%define demo_deps() BuildRequires: demo-lib\n%demo_deps\n"
            ),
            format!("{HEAD}%undefine systemd_requires\n%{{?systemd_requires}}\n"),
            format!(
                "{HEAD}# %define systemd_requires BuildRequires: demo-lib\n%{{?systemd_requires}}\n"
            ),
            format!("{HEAD}%{{systemd_requires arg}}\n"),
            format!("{HEAD}%{{!?demo_dir:%define other_dir /usr/lib}}\n"),
            format!("{HEAD}%{{!?demo_dir:%global demo_dir %{{define:evil BuildRequires: x}}}}\n"),
            format!("{HEAD}%{{!?demo_dir:%global demo_dir %{{lua:return 1}}}}\n"),
            format!("{HEAD}%define demo_dir /usr/lib/demo\n%demo_dir\n"),
            format!(
                "{HEAD}%if 1\n%define demo_requires() Requires: demo-lib\n%endif\n%demo_requires\n"
            ),
            format!("{HEAD}%{{!?demo_dir:%global demo_dir %(echo %{{define:evil x}})}}\n"),
            format!("{HEAD}%{{!?demo_dir:%global demo_dir %package sub}}\n"),
            format!(
                "{HEAD}%define demo_lib %(echo demo-lib)\n%define demo_requires() Requires: %{{demo_lib}}\n%demo_requires\n"
            ),
            format!("{HEAD}%define systemd_requires /usr/lib\n%{{?systemd_requires}}\n"),
            format!("{HEAD}%demo_requires\n%define demo_requires() %include foo\n"),
            format!("{HEAD}%dnl %define demo_requires() %include foo\n%demo_requires\n"),
            format!("{HEAD}# %define demo_requires() %include foo\n%demo_requires\n"),
        ] {
            let error = parse_spec(&spec).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{spec:?}: {error}"
            );
        }
        // A statement inside a package body is outside the
        // modelled placement and refuses, never a summary
        // that silently drops the generated set.
        assert!(
            parse_spec(&format!(
                "{HEAD}%package sub\nSummary: sub\n%python_subpackages\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn macro_family_shapes_parse_and_exotic_refuse() {
        // Systemd scriptlet, ruby and python dependency
        // macros, and the stored-definition python build
        // set statement expand to shell, dependency text,
        // or a definition, never a package.
        let ruby = parse_spec(&format!(
            "{HEAD}BuildRequires: %{{ruby >= 2.0}}\nBuildRequires: %{{rubygem gem2rpm}}\n%description\nx\n"
        ))
        .unwrap();
        assert_eq!(
            ruby.build_requires
                .iter()
                .map(|dep| dep.name.as_str())
                .collect::<Vec<_>>(),
            ["%{ruby >= 2.0}", "%{rubygem gem2rpm}"]
        );
        for spec in [
            format!(
                "{HEAD}%description\nx\n%preun\n%{{systemd_user_preun plasma-kwin_wayland.service}}\n"
            ),
            format!(
                "{HEAD}BuildRequires: %{{ruby >= 2.0}}\nBuildRequires: %{{rubygem gem2rpm}}\n%description\nx\n"
            ),
            format!(
                "{HEAD}BuildRequires: %{{python_module foo >= 1}}\n%description\nx\n"
            ),
            "%{?sle15_python_module_pythons}\nName: python-demo\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\nBuildRequires: %{python_module foo}\n%description\nx\n"
                .to_string(),
        ] {
            let summary = parse_spec(&spec).unwrap();
            assert!(summary.warnings.is_empty(), "{spec:?}: {:?}", summary.warnings);
        }
        // Exotic arguments and a spec-redefined family name
        // keep the fail-closed refusal.
        for spec in [
            format!("{HEAD}BuildRequires: %{{ruby %package sub}}\n"),
            format!("{HEAD}%description\nx\n%preun\n%{{systemd_user_preun $(echo x)}}\n"),
            format!("%define ruby(x) %package sub \\\n%description sub\n{HEAD}%{{ruby >= 2.0}}\n"),
            format!(
                "%define sle15_python_module_pythons %package sub\n{HEAD}%{{?sle15_python_module_pythons}}\n"
            ),
        ] {
            assert!(parse_spec(&spec).is_err(), "{spec:?}");
        }
    }

    #[test]
    fn python_subpackages_derive_from_explicit_flavors() {
        let inputs = MacroFamilyInputs::from_macro_values(
            Some("python311 python312 python313"),
            Some("python313"),
        );
        let spec = "Name: python-demo\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\nBuildArch: noarch\n%python_subpackages\n%description\nx\n";
        let summary = parse_spec_with_macro_inputs(spec, &inputs).unwrap();
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            [
                "python-demo",
                "python311-demo",
                "python312-demo",
                "python313-demo"
            ]
        );
        assert!(
            summary
                .packages
                .iter()
                .all(|package| package.build_arch == ["noarch"] && !package.conditional)
        );
        // No flavor inputs and no spec definition: refuse,
        // never guess the build set.
        assert!(parse_spec(spec).is_err());
        // A literal spec definition is an explicit input;
        // skip definitions exclude flavors.
        let summary = parse_spec(
            "%define pythons python311 python313\n%define skip_python311 1\nName: python3-demo\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\n%python_subpackages\n%description\nx\n",
        );
        // python3- main name without a primary flavor
        // refuses even with a build set.
        assert!(summary.is_err());
        let summary = parse_spec(
            "%define pythons python311 python313\n%define primary_python python313\n%define skip_python311 1\nName: python3-demo\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\n%python_subpackages\n%description\nx\n",
        )
        .unwrap();
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            ["python3-demo"]
        );
        // A literal subpackage beside the statement is
        // outside the model.
        assert!(
            parse_spec_with_macro_inputs(
                "Name: python-demo\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\n%python_subpackages\n%package devel\nSummary: d\n%description\nx\n",
                &inputs,
            )
            .is_err()
        );
    }

    #[test]
    fn macro_family_provenance_and_placement_refuse() {
        // Skip provenance the derivation cannot represent,
        // a stored-definition pythons statement ahead of
        // caller inputs, and a %python_subpackages outside
        // the modelled top-level bare statement all refuse
        // instead of generating the wrong set.
        let inputs =
            MacroFamilyInputs::from_macro_values(Some("python311 python313"), Some("python313"));
        let python_head = "Name: python-demo\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\n";
        for spec in [
            format!(
                "%{{!?skip_python311:%define skip_python311 1}}\n{python_head}%python_subpackages\n%description\nx\n"
            ),
            format!(
                "# %define skip_python311 1\n{python_head}%python_subpackages\n%description\nx\n"
            ),
            format!(
                "%{{?sle15_python_module_pythons}}\n{python_head}%python_subpackages\n%description\nx\n"
            ),
            format!("{python_head}%python_subpackages foo\n%description\nx\n"),
            format!("{python_head}%description\nx\n%if 1\n%python_subpackages\n%endif\n"),
            format!("{python_head}%package sub\nSummary: sub\n%python_subpackages\n"),
            format!(
                "%define helper Summary: %python_subpackages\n{python_head}%helper\n%description\nx\n"
            ),
            format!(
                "%define helper Summary: %{{?sle15_python_module_pythons}}\n{python_head}%helper\n%python_subpackages\n%description\nx\n"
            ),
            "%python_subpackages\nName: python-demo\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\n%description\nx\n"
                .to_owned(),
            format!(
                "{python_head}%python_subpackages\nBuildArch: noarch\n%description\nx\n"
            ),
        ] {
            assert!(
                parse_spec_with_macro_inputs(&spec, &inputs).is_err(),
                "{spec:?}"
            );
        }
        // A caller-environment skip the inputs do not
        // account for refuses rather than generating the
        // skipped flavor.
        assert!(
            parse_spec_for_arch_and_inputs(
                &format!("{python_head}%python_subpackages\n%description\nx\n"),
                None,
                &["skip_python311".to_owned()],
                &inputs,
            )
            .is_err()
        );
        // An accounted caller skip excludes its flavor.
        let accounted =
            MacroFamilyInputs::from_macro_values(Some("python311 python313"), Some("python313"))
                .with_skip_states([("skip_python311".to_owned(), true)]);
        let summary = parse_spec_for_arch_and_inputs(
            &format!("{python_head}%python_subpackages\n%description\nx\n"),
            None,
            &["skip_python311".to_owned()],
            &accounted,
        )
        .unwrap();
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            ["python-demo", "python313-demo"]
        );
        // A literal pythons definition after the stored
        // statement is proven effective and derives; a
        // changelog mention is not macro-expanded.
        let summary = parse_spec(&format!(
            "%{{?sle15_python_module_pythons}}\n%define pythons python311 python313\n{python_head}%python_subpackages\n%description\nx\n%changelog\n* Mon Jan  1 2024 a@example.com\n- mention %python_subpackages\n"
        ))
        .unwrap();
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            ["python-demo", "python311-demo", "python313-demo"]
        );
    }

    #[test]
    fn macro_family_position_and_inert_mentions() {
        let inputs =
            MacroFamilyInputs::from_macro_values(Some("python311 python313"), Some("python313"));
        let python_head = "Name: python-demo\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\n";
        // A caller skip the inputs do not account for is
        // settled only by the spec state before the
        // statement: a definition after it leaves the
        // caller state standing there and refuses, a
        // definition or undefine before it settles it.
        for spec in [
            format!(
                "{python_head}%python_subpackages\n%define skip_python311 1\n%description\nx\n"
            ),
            format!(
                "{python_head}%python_subpackages\n%if 1\n%define skip_python311 1\n%endif\n%description\nx\n"
            ),
        ] {
            assert!(
                parse_spec_for_arch_and_inputs(
                    &spec,
                    None,
                    &["skip_python311".to_owned()],
                    &inputs,
                )
                .is_err(),
                "{spec:?}"
            );
        }
        let summary = parse_spec_for_arch_and_inputs(
            &format!(
                "%undefine skip_python311\n{python_head}%python_subpackages\n%description\nx\n"
            ),
            None,
            &["skip_python311".to_owned()],
            &inputs,
        )
        .unwrap();
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            ["python-demo", "python311-demo", "python313-demo"]
        );
        // Final state before the statement stands: an
        // undefine clears a definition and the caller
        // value, a later definition overwrites an earlier
        // one, and an accounted caller skip cleared by a
        // spec undefine excludes nothing.
        let summary = parse_spec_with_macro_inputs(
            &format!(
                "%define skip_python311 1\n%undefine skip_python311\n{python_head}%python_subpackages\n%description\nx\n"
            ),
            &inputs,
        )
        .unwrap();
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            ["python-demo", "python311-demo", "python313-demo"]
        );
        let accounted =
            MacroFamilyInputs::from_macro_values(Some("python311 python313"), Some("python313"))
                .with_skip_states([("skip_python311".to_owned(), true)]);
        let summary = parse_spec_for_arch_and_inputs(
            &format!(
                "%undefine skip_python311\n{python_head}%python_subpackages\n%description\nx\n"
            ),
            None,
            &["skip_python311".to_owned()],
            &accounted,
        )
        .unwrap();
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            ["python-demo", "python311-demo", "python313-demo"]
        );
        let summary = parse_spec(
            "%define pythons python312\n%define pythons python311 python313\nName: python-demo\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\n%python_subpackages\n%description\nx\n",
        )
        .unwrap();
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            ["python-demo", "python311-demo", "python313-demo"]
        );
        // A spec undefine of pythons clears the caller
        // build set instead of falling back to it.
        assert!(
            parse_spec_with_macro_inputs(
                &format!("%undefine pythons\n{python_head}%python_subpackages\n%description\nx\n"),
                &inputs,
            )
            .is_err()
        );
        // Inert mentions stand: comment text, a stored
        // definition body, a mention embedded in a section
        // body, and a changelog definition construct.
        for spec in [
            format!(
                "# %python_subpackages generates flavors\n{python_head}%python_subpackages\n%description\nx\n"
            ),
            format!("# %{{python_subpackages}}\n{HEAD}%description\nx\n"),
            format!(
                "%define helper %python_subpackages\n{python_head}%python_subpackages\n%description\nx\n"
            ),
            format!(
                "{python_head}%python_subpackages\n%description\nUses %python_subpackages here\n%post\necho %python_subpackages\n"
            ),
            format!(
                "{python_head}%python_subpackages\n%description\nx\n%changelog\n* Mon Jan  1 2024 a@example.com\n- %define pythons python312\n- mention %python_subpackages\n"
            ),
        ] {
            let summary = parse_spec_with_macro_inputs(&spec, &inputs).unwrap();
            assert!(
                summary.warnings.is_empty(),
                "{spec:?}: {:?}",
                summary.warnings
            );
        }
        // An expanding definition body, a negated comment
        // form, and a bare shape in a section body still
        // refuse.
        for spec in [
            format!(
                "%global helper %python_subpackages\n{python_head}%python_subpackages\n%description\nx\n"
            ),
            format!("# %{{!?x:%python_subpackages}}\n{HEAD}%description\nx\n"),
            format!(
                "{python_head}%python_subpackages\n%description\nx\n%files\n%python_subpackages\n"
            ),
        ] {
            assert!(
                parse_spec_with_macro_inputs(&spec, &inputs).is_err(),
                "{spec:?}"
            );
        }
        // A scriptlet, stored-definition, or subpackage
        // family invocation in dependency position refuses
        // instead of mangling into summary atoms.
        for spec in [
            format!("{HEAD}BuildRequires: %{{systemd_post demo.service}}\n%description\nx\n"),
            format!("{HEAD}BuildRequires: %systemd_post demo.service\n%description\nx\n"),
            format!("{HEAD}BuildRequires: %{{ldconfig_scriptlets -n demo}}\n%description\nx\n"),
            format!("{HEAD}BuildRequires: %{{sle15_python_module_pythons}}\n%description\nx\n"),
            format!(
                "{HEAD}%description\nx\n%triggerin -- %{{systemd_post demo.service}}\necho hi\n"
            ),
            format!("{HEAD}Provides: %{{systemd_post demo.service}}\n%description\nx\n"),
        ] {
            assert!(parse_spec(&spec).is_err(), "{spec:?}");
        }
        // `%ldconfig_scriptlets` bare and braced at the top
        // level, conditional included, models with no
        // warning; another family bare at the top level is
        // the wrong position and refuses.
        for spec in [
            format!("{HEAD}%ldconfig_scriptlets -n demo\n%description\nx\n"),
            format!("{HEAD}%{{ldconfig_scriptlets -n demo}}\n%description\nx\n"),
            format!("{HEAD}%if 1\n%ldconfig_scriptlets -n demo\n%endif\n%description\nx\n"),
        ] {
            let summary = parse_spec(&spec).unwrap();
            assert!(
                summary.warnings.is_empty(),
                "{spec:?}: {:?}",
                summary.warnings
            );
            assert_eq!(summary.package_names().collect::<Vec<_>>(), ["demo"]);
        }
        for spec in [
            format!("{HEAD}%systemd_post demo.service\n%description\nx\n"),
            format!("{HEAD}%python_module foo\n%description\nx\n"),
            format!("{HEAD}%if 1\n%systemd_post demo.service\n%endif\n%description\nx\n"),
        ] {
            assert!(parse_spec(&spec).is_err(), "{spec:?}");
        }
    }

    #[test]
    fn macro_family_inner_refs_and_projection_shapes() {
        // Inner references are judged against tracked
        // definitions and caller overrides; continuation,
        // defined-after-use, trigger-header, colon, path,
        // and flag=value shapes project or model cleanly.
        for spec in [
            format!(
                "%define evil foo \\\n%package sub\n{HEAD}BuildRequires: %{{python_module %{{evil}}}}\n"
            ),
            format!(
                "%define evil foo \\\n%package sub\n{HEAD}%description\nx\n%preun\n%{{systemd_post %{{evil}}.service}}\n"
            ),
        ] {
            assert!(parse_spec(&spec).is_err(), "{spec:?}");
        }
        assert!(
            parse_spec_for_arch_and_inputs(
                &format!("{HEAD}BuildRequires: %{{python_module %{{evil}}}}\n"),
                None,
                &["evil".to_owned()],
                &MacroFamilyInputs::default(),
            )
            .is_err()
        );
        let summary = parse_spec(&format!(
            "{HEAD}BuildRequires: foo, \\\n%{{python_module bar}}\nBuildRequires: %{{ruby:>= 2.0}}\n"
        ))
        .unwrap();
        assert_eq!(
            summary
                .build_requires
                .iter()
                .map(|dep| dep.name.as_str())
                .collect::<Vec<_>>(),
            ["foo", "%{python_module bar}", "%{ruby:>= 2.0}"]
        );
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        // A family name defined after its use still stands
        // for the family at the use.
        let spec = format!(
            "{HEAD}BuildRequires: %{{python_module foo}}\n%define python_module(x) python3-%1\n"
        );
        let summary = parse_spec(&spec).unwrap();
        assert_eq!(summary.build_requires[0].name, "%{python_module foo}");
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        for spec in [
            format!(
                "{HEAD}BuildRequires: %{{python_module %{{name}}}}\n%description\nx\n%preun\n%{{systemd_post %{{name}}.service}}\n"
            ),
            format!("{HEAD}%description\nx\n%triggerin -- %{{python_module foo}}\necho hi\n"),
            format!(
                "{HEAD}%description\nx\n%pre\n%{{tmpfiles_create_package %{{_tmpfilesdir}}/demo.conf}}\n%preun\n%{{sysusers_create_package %{{_sysusersdir}}/demo.conf}}\n"
            ),
            format!(
                "{HEAD}%description\nx\n%post\n%{{systemd_post --preset-mode=enable-only demo.service}}\n"
            ),
            format!(
                "%define suffix 4\n{HEAD}%description\nx\n%post\n%{{systemd_post demo%{{suffix}}.service}}\n"
            ),
            format!(
                "{HEAD}Requires(post): %{{python_module foo}}\n%package sub\nSummary: sub\nRequires: bar, \\\n%{{python_module baz}}\n"
            ),
        ] {
            let summary = parse_spec(&spec).unwrap();
            assert!(
                summary.warnings.is_empty(),
                "{spec:?}: {:?}",
                summary.warnings
            );
        }
    }

    #[test]
    fn conditional_scriptlet_branches_parse() {
        // The curl shape: scriptlet sections in one
        // conditional branch, the ldconfig scriptlet macro
        // in the other. The summary is the union and the
        // literal package stands.
        let summary = parse_spec(&format!(
            "{HEAD}%package -n libdemo4\nSummary: l\n%description -n libdemo4\nl\n%if 0%{{?sle_version}} < 150400\n%post -n libdemo4 -p /sbin/ldconfig\n%postun -n libdemo4 -p /sbin/ldconfig\n%else\n%ldconfig_scriptlets -n libdemo%{{?psuffix}}4\n%endif\n%files -n libdemo4\n%{{_libdir}}/libdemo.so.4\n"
        ))
        .unwrap();
        assert_eq!(
            summary.package_names().collect::<Vec<_>>(),
            ["demo", "libdemo4"]
        );
        // An unmatched closer is not projected away.
        assert!(parse_spec(&format!("{HEAD}%description\nx\n%post\necho x\n%endif\n")).is_err());
    }

    #[test]
    fn rich_dependencies_and_operators_render() {
        let summary = parse_spec(&format!(
            "{HEAD}BuildRequires: (a with b)\nBuildRequires: (a without b)\n\
             BuildRequires: (a if b)\nBuildRequires: (a if b else c)\n\
             BuildRequires: (a unless b)\nBuildRequires: (a unless b else c)\n\
             BuildRequires: a <= 1\nBuildRequires: b = 2\nBuildRequires: c > 3\n\
             BuildRequires: d != 4\n"
        ))
        .unwrap();
        assert_eq!(
            summary.build_requires,
            [
                Dependency {
                    name: "(a with b)".into(),
                    constraint: None
                },
                Dependency {
                    name: "(a without b)".into(),
                    constraint: None
                },
                Dependency {
                    name: "(a if b)".into(),
                    constraint: None
                },
                Dependency {
                    name: "(a if b else c)".into(),
                    constraint: None
                },
                Dependency {
                    name: "(a unless b)".into(),
                    constraint: None
                },
                Dependency {
                    name: "(a unless b else c)".into(),
                    constraint: None
                },
                Dependency {
                    name: "a".into(),
                    constraint: Some("<= 1".into())
                },
                Dependency {
                    name: "b".into(),
                    constraint: Some("= 2".into())
                },
                Dependency {
                    name: "c".into(),
                    constraint: Some("> 3".into())
                },
                Dependency {
                    name: "d".into(),
                    constraint: Some("!= 4".into())
                },
            ]
        );
    }

    #[test]
    fn conditional_state_does_not_leak() {
        // A package after a closed conditional is unconditional,
        // and a BuildArch after a closed conditional inside a
        // package body is unconditional.
        let summary = parse_spec(&format!(
            "{HEAD}%if 0\nBuildRequires: gcc\n%endif\n%package sub\nSummary: sub\n"
        ))
        .unwrap();
        assert!(!summary.packages[0].conditional);
        let summary = parse_spec(&format!(
            "{HEAD}\n%package sub\n%if 0\nSummary: sub\n%endif\nBuildArch: noarch\n"
        ))
        .unwrap();
        assert_eq!(summary.packages[0].build_arch, ["noarch"]);
        assert!(!summary.packages[0].build_arch_conditional);

        // Conditional BuildArch values mark the main package and
        // the subpackage, across unconditional values between.
        let summary = parse_spec(&format!(
            "{HEAD}%if 0\nBuildArch: noarch\n%endif\nBuildArch: x86_64\n\
             %if 0\nBuildArch: aarch64\n%endif\n\n%package sub\n\
             %if 0\nBuildArch: noarch\n%endif\nBuildArch: x86_64\n\
             %if 0\nBuildArch: aarch64\n%endif\n"
        ))
        .unwrap();
        assert_eq!(summary.build_arch, ["noarch", "x86_64", "aarch64"]);
        assert!(summary.build_arch_conditional);
        assert_eq!(
            summary.packages[0].build_arch,
            ["noarch", "x86_64", "aarch64"]
        );
        assert!(summary.packages[0].build_arch_conditional);

        // A VT-indented conditional BuildArch after the
        // description is not preamble the AST walks; the
        // literal scan still marks the main architecture
        // conditional.
        let summary = parse_spec(&format!(
            "{HEAD}\n%description\ndemo\n\u{b}%if 0\nBuildArch: noarch\n%endif\n"
        ))
        .unwrap();
        assert!(summary.build_arch.is_empty());
        assert!(summary.build_arch_conditional);

        // Arch restrictions inside a package body are ignored
        // there; the main values are carried.
        let summary = parse_spec(&format!(
            "{HEAD}ExcludeArch: s390x\nExclusiveArch: x86_64\n\n%package sub\n\
             ExcludeArch: ppc64le\nExclusiveArch: aarch64\n"
        ))
        .unwrap();
        assert_eq!(summary.exclude_arch, ["s390x"]);
        assert_eq!(summary.exclusive_arch, ["x86_64"]);
    }

    #[test]
    fn package_body_identity_and_os_tags_name_the_tag() {
        for (source, message) in [
            (
                format!("{HEAD}\n%package sub\nName: other\n"),
                "Name: tag inside a %package body duplicates the main package name",
            ),
            (
                format!("{HEAD}\n%package sub\nVersion: 2\n"),
                "unsupported construct: Version: tag inside a %package body",
            ),
            (
                format!("{HEAD}\n%package sub\nRelease: 2\n"),
                "unsupported construct: Release: tag inside a %package body",
            ),
            (
                format!("{HEAD}ExclusiveOS: windows\n"),
                "unsupported construct: ExclusiveOS: tag excludes the Linux target OS",
            ),
            (
                format!("{HEAD}ExcludeOS: linux\n"),
                "unsupported construct: ExcludeOS: tag excludes the Linux target OS",
            ),
        ] {
            let error = parse_spec(&source).unwrap_err();
            assert!(error.to_string().contains(message), "{error}");
        }
    }

    #[test]
    fn macro_forms_render_in_inputs() {
        let summary = parse_spec(&format!(
            "{HEAD}Source0: %name-%version.tar.gz\n\
             Source1: %{{lower:DEMO}}.tar.gz\n\
             Source2: demo%{{!?flavor:-plain}}.tar.gz\n"
        ))
        .unwrap();
        assert_eq!(
            summary
                .inputs
                .iter()
                .map(|input| input.value.as_str())
                .collect::<Vec<_>>(),
            [
                "%name-%version.tar.gz",
                "%{lower:DEMO}.tar.gz",
                "demo%{!?flavor:-plain}.tar.gz"
            ]
        );
    }

    #[test]
    fn tag_names_are_exact() {
        for (tag, name) in [
            (Tag::Source(Some(3)), "Source3"),
            (Tag::Source(None), "Source"),
            (Tag::Patch(Some(2)), "Patch2"),
            (Tag::Patch(None), "Patch"),
            (Tag::NoSource(1), "NoSource1"),
            (Tag::NoPatch(4), "NoPatch4"),
            (Tag::Other("Custom".into()), "Custom"),
            (Tag::Name, "Name"),
            (Tag::Version, "Version"),
            (Tag::Release, "Release"),
            (Tag::Summary, "Summary"),
            (Tag::License, "License"),
            (Tag::URL, "URL"),
            (Tag::Group, "Group"),
            (Tag::Epoch, "Epoch"),
            (Tag::Icon, "Icon"),
            (Tag::Requires, "Requires"),
            (Tag::BuildRequires, "BuildRequires"),
            (Tag::Provides, "Provides"),
            (Tag::Conflicts, "Conflicts"),
            (Tag::Obsoletes, "Obsoletes"),
            (Tag::Recommends, "Recommends"),
            (Tag::Suggests, "Suggests"),
            (Tag::Supplements, "Supplements"),
            (Tag::Enhances, "Enhances"),
            (Tag::BuildConflicts, "BuildConflicts"),
            (Tag::OrderWithRequires, "OrderWithRequires"),
            (Tag::BuildArch, "BuildArch"),
            (Tag::ExclusiveArch, "ExclusiveArch"),
            (Tag::ExcludeArch, "ExcludeArch"),
            (Tag::ExclusiveOS, "ExclusiveOS"),
            (Tag::ExcludeOS, "ExcludeOS"),
            (Tag::BuildRoot, "BuildRoot"),
            (Tag::Distribution, "Distribution"),
            (Tag::Vendor, "Vendor"),
            (Tag::Packager, "Packager"),
            (Tag::AutoReq, "AutoReq"),
            (Tag::AutoProv, "AutoProv"),
            (Tag::AutoReqProv, "AutoReqProv"),
            (Tag::Prefix, "Prefix"),
            (Tag::Prefixes, "Prefixes"),
            (Tag::BugURL, "BugURL"),
            (Tag::ModularityLabel, "ModularityLabel"),
            (Tag::VCS, "VCS"),
        ] {
            assert_eq!(tag_name(&tag), name);
        }
    }

    #[test]
    fn lua_statement_head_and_path_safe_token_are_exact() {
        for (text, expected) in [
            ("%lua{print(1)}", true),
            ("%lua", true),
            ("%lua print(1)", true),
            ("  %lua{print(1)}", true),
            ("%luarocks_build", false),
            ("%lua_x", false),
            ("%lu", false),
            ("lua{print(1)}", false),
        ] {
            assert_eq!(is_lua_statement(text), expected, "{text:?}");
        }
        for (value, expected) in [
            ("demo", true),
            ("demo-1.2+3", true),
            ("", false),
            ("a b", false),
            ("a/b", false),
            ("a\tb", false),
            ("a\u{7}b", false),
        ] {
            assert_eq!(path_safe_token(value), expected, "{value:?}");
        }
    }

    #[test]
    fn diagnostic_line_only_carries_well_formed_codes() {
        use rpm_spec::ast::Span;
        use rpm_spec::parse_result::Diagnostic;
        let line = |code: Option<&str>| {
            let mut diagnostic = Diagnostic::warning("recipe text");
            if let Some(code) = code {
                diagnostic = diagnostic.with_code(code);
            }
            diagnostic_line(&diagnostic)
        };
        assert_eq!(line(Some("rpmspec/E1234")), "rpmspec/E1234");
        assert_eq!(line(Some("rpmspec/W0002")), "rpmspec/W0002");
        for code in [
            "rpmspec/X1234",
            "rpmspec/E123",
            "rpmspec/E12345",
            "rpmspec/E123a",
            "other/E1234",
            "rpmspec/e1234",
        ] {
            assert_eq!(line(Some(code)), "spec parser diagnostic", "{code}");
        }
        assert_eq!(line(None), "spec parser diagnostic");
        let diagnostic = Diagnostic::warning("recipe text")
            .with_code("rpmspec/E1234")
            .with_span(Span::new(0, 1, 4, 2, 4, 3));
        assert_eq!(
            diagnostic_line(&diagnostic),
            "rpmspec/E1234 at line 4, column 2"
        );
        let diagnostic = Diagnostic::warning("recipe text")
            .with_code("rpmspec/E123")
            .with_span(Span::new(0, 1, 4, 2, 4, 3));
        assert_eq!(
            diagnostic_line(&diagnostic),
            "spec parser diagnostic at line 4, column 2"
        );
    }

    #[test]
    fn scalar_validation_macro_segments() {
        let grammar = ScalarGrammar::PackageName { absolute: true };
        for value in [
            "demo",
            "%foo",
            "%?foo",
            "%!?foo",
            "%foo_bar",
            "%foo-bar",
            "%{foo}",
            "%{?foo:bar}",
            "%(echo)",
            "%[1+2]",
            "demo%{flavor}",
        ] {
            validate_literal_scalar("Name", value, grammar).unwrap();
        }
        for value in [
            "", "%%", "%", "%-foo", "%{}", "%{?}", "%{foo", "%foo bar", "-demo",
        ] {
            assert!(
                validate_literal_scalar("Name", value, grammar).is_err(),
                "{value:?}"
            );
        }
        for value in ["%{lua:print(1)}", "%gsub", "%gsub-foo", "%{gsub:a:b:c}"] {
            let error = validate_literal_scalar("Name", value, grammar).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{value:?}: {error}"
            );
        }
        // An empty first literal segment does not consume the
        // leading-character check for the segment after it.
        let text = Text {
            segments: vec![
                TextSegment::Literal(String::new()),
                TextSegment::Literal("-demo".into()),
            ],
        };
        assert!(validate_scalar_text("Name", &text, grammar).is_err());
        let text = Text {
            segments: vec![
                TextSegment::Literal("  ".into()),
                TextSegment::Literal("demo".into()),
            ],
        };
        validate_scalar_text("Name", &text, grammar).unwrap();
    }

    #[test]
    fn arch_values_and_empty_tag_shapes() {
        let item = preamble_item(Tag::BuildArch, TagValue::Text(Text::from("noarch x86_64")));
        assert_eq!(
            arch_values("BuildArch", &item).unwrap(),
            ["noarch", "x86_64"]
        );
        for value in [
            TagValue::ArchList(Vec::new()),
            TagValue::ArchList(vec![Text::from("")]),
            TagValue::Text(Text::from("")),
            TagValue::Number(0),
        ] {
            let item = preamble_item(Tag::BuildArch, value);
            assert!(arch_values("BuildArch", &item).is_err());
        }
        assert!(tag_value_empty(&preamble_item(
            Tag::Summary,
            TagValue::Text(Text::from(""))
        )));
        assert!(tag_value_empty(&preamble_item(
            Tag::BuildArch,
            TagValue::ArchList(vec![Text::from("")])
        )));
        assert!(!tag_value_empty(&preamble_item(
            Tag::Summary,
            TagValue::Text(Text::from("demo"))
        )));
        assert!(!tag_value_empty(&preamble_item(
            Tag::BuildArch,
            TagValue::ArchList(vec![Text::from("noarch")])
        )));
        assert!(!tag_value_empty(&preamble_item(
            Tag::Epoch,
            TagValue::Number(0)
        )));
    }

    #[test]
    fn walk_preamble_conditional_build_arch_sticks() {
        // The scan ORs its own conditional flag over this state
        // in parse_spec, so the walk itself is asserted here:
        // once conditional, later values never clear it.
        let arch = |value: &str| {
            preamble_item(Tag::BuildArch, TagValue::ArchList(vec![Text::from(value)]))
        };
        let mut partial = Partial::default();
        partial
            .packages
            .push((true, "sub".into(), Vec::new(), false, false));
        for depth in [1, 0, 1] {
            partial.conditional_depth = depth;
            walk_preamble(&arch("noarch"), None, &mut partial).unwrap();
            walk_preamble(&arch("x86_64"), Some(0), &mut partial).unwrap();
            assert!(partial.build_arch_conditional, "depth {depth}");
            assert!(partial.packages[0].3, "depth {depth}");
        }
        // A package walked at conditional depth records its
        // existence as conditional.
        let section = Section::Package {
            name_arg: PackageName::Relative(Text::from("sub")),
            content: Vec::new(),
            data: (),
        };
        let mut partial = Partial {
            conditional_depth: 1,
            ..Partial::default()
        };
        walk_section(&section, &mut partial).unwrap();
        assert!(partial.packages[0].4);
        let mut partial = Partial::default();
        walk_section(&section, &mut partial).unwrap();
        assert!(!partial.packages[0].4);
    }

    #[test]
    fn atom_names_are_single_tokens() {
        let atom = |name: &str, arch: Option<&str>| DepAtom {
            name: Text::from(name),
            arch: arch.map(Text::from),
            constraint: None,
        };
        assert_eq!(atom_name(&atom("foo", None)).unwrap(), "foo");
        assert_eq!(
            atom_name(&atom("foo", Some("x86-64"))).unwrap(),
            "foo(x86-64)"
        );
        for name in ["", "a b", "a\tb", "a\u{7}b"] {
            assert!(atom_name(&atom(name, None)).is_err(), "{name:?}");
        }
    }

    #[test]
    fn render_macro_forms_are_exact() {
        use rpm_spec::ast::BuiltinMacro;
        let render = |kind: MacroKind,
                      name: &str,
                      args: Vec<Text>,
                      conditional: ConditionalMacro,
                      with_value: Option<Text>| {
            render_text(&Text {
                segments: vec![TextSegment::Macro(Box::new(MacroRef {
                    kind,
                    name: name.into(),
                    args,
                    conditional,
                    with_value,
                }))],
            })
            .unwrap()
        };
        assert_eq!(
            render(
                MacroKind::Plain,
                "foo",
                Vec::new(),
                ConditionalMacro::None,
                None
            ),
            "%foo"
        );
        assert_eq!(
            render(
                MacroKind::Plain,
                "foo",
                vec![Text::from("bar")],
                ConditionalMacro::None,
                None
            ),
            "%foo bar"
        );
        assert_eq!(
            render(
                MacroKind::Shell,
                "",
                vec![Text::from("echo demo")],
                ConditionalMacro::None,
                None
            ),
            "%(echo demo)"
        );
        assert_eq!(
            render(
                MacroKind::Expr,
                "",
                vec![Text::from("1+2")],
                ConditionalMacro::None,
                None
            ),
            "%[1+2]"
        );
        assert_eq!(
            render(
                MacroKind::Expr,
                "expr",
                vec![Text::from("1+2")],
                ConditionalMacro::None,
                None
            ),
            "%{expr:1+2}"
        );
        assert_eq!(
            render(
                MacroKind::Builtin(BuiltinMacro::Lower),
                "lower",
                vec![Text::from("DEMO")],
                ConditionalMacro::None,
                None
            ),
            "%{lower:DEMO}"
        );
        assert_eq!(
            render(
                MacroKind::Braced,
                "flavor",
                Vec::new(),
                ConditionalMacro::IfNotDefined,
                Some(Text::from("-plain"))
            ),
            "%{!?flavor:-plain}"
        );
        assert_eq!(
            render(
                MacroKind::Braced,
                "flavor",
                Vec::new(),
                ConditionalMacro::IfDefined,
                None
            ),
            "%{?flavor}"
        );
        assert_eq!(
            render(
                MacroKind::Parametric,
                "foo",
                vec![Text::from("bar")],
                ConditionalMacro::None,
                None
            ),
            "%{foo bar}"
        );
        // Trailing-whitespace parametric never renders as the
        // exact braced form.
        assert_eq!(
            render(
                MacroKind::Parametric,
                "foo",
                Vec::new(),
                ConditionalMacro::None,
                None
            ),
            "%{foo }"
        );
    }
}
