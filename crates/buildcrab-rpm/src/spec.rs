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
//! [`BackendError::Unsupported`] naming the construct: Lua macro
//! forms in declaration values (`%{lua:...}` and the Lua-backed
//! `%{gsub ...}` / `%{rep ...}` / `%{sub ...}` builtins), bare
//! top-level macro statements, which can declare inputs or
//! dependencies the summary cannot see, conflicting scalar values
//! across conditional branches, and `NoSource:` / `NoPatch:`
//! exclusions whose number is a macro. Lua inside shell sections
//! is not declaration input; `rpmbuild` executes it at build time.

use buildcrab_core::backend::{BackendError, Dependency};
use rpm_spec::ast::{
    BoolDep, BuildScriptKind, ConditionalMacro, DepAtom, DepExpr, MacroKind, MacroRef, PackageName,
    PreambleContent, PreambleItem, Section, SpecItem, Tag, TagValue, Text, TextSegment, VerOp,
};
use rpm_spec::parse_result::Severity;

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
}

/// Declaration-relevant summary of a spec file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecSummary {
    pub name: String,
    pub version: String,
    pub release: String,
    pub epoch: Option<String>,
    /// `BuildArch:` values in declaration order.
    pub build_arch: Vec<String>,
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
    /// Non-fatal parser diagnostics, `code: message`.
    pub warnings: Vec<String>,
}

impl SpecSummary {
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
    exclusive_arch: Vec<String>,
    exclude_arch: Vec<String>,
    build_requires: Vec<Dependency>,
    build_conflicts: Vec<Dependency>,
    inputs: Vec<SpecInput>,
    excluded_sources: Vec<u32>,
    excluded_patches: Vec<u32>,
    /// Subpackages before the main name is known: whether the
    /// declared argument is relative to the main name, the
    /// argument, and its `BuildArch:` values.
    packages: Vec<(bool, String, Vec<String>)>,
    dynamic_build_requires: bool,
    includes: usize,
    source_list: usize,
    patch_list: usize,
}

/// Parse a spec file into its declaration summary. Macros are
/// preserved, never expanded.
pub fn parse_spec(source: &str) -> Result<SpecSummary, BackendError> {
    // A bare `%lua{...}` statement is not modelled by the parser
    // AST; it can declare anything, so it fails closed by name.
    if source
        .lines()
        .any(|line| line.trim_start().starts_with("%lua"))
    {
        return Err(BackendError::Unsupported(
            "unsupported construct: %lua statement; declaration does not evaluate Lua".into(),
        ));
    }
    let result = rpm_spec::parser::parse_str(source);
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    for diagnostic in &result.diagnostics {
        let line = match &diagnostic.code {
            Some(code) => format!("{code}: {}", diagnostic.message),
            None => diagnostic.message.clone(),
        };
        match diagnostic.severity {
            Severity::Error => errors.push(line),
            _ => warnings.push(line),
        }
    }
    if !errors.is_empty() {
        return Err(BackendError::InvalidRecipe(errors.join("; ")));
    }

    let mut partial = Partial::default();
    walk_items(&result.spec.items, &mut partial)?;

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
    let name = partial.name.unwrap_or_default();
    let version = partial.version.unwrap_or_default();
    let release = partial.release.unwrap_or_default();
    for (tag, value) in [
        ("Name", &name),
        ("Version", &version),
        ("Release", &release),
    ] {
        if !path_safe_token(value) {
            return Err(BackendError::InvalidRecipe(format!(
                "{tag} must be a single path-safe token: {value:?}"
            )));
        }
    }

    let mut packages = Vec::new();
    for (relative, declared, build_arch) in partial.packages {
        let resolved = if relative {
            format!("{name}-{declared}")
        } else {
            declared
        };
        if resolved == name || packages.iter().any(|p: &SpecPackage| p.name == resolved) {
            return Err(BackendError::InvalidRecipe(format!(
                "duplicate package name: {resolved:?}"
            )));
        }
        packages.push(SpecPackage {
            name: resolved,
            build_arch,
        });
    }

    Ok(SpecSummary {
        name,
        version,
        release,
        epoch: partial.epoch,
        build_arch: partial.build_arch,
        exclusive_arch: partial.exclusive_arch,
        exclude_arch: partial.exclude_arch,
        build_requires: partial.build_requires,
        build_conflicts: partial.build_conflicts,
        inputs: partial.inputs,
        excluded_sources: partial.excluded_sources,
        excluded_patches: partial.excluded_patches,
        packages,
        dynamic_build_requires: partial.dynamic_build_requires,
        warnings,
    })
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
                        "{tag} must not start with '-', '.', or '+': {literal:?}"
                    )));
                }
                if let Some(c) = literal.chars().find(|c| !grammar.allows(*c)) {
                    return Err(BackendError::InvalidRecipe(format!(
                        "illegal character {c:?} in {tag}: {literal:?}"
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

/// The same grammar for an already-rendered literal value (a
/// summary built without [`parse_spec`]). A macro-bearing value
/// returns `Ok`: its literal segments were checked when parsed,
/// and expansion stays with `rpmbuild`.
pub(crate) fn validate_literal_scalar(
    tag: &str,
    value: &str,
    grammar: ScalarGrammar,
) -> Result<(), BackendError> {
    if value.contains('%') {
        return Ok(());
    }
    let text = Text {
        segments: vec![TextSegment::Literal(value.to_owned())],
    };
    validate_scalar_text(tag, &text, grammar)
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

fn walk_items(items: &[SpecItem], partial: &mut Partial) -> Result<(), BackendError> {
    for item in items {
        match item {
            SpecItem::Preamble(preamble) => walk_preamble(preamble, None, partial)?,
            SpecItem::Section(section) => walk_section(section, partial)?,
            SpecItem::Conditional(block) => {
                for branch in &block.branches {
                    walk_items(&branch.body, partial)?;
                }
                if let Some(otherwise) = &block.otherwise {
                    walk_items(otherwise, partial)?;
                }
            }
            // Macro definitions and build toggles are expansion
            // input for rpmbuild, not declaration data.
            SpecItem::MacroDef(_) | SpecItem::BuildCondition(_) => {}
            SpecItem::Include(include) => {
                let label = format!("include{}", partial.includes);
                partial.includes += 1;
                let value = render_text(&include.path)?.trim().to_owned();
                partial.inputs.push(SpecInput { label, value });
            }
            SpecItem::Statement(statement) => {
                return Err(BackendError::Unsupported(format!(
                    "bare top-level macro statement not supported: %{}",
                    statement.name
                )));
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
                return Err(BackendError::InvalidRecipe(format!(
                    "%package name must be a single path-safe token: {declared:?}"
                )));
            }
            let index = partial.packages.len();
            partial.packages.push((relative, declared, Vec::new()));
            walk_preamble_content(content, Some(index), partial)
        }
        Section::BuildScript { kind, .. } => {
            if matches!(kind, BuildScriptKind::GenerateBuildRequires) {
                partial.dynamic_build_requires = true;
            }
            Ok(())
        }
        Section::SourceList { entries, .. } => {
            for entry in entries {
                let label = format!("sourcelist{}", partial.source_list);
                partial.source_list += 1;
                let value = render_text(entry)?.trim().to_owned();
                partial.inputs.push(SpecInput { label, value });
            }
            Ok(())
        }
        Section::PatchList { entries, .. } => {
            for entry in entries {
                let label = format!("patchlist{}", partial.patch_list);
                partial.patch_list += 1;
                let value = render_text(entry)?.trim().to_owned();
                partial.inputs.push(SpecInput { label, value });
            }
            Ok(())
        }
        // Description, files, scriptlets, triggers, changelog,
        // and verify bodies are rpmbuild/rpm input at build and
        // install time, not declaration data.
        _ => Ok(()),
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
                for branch in &block.branches {
                    walk_preamble_content(&branch.body, package, partial)?;
                }
                if let Some(otherwise) = &block.otherwise {
                    walk_preamble_content(otherwise, package, partial)?;
                }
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

fn arch_values(item: &PreambleItem) -> Result<Vec<String>, BackendError> {
    match &item.value {
        TagValue::ArchList(texts) => texts
            .iter()
            .map(|text| Ok(render_text(text)?.trim().to_owned()))
            .collect(),
        TagValue::Text(text) => Ok(render_text(text)?
            .split_whitespace()
            .map(str::to_owned)
            .collect()),
        _ => Err(BackendError::InvalidRecipe(
            "architecture tag value has an unexpected shape".into(),
        )),
    }
}

fn dependencies(item: &PreambleItem) -> Result<Vec<Dependency>, BackendError> {
    match &item.value {
        TagValue::Dep(dep) => Ok(vec![dependency(dep)?]),
        TagValue::Text(text) => {
            // The parser falls back to text for shapes it does not
            // model; each whitespace-separated token is one opaque
            // dependency name, as rpmbuild reads the line.
            let rendered = render_text(text)?;
            Ok(rendered
                .split_whitespace()
                .map(|name| Dependency {
                    name: name.to_owned(),
                    constraint: None,
                })
                .collect())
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
        Some(existing) => {
            return Err(BackendError::Unsupported(format!(
                "conflicting {tag} values {existing:?} and {value:?}; \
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
    // Digits only: a sign is a bad number, as rpmbuild reports it.
    let number = if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        value.parse().ok()
    } else {
        None
    };
    match number {
        Some(number) => excluded.push(number),
        None if value.contains('%') => {
            return Err(BackendError::Unsupported(format!(
                "{tag}: {value:?} carries macros; the exclusion cannot be \
                 resolved without expansion"
            )));
        }
        None => {
            return Err(BackendError::InvalidRecipe(format!(
                "{tag}: bad number {value:?}"
            )));
        }
    }
    Ok(())
}

fn walk_preamble(
    item: &PreambleItem,
    package: Option<usize>,
    partial: &mut Partial,
) -> Result<(), BackendError> {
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
        Tag::BuildArch => {
            let arches = arch_values(item)?;
            match package {
                Some(index) => partial.packages[index].2.extend(arches),
                None => partial.build_arch.extend(arches),
            }
        }
        Tag::ExclusiveArch if package.is_none() => {
            partial.exclusive_arch.extend(arch_values(item)?)
        }
        Tag::ExcludeArch if package.is_none() => partial.exclude_arch.extend(arch_values(item)?),
        Tag::BuildRequires => partial.build_requires.extend(dependencies(item)?),
        Tag::BuildConflicts => partial.build_conflicts.extend(dependencies(item)?),
        Tag::Source(number) => partial.inputs.push(SpecInput {
            label: match number {
                Some(number) => format!("Source{number}"),
                None => "Source".into(),
            },
            value: text_value(item)?,
        }),
        Tag::Patch(number) => partial.inputs.push(SpecInput {
            label: match number {
                Some(number) => format!("Patch{number}"),
                None => "Patch".into(),
            },
            value: text_value(item)?,
        }),
        Tag::Icon => partial.inputs.push(SpecInput {
            label: "Icon".into(),
            value: text_value(item)?,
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
        // Every other tag (Summary, License, Requires, …) is
        // package metadata rpmbuild owns, not declaration data.
        _ => {}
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
        return Err(BackendError::InvalidRecipe(format!(
            "dependency name must be a single token: {name:?}"
        )));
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
    fn parses_declaration_without_expanding_macros() {
        let summary = parse_spec(DEMO).unwrap();
        assert_eq!(summary.name, "demo%{?flavor:-%{flavor}}");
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
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\n\n%build\n%{lua:print(1)}\n").unwrap();
        assert_eq!(summary.name, "demo");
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
}
