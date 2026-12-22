//! Debian backend: `debian/control` and `.dsc` declaration via
//! the `deb822-lossless` parser, build delegated to
//! `dpkg-source`/`dpkg-buildpackage` in the prepared root.
//!
//! Build dependencies are declared raw (alternatives, arch
//! restrictions, and build profiles stay in the constraint
//! string); apt/dpkg resolve them. Nothing here evaluates
//! substvars or dependency relations. The `.dsc` form is the
//! narrow native core: one `3.0 (native)` tarball beside the
//! `.dsc`, opaque to declaration; quilt and other multi-file
//! formats, PGP-signed `.dsc` files, and sibling
//! `debian.tar.*`/`debian.obscpio` overlays fail closed naming
//! the construct.

use std::collections::HashSet;
use std::str::FromStr;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, inside_sources, recipe_inside_sources, staged_dependencies,
    validate_dependency_flags, validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::{InstallPhase, InstallPlan, Step};
use buildcrab_core::runner::StepText;
use deb822_lossless::{Deb822, Paragraph};

use super::{
    check_unique, read_recipe, staged_recipe_dir, validate_bare_filename, validate_distro_settings,
    validate_recipe_name, validate_request, workdir,
};

/// The Debian backend.
#[derive(Debug, Default)]
pub struct DebBackend;

impl DebBackend {
    pub fn new() -> Self {
        Self
    }
}

fn parse(text: &str, what: &str) -> Result<Deb822, BackendError> {
    // Parser diagnostics may echo recipe text; name the
    // construct only.
    Deb822::from_str(text)
        .map_err(|_| BackendError::InvalidRecipe(format!("{what} does not parse")))
}

/// Field lookup is first-wins, so a repeated field (field names
/// are case-insensitive) would silently drop the later value.
fn check_duplicate_fields(paragraph: &Paragraph, what: &str) -> Result<(), BackendError> {
    let mut seen = HashSet::new();
    for key in paragraph.keys() {
        check_unique(
            &mut seen,
            &format!("{what} field"),
            &key.to_ascii_lowercase(),
        )?;
    }
    Ok(())
}

/// One dependency entry: name is its first relation's package
/// name, constraint is the entry verbatim for apt/dpkg.
fn dependencies(field: &str) -> Result<Vec<Dependency>, BackendError> {
    let mut deps = Vec::new();
    for entry in field.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(BackendError::InvalidRecipe(
                "build dependency field has an empty entry".into(),
            ));
        }
        if entry.contains("${") {
            return Err(BackendError::Unsupported(format!(
                "build dependency {entry:?} uses a substvar; declaration cannot resolve it"
            )));
        }
        let name = entry
            .split(|c: char| c.is_whitespace() || matches!(c, '|' | '(' | '[' | '<' | ':'))
            .next()
            .unwrap_or_default();
        if !valid_package_name(name) {
            return Err(BackendError::InvalidRecipe(format!(
                "build dependency entry {entry:?} has invalid package name {name:?}"
            )));
        }
        let dep = Dependency {
            name: name.to_owned(),
            constraint: Some(entry.to_owned()),
        };
        if !deps.contains(&dep) {
            deps.push(dep);
        }
    }
    Ok(deps)
}

/// Whether a dependency entry, on its own, requires
/// build-essential: the plain name or a lone version relation.
/// Alternatives, arch/profile restrictions, and multi-arch
/// qualifiers may resolve without installing it.
fn requires_build_essential(entry: &str) -> bool {
    let Some(rest) = entry.strip_prefix("build-essential") else {
        return false;
    };
    let rest = rest.trim();
    if rest.is_empty() {
        return true;
    }
    rest.len() > 2
        && rest.starts_with('(')
        && rest.ends_with(')')
        && !rest[1..rest.len() - 1].contains(['(', ')', '|', '[', '<'])
}

fn valid_package_name(name: &str) -> bool {
    if name.len() < 2 {
        return false;
    }
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.'))
}

/// A concrete Debian architecture: lowercase alphanumeric
/// segments joined by `-` (`amd64`, `hurd-i386`). An `any`
/// segment makes it a wildcard (`linux-any`, `any-amd64`).
fn concrete_arch(value: &str) -> bool {
    value.split('-').all(|segment| {
        !segment.is_empty()
            && segment != "any"
            && segment
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    })
}

fn arch_matches(what: &str, architecture: Option<&str>, arch: &str) -> Result<bool, BackendError> {
    // Exact, `any`, or `all` match. Another concrete
    // architecture does not. Wildcards and malformed names
    // are dpkg-architecture's to judge: fail closed naming it.
    let Some(list) = architecture else {
        return Err(BackendError::InvalidRecipe(format!(
            "{what} has no Architecture field"
        )));
    };
    let values: Vec<&str> = list.split_whitespace().collect();
    if values.is_empty() {
        return Err(BackendError::InvalidRecipe(format!(
            "{what} has an empty Architecture field"
        )));
    }
    let mut seen = HashSet::new();
    for value in &values {
        check_unique(&mut seen, &format!("{what} Architecture value"), value)?;
    }
    if values.len() > 1 && values.iter().any(|value| matches!(*value, "any" | "all")) {
        return Err(BackendError::InvalidRecipe(format!(
            "{what}: Architecture combines any/all with other values"
        )));
    }
    let mut matched = false;
    for value in values {
        if value == arch || value == "any" || value == "all" {
            matched = true;
        } else if !concrete_arch(value) {
            return Err(BackendError::Unsupported(format!(
                "Architecture value {} cannot be judged in declaration",
                named_value(value)
            )));
        }
    }
    Ok(matched)
}

/// The aggregate architecture list dpkg-source writes in a
/// `.dsc` `Architecture` field for a set of binary packages:
/// `any` subsumes every concrete architecture, while `all` is
/// retained separately. Callers pass only values `arch_matches`
/// accepted (`any`, `all`, or concrete); wildcards refuse there.
fn aggregate_architectures(values: Vec<String>) -> Vec<String> {
    if values.iter().any(|value| value == "any") {
        values
            .into_iter()
            .filter(|value| matches!(value.as_str(), "any" | "all"))
            .collect()
    } else {
        values
    }
}

/// Build dependencies from a Source paragraph (`debian/control`)
/// or the `.dsc` paragraph: the same fields, the same refusal of
/// build conflicts declaration cannot represent.
fn build_dependencies(paragraph: &Paragraph, what: &str) -> Result<Vec<Dependency>, BackendError> {
    let mut deps = Vec::new();
    for field in ["Build-Depends", "Build-Depends-Arch", "Build-Depends-Indep"] {
        if let Some(value) = paragraph.get(field) {
            deps.extend(dependencies(&value)?);
        }
    }
    // Declaration has no conflicts field, so root prep cannot
    // honour Build-Conflicts*: fail closed naming the field
    // rather than dropping it and failing later in
    // dpkg-checkbuilddeps.
    for field in [
        "Build-Conflicts",
        "Build-Conflicts-Arch",
        "Build-Conflicts-Indep",
    ] {
        if paragraph.get(field).is_some() {
            return Err(BackendError::Unsupported(format!(
                "{what}: {field} is not modelled; declaration cannot represent build conflicts"
            )));
        }
    }
    Ok(deps)
}

/// The toolchain metapackage is declared once: an unconditional
/// recipe-declared build-essential (plain or versioned) already
/// covers it. An alternative or arch/profile-restricted entry
/// may resolve without installing it, so it does not.
fn finish_dependencies(mut deps: Vec<Dependency>) -> Vec<Dependency> {
    let unconditional = deps.iter().any(|dep| {
        dep.name == "build-essential"
            && dep
                .constraint
                .as_deref()
                .is_some_and(requires_build_essential)
    });
    if !unconditional {
        deps.push(Dependency {
            name: "build-essential".into(),
            constraint: None,
        });
    }
    let mut seen = HashSet::new();
    deps.retain(|dep| seen.insert((dep.name.clone(), dep.constraint.clone())));
    deps
}

/// The two recipe forms: a source tree carrying
/// `debian/control`, or a `.dsc` file beside its tarball.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecipeForm {
    Control,
    Dsc,
}

fn recipe_form(request: &BuildRequest) -> Result<RecipeForm, BackendError> {
    if validate_recipe_name(request, "debian/control").is_ok() {
        return Ok(RecipeForm::Control);
    }
    let name = request
        .recipe()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if name.len() > ".dsc".len() && name.ends_with(".dsc") {
        validate_bare_filename(".dsc recipe name", name)?;
        return Ok(RecipeForm::Dsc);
    }
    Err(BackendError::InvalidRecipe(
        "recipe is neither debian/control nor a .dsc file".into(),
    ))
}

/// A short printable field value for an error message; anything
/// else is named by construct only, never echoed.
fn named_value(value: &str) -> String {
    if value.len() <= 48 && value.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        format!("{value:?}")
    } else {
        "value".into()
    }
}

fn required_field(paragraph: &Paragraph, field: &str) -> Result<String, BackendError> {
    match paragraph.get(field) {
        Some(value) if !value.trim().is_empty() => Ok(value.trim().to_owned()),
        _ => Err(BackendError::InvalidRecipe(format!(
            ".dsc has no {field} field"
        ))),
    }
}

/// Debian version shape: optional numeric epoch, then a version
/// starting with a digit over the policy character set. The
/// tarball name derives from the version without its epoch, as
/// dpkg-source names it.
fn version_without_epoch(version: &str) -> Option<&str> {
    let rest = match version.split_once(':') {
        Some((epoch, rest)) => {
            if epoch.is_empty() || !epoch.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            rest
        }
        None => version,
    };
    let valid = rest.chars().next().is_some_and(|c| c.is_ascii_digit())
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | '~'));
    valid.then_some(rest)
}

/// Binary outputs from the `.dsc` `Package-List`, the per-package
/// record (name, type, section, priority, `arch=`): `Binary`
/// alone carries no per-package architecture, so a `.dsc`
/// without `Package-List` cannot declare outputs.
struct DscPackages {
    outputs: Vec<Output>,
    names: Vec<String>,
    aggregate_architectures: Vec<String>,
}

fn dsc_outputs(paragraph: &Paragraph, arch: &str) -> Result<DscPackages, BackendError> {
    let Some(list) = paragraph.get("Package-List") else {
        return Err(BackendError::Unsupported(
            ".dsc: no Package-List field; binary outputs cannot be declared from Binary alone"
                .into(),
        ));
    };
    let mut outputs = Vec::new();
    let mut names = Vec::new();
    let mut architectures: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for line in list.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        if fields.len() < 5 {
            return Err(BackendError::InvalidRecipe(
                ".dsc Package-List line is not name type section priority arch=".into(),
            ));
        }
        let (name, package_type) = (fields[0], fields[1]);
        if !valid_package_name(name) {
            return Err(BackendError::InvalidRecipe(
                ".dsc: invalid Package-List package name".into(),
            ));
        }
        check_unique(&mut seen, ".dsc Package-List package", name)?;
        names.push(name.to_owned());
        if package_type != "deb" {
            return Err(BackendError::Unsupported(format!(
                ".dsc: Package-List type {} is not modelled; only deb outputs are declared",
                named_value(package_type)
            )));
        }
        let mut architecture = None;
        for field in &fields[4..] {
            let Some((key, value)) = field.split_once('=') else {
                return Err(BackendError::InvalidRecipe(
                    ".dsc Package-List field is not key=value".into(),
                ));
            };
            match key {
                "arch" if architecture.is_none() => {
                    architecture = Some(value.replace(',', " "));
                }
                "arch" => {
                    return Err(BackendError::InvalidRecipe(
                        ".dsc Package-List line repeats arch=".into(),
                    ));
                }
                // A profile-restricted package is not built
                // without its profile; the output set depends on
                // the active build profiles.
                "profile" => {
                    return Err(BackendError::Unsupported(
                        ".dsc: Package-List profile restriction is not modelled; the output set depends on the active build profiles".into(),
                    ));
                }
                _ => {
                    return Err(BackendError::Unsupported(format!(
                        ".dsc: Package-List field {} is not modelled",
                        named_value(key)
                    )));
                }
            }
        }
        for value in architecture
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
        {
            if !architectures.iter().any(|seen| seen == value) {
                architectures.push(value.to_owned());
            }
        }
        if arch_matches(".dsc Package-List", architecture.as_deref(), arch)? {
            outputs.push(Output {
                name: name.to_owned(),
                kind: "deb".into(),
                name_is_placeholder: false,
            });
        }
    }
    if names.is_empty() {
        return Err(BackendError::InvalidRecipe(
            ".dsc Package-List lists no packages".into(),
        ));
    }
    if outputs.is_empty() {
        return Err(BackendError::Unsupported(
            "no binary package in .dsc Package-List builds for the target architecture".into(),
        ));
    }
    Ok(DscPackages {
        outputs,
        names,
        aggregate_architectures: aggregate_architectures(architectures),
    })
}

/// The single native tarball a `.dsc` lists. Every checksum list
/// present must agree; a second listed file is the multi-file
/// (orig/debian/component) form, and a differently named single
/// file is not the native tarball dpkg-source recognises. Both
/// fail closed naming the file. Contents stay opaque:
/// dpkg-source verifies checksums at extraction in the root.
fn dsc_tarball(paragraph: &Paragraph, source: &str, version: &str) -> Result<String, BackendError> {
    let mut lists: Vec<Vec<String>> = Vec::new();
    for (field, hash_len) in [
        ("Files", 32),
        ("Checksums-Sha256", 64),
        ("Checksums-Sha1", 40),
    ] {
        let Some(value) = paragraph.get(field) else {
            continue;
        };
        let mut names = Vec::new();
        for line in value.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.is_empty() {
                continue;
            }
            if fields.len() != 3
                || fields[0].len() != hash_len
                || !fields[0].chars().all(|c| c.is_ascii_hexdigit())
                || fields[1].parse::<u64>().is_err()
            {
                return Err(BackendError::InvalidRecipe(format!(
                    ".dsc {field} line is not hash size filename"
                )));
            }
            validate_bare_filename(".dsc file name", fields[2])?;
            names.push(fields[2].to_owned());
        }
        if names.is_empty() {
            return Err(BackendError::InvalidRecipe(format!(
                ".dsc {field} lists no files"
            )));
        }
        lists.push(names);
    }
    let Some(names) = lists.first() else {
        return Err(BackendError::InvalidRecipe(
            ".dsc lists no source files".into(),
        ));
    };
    if lists.iter().any(|list| list != names) {
        return Err(BackendError::InvalidRecipe(
            ".dsc file lists disagree".into(),
        ));
    }
    if names.len() > 1 {
        return Err(BackendError::Unsupported(format!(
            ".dsc: {} source files listed, including {:?}; only a single native tarball is modelled, not orig/debian/component tarballs",
            names.len(),
            names[1]
        )));
    }
    let name = &names[0];
    let prefix = format!("{source}_{version}.tar");
    let recognised = name == &prefix
        || name
            .strip_prefix(&format!("{prefix}."))
            .is_some_and(|ext| matches!(ext, "gz" | "bz2" | "lzma" | "xz" | "zst"));
    if recognised {
        Ok(name.clone())
    } else {
        Err(BackendError::Unsupported(format!(
            ".dsc: source file {name:?} is not the native tarball {prefix}.*; orig/debian/component tarballs are not modelled"
        )))
    }
}

/// A sibling `debian.tar.*`/`debian.obscpio` overlay changes the
/// `debian/` tree dpkg-source extracts; ignoring it would build
/// a different source than the caller staged, so it refuses
/// naming the overlay.
fn check_dsc_siblings(recipe_dir: &Path) -> Result<(), BackendError> {
    let entries = std::fs::read_dir(recipe_dir).map_err(|error| {
        BackendError::InvalidRecipe(format!("cannot read .dsc directory: {error}"))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            BackendError::InvalidRecipe(format!("cannot read .dsc directory: {error}"))
        })?;
        let name = entry.file_name();
        #[cfg(unix)]
        let bytes = {
            use std::os::unix::ffi::OsStrExt;
            name.as_bytes().to_owned()
        };
        #[cfg(not(unix))]
        let bytes = name.to_string_lossy().into_owned().into_bytes();
        if bytes == b"debian.obscpio" || bytes.starts_with(b"debian.tar.") {
            return Err(BackendError::Unsupported(format!(
                ".dsc: sibling {} overlay is not modelled; the debian/ tree it carries is not extracted",
                named_value(&String::from_utf8_lossy(&bytes))
            )));
        }
    }
    Ok(())
}

fn declare_dsc(request: &BuildRequest) -> Result<Declaration, BackendError> {
    let recipe_path = recipe_inside_sources(request)?;
    let text = std::fs::read_to_string(&recipe_path)
        .map_err(|error| BackendError::InvalidRecipe(format!("cannot read recipe: {error}")))?;
    if text.trim_start().starts_with("-----BEGIN PGP") {
        return Err(BackendError::Unsupported(
            ".dsc: PGP-signed .dsc is not modelled; declaration reads the unsigned form".into(),
        ));
    }
    let dsc = parse(&text, ".dsc")?;
    let mut paragraphs = dsc.paragraphs();
    let paragraph = paragraphs
        .next()
        .ok_or_else(|| BackendError::InvalidRecipe(".dsc is empty".into()))?;
    if paragraphs.next().is_some() {
        return Err(BackendError::InvalidRecipe(
            ".dsc has more than one paragraph".into(),
        ));
    }
    check_duplicate_fields(&paragraph, ".dsc")?;
    let format = required_field(&paragraph, "Format")?;
    if format != "3.0 (native)" {
        return Err(BackendError::Unsupported(format!(
            ".dsc: Format {} is not modelled; only 3.0 (native) single-tarball sources are declared, not quilt or other multi-file formats",
            named_value(&format)
        )));
    }
    let source = required_field(&paragraph, "Source")?;
    if !valid_package_name(&source) {
        return Err(BackendError::InvalidRecipe(
            ".dsc: invalid Source name".into(),
        ));
    }
    let version = required_field(&paragraph, "Version")?;
    let Some(version) = version_without_epoch(&version) else {
        return Err(BackendError::InvalidRecipe(".dsc: invalid Version".into()));
    };
    let deps = build_dependencies(&paragraph, ".dsc")?;
    let DscPackages {
        outputs,
        names: package_names,
        aggregate_architectures,
    } = dsc_outputs(&paragraph, request.arch())?;
    // `Package-List` is required and authoritative for outputs;
    // `Binary` and `Architecture` are cross-checks when present.
    // dpkg-source extracts a `.dsc` without either field, so
    // their absence alone is not a refusal.
    if let Some(binary) = paragraph.get("Binary") {
        let mut listed: Vec<&str> = binary
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        listed.sort_unstable();
        let mut declared: Vec<&str> = package_names.iter().map(String::as_str).collect();
        declared.sort_unstable();
        if listed != declared {
            return Err(BackendError::InvalidRecipe(
                ".dsc: Binary field does not match Package-List".into(),
            ));
        }
    }
    if let Some(architecture) = paragraph.get("Architecture") {
        let mut listed: Vec<&str> = architecture.split_whitespace().collect();
        let mut seen = HashSet::new();
        for value in &listed {
            check_unique(&mut seen, ".dsc Architecture value", value)?;
        }
        listed.sort_unstable();
        let mut declared: Vec<&str> = aggregate_architectures.iter().map(String::as_str).collect();
        declared.sort_unstable();
        if listed != declared {
            return Err(BackendError::InvalidRecipe(
                ".dsc: Architecture field does not match Package-List".into(),
            ));
        }
    }
    let tarball = dsc_tarball(&paragraph, &source, version)?;
    let parent = request.recipe().parent().unwrap_or_else(|| Path::new(""));
    let tarball_path = parent.join(&tarball);
    let physical = inside_sources(request, &tarball_path, ".dsc source tarball")?;
    if !physical.is_file() {
        return Err(BackendError::InvalidRecipe(format!(
            ".dsc: source tarball {tarball:?} is not beside the .dsc"
        )));
    }
    let recipe_dir = recipe_path
        .parent()
        .ok_or_else(|| BackendError::InvalidRecipe(".dsc recipe has no parent directory".into()))?;
    check_dsc_siblings(recipe_dir)?;
    Ok(Declaration {
        inputs: vec![
            Input {
                name: "recipe".into(),
                source: InputSource::File(request.recipe().to_owned()),
            },
            Input {
                name: format!("source:{tarball}"),
                source: InputSource::File(tarball_path),
            },
        ],
        dependencies: finish_dependencies(deps),
        outputs,
    })
}

fn declare_control(request: &BuildRequest) -> Result<Declaration, BackendError> {
    validate_request(request)?;
    validate_recipe_name(request, "debian/control")?;
    let control = parse(&read_recipe(request)?, "debian/control")?;
    let mut source_name = None;
    let mut deps = Vec::new();
    let mut outputs = Vec::new();
    let mut package_names = HashSet::new();
    for paragraph in control.paragraphs() {
        check_duplicate_fields(&paragraph, "debian/control")?;
        if paragraph.get("Source").is_some() && paragraph.get("Package").is_some() {
            return Err(BackendError::InvalidRecipe(
                "debian/control: paragraph has both Source and Package".into(),
            ));
        }
        if let Some(name) = paragraph.get("Source") {
            if source_name.is_some() {
                return Err(BackendError::InvalidRecipe(
                    "debian/control: more than one Source paragraph".into(),
                ));
            }
            if !valid_package_name(&name) {
                return Err(BackendError::InvalidRecipe(
                    "debian/control: invalid Source name".into(),
                ));
            }
            source_name = Some(name);
            deps.extend(build_dependencies(&paragraph, "debian/control")?);
        } else if let Some(name) = paragraph.get("Package") {
            if !valid_package_name(&name) {
                return Err(BackendError::InvalidRecipe(
                    "debian/control: invalid Package name".into(),
                ));
            }
            // Uniqueness is over all binary paragraphs, not
            // only the ones building for this architecture.
            check_unique(
                &mut package_names,
                "debian/control Package paragraph",
                &name,
            )?;
            for field in [
                "Build-Depends",
                "Build-Depends-Arch",
                "Build-Depends-Indep",
                "Build-Conflicts",
                "Build-Conflicts-Arch",
                "Build-Conflicts-Indep",
            ] {
                if paragraph.get(field).is_some() {
                    return Err(BackendError::InvalidRecipe(format!(
                        "debian/control: {field} in a binary paragraph is not read; \
                         build dependency and conflict fields belong in the Source paragraph"
                    )));
                }
            }
            // Fields that change the output set or kind are
            // not modelled: a profile-restricted package is
            // not built without its profile, and a udeb is
            // not a deb. Fail closed naming the construct
            // rather than declaring a normal deb output.
            if paragraph.get("Build-Profiles").is_some() {
                return Err(BackendError::Unsupported(
                    "debian/control: Build-Profiles in a binary paragraph is not modelled; the output set depends on the active build profiles".into(),
                ));
            }
            if let Some(package_type) = paragraph.get("Package-Type")
                && package_type.trim() != "deb"
            {
                return Err(BackendError::Unsupported(
                    "debian/control: Package-Type in a binary paragraph is not modelled; only deb outputs are declared".into(),
                ));
            }
            if arch_matches(
                "debian/control binary paragraph",
                paragraph.get("Architecture").as_deref(),
                request.arch(),
            )? {
                outputs.push(Output {
                    name,
                    kind: "deb".into(),
                    name_is_placeholder: false,
                });
            }
        } else {
            return Err(BackendError::InvalidRecipe(
                "debian/control: paragraph with neither Source nor Package".into(),
            ));
        }
    }
    if source_name.is_none() {
        return Err(BackendError::InvalidRecipe(
            "debian/control: no Source paragraph".into(),
        ));
    }
    if outputs.is_empty() {
        return Err(BackendError::Unsupported(
            "no binary package in debian/control builds for the target architecture".into(),
        ));
    }
    let deps = finish_dependencies(deps);
    Ok(Declaration {
        inputs: vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }],
        dependencies: deps,
        outputs,
    })
}

impl RecipeBackend for DebBackend {
    fn id(&self) -> &'static str {
        "deb"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["debian/control", "*.dsc"]
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        &[
            "checks",
            buildcrab_core::sccache::FIELD_STORE,
            buildcrab_core::sccache::FIELD_CREATE_ARCHIVE,
        ]
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        &["preinstall", "noinstall"]
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        validate_request(request)?;
        let mut declaration = match recipe_form(request)? {
            RecipeForm::Control => declare_control(request),
            RecipeForm::Dsc => declare_dsc(request),
        }?;
        buildcrab_core::sccache::declare_dependency(&mut declaration, request)?;
        Ok(declaration)
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["deb", buildcrab_core::sccache::CAPABILITY]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot]
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() == ExecutionMode::ProviderOwnsRoot {
            return Err(BackendError::Unsupported(
                "provider-owns-root is not implemented for deb: no sbuild wrapper \
                 owns root preparation; engine-root only"
                    .into(),
            ));
        }
        if context.mode() == ExecutionMode::DeclarationLess {
            return Err(BackendError::Unsupported(
                "deb declaration is static; declaration-less mode is not supported".into(),
            ));
        }
        validate_request_fields(request, self.supported_request_fields())?;
        // apt/dpkg run maintainer scripts for every installed
        // package; there is no scriptlet pass to defer to, so
        // `runscripts` is refused rather than claimed.
        validate_dependency_flags(request, &["preinstall", "noinstall"])?;
        validate_distro_settings(request, &[])?;
        let declaration = self.declare(request)?;

        // apt installs the resolved local packages; preinstall
        // dependencies go first. Signing stays outside the root.
        let staged = staged_dependencies(request)?;
        let mut install_steps = Vec::new();
        for (id, preinstall) in [("preinstall", true), ("install", false)] {
            let files: Vec<String> = staged
                .iter()
                .filter(|(_, dependency, _)| {
                    dependency.is_preinstall() == preinstall && !dependency.is_noinstall()
                })
                .map(|(_, _, path)| {
                    buildcrab_core::backend::posix_path(path).map(|path| format!("./{path}"))
                })
                .collect::<Result<_, _>>()?;
            if !files.is_empty() {
                let mut args = vec![
                    "install".into(),
                    "-y".into(),
                    "--no-install-recommends".into(),
                ];
                args.extend(files);
                install_steps.push(
                    Step::install(id, InstallPhase::Bulk, BuildCommand::new("apt-get", args)?)
                        .with_env(BTreeMap::from([(
                            "DEBIAN_FRONTEND".into(),
                            "noninteractive".into(),
                        )])),
                );
            }
        }
        let install = InstallPlan::new(install_steps)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;

        let form = recipe_form(request)?;
        let mut args = vec![
            "--build=any,all".into(),
            "--unsigned-source".into(),
            "--unsigned-changes".into(),
        ];
        if let Some(jobs) = request.jobs() {
            args.push(format!("--jobs={jobs}"));
        }
        let buildpackage = |source_dir: &Path| -> Result<Step, BackendError> {
            let mut step = Step::build(
                "dpkg-buildpackage",
                BuildCommand::new("dpkg-buildpackage", args.clone())?,
            )
            .with_workdir(workdir(source_dir)?);
            if request.checks() == Some(false) {
                step = step.with_env(BTreeMap::from([(
                    "DEB_BUILD_OPTIONS".into(),
                    "nocheck".into(),
                )]));
            }
            Ok(step)
        };
        let spec = |dir: &Path, kind: &str, glob: &str| {
            ArtifactSpec::new(
                kind,
                if dir.as_os_str().is_empty() || dir.as_os_str() == "." {
                    glob.to_owned()
                } else {
                    format!("{}/{glob}", buildcrab_core::backend::posix_path(dir)?)
                },
            )
            .map_err(|error| BackendError::Unsupported(error.to_string()))
        };
        // dpkg-buildpackage writes artifacts to the parent of
        // the source root it runs in.
        let (build_steps, artifact_dir, directories) = match form {
            RecipeForm::Control => {
                let debian_dir = staged_recipe_dir(request);
                let source_dir = debian_dir.parent().map(PathBuf::from).ok_or_else(|| {
                    BackendError::Unsupported("staged debian directory has no parent".into())
                })?;
                let artifact_dir = source_dir.parent().map(PathBuf::from).unwrap_or_default();
                (vec![buildpackage(&source_dir)?], artifact_dir, Vec::new())
            }
            RecipeForm::Dsc => {
                // dpkg-source extracts the staged .dsc (tarball
                // beside it, checksums verified by dpkg) into a
                // fresh directory under the layout build
                // directory, which the plan declares so the
                // extraction parent exists; the target itself
                // must not pre-exist. Extraction argv carries
                // root-relative paths, resolved by the executor.
                let layout = request.root_layout();
                let extracted = layout.build().join("deb-source");
                if extracted == layout.sources()
                    || extracted.starts_with(layout.sources())
                    || layout.sources().starts_with(&extracted)
                {
                    return Err(BackendError::Unsupported(
                        "layout build directory collides with the staged sources for .dsc extraction"
                            .into(),
                    ));
                }
                let recipe_name = request
                    .recipe()
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default();
                let dsc_path = staged_recipe_dir(request).join(recipe_name);
                let extract = Step::build(
                    "dpkg-source",
                    BuildCommand::new_typed(
                        "dpkg-source",
                        vec![
                            StepText::literal("--extract"),
                            StepText::root_path(workdir(&dsc_path)?),
                            StepText::root_path(workdir(&extracted)?),
                        ],
                    )?,
                );
                (
                    vec![extract, buildpackage(&extracted)?],
                    layout.build().to_owned(),
                    vec![layout.build().to_owned()],
                )
            }
        };
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install)
            .with_directories(directories)
            .with_build_steps(build_steps)
            .with_artifact_specs(vec![
                spec(&artifact_dir, "deb", "*.deb")?,
                spec(&artifact_dir, "changes", "*.changes")?.optional(),
                spec(&artifact_dir, "dsc", "*.dsc")?.optional(),
            ]);
        let plan = buildcrab_core::sccache::apply(plan, request)?;
        plan.validate()?;
        Ok(plan)
    }
}

/// Artifact file names listed in a `.changes` file. Discovery
/// parses the `.changes` dpkg wrote; it never globs.
pub fn artifacts_from_changes(text: &str) -> Result<Vec<String>, BackendError> {
    let changes = parse(text, ".changes")?;
    let mut paragraphs = changes.paragraphs();
    let paragraph = paragraphs
        .next()
        .ok_or_else(|| BackendError::InvalidRecipe(".changes is empty".into()))?;
    if paragraphs.next().is_some() {
        return Err(BackendError::InvalidRecipe(
            ".changes has more than one paragraph".into(),
        ));
    }
    check_duplicate_fields(&paragraph, ".changes")?;
    let files = paragraph
        .get("Files")
        .ok_or_else(|| BackendError::InvalidRecipe(".changes has no Files field".into()))?;
    // Files lines are `md5 size section priority filename`;
    // anything else, or a non-bare filename, is an error.
    let mut names = Vec::new();
    for line in files.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(BackendError::InvalidRecipe(
                ".changes Files line is not 5 fields".into(),
            ));
        }
        if fields[0].len() != 32
            || !fields[0].chars().all(|c| c.is_ascii_hexdigit())
            || fields[1].parse::<u64>().is_err()
        {
            return Err(BackendError::InvalidRecipe(
                ".changes Files line has invalid md5/size".into(),
            ));
        }
        let name = fields[4];
        validate_bare_filename(".changes artifact name", name)?;
        if names.contains(&name.to_owned()) {
            return Err(BackendError::InvalidRecipe(format!(
                ".changes lists artifact twice: {name:?}"
            )));
        }
        names.push(name.to_owned());
    }
    if names.is_empty() {
        return Err(BackendError::InvalidRecipe(
            ".changes lists no artifact files".into(),
        ));
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture(control: &str) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-deb-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("debian")).unwrap();
        std::fs::write(dir.join("debian/control"), control).unwrap();
        let request = super::super::test_request("debian/control", dir.clone(), "amd64", "trixie");
        (dir, request)
    }

    #[test]
    fn declare_reads_control_and_build_delegates() {
        let (dir, request) = fixture(
            "Source: hello\nBuild-Depends: debhelper-compat (= 13), libfoo-dev | libbar-dev\n\nPackage: hello\nArchitecture: any\nDescription: hi\n\nPackage: hello-data\nArchitecture: all\nDescription: data\n",
        );
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 2);
        assert_eq!(declaration.dependencies[0].name, "debhelper-compat");
        assert_eq!(
            declaration.dependencies[1].constraint.as_deref(),
            Some("libfoo-dev | libbar-dev")
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "dpkg-buildpackage");
        assert_eq!(plan.artifact_specs()[0].kind(), "deb");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn install_steps_run_at_root_with_root_relative_argv() {
        use buildcrab_core::contract::DependencyRef;
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let preinstall = DependencyRef::new("libc6")
            .unwrap()
            .with_preinstall(true)
            .with_location("libc6.deb")
            .unwrap();
        let bulk = DependencyRef::new("gcc")
            .unwrap()
            .with_location("gcc.deb")
            .unwrap();
        let request = request.with_dependencies([preinstall, bulk].into_iter().collect());
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.install().steps();
        assert_eq!(steps.len(), 2);
        for (step, file) in steps.iter().zip(["./deps/0-libc6.deb", "./deps/1-gcc.deb"]) {
            assert_eq!(step.command.program(), "apt-get");
            assert_eq!(
                step.command.args(),
                ["install", "-y", "--no-install-recommends", file]
            );
            // `./deps/...` only resolves from the root.
            assert_eq!(step.workdir, None);
            assert_eq!(step.effective_workdir().as_str(), "/");
        }
        // The build step names its directory explicitly.
        assert_eq!(
            plan.build_steps()[0].effective_workdir().as_str(),
            "/SOURCES"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn steps_run_under_expansion_unsafe_mount_point() {
        // No step text carries a root-relative path: install
        // argv is `./deps/...`, the build workdir is typed, so
        // an expansion-unsafe mount point changes only the typed
        // `--workdir`/`--mount` values, never a shell-split
        // environment or argv value.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        for mount in ["/build root", "/build%nil"] {
            let invocations =
                super::super::run_steps_under_expansion_unsafe_mount(plan.build_steps(), mount);
            assert_eq!(invocations.len(), 1, "{mount}");
            let args = &invocations[0].args;
            assert!(
                args.contains(&format!("--workdir={mount}/SOURCES")),
                "{mount}: {args:?}"
            );
            assert!(
                args.contains(&"dpkg-buildpackage".to_owned()),
                "{mount}: {args:?}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn provider_owns_root_not_advertised_and_refused() {
        assert_eq!(
            DebBackend::new().execution_modes(),
            [ExecutionMode::EngineRoot]
        );
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let error = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(error.to_string().contains("provider-owns-root"), "{error}");
        assert!(error.to_string().contains("sbuild"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn runscripts_dependency_refused() {
        use buildcrab_core::contract::DependencyRef;
        let (dir, request) = fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\n");
        let dependency = DependencyRef::new("libc6")
            .unwrap()
            .with_runscripts(true)
            .with_location("libc6.deb")
            .unwrap();
        let request = request.with_dependencies([dependency].into_iter().collect());
        let error = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("runscripts"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn declare_refuses_substvars() {
        let (dir, request) = fixture(
            "Source: hello\nBuild-Depends: ${misc:Depends}\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n",
        );
        assert!(DebBackend::new().declare(&request).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn declare_err(control: &str) -> bool {
        let (dir, request) = fixture(control);
        let result = DebBackend::new().declare(&request);
        let _ = std::fs::remove_dir_all(dir);
        result.is_err()
    }

    #[test]
    fn duplicate_fields_are_refused() {
        // A second field must not be silently dropped by a
        // first-wins lookup, in any paragraph, any case.
        for control in [
            "Source: hello\nBuild-Depends: debhelper\nBuild-Depends: cmake\n\nPackage: hello\nArchitecture: amd64\n",
            "Source: hello\nBuild-Depends: debhelper\nbuild-depends: cmake\n\nPackage: hello\nArchitecture: amd64\n",
            "Source: hello\nSource: other\n\nPackage: hello\nArchitecture: amd64\n",
            "Source: hello\n\nPackage: hello\nPackage: other\nArchitecture: amd64\n",
            "Source: hello\n\nPackage: hello\nArchitecture: arm64\nArchitecture: amd64\n",
        ] {
            assert!(declare_err(control), "{control}");
        }
    }

    #[test]
    fn duplicate_package_refused_even_if_arch_filtered() {
        assert!(declare_err(
            "Source: hello\n\nPackage: hello\nArchitecture: arm64\n\nPackage: hello\nArchitecture: amd64\n"
        ));
    }

    #[test]
    fn build_essential_declared_once() {
        let (dir, request) = fixture(
            "Source: hello\nBuild-Depends: build-essential (>= 12), debhelper\n\nPackage: hello\nArchitecture: amd64\n",
        );
        let declaration = DebBackend::new().declare(&request).unwrap();
        let essential: Vec<_> = declaration
            .dependencies
            .iter()
            .filter(|dep| dep.name == "build-essential")
            .collect();
        assert_eq!(essential.len(), 1);
        assert_eq!(
            essential[0].constraint.as_deref(),
            Some("build-essential (>= 12)")
        );
        let _ = std::fs::remove_dir_all(dir);

        // An alternative may resolve without build-essential,
        // so the unconditional toolchain entry stays, also when
        // both sides carry a version.
        for entry in [
            "build-essential | foo",
            "build-essential (>= 12) | gcc (>= 1)",
        ] {
            let control = format!(
                "Source: hello\nBuild-Depends: {entry}\n\nPackage: hello\nArchitecture: amd64\n"
            );
            let (dir, request) = fixture(&control);
            let declaration = DebBackend::new().declare(&request).unwrap();
            assert!(
                declaration
                    .dependencies
                    .iter()
                    .any(|dep| dep.name == "build-essential" && dep.constraint.is_none()),
                "{entry}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn architecture_field_integrity() {
        for architecture in ["amd64 amd64", "any amd64", "all any", "", "AMD64", "amd64!"] {
            let control =
                format!("Source: hello\n\nPackage: hello\nArchitecture: {architecture}\n");
            assert!(declare_err(&control), "{architecture:?}");
        }
    }

    #[test]
    fn architecture_mixed_concrete_hyphenated() {
        // hurd-i386 is a concrete architecture, not a wildcard:
        // it does not block the exact amd64 match.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64 hurd-i386\n");
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 1);
        let _ = std::fs::remove_dir_all(dir);

        // Wildcard expressions stay unsupported.
        for architecture in ["linux-any", "any-amd64", "amd64 linux-any"] {
            let control =
                format!("Source: hello\n\nPackage: hello\nArchitecture: {architecture}\n");
            assert!(declare_err(&control), "{architecture}");
        }
    }

    #[test]
    fn build_depends_in_binary_paragraph_refused() {
        assert!(declare_err(
            "Source: hello\n\nPackage: hello\nArchitecture: amd64\nBuild-Depends: cmake\n"
        ));
    }

    #[test]
    fn recipe_name_must_be_control_or_dsc() {
        let control = "Source: hello\n\nPackage: hello\nArchitecture: amd64\n";
        let (dir, mut request) = fixture(control);
        std::fs::write(dir.join("custom"), control).unwrap();
        std::fs::write(dir.join("debian/custom"), control).unwrap();
        std::fs::write(dir.join("control"), control).unwrap();
        for recipe in [
            "custom",
            "debian/custom",
            "control",
            "debian.control",
            "hello.DSC",
            ".dsc",
        ] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            assert!(DebBackend::new().declare(&request).is_err(), "{recipe}");
            assert!(
                DebBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{recipe}"
            );
        }
        std::fs::create_dir_all(dir.join("sub/debian")).unwrap();
        std::fs::write(dir.join("sub/debian/control"), control).unwrap();
        for recipe in ["debian/control", "sub/debian/control"] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            assert!(DebBackend::new().declare(&request).is_ok(), "{recipe}");
            assert!(
                DebBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_ok(),
                "{recipe}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn init_accepts_both_recipe_forms() {
        // Multi-form backend: init must not refuse the .dsc
        // form before declare/plan can classify it. Other
        // names stay refused by declare/plan (covered by
        // recipe_name_must_be_control_or_dsc).
        use buildcrab_core::backend::{Registry, validate_backend_init};
        let control = "Source: hello\n\nPackage: hello\nArchitecture: amd64\n";
        let (dir, mut request) = fixture(control);
        for recipe in [
            "debian/control",
            "sub/debian/control",
            "hello_1.0.dsc",
            "sub/hello_1.0.dsc",
        ] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            let mut registry = Registry::new();
            registry.register(Box::new(DebBackend::new())).unwrap();
            let selected = registry.select("deb").unwrap();
            assert_eq!(
                validate_backend_init(&request, &selected).unwrap(),
                ExecutionMode::EngineRoot,
                "{recipe}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn binary_build_profiles_and_package_type_refused() {
        // Build-Profiles makes the output set profile-dependent
        // and a non-deb Package-Type changes the output kind;
        // neither is modelled, so both fail closed naming the
        // field, even for a package filtered out by architecture.
        for (field, value) in [
            ("Build-Profiles", "<stage1>"),
            ("Build-Profiles", "<!stage1>"),
            ("Package-Type", "udeb"),
            ("package-type", "udeb"),
        ] {
            let control =
                format!("Source: hello\n\nPackage: hello\nArchitecture: amd64\n{field}: {value}\n");
            let (dir, request) = fixture(&control);
            let result = DebBackend::new().declare(&request);
            assert!(
                matches!(&result, Err(BackendError::Unsupported(message))
                    if message.to_ascii_lowercase().contains(&field.to_ascii_lowercase())),
                "{field}: {value}: {result:?}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        assert!(declare_err(
            "Source: hello\n\nPackage: hello\nArchitecture: arm64\nBuild-Profiles: <stage1>\n\nPackage: hello-tools\nArchitecture: amd64\n"
        ));
        // The modelled kind stated explicitly stays a deb output.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nPackage-Type: deb\n");
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs[0].kind, "deb");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn build_conflicts_refused() {
        // Declaration has no conflicts field, so root prep
        // cannot honour Build-Conflicts*: fail closed naming
        // the field instead of silently dropping it, in any
        // case and whatever the value.
        for (field, value) in [
            ("Build-Conflicts", "gcc-12"),
            ("Build-Conflicts-Arch", "gcc-12"),
            ("Build-Conflicts-Indep", "gcc-12"),
            ("build-conflicts", "${misc:Conflicts}"),
        ] {
            let control =
                format!("Source: hello\n{field}: {value}\n\nPackage: hello\nArchitecture: amd64\n");
            let (dir, request) = fixture(&control);
            let result = DebBackend::new().declare(&request);
            assert!(
                matches!(&result, Err(BackendError::Unsupported(message))
                    if message.to_ascii_lowercase().contains(&field.to_ascii_lowercase())),
                "{field}: {value}: {result:?}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // In a binary paragraph the field is not read either.
        assert!(declare_err(
            "Source: hello\n\nPackage: hello\nArchitecture: amd64\nBuild-Conflicts: gcc-12\n"
        ));
    }

    const DSC: &str = "Format: 3.0 (native)\nSource: hello\nBinary: hello, hello-data\nArchitecture: amd64 all\nVersion: 1.0\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n hello deb misc optional arch=amd64\n hello-data deb misc optional arch=all\nChecksums-Sha256:\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.tar.gz\nFiles:\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.tar.gz\n";

    fn dsc_fixture(dsc: &str, siblings: &[&str]) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-deb-dsc-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hello_1.0.dsc"), dsc).unwrap();
        for sibling in siblings {
            std::fs::write(dir.join(sibling), "opaque").unwrap();
        }
        let request = super::super::test_request("hello_1.0.dsc", dir.clone(), "amd64", "trixie");
        (dir, request)
    }

    fn dsc_err(dsc: &str, siblings: &[&str]) -> BackendError {
        let (dir, request) = dsc_fixture(dsc, siblings);
        let error = DebBackend::new().declare(&request).unwrap_err();
        let _ = std::fs::remove_dir_all(dir);
        error
    }

    #[test]
    fn declare_dsc_native_and_plan_extracts_then_builds() {
        assert!(DebBackend::new().recipe_patterns().contains(&"*.dsc"));
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(
            declaration
                .outputs
                .iter()
                .map(|output| output.name.as_str())
                .collect::<Vec<_>>(),
            ["hello", "hello-data"]
        );
        assert_eq!(declaration.dependencies[0].name, "debhelper-compat");
        assert!(
            declaration
                .dependencies
                .iter()
                .any(|dep| dep.name == "build-essential" && dep.constraint.is_none())
        );
        assert_eq!(declaration.inputs.len(), 2);
        assert_eq!(declaration.inputs[1].name, "source:hello_1.0.tar.gz");
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].command.program(), "dpkg-source");
        assert_eq!(
            steps[0].command.resolved_args("/buildroot").unwrap(),
            [
                "--extract",
                "/buildroot/SOURCES/hello_1.0.dsc",
                "/buildroot/BUILD/deb-source"
            ]
        );
        assert_eq!(steps[1].command.program(), "dpkg-buildpackage");
        assert_eq!(steps[1].effective_workdir().as_str(), "/BUILD/deb-source");
        assert_eq!(plan.directories(), [PathBuf::from("BUILD")]);
        assert_eq!(plan.artifact_specs()[0].pattern(), "BUILD/*.deb");
        // The extraction argv carries root-relative paths, so an
        // expansion-unsafe mount point refuses before the step.
        assert!(steps[0].command.resolved_args("/build root").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dsc_mixed_any_and_concrete_architecture() {
        // dpkg-source aggregates the binary architectures: `any`
        // subsumes concrete values, `all` is retained separately.
        // Per-package filtering still applies on each target.
        let mixed = DSC
            .replace("Architecture: amd64 all", "Architecture: any")
            .replace("arch=amd64", "arch=any")
            .replace("arch=all", "arch=amd64");
        let (dir, request) = dsc_fixture(&mixed, &["hello_1.0.tar.gz"]);
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(
            declaration
                .outputs
                .iter()
                .map(|output| output.name.as_str())
                .collect::<Vec<_>>(),
            ["hello", "hello-data"]
        );
        let arm64 = request.clone().with_arch("arm64").unwrap();
        let declaration = DebBackend::new().declare(&arm64).unwrap();
        assert_eq!(
            declaration
                .outputs
                .iter()
                .map(|output| output.name.as_str())
                .collect::<Vec<_>>(),
            ["hello"]
        );
        let _ = std::fs::remove_dir_all(dir);

        let with_all = DSC
            .replace(
                "Binary: hello, hello-data",
                "Binary: hello, hello-data, hello-tools",
            )
            .replace("Architecture: amd64 all", "Architecture: any all")
            .replace("arch=amd64", "arch=any")
            .replace(
                " hello-data deb misc optional arch=all\n",
                " hello-data deb misc optional arch=all\n hello-tools deb misc optional arch=amd64\n",
            );
        let (dir, request) = dsc_fixture(&with_all, &["hello_1.0.tar.gz"]);
        assert_eq!(
            DebBackend::new().declare(&request).unwrap().outputs.len(),
            3
        );
        let _ = std::fs::remove_dir_all(dir);

        // The listed aggregate is dpkg's normalised form; a
        // non-normalised listing does not match Package-List.
        let listed_raw = mixed.replace("Architecture: any", "Architecture: any amd64");
        assert!(matches!(
            dsc_err(&listed_raw, &["hello_1.0.tar.gz"]),
            BackendError::InvalidRecipe(message) if message.contains("Architecture")
        ));
        // Wildcard architectures stay outside the narrow core,
        // refused as Unsupported naming the value.
        let wildcard = DSC
            .replace("Architecture: amd64 all", "Architecture: linux-any all")
            .replace("arch=amd64", "arch=linux-any");
        assert!(matches!(
            dsc_err(&wildcard, &["hello_1.0.tar.gz"]),
            BackendError::Unsupported(message) if message.contains("linux-any")
        ));
    }

    #[test]
    fn dsc_optional_cross_check_fields_and_arch_integrity() {
        // Without Binary/Architecture the required Package-List
        // still declares the outputs.
        for dsc in [
            DSC.replace("Architecture: amd64 all\n", ""),
            DSC.replace("Binary: hello, hello-data\n", ""),
            DSC.replace("Architecture: amd64 all\n", "")
                .replace("Binary: hello, hello-data\n", ""),
        ] {
            let (dir, request) = dsc_fixture(&dsc, &["hello_1.0.tar.gz"]);
            assert_eq!(
                DebBackend::new().declare(&request).unwrap().outputs.len(),
                2
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // Per-package arch values in Package-List refuse the same
        // shapes debian/control refuses.
        for arch in ["amd64,amd64", "any,amd64", "all,any", "", "AMD64", "amd64!"] {
            let dsc = DSC.replace("arch=amd64", &format!("arch={arch}"));
            assert!(
                matches!(
                    dsc_err(&dsc, &["hello_1.0.tar.gz"]),
                    BackendError::InvalidRecipe(_) | BackendError::Unsupported(_)
                ),
                "{arch:?}"
            );
        }
    }

    #[test]
    fn dsc_non_native_formats_refused_naming_format() {
        for format in ["3.0 (quilt)", "3.0 (git)", "1.0"] {
            let dsc = DSC.replace("3.0 (native)", format);
            let error = dsc_err(&dsc, &["hello_1.0.tar.gz"]);
            assert!(
                matches!(&error, BackendError::Unsupported(message)
                    if message.contains("Format") && message.contains(format)),
                "{format}: {error}"
            );
        }
    }

    #[test]
    fn dsc_signed_and_overlay_siblings_refused() {
        let signed = format!("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{DSC}");
        let error = dsc_err(&signed, &["hello_1.0.tar.gz"]);
        assert!(
            matches!(&error, BackendError::Unsupported(message) if message.contains("PGP")),
            "{error}"
        );
        for overlay in ["debian.obscpio", "debian.tar.bz2"] {
            let error = dsc_err(DSC, &["hello_1.0.tar.gz", overlay]);
            assert!(
                matches!(&error, BackendError::Unsupported(message)
                    if message.contains(overlay)),
                "{overlay}: {error}"
            );
        }
    }

    #[test]
    fn dsc_tarball_integrity_refused() {
        // No tarball beside the .dsc.
        assert!(matches!(dsc_err(DSC, &[]), BackendError::InvalidRecipe(_)));
        // A second listed file (orig/debian tarball) is the
        // multi-file form, refused naming it.
        let multi = DSC
            .replace(
                " 0123456789abcdef0123456789abcdef 1234 hello_1.0.tar.gz\n",
                " 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.debian.tar.xz\n",
            )
            .replace(
                " 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.tar.gz\n",
                " 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.debian.tar.xz\n",
            );
        let error = dsc_err(&multi, &["hello_1.0.tar.gz"]);
        assert!(
            matches!(&error, BackendError::Unsupported(message)
                if message.contains("hello_1.0.debian.tar.xz")),
            "{error}"
        );
        // A renamed single tarball is not the native tarball
        // dpkg-source recognises.
        let renamed = DSC.replace("hello_1.0.tar.gz", "renamed.tar.gz");
        let error = dsc_err(&renamed, &["renamed.tar.gz"]);
        assert!(
            matches!(&error, BackendError::Unsupported(message)
                if message.contains("renamed.tar.gz")),
            "{error}"
        );
    }

    #[test]
    fn dsc_package_list_integrity_refused() {
        for (dsc, needle) in [
            (DSC.replace("hello deb misc", "hello udeb misc"), "udeb"),
            (
                DSC.replace("arch=amd64", "arch=amd64 profile=!stage1"),
                "profile",
            ),
            (
                DSC.replace("Binary: hello, hello-data", "Binary: hello"),
                "Binary",
            ),
            (
                DSC.replace("Architecture: amd64 all", "Architecture: arm64"),
                "Architecture",
            ),
            (
                DSC.replace("Build-Depends:", "Build-Conflicts: gcc\nBuild-Depends:"),
                "Build-Conflicts",
            ),
        ] {
            let error = dsc_err(&dsc, &["hello_1.0.tar.gz"]);
            assert!(
                matches!(&error, BackendError::Unsupported(message) if message.contains(needle))
                    || matches!(&error, BackendError::InvalidRecipe(message) if message.contains(needle)),
                "{needle}: {error}"
            );
        }
        // Architecture filtering is per package; no match at all
        // refuses rather than declaring no outputs.
        let arm_only = DSC
            .replace("arch=amd64", "arch=arm64")
            .replace("arch=all", "arch=arm64");
        assert!(matches!(
            dsc_err(&arm_only, &["hello_1.0.tar.gz"]),
            BackendError::Unsupported(_)
        ));
        let missing_list = DSC.replace(
            "Package-List:\n hello deb misc optional arch=amd64\n hello-data deb misc optional arch=all\n",
            "",
        );
        let error = dsc_err(&missing_list, &["hello_1.0.tar.gz"]);
        assert!(
            matches!(&error, BackendError::Unsupported(message)
                if message.contains("Package-List")),
            "{error}"
        );
    }

    #[test]
    fn dsc_epoch_version_and_subdir_recipe() {
        // The tarball name drops the epoch, as dpkg-source
        // names it; a .dsc in a subdirectory declares its
        // tarball beside it and extracts from the staged
        // subdirectory.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        let epoch = DSC.replace("Version: 1.0", "Version: 2:1.0");
        std::fs::write(dir.join("hello_1.0.dsc"), &epoch).unwrap();
        assert!(DebBackend::new().declare(&request).is_ok());
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/hello_1.0.dsc"), DSC).unwrap();
        std::fs::write(dir.join("sub/hello_1.0.tar.gz"), "opaque").unwrap();
        let request = request
            .with_recipe(PathBuf::from("sub/hello_1.0.dsc"))
            .unwrap();
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(
            declaration.inputs[1].source,
            InputSource::File(PathBuf::from("sub/hello_1.0.tar.gz"))
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(
            plan.build_steps()[0]
                .command
                .resolved_args("/buildroot")
                .unwrap()[1],
            "/buildroot/SOURCES/sub/hello_1.0.dsc"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn changes_duplicate_fields_refused() {
        let text = "Format: 1.8\nFiles:\n 0123456789abcdef0123456789abcdef 1234 utils optional hello_1.0-1_amd64.deb\nFiles:\n 0123456789abcdef0123456789abcdef 1234 utils optional other_1.0-1_amd64.deb\n";
        assert!(artifacts_from_changes(text).is_err());
    }

    #[test]
    fn changes_lists_artifacts() {
        let text = "Format: 1.8\nSource: hello\nBinary: hello\nArchitecture: amd64\nVersion: 1.0-1\nDistribution: trixie\nUrgency: medium\nMaintainer: A <a@example.org>\nFiles:\n 0123456789abcdef0123456789abcdef 1234 utils optional hello_1.0-1_amd64.deb\n";
        assert_eq!(
            artifacts_from_changes(text).unwrap(),
            ["hello_1.0-1_amd64.deb"]
        );
        for name in [
            "-hello.deb",
            "*.deb",
            "hello?.deb",
            "hello[1].deb",
            "hello{a,b}.deb",
        ] {
            let text = format!(
                "Format: 1.8\nFiles:\n 0123456789abcdef0123456789abcdef 1234 utils optional {name}\n"
            );
            assert!(artifacts_from_changes(&text).is_err(), "{name}");
        }
    }
}
