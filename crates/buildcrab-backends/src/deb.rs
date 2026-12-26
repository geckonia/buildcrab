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
//! formats, PGP-signed `.dsc` files, `DEBTRANSFORM*` fields,
//! and sibling `debian.*` debtransform/overlay files beside
//! either recipe form fail closed naming the construct.
//!
//! A scheduler `release` stamps only a `.dsc` carrying
//! `OBS-DCH-RELEASE: 1`, as stock build-recipe-dsc does: the
//! extracted changelog version gains `+<release>`, the source
//! package is rebuilt with `-sa` so `.changes` lists the
//! stamped `.dsc` and source tarball, and the declared
//! artifact names carry the stamped version. An untagged
//! `.dsc` and the `debian/control` form build at their recipe
//! version. Debian version grammar and comparison come from
//! the `debversion` crate; nothing here compares versions by
//! hand. After a successful build, lintian runs over the
//! `.changes` file when the root carries it, as stock does:
//! a lintian failure fails the build, and post-build checks
//! off skips it. Stock source siblings that change the build
//! (`build.script`, `baselibs-deb.conf`, a control-form
//! `build.origtar`) refuse naming the file instead of being
//! silently ignored. Provider-owns-root delegates to
//! `sbuild --chroot-mode=unshare` instead: sbuild creates
//! the chroot from its tarball, resolves build dependencies
//! from the distribution archive, and writes the binary
//! artifacts to the layout other directory; the release
//! stamp, which rewrites an extracted changelog engine-side,
//! refuses in that mode.

use std::collections::HashSet;
use std::str::FromStr;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, ClaimEvidence, ClaimVerdict, Claimed, Declaration,
    Dependency, Input, InputSource, Output, PlanContext, RecipeBackend, inside_sources,
    recipe_inside_sources, staged_dependencies, validate_dependency_flags, validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode, is_system_tree_ancestor};
use buildcrab_core::install::{InstallPhase, InstallPlan, Step};
use buildcrab_core::runner::StepText;
use deb822_lossless::{Deb822, Paragraph};

use super::{
    check_unique, provider_declaration_check, provider_dirs_step, provider_local_packages,
    provider_mode_requested, provider_plan, provider_root_arg, provider_root_option, provider_spec,
    read_recipe, staged_recipe_dir, validate_bare_filename, validate_distro_settings,
    validate_recipe_name, validate_request, validate_scheduler_release, workdir,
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

/// The dpkg architecture for a request architecture: the
/// claimed entry carries the scheduler spelling (`x86_64`),
/// while declaration, `.deb`/`.changes` file names, and
/// lintian all judge the dpkg spelling (`amd64`). A dpkg
/// spelling passes through unchanged.
fn dpkg_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "i586" | "i686" => "i386",
        "ppc64le" => "ppc64el",
        "armv7l" => "armhf",
        other => other,
    }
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

/// A modelled Debian version, parsed by the dedicated
/// `debversion` parser, narrowed to the shapes dpkg accepts:
/// upstream starting with a digit, a colon in the upstream
/// part only when an epoch is present, and a trailing hyphen
/// in the upstream part only when a Debian revision follows
/// it (`1.0--1`); a trailing hyphen with no revision is the
/// empty-revision form dpkg rejects.
fn parse_debian_version(version: &str) -> Option<debversion::Version> {
    let parsed = version.parse::<debversion::Version>().ok()?;
    let modelled = parsed
        .upstream_version
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
        && (parsed.epoch.is_some() || !parsed.upstream_version.contains(':'))
        && (parsed.debian_revision.is_some() || !parsed.upstream_version.ends_with('-'));
    modelled.then_some(parsed)
}

/// The version without its epoch, as dpkg-source names the
/// tarball and dpkg names the binary packages.
fn version_without_epoch(version: &str) -> Option<String> {
    let parsed = parse_debian_version(version)?;
    Some(match &parsed.debian_revision {
        Some(revision) => format!("{}-{revision}", parsed.upstream_version),
        None => parsed.upstream_version.clone(),
    })
}

/// A release stamp to apply to an extracted `.dsc` source: the
/// recipe source and version, the stamped version (epoch
/// carried), its filename form (epoch dropped), and the
/// binary outputs with the architecture their `.deb` file
/// names carry (`all`, or the target architecture).
struct ReleaseStamp {
    source: String,
    version: String,
    stamped: String,
    stamped_without_epoch: String,
    outputs: Vec<(String, String)>,
}

/// The stamp for a tagged `.dsc`, or the refusal naming why
/// the tag cannot be honoured: no release to stamp with, an
/// unmodelled stamp shape, or a stamped version the dedicated
/// parser does not order after the recipe version.
fn release_stamp(
    source: &str,
    version: &str,
    release: Option<&str>,
    outputs: Vec<(String, String)>,
    arch: &str,
) -> Result<ReleaseStamp, BackendError> {
    let Some(release) = release else {
        return Err(BackendError::Unsupported(
            ".dsc: OBS-DCH-RELEASE: 1 needs a scheduler release to stamp; refusing to build unstamped"
                .into(),
        ));
    };
    validate_scheduler_release(Some(release), "deb")?;
    let stamped = format!("{version}+{release}");
    let (Some(base), Some(stamped_parsed)) = (
        parse_debian_version(version),
        parse_debian_version(&stamped),
    ) else {
        return Err(BackendError::Unsupported(
            ".dsc: stamped version does not parse as a Debian version".into(),
        ));
    };
    if stamped_parsed <= base {
        return Err(BackendError::Unsupported(
            ".dsc: stamped version does not order after the recipe version".into(),
        ));
    }
    let stamped_without_epoch = version_without_epoch(&stamped).ok_or_else(|| {
        BackendError::Unsupported(".dsc: stamped version does not parse as a Debian version".into())
    })?;
    // Every declared stamped file name must be creatable.
    let mut names = vec![
        format!("{source}_{stamped_without_epoch}.dsc"),
        format!("{source}_{stamped_without_epoch}_{arch}.changes"),
    ];
    names.extend(
        outputs
            .iter()
            .map(|(name, output_arch)| format!("{name}_{stamped_without_epoch}_{output_arch}.deb")),
    );
    if names.iter().any(|name| name.len() > 255) {
        return Err(BackendError::Unsupported(
            ".dsc: a stamped artifact file name is over the 255-byte file name limit".into(),
        ));
    }
    Ok(ReleaseStamp {
        source: source.to_owned(),
        version: version.to_owned(),
        stamped,
        stamped_without_epoch,
        outputs,
    })
}

/// Binary outputs from the `.dsc` `Package-List`, the per-package
/// record (name, type, section, priority, `arch=`): `Binary`
/// alone carries no per-package architecture, so a `.dsc`
/// without `Package-List` cannot declare outputs.
struct DscPackages {
    outputs: Vec<Output>,
    /// Per output, the architecture its `.deb` file name
    /// carries: `all` for an architecture-independent package,
    /// the target architecture otherwise.
    output_arches: Vec<String>,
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
    let mut output_arches = Vec::new();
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
            // `all` combines with nothing (arch_matches
            // refuses the combination), so a matched package
            // naming `all` is architecture-independent; every
            // other matched package builds for the target.
            let filename_arch = if architecture
                .as_deref()
                .unwrap_or_default()
                .split_whitespace()
                .any(|value| value == "all")
            {
                "all"
            } else {
                arch
            };
            output_arches.push(filename_arch.to_owned());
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
        output_arches,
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

/// A sibling `debian.*` file is the debtransform form: stock
/// runs the transformer over it, moves a sibling
/// `debian.control` / `debian.changelog` over the `debian/`
/// copies in the control form, and a `debian.tar.*` /
/// `debian.obscpio` overlay changes the `debian/` tree.
/// Ignoring any of them would build a different source than
/// the caller staged, so every `debian.*` sibling beside
/// either recipe form refuses naming the file; debtransform
/// is not modelled. The staged inputs themselves are exempt
/// by exact name: a source named `debian.foo` stages its
/// `.dsc` recipe and tarball as `debian.*` files, and those
/// are the declared inputs, not transform siblings.
///
/// The same refusal covers the other stock siblings that
/// change the build without appearing in the recipe: a
/// `baselibs-deb.conf` forces baselibs generation beside
/// either form, and a control-form `build.origtar` directory
/// is exported as the upstream tarball. A `build.script`
/// replaces the build command beside a `.dsc`; stock misses
/// it in the control form (the source tree moves before the
/// test), and refusing it there too is deliberate: a file
/// whose name promises a custom build is never silently
/// ignored. None is modelled, so each refuses naming it
/// rather than building past it. Stock exports
/// `build.origtar` only in the control form, so the `.dsc`
/// form ignores it as stock does; the refusal is by name,
/// any type, where stock acts only on a directory.
fn check_source_siblings(
    dir: &Path,
    what: &str,
    staged: &[&str],
    control_form: bool,
) -> Result<(), BackendError> {
    let entries = std::fs::read_dir(dir).map_err(|error| {
        BackendError::InvalidRecipe(format!("cannot read {what} directory: {error}"))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            BackendError::InvalidRecipe(format!("cannot read {what} directory: {error}"))
        })?;
        let name = entry.file_name();
        #[cfg(unix)]
        let bytes = {
            use std::os::unix::ffi::OsStrExt;
            name.as_bytes().to_owned()
        };
        #[cfg(not(unix))]
        let bytes = name.to_string_lossy().into_owned().into_bytes();
        if bytes.starts_with(b"debian.")
            && !staged
                .iter()
                .any(|name| name.as_bytes() == bytes.as_slice())
        {
            return Err(BackendError::Unsupported(format!(
                "{what}: sibling {} is not modelled; debtransform and debian/ overlays are not applied",
                named_value(&String::from_utf8_lossy(&bytes))
            )));
        }
        let stock_sibling = match bytes.as_slice() {
            b"build.script" => Some("it replaces the build command"),
            b"baselibs-deb.conf" => Some("it forces baselibs generation"),
            b"build.origtar" if control_form => Some("it is exported as the upstream tarball"),
            _ => None,
        };
        if let Some(effect) = stock_sibling {
            return Err(BackendError::Unsupported(format!(
                "{what}: sibling {} is not modelled; {effect} in stock builds",
                named_value(&String::from_utf8_lossy(&bytes))
            )));
        }
    }
    Ok(())
}

fn declare_dsc(
    request: &BuildRequest,
) -> Result<(Declaration, Option<ReleaseStamp>), BackendError> {
    validate_request(request)?;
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
    for key in paragraph.keys() {
        if key.to_ascii_uppercase().starts_with("DEBTRANSFORM") {
            return Err(BackendError::Unsupported(format!(
                ".dsc: {} is not modelled; debtransform is not applied",
                named_value(&key)
            )));
        }
    }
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
    let Some(version_without_epoch) = version_without_epoch(&version) else {
        return Err(BackendError::InvalidRecipe(".dsc: invalid Version".into()));
    };
    let deps = build_dependencies(&paragraph, ".dsc")?;
    let DscPackages {
        outputs,
        output_arches,
        names: package_names,
        aggregate_architectures,
    } = dsc_outputs(&paragraph, dpkg_arch(request.arch()))?;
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
    let tarball = dsc_tarball(&paragraph, &source, &version_without_epoch)?;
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
    let recipe_name = request
        .recipe()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    check_source_siblings(recipe_dir, ".dsc", &[recipe_name, &tarball], false)?;
    // The release stamp is recipe opt-in, as stock: only
    // `OBS-DCH-RELEASE: 1` stamps, and a tag that cannot be
    // honoured refuses instead of building unstamped. An
    // untagged .dsc accepts the scheduler release counter and
    // builds at its recipe version; the stamp shape is still
    // validated so an unmodelled value never passes silently.
    let stamp = match paragraph.get("OBS-DCH-RELEASE") {
        None => {
            validate_scheduler_release(request.release(), "deb")?;
            None
        }
        Some(value) if value.trim() == "1" => Some(release_stamp(
            &source,
            &version,
            request.release(),
            outputs
                .iter()
                .map(|output| output.name.clone())
                .zip(output_arches)
                .collect(),
            dpkg_arch(request.arch()),
        )?),
        Some(value) => {
            return Err(BackendError::Unsupported(format!(
                ".dsc: OBS-DCH-RELEASE {} is not modelled; only OBS-DCH-RELEASE: 1 stamps",
                named_value(value.trim())
            )));
        }
    };
    Ok((
        Declaration {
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
        },
        stamp,
    ))
}

fn declare_control(request: &BuildRequest) -> Result<Declaration, BackendError> {
    validate_request(request)?;
    // The control form carries no stamp opt-in: a scheduler
    // release counter is accepted and the recipe version
    // builds, as stock. The stamp shape still validates.
    validate_scheduler_release(request.release(), "deb")?;
    validate_recipe_name(request, "debian/control")?;
    let recipe_path = recipe_inside_sources(request)?;
    let source_root = recipe_path.parent().and_then(Path::parent).ok_or_else(|| {
        BackendError::InvalidRecipe("debian/control recipe has no source root".into())
    })?;
    check_source_siblings(source_root, "debian/control", &[], true)?;
    let control = parse(&read_recipe(request)?, "debian/control")?;
    let mut source_name = None;
    let mut deps = Vec::new();
    let mut outputs = Vec::new();
    let mut package_names = HashSet::new();
    for paragraph in control.paragraphs() {
        check_duplicate_fields(&paragraph, "debian/control")?;
        if paragraph.get("OBS-DCH-RELEASE").is_some() {
            return Err(BackendError::Unsupported(
                "debian/control: OBS-DCH-RELEASE is not modelled in the control form; \
                 the release stamp is a .dsc opt-in"
                    .into(),
            ));
        }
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
                dpkg_arch(request.arch()),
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

/// The in-root changelog stamp step for a tagged `.dsc`:
/// dpkg's own changelog parser judges the extracted tree
/// (source and version must match the `.dsc` exactly, a
/// missing or symlinked changelog and a pre-existing stamp
/// temp file, symlink included, refuse), then the top
/// entry's version token is rewritten by exact string prefix,
/// never a pattern, and the parser re-judges the result.
/// Values travel as positional parameters, never interpolated
/// into the script text. The step runs directly as the build
/// user, no login shell: stock enters one via `su -c ... -
/// user`, sourcing the profile the executor already set up.
fn stamp_step(stamp: &ReleaseStamp, extracted: &Path) -> Result<Step, BackendError> {
    const SCRIPT: &str = "set -eu; \
        fail() { echo \"deb-release-stamp: $1\" >&2; exit 1; }; \
        test ! -L debian || fail \"debian is a symlink\"; \
        test -f debian/changelog || fail \"no debian/changelog to stamp\"; \
        test ! -L debian/changelog || fail \"debian/changelog is a symlink\"; \
        test ! -e debian/changelog.buildcrab-tmp || fail \"stamp temp file exists\"; \
        test ! -L debian/changelog.buildcrab-tmp || fail \"stamp temp file is a symlink\"; \
        test \"$(dpkg-parsechangelog -S Source)\" = \"$1\" \
        || fail \"changelog source does not match the .dsc Source\"; \
        test \"$(dpkg-parsechangelog -S Version)\" = \"$2\" \
        || fail \"changelog version does not match the .dsc Version\"; \
        awk -v src=\"$1\" -v ver=\"$2\" -v stamped=\"$3\" \
        'NR == 1 { prefix = src \" (\" ver \")\"; \
        if (substr($0, 1, length(prefix)) != prefix) exit 1; \
        $0 = src \" (\" stamped \")\" substr($0, length(prefix) + 1) } \
        { print }' debian/changelog > debian/changelog.buildcrab-tmp \
        || fail \"changelog top entry is not source (version)\"; \
        mv debian/changelog.buildcrab-tmp debian/changelog; \
        test \"$(dpkg-parsechangelog -S Version)\" = \"$3\" \
        || fail \"stamped changelog version does not parse back\"";
    Ok(Step::build(
        "deb-release-stamp",
        BuildCommand::new(
            "/bin/sh",
            vec![
                "-c".into(),
                SCRIPT.into(),
                "deb-release-stamp".into(),
                stamp.source.clone(),
                stamp.version.clone(),
                stamp.stamped.clone(),
            ],
        )?,
    )
    .with_workdir(workdir(extracted)?))
}

/// The post-build lintian step, as stock build-recipe-dsc
/// runs it: after a successful build, `lintian -i` over the
/// `.changes` file beside the source, and a lintian failure
/// fails the build. Stock runs it only when the root carries
/// lintian and checks are on; a root without lintian notes
/// the skip in the log instead of passing silently. The
/// stamped form names its `.changes` exactly; the other
/// forms declare no version, so the step requires exactly
/// one `.changes` beside the source and refuses naming the
/// count rather than linting a stale or ambiguous file. The
/// step runs directly as the build user, no login shell.
fn lintian_step(artifact_dir: &Path, exact_changes: Option<String>) -> Result<Step, BackendError> {
    const SCRIPT: &str = "if ! command -v lintian >/dev/null 2>&1; then \
        echo 'lintian not installed in build root; skipping lintian'; exit 0; fi; \
        if [ -n \"$1\" ]; then changes=$1; else \
        count=0; changes=; \
        for f in *.changes; do [ -f \"$f\" ] || continue; \
        count=$((count + 1)); changes=$f; done; \
        if [ $count -ne 1 ]; then \
        echo \"lintian: expected exactly one .changes file beside the source, found $count\" >&2; \
        exit 1; fi; fi; \
        test -f \"$changes\" \
        || { echo \"lintian: $changes is not beside the source\" >&2; exit 1; }; \
        echo Running lintian; set -x; lintian -i \"$changes\"";
    let mut step = Step::build(
        "lintian",
        BuildCommand::new(
            "/bin/sh",
            vec![
                "-c".into(),
                SCRIPT.into(),
                "deb-lintian".into(),
                exact_changes.unwrap_or_default(),
            ],
        )?,
    );
    if !artifact_dir.as_os_str().is_empty() && artifact_dir.as_os_str() != "." {
        step = step.with_workdir(workdir(artifact_dir)?);
    }
    Ok(step)
}

/// The sbuild `--dist` value for the request target: a
/// modelled Debian codename or suite, from the distro id
/// itself (`trixie`) or from the `debian`/`Debian` id with
/// its release (`13` or `trixie`), and the modelled Ubuntu
/// codenames from `ubuntu`/`Ubuntu` with its release. A
/// missing or unmodelled mapping refuses naming the target:
/// sbuild selects its chroot tarball and archive by dist, so
/// guessing one builds against a different distribution.
fn sbuild_dist(request: &BuildRequest) -> Result<&'static str, BackendError> {
    const CODENAMES: &[&str] = &[
        "bullseye",
        "bookworm",
        "trixie",
        "forky",
        "sid",
        "unstable",
        "testing",
        "stable",
        "oldstable",
    ];
    let id = request.distro().id();
    let release = request.distro().release();
    let mapped = match (id, release) {
        (codename, None) if CODENAMES.contains(&codename) => {
            CODENAMES.iter().find(|known| **known == codename).copied()
        }
        (codename, Some(release)) if CODENAMES.contains(&codename) && codename == release => {
            CODENAMES.iter().find(|known| **known == codename).copied()
        }
        ("debian" | "Debian", Some("11" | "bullseye")) => Some("bullseye"),
        ("debian" | "Debian", Some("12" | "bookworm")) => Some("bookworm"),
        ("debian" | "Debian", Some("13" | "trixie")) => Some("trixie"),
        ("debian" | "Debian", Some("14" | "forky")) => Some("forky"),
        ("ubuntu" | "Ubuntu", Some("22.04" | "jammy")) => Some("jammy"),
        ("ubuntu" | "Ubuntu", Some("24.04" | "noble")) => Some("noble"),
        ("ubuntu" | "Ubuntu", Some("25.04" | "plucky")) => Some("plucky"),
        _ => None,
    };
    mapped.ok_or_else(|| {
        BackendError::Unsupported(format!(
            "deb distro {id:?} release {:?} has no modelled sbuild --dist \
             mapping; provider-owns-root refuses instead of building against \
             a guessed distribution",
            release.unwrap_or_default()
        ))
    })
}

/// Provider-owns-root plan: `sbuild --chroot-mode=unshare`
/// owns the chroot (its mmdebstrap tarball), build-dependency
/// resolution from the distribution archive, and the build.
/// The `.dsc` form passes the `.dsc` beside its tarball; the
/// `debian/control` form passes the source directory and
/// sbuild runs `dpkg-source` to produce the source package
/// itself, with `--no-clean-source` so no `debian/rules
/// clean` runs on the host tree. Binary-only (`--arch-any
/// --arch-all --no-source`), unsigned, artifacts in the
/// layout other directory through `--build-dir`. Resolved
/// local packages reach sbuild through `--extra-package`;
/// jobs through `--jobs`; checks through lintian, or
/// `--no-run-lintian` with the `nocheck` profile when off.
/// The release stamp refuses: it rewrites an extracted
/// changelog engine-side, which no sbuild option honours.
fn provider_sbuild_plan(
    backend: &DebBackend,
    request: &BuildRequest,
) -> Result<BuildPlan, BackendError> {
    validate_request(request)?;
    super::validate_metadata(request)?;
    validate_request_fields(request, backend.supported_request_fields())?;
    validate_distro_settings(request, &[])?;
    let dist = sbuild_dist(request)?;
    let packages = provider_local_packages(request, "deb", Some("--extra-package"))?;
    let form = recipe_form(request)?;
    let (declaration, stamp) = match form {
        RecipeForm::Control => (declare_control(request)?, None),
        RecipeForm::Dsc => declare_dsc(request)?,
    };
    if stamp.is_some() {
        return Err(BackendError::Unsupported(
            "deb release stamp (OBS-DCH-RELEASE: 1) cannot be honoured in \
             provider-owns-root mode: the stamp rewrites the extracted \
             changelog engine-side and sbuild has no equivalent option"
                .into(),
        ));
    }
    provider_declaration_check(&declaration, "deb")?;
    let other = request.root_layout().other().to_owned();
    let source = match form {
        RecipeForm::Control => {
            let debian_dir = staged_recipe_dir(request);
            debian_dir.parent().map(PathBuf::from).ok_or_else(|| {
                BackendError::Unsupported("staged debian directory has no parent".into())
            })?
        }
        RecipeForm::Dsc => {
            let recipe_name = request
                .recipe()
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            staged_recipe_dir(request).join(recipe_name)
        }
    };
    let mut args = vec![
        StepText::literal("--chroot-mode=unshare"),
        StepText::literal(format!("--dist={dist}")),
        StepText::literal(format!("--arch={}", request.arch())),
        StepText::literal("--arch-any"),
        StepText::literal("--arch-all"),
        StepText::literal("--no-source"),
    ];
    if form == RecipeForm::Control {
        args.push(StepText::literal("--no-clean-source"));
    }
    args.push(provider_root_option("--build-dir", &other)?);
    args.push(StepText::literal("--debbuildopt=--unsigned-source"));
    args.push(StepText::literal("--debbuildopt=--unsigned-changes"));
    if let Some(jobs) = request.jobs() {
        args.push(StepText::literal(format!("--jobs={jobs}")));
    }
    if request.checks() == Some(false) {
        args.push(StepText::literal("--no-run-lintian"));
        args.push(StepText::literal("--profiles=nocheck"));
    } else {
        args.push(StepText::literal("--run-lintian"));
    }
    for package in &packages {
        args.push(StepText::literal_then_root_path(
            "--extra-package=",
            workdir(package)?,
        ));
    }
    args.push(provider_root_arg(&source)?);
    // Unshare creates a user namespace for the chroot; the
    // step declares it so the container executor applies the
    // nested-userns policy to this invocation alone.
    let sbuild =
        Step::build("sbuild", BuildCommand::new_typed("sbuild", args)?).with_nested_userns(true);
    let specs = vec![
        provider_spec(&other, "deb", "*.deb", false)?,
        provider_spec(&other, "changes", "*.changes", false)?,
        provider_spec(&other, "buildinfo", "*.buildinfo", true)?,
    ];
    provider_plan(
        declaration,
        vec![provider_dirs_step(std::slice::from_ref(&other))?, sbuild],
        specs,
    )
}

impl RecipeBackend for DebBackend {
    fn id(&self) -> &'static str {
        "deb"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["debian/control", "*.dsc"]
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        // metadata travels for the OBS adapter (.buildenv
        // incarnation/disturl/buildtime), as bs_worker
        // passes --disturl for every backend; a host_arch
        // differing from the target refuses in
        // validate_metadata, never silently native.
        &[
            "checks",
            "release",
            "metadata",
            buildcrab_core::sccache::FIELD_STORE,
            buildcrab_core::sccache::FIELD_CREATE_ARCHIVE,
        ]
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        // `release` is advertised as supported, so an
        // unmodelled stamp shape refuses at init, before an
        // adapter touches the build root. Declare and plan
        // re-check through the same helper.
        validate_scheduler_release(request.release(), "deb")?;
        super::validate_metadata(request)?;
        if provider_mode_requested(request) {
            sbuild_dist(request)?;
            provider_local_packages(request, "deb", Some("--extra-package"))?;
        }
        Ok(())
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        // dpkg runs maintainer scripts for every package it
        // installs, so `runscripts` is honoured by the
        // install itself; `vminstall` packages install into
        // the same engine root in the bulk phase.
        &["preinstall", "noinstall", "runscripts", "vminstall"]
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        validate_request(request)?;
        super::validate_metadata(request)?;
        let mut declaration = match recipe_form(request)? {
            RecipeForm::Control => declare_control(request),
            RecipeForm::Dsc => declare_dsc(request).map(|(declaration, _stamp)| declaration),
        }?;
        buildcrab_core::sccache::declare_dependency(&mut declaration, request)?;
        Ok(declaration)
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["deb", buildcrab_core::sccache::CAPABILITY]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot, ExecutionMode::ProviderOwnsRoot]
    }

    fn claimed(&self) -> &'static [Claimed] {
        // Claimed entry: deb on Debian 13 x86_64, proven by
        // the full dual-run corpus against stock obs-build.
        // The evidence tuple is the entry tuple; a corpus
        // difference or contract change unclaims it until
        // re-proven.
        static EVIDENCE: ClaimEvidence = ClaimEvidence {
            corpus_run: "obs-harness-full-deb-2026-12-24",
            verdict: ClaimVerdict::Clean,
            packages: &[
                "buildcrab-hello",
                "buildcrab-extra",
                "buildcrab-failing",
                "buildcrab-unresolvable",
            ],
            date: "2026-12-24",
            contract_version: 1,
            format: "deb",
            distro: "debian",
            release: Some("13"),
            arches: &["x86_64"],
            mode: ExecutionMode::EngineRoot,
            waived_differences: &[
                "scheduler release incarnation in binary names and modelled meta fields",
                "buildinfo Build-Date wall-clock and the changes checksums carrying it",
                "regenerated source tarball compared by payload entries, not entry prefix, modes, or mtimes",
                "dsc, changes and buildinfo checksum lines naming the source tarball, dsc, or buildinfo",
                "_statistics values and download subtree, shape compared per arm",
                "_buildenv content beyond presence and per-arm identity checks",
                "build log text beyond canonical stage markers",
                "payload mtimes",
                "deb Installed-Size and control-meta length and digest",
            ],
        };
        static CLAIMED: &[Claimed] = &[Claimed {
            format: "deb",
            distro: "debian",
            release: Some("13"),
            arches: &["x86_64"],
            mode: ExecutionMode::EngineRoot,
            evidence: &EVIDENCE,
        }];
        CLAIMED
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() == ExecutionMode::ProviderOwnsRoot {
            return provider_sbuild_plan(self, request);
        }
        if context.mode() == ExecutionMode::DeclarationLess {
            return Err(BackendError::Unsupported(
                "deb declaration is static; declaration-less mode is not supported".into(),
            ));
        }
        validate_request(request)?;
        super::validate_metadata(request)?;
        validate_request_fields(request, self.supported_request_fields())?;
        validate_dependency_flags(request, self.supported_dependency_flags())?;
        validate_distro_settings(request, &[])?;
        let form = recipe_form(request)?;
        let (mut declaration, stamp) = match form {
            RecipeForm::Control => (declare_control(request)?, None),
            RecipeForm::Dsc => declare_dsc(request)?,
        };
        buildcrab_core::sccache::declare_dependency(&mut declaration, request)?;

        // Install mirrors stock obs-build's deb shape and
        // the rpm backend's: the preinstall set extracts
        // payload-only into the empty root (dpkg --unpack
        // would run preinst scripts before a shell exists
        // there), then one host dpkg transaction
        // installs every dependency into the root, maintainer
        // scripts running chrooted by dpkg itself. apt is
        // not assumed on the worker host or in the root.
        // --force-depends matches stock configuring packages
        // whose dependencies the cumulated set satisfies in
        // scheduler order rather than dpkg's own.
        let staged = staged_dependencies(request)?;
        let mut install_steps = Vec::new();
        // Preinstall payload extraction, one step per
        // package: dpkg-deb --extract runs no maintainer
        // scripts.
        for (index, (_, _dependency, path)) in
            staged.iter().enumerate().filter(|(_, (_, dependency, _))| {
                !dependency.is_noinstall()
                    && (dependency.is_preinstall() || dependency.is_vminstall())
            })
        {
            let file = buildcrab_core::backend::posix_path(path).and_then(|path| {
                buildcrab_core::runner::PosixPath::new(format!("/{path}"))
                    .map(buildcrab_core::runner::StepText::root_path)
                    .map_err(|error| BackendError::Unsupported(error.to_string()))
            })?;
            install_steps.push(Step::install(
                format!("preinstall-{index}"),
                InstallPhase::Bulk,
                BuildCommand::new_typed(
                    "dpkg-deb",
                    vec![
                        buildcrab_core::runner::StepText::literal("--extract"),
                        file,
                        buildcrab_core::runner::StepText::root_path(
                            buildcrab_core::runner::PosixPath::new("/").unwrap(),
                        ),
                    ],
                )?,
            ));
        }
        let files: Vec<buildcrab_core::runner::StepText> = staged
            .iter()
            .filter(|(_, dependency, _)| !dependency.is_noinstall())
            .map(|(_, _, path)| {
                buildcrab_core::backend::posix_path(path).and_then(|path| {
                    buildcrab_core::runner::PosixPath::new(format!("/{path}"))
                        .map(buildcrab_core::runner::StepText::root_path)
                        .map_err(|error| BackendError::Unsupported(error.to_string()))
                })
            })
            .collect::<Result<_, _>>()?;
        if !files.is_empty() {
            let mut args = vec![
                buildcrab_core::runner::StepText::literal("--root"),
                buildcrab_core::runner::StepText::root_path(
                    buildcrab_core::runner::PosixPath::new("/").unwrap(),
                ),
                buildcrab_core::runner::StepText::literal("--force-depends"),
                buildcrab_core::runner::StepText::literal("--install"),
            ];
            args.extend(files);
            install_steps.push(
                Step::install(
                    "install",
                    InstallPhase::Bulk,
                    BuildCommand::new_typed("dpkg", args)?,
                )
                .with_env(BTreeMap::from([(
                    "DEBIAN_FRONTEND".into(),
                    "noninteractive".into(),
                )]))
                // dpkg runs maintainer scripts chrooted
                // into the root itself.
                .with_sys_chroot(true),
            );
        }
        if !install_steps.is_empty() {
            // Configure anything the install transaction left
            // unpacked (dependency loops dpkg defers), as
            // stock's per-package configure pass does.
            install_steps.push(
                Step::install(
                    "configure",
                    InstallPhase::Finalize,
                    BuildCommand::new_typed(
                        "dpkg",
                        vec![
                            buildcrab_core::runner::StepText::literal("--root"),
                            buildcrab_core::runner::StepText::root_path(
                                buildcrab_core::runner::PosixPath::new("/").unwrap(),
                            ),
                            buildcrab_core::runner::StepText::literal("--force-depends"),
                            buildcrab_core::runner::StepText::literal("--configure"),
                            buildcrab_core::runner::StepText::literal("-a"),
                        ],
                    )?,
                )
                .with_env(BTreeMap::from([(
                    "DEBIAN_FRONTEND".into(),
                    "noninteractive".into(),
                )]))
                // dpkg runs maintainer scripts chrooted
                // into the root itself.
                .with_sys_chroot(true),
            );
        }
        let install = InstallPlan::new(install_steps)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;

        // The .dsc form builds source-inclusive, as stock
        // build-recipe-dsc does: no binary-only --build
        // restriction, and -sa forces the source tarball
        // into .changes even when the previous changelog
        // entry shares the upstream version. The
        // debian/control form stays binary-only.
        let mut args = if stamp.is_some() || form == RecipeForm::Dsc {
            vec![
                "--unsigned-source".into(),
                "--unsigned-changes".into(),
                "-sa".into(),
            ]
        } else {
            vec![
                "--build=any,all".into(),
                "--unsigned-source".into(),
                "--unsigned-changes".into(),
            ]
        };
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
        let (mut build_steps, artifact_dir, mut directories) = match form {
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
                // beside it, checksums verified by dpkg) into
                // a fresh directory under the layout build
                // directory, which the plan declares so the
                // extraction parent exists; the target itself
                // must not pre-exist. Extraction argv carries
                // root-relative paths, resolved by the
                // executor.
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
                let mut steps = vec![extract];
                if let Some(stamp) = &stamp {
                    steps.push(stamp_step(stamp, &extracted)?);
                }
                steps.push(buildpackage(&extracted)?);
                let artifact_dir = extracted.parent().map(PathBuf::from).unwrap_or_default();
                (steps, artifact_dir, vec![layout.build().to_owned()])
            }
        };
        // dpkg-buildpackage writes artifacts beside the
        // source root as the build user; declare that
        // directory so the engine creates it and the
        // executor hands it to the build user. The artifact
        // directory must be a dedicated build directory: the
        // root itself (a top-level layout sources directory,
        // the default layout) is not build-user-writable, and
        // a system-tree ancestor (`usr` from sources
        // `usr/src/packages`, `var/lib` from `var/lib/foo`)
        // would be chowned recursively to the build user.
        // Both refuse by name; the proven shape carries the
        // OBS topdir (`usr/src/packages/SOURCES`, artifacts
        // in `usr/src/packages`).
        if is_system_tree_ancestor(&artifact_dir) {
            return Err(BackendError::Unsupported(format!(
                "deb artifact directory {} is the root or a system-tree \
                 ancestor; dpkg-buildpackage writes artifacts beside the \
                 source root as the build user, so the layout sources \
                 directory must sit under a dedicated topdir (the OBS \
                 shape is usr/src/packages/SOURCES)",
                if artifact_dir.as_os_str().is_empty() {
                    "<root>".to_owned()
                } else {
                    artifact_dir.display().to_string()
                }
            )));
        }
        if !directories.contains(&artifact_dir) {
            directories.push(artifact_dir.clone());
        }
        // Lintian after the build, unless post-build checks
        // are off: stock gates it on DO_CHECKS, and a lintian
        // failure flips the build to failed.
        if request.checks() != Some(false) {
            let exact_changes = stamp.as_ref().map(|stamp| {
                format!(
                    "{}_{}_{}.changes",
                    stamp.source,
                    stamp.stamped_without_epoch,
                    dpkg_arch(request.arch())
                )
            });
            build_steps.push(lintian_step(&artifact_dir, exact_changes)?);
        }
        // A stamped build declares its artifact names
        // exactly, stamped version and all, and requires the
        // rebuilt .dsc, .changes, and source tarball -sa
        // listed; a build that produces other names fails
        // collection instead of misfiling. The tarball
        // compression is dpkg-source's choice, so its name
        // stays a glob over the stamped prefix.
        let artifact_specs = match &stamp {
            Some(stamp) => {
                let version = &stamp.stamped_without_epoch;
                let mut specs = Vec::new();
                for (name, output_arch) in &stamp.outputs {
                    specs.push(spec(
                        &artifact_dir,
                        "deb",
                        &format!("{name}_{version}_{output_arch}.deb"),
                    )?);
                }
                specs.push(spec(
                    &artifact_dir,
                    "changes",
                    &format!(
                        "{}_{version}_{}.changes",
                        stamp.source,
                        dpkg_arch(request.arch())
                    ),
                )?);
                specs.push(spec(
                    &artifact_dir,
                    "dsc",
                    &format!("{}_{version}.dsc", stamp.source),
                )?);
                specs.push(spec(
                    &artifact_dir,
                    "source-tarball",
                    &format!("{}_{version}.tar.*", stamp.source),
                )?);
                specs.push(spec(&artifact_dir, "buildinfo", "*.buildinfo")?.optional());
                specs
            }
            None => {
                // Stock collects the .deb, .changes, and
                // .buildinfo dpkg-buildpackage writes beside
                // the source root, plus the rebuilt source
                // .dsc and tarball for the .dsc form.
                let mut specs = vec![
                    spec(&artifact_dir, "deb", "*.deb")?,
                    spec(&artifact_dir, "changes", "*.changes")?.optional(),
                    spec(&artifact_dir, "buildinfo", "*.buildinfo")?.optional(),
                    spec(&artifact_dir, "dsc", "*.dsc")?.optional(),
                ];
                if form == RecipeForm::Dsc {
                    specs.push(spec(&artifact_dir, "source-tarball", "*.tar.*")?.optional());
                }
                specs
            }
        };
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install)
            .with_directories(directories)
            .with_build_steps(build_steps)
            .with_artifact_specs(artifact_specs);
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
        // The proven layout shape: artifacts land beside the
        // source root in the OBS topdir. The default layout
        // (top-level SOURCES) refuses at plan time; see
        // plan_refuses_root_and_system_artifact_directories.
        let layout = buildcrab_core::contract::RootLayout::new(super::super::test_root())
            .unwrap()
            .with_sources("usr/src/packages/SOURCES")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "debian/control",
            dir.clone(),
            "amd64",
            buildcrab_core::contract::DistroConfig::new("trixie").unwrap(),
            layout,
        )
        .unwrap();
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
        // Preinstall unpack, one install transaction over
        // every dependency, then configure: host dpkg with
        // an absolute --root, root-relative file argv.
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].command.program(), "dpkg-deb");
        assert_eq!(
            steps[0].command.args(),
            ["--extract", "/deps/0-libc6.deb", "/"]
        );
        assert_eq!(
            steps[1].command.args(),
            [
                "--root",
                "/",
                "--force-depends",
                "--install",
                "/deps/0-libc6.deb",
                "/deps/1-gcc.deb"
            ]
        );
        assert_eq!(
            steps[2].command.args(),
            ["--root", "/", "--force-depends", "--configure", "-a"]
        );
        // dpkg-deb --extract runs no maintainer scripts;
        // the dpkg --root install/configure transactions
        // chroot into the root for theirs.
        assert!(!steps[0].sys_chroot);
        assert!(steps[1].sys_chroot && steps[2].sys_chroot);
        for step in steps {
            assert_eq!(step.workdir, None);
            assert_eq!(step.effective_workdir().as_str(), "/");
        }
        // The build step names its directory explicitly.
        assert_eq!(
            plan.build_steps()[0].effective_workdir().as_str(),
            "/usr/src/packages/SOURCES"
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
            // Build and lintian steps; the lintian script
            // carries no root-relative path either.
            assert_eq!(invocations.len(), 2, "{mount}");
            let args = &invocations[0].args;
            assert!(
                args.contains(&format!("--workdir={mount}/usr/src/packages/SOURCES")),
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
    fn provider_owns_root_sbuild_plan_shape() {
        use buildcrab_core::contract::{DependencyRef, DistroConfig};
        use std::num::NonZeroU32;
        assert_eq!(
            DebBackend::new().execution_modes(),
            [ExecutionMode::EngineRoot, ExecutionMode::ProviderOwnsRoot]
        );
        // No provider-mode claim: the claimed entry stays
        // engine-root until dual-run evidence covers sbuild.
        assert!(
            DebBackend::new()
                .claimed()
                .iter()
                .all(|claimed| claimed.mode == ExecutionMode::EngineRoot)
        );
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let local = DependencyRef::new("libfoo-dev")
            .unwrap()
            .with_location("deps/libfoo-dev.deb")
            .unwrap();
        let request = request
            .with_dependencies([local].into_iter().collect())
            .with_jobs(NonZeroU32::new(4).unwrap());
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap();
        assert_eq!(plan.mode(), ExecutionMode::ProviderOwnsRoot);
        assert!(plan.install().steps().is_empty());
        assert!(plan.staging().is_empty());
        assert!(plan.config_files().is_empty());
        assert!(plan.directories().is_empty());
        let steps = plan.build_steps();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].command.program(), "mkdir");
        assert_eq!(
            steps[0].command.resolved_args("/buildroot").unwrap(),
            ["-p", "/buildroot/OTHER"]
        );
        assert_eq!(steps[1].id, "sbuild");
        assert!(steps[1].nested_userns);
        assert_eq!(
            steps[1].command.resolved_args("/buildroot").unwrap(),
            [
                "--chroot-mode=unshare",
                "--dist=trixie",
                "--arch=amd64",
                "--arch-any",
                "--arch-all",
                "--no-source",
                "--no-clean-source",
                "--build-dir=/buildroot/OTHER",
                "--debbuildopt=--unsigned-source",
                "--debbuildopt=--unsigned-changes",
                "--jobs=4",
                "--run-lintian",
                "--extra-package=/buildroot/deps/libfoo-dev.deb",
                "/buildroot/SOURCES",
            ]
        );
        let specs: Vec<(&str, &str, bool)> = plan
            .artifact_specs()
            .iter()
            .map(|spec| (spec.kind(), spec.pattern(), spec.required()))
            .collect();
        assert_eq!(
            specs,
            [
                ("deb", "OTHER/*.deb", true),
                ("changes", "OTHER/*.changes", true),
                ("buildinfo", "OTHER/*.buildinfo", false),
            ]
        );
        // Checks off: no lintian, nocheck profile. The
        // debian/13 target maps to the trixie dist.
        let request = request.with_checks(false).with_distro(
            DistroConfig::new("debian")
                .unwrap()
                .with_release("13")
                .unwrap(),
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap();
        let args = plan.build_steps()[1]
            .command
            .resolved_args("/buildroot")
            .unwrap();
        assert!(args.contains(&"--dist=trixie".to_owned()), "{args:?}");
        assert!(args.contains(&"--no-run-lintian".to_owned()), "{args:?}");
        assert!(args.contains(&"--profiles=nocheck".to_owned()), "{args:?}");
        let _ = std::fs::remove_dir_all(dir);

        // The .dsc form passes the .dsc itself, no
        // --no-clean-source (no source tree is cleaned).
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap();
        let args = plan.build_steps()[1]
            .command
            .resolved_args("/buildroot")
            .unwrap();
        assert_eq!(
            args.last().map(String::as_str),
            Some("/buildroot/SOURCES/hello_1.0.dsc")
        );
        assert!(!args.contains(&"--no-clean-source".to_owned()), "{args:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn provider_owns_root_refuses_unhonourable_shapes() {
        use buildcrab_core::contract::{DependencyRef, DistroConfig};
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let provider = |request: &BuildRequest| {
            DebBackend::new().plan(&PlanContext::new(request, ExecutionMode::ProviderOwnsRoot))
        };
        // Unknown dist mapping and a debian target with no
        // release refuse naming the dist.
        for distro in [
            DistroConfig::new("debian").unwrap(),
            DistroConfig::new("debian")
                .unwrap()
                .with_release("99")
                .unwrap(),
            DistroConfig::new("example").unwrap(),
        ] {
            let error = provider(&request.clone().with_distro(distro)).unwrap_err();
            assert!(error.to_string().contains("--dist"), "{error}");
        }
        // Dependency flags selecting engine install phases
        // refuse naming the flag.
        for dependency in [
            DependencyRef::new("libc6")
                .unwrap()
                .with_preinstall(true)
                .with_location("deps/libc6.deb")
                .unwrap(),
            DependencyRef::new("libc6")
                .unwrap()
                .with_noinstall(true)
                .with_location("deps/libc6.deb")
                .unwrap(),
            DependencyRef::new("libc6")
                .unwrap()
                .with_runscripts(true)
                .with_location("deps/libc6.deb")
                .unwrap(),
        ] {
            let flagged = request
                .clone()
                .with_dependencies([dependency].into_iter().collect());
            let error = provider(&flagged).unwrap_err();
            assert!(error.to_string().contains("provider-owns-root"), "{error}");
        }
        // A resolved dependency without a location, and one
        // whose location is not under the root layout, refuse
        // naming --extra-package.
        for dependency in [
            DependencyRef::new("libfoo-dev").unwrap(),
            DependencyRef::new("libfoo-dev")
                .unwrap()
                .with_location("/srv/libfoo-dev.deb")
                .unwrap(),
        ] {
            let resolved = request
                .clone()
                .with_dependencies([dependency].into_iter().collect());
            let error = provider(&resolved).unwrap_err();
            assert!(error.to_string().contains("--extra-package"), "{error}");
        }
        // Materialized inputs refuse: staging is skipped.
        let materialized = request
            .clone()
            .with_materialized_inputs(vec![
                buildcrab_core::contract::MaterializedInput::new(
                    "https://example.invalid/demo-1.tar.gz",
                    "inputs/demo-1.tar.gz",
                )
                .unwrap(),
            ])
            .unwrap();
        let error = provider(&materialized).unwrap_err();
        assert!(error.to_string().contains("materialized"), "{error}");
        let _ = std::fs::remove_dir_all(dir);

        // The release stamp refuses in provider mode.
        let stamped = DSC.replace(
            "Build-Depends: debhelper-compat (= 13)\n",
            "Build-Depends: debhelper-compat (= 13)\nOBS-DCH-RELEASE: 1\n",
        );
        let (dir, request) = dsc_fixture(&stamped, &["hello_1.0.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        let error = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(error.to_string().contains("release stamp"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn runscripts_and_vminstall_dependencies_plan() {
        use buildcrab_core::contract::DependencyRef;
        let (dir, request) = fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\n");
        // dpkg runs maintainer scripts on install, so a
        // runscripts/vminstall dependency plans instead of
        // refusing (the stock Debian prjconf shape).
        let dependency = DependencyRef::new("libc6")
            .unwrap()
            .with_runscripts(true)
            .with_vminstall(true)
            .with_location("libc6.deb")
            .unwrap();
        let request = request.with_dependencies([dependency].into_iter().collect());
        DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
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
        assert_eq!(steps.len(), 3);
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
            "BUILD/*.deb",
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
    #[test]
    fn dsc_obs_dch_release_stamps_plan_and_artifacts() {
        // OBS-DCH-RELEASE: 1 with a scheduler release stamps
        // the extracted changelog version with +<release>, as
        // stock build-recipe-dsc does, and the stamped source
        // package is rebuilt and listed: -sa forces the source
        // tarball into .changes, and the declared artifact
        // names carry the stamped version exactly.
        let tagged = DSC.replace("Version: 1.0\n", "Version: 1.0\nOBS-DCH-RELEASE: 1\n");
        let (dir, request) = dsc_fixture(&tagged, &["hello_1.0.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        let backend = DebBackend::new();
        assert!(backend.supported_request_fields().contains(&"release"));
        assert!(backend.validate_init(&request).is_ok());
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps.len(), 4);
        assert_eq!(steps[0].command.program(), "dpkg-source");
        assert_eq!(steps[1].id, "deb-release-stamp");
        assert_eq!(steps[1].effective_workdir().as_str(), "/BUILD/deb-source");
        let stamp_args = format!("{:?}", steps[1].command.args());
        for needle in ["hello", "1.0", "1.0+6.1", "dpkg-parsechangelog"] {
            assert!(stamp_args.contains(needle), "{needle}: {stamp_args}");
        }
        assert_eq!(steps[2].command.program(), "dpkg-buildpackage");
        let build_args = format!("{:?}", steps[2].command.args());
        assert!(build_args.contains("-sa"), "{build_args}");
        assert!(!build_args.contains("--build=any,all"), "{build_args}");
        // No step enters a login shell: stock dsc builds via
        // `su -c ... - user`, which sources the profile; the
        // plan steps run directly as the build user.
        assert!(steps.iter().all(|step| !step.login_shell));
        let specs: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| (spec.kind(), spec.pattern(), spec.required()))
            .collect();
        assert_eq!(
            specs,
            [
                ("deb", "BUILD/hello_1.0+6.1_amd64.deb", true),
                ("deb", "BUILD/hello-data_1.0+6.1_all.deb", true),
                ("changes", "BUILD/hello_1.0+6.1_amd64.changes", true),
                ("dsc", "BUILD/hello_1.0+6.1.dsc", true),
                ("source-tarball", "BUILD/hello_1.0+6.1.tar.*", true),
                ("buildinfo", "BUILD/*.buildinfo", false),
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plan_declares_artifact_directory() {
        // dpkg-buildpackage writes beside the source root
        // as the build user; the plan declares that
        // directory for creation and ownership hand-over.
        let (dir, _) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: all\nDescription: hi\n");
        let layout = buildcrab_core::contract::RootLayout::new(super::super::test_root())
            .unwrap()
            .with_sources("usr/src/packages/SOURCES")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "debian/control",
            dir.clone(),
            "x86_64",
            buildcrab_core::contract::DistroConfig::new("debian").unwrap(),
            layout,
        )
        .unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(
            plan.directories(),
            [std::path::PathBuf::from("usr/src/packages")]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plan_refuses_root_and_system_artifact_directories() {
        // dpkg-buildpackage writes beside the source root as
        // the build user. A layout whose artifact directory
        // is the root itself (the default top-level SOURCES)
        // is not build-user-writable, and one naming a
        // system-tree ancestor (`usr/src` from sources
        // `usr/src/packages`, `var/lib` from `var/lib/foo`)
        // would hand the whole system tree to the build user
        // recursively. Both refuse by name at plan time
        // instead of failing in the build or chowning the
        // system tree; layouts naming the ancestor itself
        // (`usr`, `etc`) already refuse at layout
        // construction.
        let (dir, _) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: all\nDescription: hi\n");
        for sources in [None, Some("usr/src/packages"), Some("var/lib/foo")] {
            let layout =
                buildcrab_core::contract::RootLayout::new(super::super::test_root()).unwrap();
            let layout = match sources {
                Some(sources) => layout.with_sources(sources).unwrap(),
                None => layout,
            };
            let request = BuildRequest::new(
                None,
                "debian/control",
                dir.clone(),
                "x86_64",
                buildcrab_core::contract::DistroConfig::new("debian").unwrap(),
                layout,
            )
            .unwrap();
            let error = DebBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap_err();
            assert!(
                error.to_string().contains("deb artifact directory"),
                "{sources:?}: {error}"
            );
            assert!(
                error.to_string().contains("system-tree ancestor"),
                "{sources:?}: {error}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn scheduler_arch_spelling_judges_dpkg_arch() {
        // The claimed entry carries the scheduler arch
        // spelling; declaration and stamped file names judge
        // the dpkg spelling dpkg-buildpackage writes.
        assert_eq!(dpkg_arch("x86_64"), "amd64");
        assert_eq!(dpkg_arch("aarch64"), "arm64");
        assert_eq!(dpkg_arch("amd64"), "amd64");
        let (dir, _) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let request = super::super::test_request("debian/control", dir.clone(), "x86_64", "debian");
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 1);
        let _ = std::fs::remove_dir_all(dir);

        let tagged = DSC.replace("Version: 1.0\n", "Version: 1.0\nOBS-DCH-RELEASE: 1\n");
        let (dir, _) = dsc_fixture(&tagged, &["hello_1.0.tar.gz"]);
        let request = super::super::test_request("hello_1.0.dsc", dir.clone(), "x86_64", "debian")
            .with_release("6.1")
            .unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert!(
            patterns.contains(&"BUILD/hello_1.0+6.1_amd64.changes"),
            "{patterns:?}"
        );
        let lintian = format!("{:?}", plan.build_steps().last().unwrap().command.args());
        assert!(lintian.contains("hello_1.0+6.1_amd64.changes"), "{lintian}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn release_without_obs_dch_tag_builds_unstamped() {
        // Stock stamps only a .dsc carrying OBS-DCH-RELEASE: 1;
        // an untagged .dsc and the debian/control form build at
        // their recipe version even when the scheduler passes
        // a release counter.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 3);
        assert_eq!(plan.build_steps()[2].id, "lintian");
        let build_args = format!("{:?}", plan.build_steps()[1].command.args());
        assert!(!build_args.contains("--build=any,all"), "{build_args}");
        assert!(build_args.contains("-sa"), "{build_args}");
        assert_eq!(plan.artifact_specs()[0].pattern(), "BUILD/*.deb");
        let _ = std::fs::remove_dir_all(dir);

        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 2);
        assert_eq!(plan.build_steps()[1].id, "lintian");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn release_stamp_shape_and_tag_refusals() {
        // The modelled stamp is the scheduler counter shape;
        // anything else refuses at init naming the release,
        // before a root is touched.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        for bad in [
            "6-1",
            "6_1",
            "6.1+2",
            "a.1",
            "6.",
            ".6",
            "6..1",
            "<CI_CNT>.<B_CNT>",
        ] {
            let request = request.clone().with_release(bad).unwrap();
            let error = DebBackend::new().validate_init(&request).unwrap_err();
            assert!(error.to_string().contains("release"), "{bad:?}: {error}");
            assert!(
                DebBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{bad:?}"
            );
        }
        for good in ["6", "6.1", "2024.01.3"] {
            let request = request.clone().with_release(good).unwrap();
            assert!(DebBackend::new().validate_init(&request).is_ok(), "{good}");
        }
        let _ = std::fs::remove_dir_all(dir);

        // A tagged .dsc without a release cannot be stamped;
        // a tag value other than 1 is not modelled. Both
        // refuse naming the field instead of building
        // unstamped or guessing.
        let tagged = DSC.replace("Version: 1.0\n", "Version: 1.0\nOBS-DCH-RELEASE: 1\n");
        let error = dsc_err(&tagged, &["hello_1.0.tar.gz"]);
        assert!(
            matches!(&error, BackendError::Unsupported(message)
                if message.contains("OBS-DCH-RELEASE")),
            "{error}"
        );
        let zero = DSC.replace("Version: 1.0\n", "Version: 1.0\nOBS-DCH-RELEASE: 0\n");
        let (dir, request) = dsc_fixture(&zero, &["hello_1.0.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("OBS-DCH-RELEASE"), "{error}");
        let _ = std::fs::remove_dir_all(dir);

        // Debtransform shapes refuse naming the construct:
        // a DEBTRANSFORM field in the .dsc, and a sibling
        // debian.* file stock would transform.
        let transform = DSC.replace(
            "Version: 1.0\n",
            "Version: 1.0\nDEBTRANSFORM-TAR: hello.tar.gz\n",
        );
        let error = dsc_err(&transform, &["hello_1.0.tar.gz"]);
        assert!(
            matches!(&error, BackendError::Unsupported(message)
                if message.contains("DEBTRANSFORM-TAR")),
            "{error}"
        );
        let error = dsc_err(DSC, &["hello_1.0.tar.gz", "debian.changelog"]);
        assert!(
            matches!(&error, BackendError::Unsupported(message)
                if message.contains("debian.changelog")),
            "{error}"
        );

        // The tag in debian/control is not the modelled form.
        assert!(declare_err(
            "Source: hello\nOBS-DCH-RELEASE: 1\n\nPackage: hello\nArchitecture: amd64\n"
        ));
    }

    #[test]
    fn dsc_stamped_epoch_version_drops_epoch_in_names() {
        let tagged = DSC
            .replace("Version: 1.0\n", "Version: 2:1.0-3\nOBS-DCH-RELEASE: 1\n")
            .replace("hello_1.0.tar.gz", "hello_1.0-3.tar.gz");
        let (dir, request) = dsc_fixture(&tagged, &["hello_1.0-3.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let stamp_args = format!("{:?}", plan.build_steps()[1].command.args());
        assert!(stamp_args.contains("2:1.0-3+6.1"), "{stamp_args}");
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert!(
            patterns.contains(&"BUILD/hello_1.0-3+6.1_amd64.deb"),
            "{patterns:?}"
        );
        assert!(
            patterns.contains(&"BUILD/hello_1.0-3+6.1.dsc"),
            "{patterns:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn validate_init_refuses_cross_host_arch() {
        // metadata is supported, so a host arch differing
        // from the target refuses at init naming the field
        // instead of silently building native.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let cross = request.with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_host_arch("aarch64")
                .unwrap(),
        );
        let error = DebBackend::new().validate_init(&cross).unwrap_err();
        assert!(error.to_string().contains("host_arch"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plan_refuses_non_concrete_arch_for_both_forms() {
        // The target architecture reaches the stamped artifact
        // names exactly, so plan validates the request shape
        // itself: a package architecture class or an uppercase
        // token refuses instead of planning `_any`/`_all`
        // `.changes` names, in either recipe form.
        let tagged = DSC.replace("Version: 1.0\n", "Version: 1.0\nOBS-DCH-RELEASE: 1\n");
        let (dir, request) = dsc_fixture(&tagged, &["hello_1.0.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        for arch in ["any", "all", "noarch", "AMD64"] {
            let request = request.clone().with_arch(arch).unwrap();
            let error = DebBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap_err();
            assert!(
                error.to_string().contains("architecture"),
                "{arch}: {error}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);

        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: any\nDescription: hi\n");
        let request = request.with_arch("any").unwrap();
        let error = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("architecture"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn control_sibling_debian_overlay_refused() {
        // Stock moves a sibling `debian.control` /
        // `debian.changelog` over `debian/` before building,
        // and a `debian.tar.*` / `debian.obscpio` overlay
        // changes the tree: beside `debian/control` every
        // `debian.*` sibling refuses naming the file, as
        // beside a `.dsc`, instead of silently building the
        // `debian/` copies.
        for sibling in ["debian.changelog", "debian.control", "debian.obscpio"] {
            let (dir, request) =
                fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
            std::fs::write(dir.join(sibling), "opaque").unwrap();
            let error = DebBackend::new().declare(&request).unwrap_err();
            assert!(
                matches!(&error, BackendError::Unsupported(message)
                    if message.contains(sibling)),
                "{sibling}: {error}"
            );
            let error = DebBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap_err();
            assert!(error.to_string().contains(sibling), "{sibling}: {error}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn dsc_debian_prefixed_source_declares() {
        // A source named `debian.foo` stages its recipe and
        // tarball as `debian.*` files; those staged inputs are
        // not debtransform siblings. An unrelated `debian.*`
        // file beside them still refuses naming it.
        let dsc = DSC
            .replace("Source: hello", "Source: debian.foo")
            .replace("Binary: hello, hello-data", "Binary: debian.foo")
            .replace(
                " hello deb misc optional arch=amd64\n hello-data deb misc optional arch=all\n",
                " debian.foo deb misc optional arch=amd64\n",
            )
            .replace("Architecture: amd64 all", "Architecture: amd64")
            .replace("hello_1.0.tar.gz", "debian.foo_1.0.tar.xz");
        let (dir, request) = dsc_fixture(&dsc, &["debian.foo_1.0.tar.xz"]);
        std::fs::write(dir.join("debian.foo_1.0.dsc"), &dsc).unwrap();
        let request = request
            .with_recipe(PathBuf::from("debian.foo_1.0.dsc"))
            .unwrap();
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs[0].name, "debian.foo");
        assert_eq!(declaration.inputs[1].name, "source:debian.foo_1.0.tar.xz");
        assert!(
            DebBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_ok()
        );
        for sibling in ["debian.changelog", "debian.foo_2.0.dsc"] {
            std::fs::write(dir.join(sibling), "opaque").unwrap();
            let error = DebBackend::new().declare(&request).unwrap_err();
            assert!(
                matches!(&error, BackendError::Unsupported(message)
                    if message.contains(sibling)),
                "{sibling}: {error}"
            );
            std::fs::remove_file(dir.join(sibling)).unwrap();
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dsc_version_hyphen_and_colon_shapes() {
        // dpkg accepts a hyphen in the upstream part when a
        // Debian revision follows (`1.0--1`: upstream `1.0-`,
        // revision `1`) and a colon in the upstream part when
        // an epoch is present (`1:2:3`, file names carry
        // `2:3`). A trailing hyphen with no revision and a
        // colon with no epoch are bad syntax and refuse.
        let hyphen = DSC
            .replace("Version: 1.0\n", "Version: 1.0--1\nOBS-DCH-RELEASE: 1\n")
            .replace("hello_1.0.tar.gz", "hello_1.0--1.tar.gz");
        let (dir, request) = dsc_fixture(&hyphen, &["hello_1.0--1.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert!(
            patterns.contains(&"BUILD/hello_1.0--1+6.1_amd64.deb"),
            "{patterns:?}"
        );
        assert!(
            patterns.contains(&"BUILD/hello_1.0--1+6.1.dsc"),
            "{patterns:?}"
        );
        let _ = std::fs::remove_dir_all(dir);

        let colon = DSC
            .replace("Version: 1.0\n", "Version: 1:2:3\nOBS-DCH-RELEASE: 1\n")
            .replace("hello_1.0.tar.gz", "hello_2:3.tar.gz");
        let (dir, request) = dsc_fixture(&colon, &["hello_2:3.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert!(
            patterns.contains(&"BUILD/hello_2:3+6.1_amd64.deb"),
            "{patterns:?}"
        );
        assert!(
            patterns.contains(&"BUILD/hello_2:3+6.1.tar.*"),
            "{patterns:?}"
        );
        let _ = std::fs::remove_dir_all(dir);

        for bad in ["1.0-", "1a:b"] {
            let dsc = DSC.replace("Version: 1.0", &format!("Version: {bad}"));
            let error = dsc_err(&dsc, &["hello_1.0.tar.gz"]);
            assert!(
                matches!(&error, BackendError::InvalidRecipe(message)
                    if message.contains("invalid Version")),
                "{bad}: {error}"
            );
        }
    }

    #[test]
    fn stamp_temp_guard_refuses_symlink() {
        // `test -e` is false for a dangling symlink, so the
        // stamp temp guard checks `-L` as well: a tarball
        // carrying `debian/changelog.buildcrab-tmp` as a
        // dangling symlink refuses instead of the rewrite
        // following the link outside the extracted tree and
        // `mv` leaving a symlinked changelog.
        let tagged = DSC.replace("Version: 1.0\n", "Version: 1.0\nOBS-DCH-RELEASE: 1\n");
        let (dir, request) = dsc_fixture(&tagged, &["hello_1.0.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let script = format!("{:?}", plan.build_steps()[1].command.args());
        assert!(
            script.contains("test ! -e debian/changelog.buildcrab-tmp"),
            "{script}"
        );
        assert!(
            script.contains("test ! -L debian/changelog.buildcrab-tmp"),
            "{script}"
        );
        assert!(script.contains("test ! -L debian ||"), "{script}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lintian_step_all_forms_and_checks_off() {
        // Stock runs lintian over the .changes after a
        // successful build and a lintian failure fails the
        // build; DO_CHECKS=false skips it. Every form carries
        // the step last, no step enters a login shell, and
        // checks off removes the step and sets nocheck.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[1].id, "lintian");
        let script = format!("{:?}", steps[1].command.args());
        for needle in [
            "lintian -i",
            "lintian not installed in build root; skipping lintian",
            "expected exactly one .changes file",
        ] {
            assert!(script.contains(needle), "{needle}: {script}");
        }
        assert!(steps.iter().all(|step| !step.login_shell));
        // Control-form artifacts land beside the source root,
        // so lintian runs in the artifact directory (the OBS
        // topdir in this fixture).
        assert_eq!(steps[1].effective_workdir().as_str(), "/usr/src/packages");
        let off = request.clone().with_checks(false);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&off, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 1);
        assert_eq!(plan.build_steps()[0].id, "dpkg-buildpackage");
        let env = format!("{:?}", plan.build_steps()[0].env);
        assert!(env.contains("DEB_BUILD_OPTIONS"), "{env}");
        assert!(env.contains("nocheck"), "{env}");
        let _ = std::fs::remove_dir_all(dir);

        // The unstamped .dsc form lints beside the extracted
        // tree, in the layout build directory.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps[2].id, "lintian");
        assert_eq!(steps[2].effective_workdir().as_str(), "/BUILD");
        let _ = std::fs::remove_dir_all(dir);

        // The stamped form lints its exact .changes name.
        let tagged = DSC.replace("Version: 1.0\n", "Version: 1.0\nOBS-DCH-RELEASE: 1\n");
        let (dir, request) = dsc_fixture(&tagged, &["hello_1.0.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps[3].id, "lintian");
        assert_eq!(steps[3].effective_workdir().as_str(), "/BUILD");
        let args = format!("{:?}", steps[3].command.args());
        assert!(args.contains("hello_1.0+6.1_amd64.changes"), "{args}");
        assert!(steps.iter().all(|step| !step.login_shell));
        let off = request.clone().with_checks(false);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&off, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 3);
        assert!(plan.build_steps().iter().all(|step| step.id != "lintian"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stock_build_siblings_refused() {
        // A baselibs-deb.conf forces baselibs in stock
        // builds beside either recipe form, a build.script
        // replaces the build command beside a .dsc (and is
        // refused in the control form too, where stock misses
        // it after moving the source tree, rather than being
        // silently ignored), and a build.origtar is exported
        // as the upstream tarball in the control form only.
        // None is modelled, so each refuses naming it instead
        // of building past it.
        for sibling in ["build.script", "baselibs-deb.conf", "build.origtar"] {
            let (dir, request) =
                fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
            std::fs::write(dir.join(sibling), "opaque").unwrap();
            let error = DebBackend::new().declare(&request).unwrap_err();
            assert!(
                matches!(&error, BackendError::Unsupported(message)
                    if message.contains(sibling)),
                "{sibling}: {error}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        for sibling in ["build.script", "baselibs-deb.conf"] {
            let error = dsc_err(DSC, &["hello_1.0.tar.gz", sibling]);
            assert!(
                matches!(&error, BackendError::Unsupported(message)
                    if message.contains(sibling)),
                "{sibling}: {error}"
            );
        }
        // Stock exports build.origtar only in the control
        // form; beside a .dsc it is ignored, as stock does.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz", "build.origtar"]);
        assert!(DebBackend::new().declare(&request).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }
}
