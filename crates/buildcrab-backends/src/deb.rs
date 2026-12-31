//! Debian backend: `debian/control`, `debian.control`, and
//! `.dsc` declaration via
//! the `deb822-lossless` parser, build delegated to
//! `dpkg-source`/`dpkg-buildpackage` in the prepared root.
//!
//! Build dependencies are declared raw (alternatives, arch
//! restrictions, and build profiles stay in the constraint
//! string); apt/dpkg resolve them. Nothing here evaluates
//! substvars or dependency relations. The `.dsc` form covers
//! the `3.0 (native)` single tarball, the `3.0 (quilt)`
//! orig/debian (component orig included) tarball set, the
//! `1.0` orig-plus-diff and single-tarball sets, and the
//! `3.0 (git)` bundle (with its optional `.gitshallow`)
//! beside the `.dsc`, opaque to declaration, in the unsigned
//! or the PGP-clearsigned spelling, and the debtransform
//! form: a
//! `.dsc` template (`1.0`, `3.0 (native)`, or `3.0 (quilt)`),
//! unsigned or PGP-clearsigned (stock strips the armor and
//! generates an unsigned `.dsc`), beside sibling `debian.*`
//! files and/or `DEBTRANSFORM-TAR` /
//! `DEBTRANSFORM-FILES-TAR` / `DEBTRANSFORM-FILES` /
//! `DEBTRANSFORM-SERIES` / `DEBTRANSFORM-RELEASE` fields,
//! whose file names may carry a relative path under the
//! sources (series patches resolve beside the series file),
//! modelled as a typed declaration plus an in-root transform
//! step that generates the `1.0` diff or quilt
//! debian-tarball source package stock debtransform
//! generates, then extracts and builds it the native way.
//! A stock quilt `DEBTRANSFORM-FILES` (the
//! listed orig/debian set beside the `.dsc`, no other
//! `debian.*` sibling) only adds `--include-binaries` to
//! the source rebuild, as stock does. A sibling
//! `debian.obscpio` beside a stock `.dsc` is the overlay
//! archive: its listing is judged at declaration (newc/crc
//! entries under `debian/` only, regular files and
//! directories, no traversal, link, device, duplicate, or
//! conflicting entries) and the plan unpacks it over the
//! extracted `debian/` tree before the build; beside a
//! template it is a judged debian archive the transform
//! step unpacks into the staging `debian/` tree under the
//! same conflict rules as a debian tarball. `3.0 (custom)`
//! is not a source format a generated `.dsc` carries (the
//! generated file names the target format), so it and every
//! other unlisted format and unknown `DEBTRANSFORM*` fields
//! fail closed naming the construct. Beside
//! `debian/control` a sibling
//! `debian.control` / `debian.changelog` is the stock overlay
//! moved over `debian/` before the build, and every other
//! `debian.*` sibling refuses except a judged
//! `debian.obscpio`, which stock unpacks over the source
//! root before recipe preparation: its `debian/` entries
//! merge over the staged tree file by file, creating the
//! tree where none is staged, and declaration reads the
//! control that order leaves (the `debian.control` overlay
//! still moves over the merged copy). The overlay itself is
//! also a stock recipe name: a `debian.control` recipe
//! beside the `debian/` tree builds the same control form,
//! and without the tree or a `debian.obscpio` creating it
//! refuses naming the missing tree instead of building the
//! flat files stock leaves unbuilt.
//!
//! A scheduler `release` stamps only a `.dsc` carrying
//! `OBS-DCH-RELEASE: 1`, as stock build-recipe-dsc does: the
//! extracted changelog version gains `+<release>`, the source
//! package is rebuilt so `.changes` lists the
//! stamped `.dsc` and source tarball, and the declared
//! artifact names carry the stamped version. An untagged
//! `.dsc` and the `debian/control` form build at their recipe
//! version. Debian version grammar and comparison come from
//! the `debversion` crate; nothing here compares versions by
//! hand. After a successful build, lintian runs over the
//! `.changes` file when the root carries it, as stock does:
//! its findings land as a machine JSON record and never
//! fail the build, and post-build checks
//! off skips it. A `build.script` beside a `.dsc` replaces
//! the build command, as stock sources it in the extracted
//! tree. The control form builds source-inclusive, as stock
//! does, and a control-form `build.origtar` directory is
//! exported beside the source root before the build: each
//! tarball gzips to the artifact directory, or recreates
//! through its pristine-tar delta when one is present
//! (refusing naming the tool when the host cannot apply
//! it), and the directory leaves the tree only after
//! every declared export stands. A `baselibs-deb.conf`
//! beside either form forces baselibs in stock: where no
//! named output has a target it is the no-op stock makes of
//! it, and a named `32bit`/`64bit` target generates the
//! renamed package after the build, as stock `mkbaselibs`
//! does for debs. A control-form `build.script`, which
//! stock misses after moving the source tree, refuses
//! naming the file instead of being silently ignored.
//! Provider-owns-root delegates to `sbuild
//! --chroot-mode=unshare` instead: sbuild creates the chroot
//! from its tarball, resolves build dependencies from the
//! distribution archive, and writes the binary artifacts to
//! the layout other directory; the release stamp (which
//! rewrites an extracted changelog engine-side), a
//! `build.script`, a `debian.control` /
//! `debian.changelog` overlay, a `debian.obscpio` overlay,
//! a `build.origtar` export, and baselibs generation refuse
//! in that mode, as sbuild honours none of them. The
//! reproducible profile arms on every engine-root build:
//! the epoch derives in the root from the final
//! `debian/changelog` latest entry across every form, a
//! declared epoch wins with any disagreement recorded, and the
//! `.buildinfo` `Build-Date` pins to the epoch with the
//! `.changes` checksums recomputed.

use std::collections::HashSet;
use std::str::FromStr;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Claimed, ConfigFile, Declaration, Dependency, Input,
    InputSource, Output, PlanContext, RecipeBackend, inside_sources, recipe_inside_sources,
    staged_dependencies, validate_dependency_flags, validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode, is_system_tree_ancestor};
use buildcrab_core::install::{
    BaselibsPairOp, InstallPhase, InstallPlan, OrigtarEntryOp, Step, StepOp,
};
use buildcrab_core::runner::{
    SPAWN_BUSY_WAIT, StepText, kill_process_group, spawn_retry_busy_until,
};
use buildcrab_core::{ArchiveNameConflict, ArchiveNameIndex, MAX_ARCHIVE_NAME_COMPONENTS};
use deb822_lossless::{Deb822, Paragraph};
use opensuse_spec_model::baselibs::{
    BaselibsDirectiveKind, BaselibsNamed, BaselibsSection, BaselibsShapingKind, BaselibsTarget,
    parse_baselibs_deb_conf,
};

use super::{
    OpenRegularError, check_unique, open_regular, provider_declaration_check, provider_dirs_step,
    provider_local_packages, provider_mode_requested, provider_plan, provider_root_arg,
    provider_root_option, provider_spec, read_bounded_text, read_recipe, staged_recipe_dir,
    validate_bare_filename, validate_distro_settings, validate_recipe_name, validate_request,
    validate_scheduler_release, workdir,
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
fn dependencies(
    what: &str,
    field_name: &str,
    field: &str,
) -> Result<Vec<Dependency>, BackendError> {
    let mut deps = Vec::new();
    for entry in field.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(BackendError::InvalidRecipe(format!(
                "{what}: {field_name} field has an empty entry"
            )));
        }
        if entry.contains("${") {
            return Err(BackendError::Unsupported(format!(
                "{what}: {field_name} entry {entry:?} uses a substvar; declaration cannot resolve it"
            )));
        }
        let name = entry
            .split(|c: char| c.is_whitespace() || matches!(c, '|' | '(' | '[' | '<' | ':'))
            .next()
            .unwrap_or_default();
        if !valid_package_name(name) {
            return Err(BackendError::InvalidRecipe(format!(
                "{what}: {field_name} entry {entry:?} has invalid package name {name:?}"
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

/// A Debian package name: at least two characters, starting
/// lowercase alphanumeric, then lowercase alphanumeric or
/// `+`, `-`, `.`. Shared with the `.changes` converter.
pub fn valid_package_name(name: &str) -> bool {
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

/// Build dependencies and conflicts from a Source
/// paragraph (`debian/control`) or the `.dsc` paragraph:
/// conflicts carry on the declaration surface for the
/// caller's solver to exclude.
fn build_dependencies(
    paragraph: &Paragraph,
    what: &str,
) -> Result<(Vec<Dependency>, Vec<Dependency>), BackendError> {
    let mut deps = Vec::new();
    for field in ["Build-Depends", "Build-Depends-Arch", "Build-Depends-Indep"] {
        if let Some(value) = paragraph.get(field) {
            deps.extend(dependencies(what, field, &value)?);
        }
    }
    let mut conflicts = Vec::new();
    for field in [
        "Build-Conflicts",
        "Build-Conflicts-Arch",
        "Build-Conflicts-Indep",
    ] {
        if let Some(value) = paragraph.get(field) {
            conflicts.extend(dependencies(what, field, &value)?);
        }
    }
    Ok((deps, conflicts))
}

/// Conflicts deduped across fields and merged sources,
/// first occurrence winning.
fn dedup_conflicts(conflicts: Vec<Dependency>) -> Vec<Dependency> {
    let mut seen = std::collections::HashSet::new();
    conflicts
        .into_iter()
        .filter(|conflict| seen.insert((conflict.name.clone(), conflict.constraint.clone())))
        .collect()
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
/// `debian/control` (or its stock `debian.control` overlay
/// spelling as the recipe name), or a `.dsc` file beside
/// its tarball.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecipeForm {
    Control,
    Dsc,
}

/// Whether the control-form recipe carries the stock
/// `debian.control` overlay spelling instead of
/// `debian/control`: the recipe then sits in the source
/// root beside the `debian/` tree it overlays.
fn overlay_recipe(request: &BuildRequest) -> bool {
    validate_recipe_name(request, "debian.control").is_ok()
}

/// Refuse a modulemd sidecar at the deb source root:
/// stock stamps `OTHER/_modulemd.yaml` beside any recipe
/// and the deb backend does not model the module
/// artifact. The sidecar sits at the source root -- the
/// grandparent of `debian/control`, the parent of the
/// `debian.control` overlay and `.dsc` forms -- never
/// inside `debian/`, whose `_modulemd.yaml` is tree
/// content, not the stock sidecar. Lexical only, so a
/// bad recipe name still refuses where it always did,
/// not newly at init.
fn refuse_modulemd_sidecar(request: &BuildRequest) -> Result<(), BackendError> {
    let dir = super::host_recipe_dir(request);
    let root = if validate_recipe_name(request, "debian/control").is_ok() {
        dir.parent().map_or(dir.clone(), Path::to_owned)
    } else {
        dir
    };
    super::refuse_modulemd_sidecar_in(&root, "deb")
}

fn recipe_form(request: &BuildRequest) -> Result<RecipeForm, BackendError> {
    if validate_recipe_name(request, "debian/control").is_ok() || overlay_recipe(request) {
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
        "recipe is neither debian/control, debian.control, nor a .dsc file".into(),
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

/// Whether `version` is a modelled Debian version, by the
/// same narrowed `debversion` judging declaration uses.
/// Shared with the `.changes` converter.
pub fn valid_debian_version(version: &str) -> bool {
    parse_debian_version(version).is_some()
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
    /// Source-tarball artifact patterns the stamped rebuild
    /// lists: the native tarball glob over the stamped
    /// version, or for quilt the orig tarballs by exact name
    /// (the upstream version does not move) plus the debian
    /// tarball glob over the stamped version.
    source_artifacts: Vec<String>,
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
    source_artifacts: Vec<String>,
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
        source_artifacts,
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
        let mut essential_seen = false;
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
                // Essential is binary-package metadata the
                // build carries into the .deb control; it does
                // not change the declared output set, so the
                // modelled values are yes and no, once.
                "essential" if !essential_seen && matches!(value, "yes" | "no") => {
                    essential_seen = true;
                }
                "essential" if essential_seen => {
                    return Err(BackendError::InvalidRecipe(
                        ".dsc Package-List line repeats essential=".into(),
                    ));
                }
                "essential" => {
                    return Err(BackendError::InvalidRecipe(format!(
                        ".dsc Package-List essential value {} is not yes or no",
                        named_value(value)
                    )));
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

/// The source format a `.dsc` declares: the forms
/// dpkg-source extracts from the files beside the `.dsc`
/// without a transformer. `3.0 (custom)` never appears in a
/// generated `.dsc` (it names the target format instead), so
/// it refuses naming the format, as every unlisted format
/// does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DscFormat {
    Native,
    Quilt,
    V1,
    Git,
}

/// The compressions dpkg-source recognises on a stock
/// source file, per format: `3.0` native and quilt
/// debian/orig/component tarballs carry gz, bz2, lzma, or
/// xz; `1.0` tarball, orig, and diff carry gz only. zst
/// and a bare uncompressed `.tar` are unrecognized in
/// every role (dpkg-source 1.22.22 extraction probe).
/// The debtransform `debian.tar.zst` archive is a
/// different surface, judged with the transform archives.
fn stock_compressions(format: DscFormat) -> &'static [&'static str] {
    match format {
        DscFormat::Native | DscFormat::Quilt => &["gz", "bz2", "lzma", "xz"],
        DscFormat::V1 => &["gz"],
        DscFormat::Git => &[],
    }
}

/// Whether `name` is `<prefix>.<ext>` for a tarball
/// compression dpkg-source recognises in a `3.0` role.
fn tarball_name(name: &str, prefix: &str) -> bool {
    name.strip_prefix(&format!("{prefix}."))
        .is_some_and(|ext| stock_compressions(DscFormat::Quilt).contains(&ext))
}

/// Whether `name` is `<prefix>.<ext>` for a compression
/// dpkg-source recognises in a `1.0` role: gz only.
fn v1_name(name: &str, prefix: &str) -> bool {
    name.strip_prefix(&format!("{prefix}."))
        .is_some_and(|ext| stock_compressions(DscFormat::V1).contains(&ext))
}

/// The stock role prefixes a listed name may carry for
/// `format`, for naming a rejected compression: the
/// native tarball; the quilt debian and orig tarballs
/// (component orig is matched by shape in the caller);
/// the `1.0` tarball, orig tarball, and diff.
fn stock_role_prefixes(source: &str, version: &str, format: DscFormat) -> Vec<String> {
    let upstream = version
        .rsplit_once('-')
        .map(|(upstream, _)| upstream)
        .filter(|upstream| !upstream.is_empty());
    match format {
        DscFormat::Native => vec![format!("{source}_{version}.tar")],
        DscFormat::Quilt => {
            let mut prefixes = vec![format!("{source}_{version}.debian.tar")];
            if let Some(upstream) = upstream {
                prefixes.push(format!("{source}_{upstream}.orig.tar"));
            }
            prefixes
        }
        DscFormat::V1 => {
            let mut prefixes = vec![
                format!("{source}_{version}.tar"),
                format!("{source}_{version}.diff"),
            ];
            if let Some(upstream) = upstream {
                prefixes.push(format!("{source}_{upstream}.orig.tar"));
            }
            prefixes
        }
        DscFormat::Git => Vec::new(),
    }
}

/// The compression a stock-shaped listed name carries
/// that dpkg-source does not recognise for `format`, as
/// the bare extension (`"none"` for an uncompressed
/// name), when the name otherwise matches a stock role
/// for the format. A name matching no role, or carrying
/// a multi-part suffix, is not a compression refusal and
/// keeps the caller's generic refusal.
fn rejected_stock_compression(
    name: &str,
    source: &str,
    version: &str,
    format: DscFormat,
) -> Option<String> {
    let accepted = stock_compressions(format);
    if accepted.is_empty() {
        return None;
    }
    // A detached signature is judged by the compression
    // of the tarball it signs.
    let signed = name.strip_suffix(".asc").unwrap_or(name);
    let mut prefixes = stock_role_prefixes(source, version, format);
    if format == DscFormat::Quilt {
        // Component orig tarball:
        // `<source>_<upstream>.orig-<component>.tar.*` with
        // the component shape the quilt arm validates.
        if let Some((upstream, _)) = version.rsplit_once('-')
            && let Some(component) = signed
                .strip_prefix(&format!("{source}_{upstream}.orig-"))
                .and_then(|rest| rest.split_once(".tar").map(|(component, _)| component))
                .filter(|component| {
                    !component.is_empty()
                        && component
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                        && component
                            .chars()
                            .last()
                            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                        && component
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                })
        {
            prefixes.push(format!("{source}_{upstream}.orig-{component}.tar"));
        }
    }
    for prefix in &prefixes {
        if signed == prefix {
            return Some("none".to_owned());
        }
        // `.tgz` replaces the `.tar` of a tarball role
        // prefix; dpkg-source does not recognise it in a
        // stock role either, so it refuses by name like
        // every other rejected compression.
        if let Some(stem) = prefix.strip_suffix(".tar")
            && signed == format!("{stem}.tgz")
        {
            return Some("tgz".to_owned());
        }
        if let Some(ext) = signed.strip_prefix(&format!("{prefix}.")) {
            if !ext.is_empty()
                && ext.chars().all(|c| c.is_ascii_alphanumeric())
                && !accepted.contains(&ext)
            {
                return Some(ext.to_owned());
            }
            return None;
        }
    }
    None
}

/// The source files a `.dsc` lists, with the exact name of
/// the file a stamped rebuild regenerates under the stamped
/// version (the quilt debian tarball, the `1.0` diff), when
/// the format keeps the rest of the set by exact name.
struct DscSourceFiles {
    names: Vec<String>,
    debian_tarball: Option<String>,
}

/// The source files a `.dsc` lists, validated against the
/// names dpkg-source recognises for its format: one native
/// tarball; for quilt exactly one tarball per role (the
/// debian tarball, the main orig, each component orig), at
/// least one orig tarball, and a detached upstream signature
/// only beside the orig tarball it signs; for `1.0` a single
/// tarball, or an orig tarball with its diff (and the orig
/// signature beside it); for `3.0 (git)` the bundle and its
/// optional shallow file. Every checksum list present must
/// agree as a set; a differently named or extra file fails
/// closed naming it. Contents stay opaque: dpkg-source
/// verifies checksums at extraction in the root.
fn dsc_source_files(
    paragraph: &Paragraph,
    source: &str,
    version: &str,
    format: DscFormat,
) -> Result<DscSourceFiles, BackendError> {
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
            if names.iter().any(|name| name == fields[2]) {
                return Err(BackendError::InvalidRecipe(format!(
                    ".dsc {field} lists {:?} twice",
                    fields[2]
                )));
            }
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
    // Agreement is set-wise: the lists name the same files,
    // in whatever order each list carries them. Every list
    // is duplicate-free (checked above), so sorted equality
    // is set equality.
    let mut sorted_names = names.clone();
    sorted_names.sort_unstable();
    if lists.iter().any(|list| {
        let mut sorted = list.clone();
        sorted.sort_unstable();
        sorted != sorted_names
    }) {
        return Err(BackendError::InvalidRecipe(
            ".dsc file lists disagree".into(),
        ));
    }
    let names = names.clone();
    // A stock-shaped name carrying a compression
    // dpkg-source does not recognise for the format
    // refuses here, naming the compression, instead of
    // declaring and failing at extraction in the root.
    for name in &names {
        if let Some(compression) = rejected_stock_compression(name, source, version, format) {
            let format_name = match format {
                DscFormat::Native => "3.0 (native)",
                DscFormat::Quilt => "3.0 (quilt)",
                DscFormat::V1 => "1.0",
                DscFormat::Git => "3.0 (git)",
            };
            return Err(BackendError::Unsupported(format!(
                ".dsc: source file {name:?} uses compression {compression:?}, which is not recognised by dpkg-source for a {format_name} source package; modelled compressions are {}",
                stock_compressions(format).join(", ")
            )));
        }
    }
    match format {
        DscFormat::Native => {
            if names.len() > 1 {
                return Err(BackendError::Unsupported(format!(
                    ".dsc: {} source files listed, including {:?}; a 3.0 (native) source is a single tarball, not orig/debian/component tarballs",
                    names.len(),
                    names[1]
                )));
            }
            let prefix = format!("{source}_{version}.tar");
            if tarball_name(&names[0], &prefix) {
                Ok(DscSourceFiles {
                    names,
                    debian_tarball: None,
                })
            } else {
                Err(BackendError::Unsupported(format!(
                    ".dsc: source file {:?} is not the native tarball {prefix}.*; orig/debian/component tarballs belong to the quilt form",
                    names[0]
                )))
            }
        }
        DscFormat::Quilt => {
            // The orig tarball carries the upstream version:
            // the full version minus its Debian revision.
            let Some((upstream, revision)) = version.rsplit_once('-') else {
                return Err(BackendError::InvalidRecipe(
                    ".dsc: 3.0 (quilt) version has no Debian revision".into(),
                ));
            };
            if upstream.is_empty() || revision.is_empty() {
                return Err(BackendError::InvalidRecipe(
                    ".dsc: 3.0 (quilt) version has no Debian revision".into(),
                ));
            }
            let debian_prefix = format!("{source}_{version}.debian.tar");
            let orig_prefix = format!("{source}_{upstream}.orig");
            let mut debian_tarball = None;
            let mut orig = 0;
            let mut roles = HashSet::new();
            let mut signatures = Vec::new();
            for name in &names {
                let role = if let Some(signed) = name.strip_suffix(".asc") {
                    // A detached upstream signature signs one
                    // listed orig tarball; judged after the
                    // loop, when every orig role is known.
                    signatures.push(signed.to_owned());
                    format!("signature:{signed}")
                } else if tarball_name(name, &debian_prefix) {
                    debian_tarball = Some(name.clone());
                    "debian".to_owned()
                } else if tarball_name(name, &format!("{orig_prefix}.tar")) {
                    orig += 1;
                    "orig".to_owned()
                } else if let Some(component) = name
                    .strip_prefix(&format!("{orig_prefix}-"))
                    .and_then(|rest| {
                        // Component orig tarball:
                        // `<source>_<upstream>.orig-<component>.tar.*`,
                        // the component a lowercase/digit/hyphen
                        // name that neither starts nor ends with
                        // a hyphen, as dpkg-source recognises it.
                        let (component, _) = rest.split_once(".tar")?;
                        let valid = !component.is_empty()
                            && component
                                .chars()
                                .next()
                                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                            && component
                                .chars()
                                .last()
                                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                            && component
                                .chars()
                                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                            && tarball_name(name, &format!("{orig_prefix}-{component}.tar"));
                        valid.then(|| component.to_owned())
                    })
                {
                    orig += 1;
                    format!("orig-{component}")
                } else {
                    return Err(BackendError::Unsupported(format!(
                        ".dsc: source file {name:?} is not a quilt orig/debian tarball for {source} {version}"
                    )));
                };
                if !roles.insert(role.clone()) {
                    return Err(BackendError::Unsupported(format!(
                        ".dsc: source file {name:?} duplicates the {role} tarball; exactly one tarball per quilt role is modelled"
                    )));
                }
            }
            if debian_tarball.is_none() || orig == 0 {
                return Err(BackendError::Unsupported(format!(
                    ".dsc: 3.0 (quilt) lists {} debian and {orig} orig tarballs; exactly one debian tarball and at least one orig tarball are modelled",
                    usize::from(debian_tarball.is_some())
                )));
            }
            for signed in &signatures {
                // Every other listed file was judged a
                // debian or orig tarball above, so a listed
                // non-debian name is an orig tarball.
                let orig_role = !signed.ends_with(".asc")
                    && names.iter().any(|name| name == signed)
                    && Some(signed.as_str()) != debian_tarball.as_deref();
                if !orig_role {
                    return Err(BackendError::Unsupported(format!(
                        ".dsc: source file {signed}.asc is not the detached signature of a listed quilt orig tarball for {source} {version}"
                    )));
                }
            }
            Ok(DscSourceFiles {
                names,
                debian_tarball,
            })
        }
        DscFormat::V1 => {
            // `1.0`: a single tarball (native), or the orig
            // tarball plus the diff carrying the debian
            // directory, with the orig signature beside the
            // orig tarball when present. The diff name
            // carries the full version; the orig name the
            // upstream version (full minus Debian revision).
            let tar_prefix = format!("{source}_{version}.tar");
            let diff_prefix = format!("{source}_{version}.diff");
            let upstream = version
                .rsplit_once('-')
                .map(|(upstream, _)| upstream)
                .filter(|upstream| !upstream.is_empty());
            let orig_prefix = upstream.map(|upstream| format!("{source}_{upstream}.orig.tar"));
            let mut tarball = None;
            let mut orig = None;
            let mut diff = None;
            let mut signature = None;
            for name in &names {
                let slot = if v1_name(name, &tar_prefix) {
                    &mut tarball
                } else if orig_prefix
                    .as_deref()
                    .is_some_and(|prefix| v1_name(name, prefix))
                {
                    &mut orig
                } else if v1_name(name, &diff_prefix) {
                    &mut diff
                } else if name.strip_suffix(".asc").is_some_and(|signed| {
                    orig_prefix
                        .as_deref()
                        .is_some_and(|prefix| v1_name(signed, prefix))
                }) {
                    &mut signature
                } else {
                    return Err(BackendError::Unsupported(format!(
                        ".dsc: source file {name:?} is not a 1.0 tarball, orig tarball, diff, or orig signature for {source} {version}"
                    )));
                };
                if slot.is_some() {
                    return Err(BackendError::Unsupported(format!(
                        ".dsc: source file {name:?} duplicates a 1.0 source role; exactly one file per role is modelled"
                    )));
                }
                *slot = Some(name.clone());
            }
            match (tarball, orig, diff, signature) {
                (Some(_), None, None, None) if names.len() == 1 => Ok(DscSourceFiles {
                    names,
                    debian_tarball: None,
                }),
                (None, Some(orig_name), Some(diff_name), signature)
                    if signature
                        .as_deref()
                        .is_none_or(|name| name == format!("{orig_name}.asc")) =>
                {
                    Ok(DscSourceFiles {
                        names,
                        debian_tarball: Some(diff_name),
                    })
                }
                _ => Err(BackendError::Unsupported(format!(
                    ".dsc: 1.0 lists {}; a single tarball or an orig tarball with its diff (and orig signature) is modelled",
                    names.join(", ")
                ))),
            }
        }
        DscFormat::Git => {
            // `3.0 (git)`: the git bundle, plus the shallow
            // file when the bundle is a shallow clone.
            let bundle = format!("{source}_{version}.git");
            let shallow = format!("{source}_{version}.gitshallow");
            for name in &names {
                if name != &bundle && name != &shallow {
                    return Err(BackendError::Unsupported(format!(
                        ".dsc: source file {name:?} is not the 3.0 (git) bundle {bundle} or its shallow file {shallow}"
                    )));
                }
            }
            if !names.iter().any(|name| name == &bundle) {
                return Err(BackendError::Unsupported(format!(
                    ".dsc: 3.0 (git) lists {}; the bundle {bundle} is modelled, with its shallow file {shallow} beside it",
                    names.join(", ")
                )));
            }
            Ok(DscSourceFiles {
                names,
                debian_tarball: None,
            })
        }
    }
}

/// The unsigned text of a `.dsc`: itself, or the clearsigned
/// body of a PGP-signed `.dsc` with the armor headers, the
/// dash-escaping, and the signature block removed.
/// Declaration reads the body; dpkg-source judges the signed
/// file itself at extraction. A malformed armor shape or a
/// non-clearsigned PGP form fails closed naming it.
fn unsigned_dsc_text(text: &str) -> Result<String, BackendError> {
    if !text.starts_with("-----BEGIN PGP") {
        if text.trim_start().starts_with("-----BEGIN PGP") {
            return Err(BackendError::InvalidRecipe(
                ".dsc: PGP armor does not start the file".into(),
            ));
        }
        return Ok(text.to_owned());
    }
    let malformed = || {
        BackendError::InvalidRecipe(
            ".dsc: PGP-clearsigned form is malformed; declaration reads a well-formed clearsigned or unsigned .dsc"
                .into(),
        )
    };
    let Some(rest) = text.strip_prefix(
        "-----BEGIN PGP SIGNED MESSAGE-----
",
    ) else {
        return Err(BackendError::Unsupported(
            ".dsc: PGP form is not modelled; only a clearsigned or unsigned .dsc is declared"
                .into(),
        ));
    };
    // Armor headers, then a blank line, then the body.
    let Some((headers, body)) = rest.split_once(
        "

",
    ) else {
        return Err(malformed());
    };
    if headers
        .lines()
        .any(|line| !line.contains(": ") || line.starts_with(char::is_whitespace))
    {
        return Err(malformed());
    }
    // The signature markers are whole lines: a marker inside
    // a field value or an armor header is body/signature
    // text, never a split point, so no field after such a
    // marker is dropped from declaration.
    let mut lines = body.lines();
    let mut unsigned = String::new();
    let mut in_signature = false;
    for line in &mut lines {
        if line == "-----BEGIN PGP SIGNATURE-----" {
            in_signature = true;
            break;
        }
        // Dash-escaping: a body line starting `- ` carries
        // the literal line after the escape.
        unsigned.push_str(line.strip_prefix("- ").unwrap_or(line));
        unsigned.push('\n');
    }
    if !in_signature {
        return Err(malformed());
    }
    let mut signature = String::new();
    let mut ended = false;
    for line in &mut lines {
        if line == "-----END PGP SIGNATURE-----" {
            ended = true;
            break;
        }
        signature.push_str(line);
        signature.push('\n');
    }
    if !ended || signature.trim().is_empty() || lines.any(|line| !line.trim().is_empty()) {
        return Err(malformed());
    }
    Ok(unsigned)
}

/// Stock source siblings beside a recipe that the plan
/// models: a `build.script` beside a `.dsc`, a
/// `debian.obscpio` overlay beside either form, and the
/// `debian.control` / `debian.changelog` overlay beside
/// `debian/control`.
#[derive(Debug, Default)]
struct SourceSiblings {
    build_script: bool,
    overlays: Vec<String>,
    obscpio: Option<ObscpioJudged>,
    origtar: Vec<OrigtarEntry>,
    baselibs: Option<BaselibsConfig>,
}

/// One judged control-form `build.origtar` export: the
/// tarball in the directory, its pristine-tar delta when
/// present, and the artifact name the export writes beside
/// the source root.
#[derive(Debug, Clone)]
struct OrigtarEntry {
    tar: String,
    delta: Option<String>,
    output: String,
}

/// One judged `debian.obscpio` entry: the normalised
/// `debian/...` name the overlay unpacks and whether it is
/// a directory.
#[derive(Debug, Clone)]
struct ObscpioEntry {
    name: String,
    directory: bool,
}

/// A judged `debian.obscpio`: its entries, plus the
/// `debian/control` content when the archive carries one
/// within the capture bound. The control form declares
/// from that content where no `debian.control` overlay
/// moves over it, as stock unpacks the archive over the
/// staged tree before the overlay move; an oversized
/// control is flagged instead of captured, and the control
/// form refuses it rather than declaring from a copy stock
/// would not build.
#[derive(Debug, Clone)]
struct ObscpioJudged {
    entries: Vec<ObscpioEntry>,
    control: Option<Vec<u8>>,
    control_oversized: bool,
}

/// Judge a `debian.obscpio` overlay archive beside a recipe:
/// a newc/crc cpio (the stock obscpio spelling) whose every
/// entry is a regular file or directory under `debian/`,
/// with usable modes, no duplicate or conflicting names, and
/// bounded size, entry count, and total judged name bytes.
/// Traversal, absolute, outside-`debian/`, link (symlink or
/// hardlink), device, fifo, and socket entries, a missing
/// trailer, trailing
/// content after the trailer, and a crc checksum mismatch
/// refuse naming the entry or construct, so the plan step
/// can unpack with the root's `cpio` only after this shape
/// is proven and extraction can never write outside the
/// extracted `debian/` tree. Parsing is the dedicated
/// `cpio` crate, never a hand-rolled listing scrape. An
/// archive carrying no regular file overlays nothing and
/// refuses instead of passing silently.
fn judge_obscpio(path: &Path) -> Result<ObscpioJudged, BackendError> {
    use std::io::{BufRead as _, Read as _};
    const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_ENTRY_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_ENTRIES: usize = 100_000;
    const MAX_NAME_BYTES: usize = 4096;
    // Total judged name bytes bound declaration while
    // admitting thousands of ordinary `debian/` entries,
    // and keep distinct components far under the shared
    // archive-name bound the index enforces.
    const MAX_TOTAL_NAME_BYTES: usize = 128 * 1024;
    const MAX_CONTROL_BYTES: usize = 1024 * 1024;
    let malformed =
        |detail: String| BackendError::InvalidRecipe(format!("debian.obscpio: {detail}"));
    // Descriptor-judged like every judged read: a FIFO or
    // device swapped in after the caller's regular-file
    // check refuses at the open instead of blocking it,
    // and the bound judges the opened file's length, not
    // a name another file can be swapped under.
    let file = open_regular(path, false).map_err(|error| {
        malformed(match error {
            OpenRegularError::Io(error) => format!("cannot be opened: {error}"),
            OpenRegularError::NotRegular => "is not a regular file".into(),
        })
    })?;
    let len = file
        .metadata()
        .map_err(|error| malformed(format!("cannot be stat-ed: {error}")))?
        .len();
    if len > MAX_ARCHIVE_BYTES {
        return Err(malformed(format!(
            "{len} bytes is over the {MAX_ARCHIVE_BYTES} byte overlay bound"
        )));
    }
    let mut input = std::io::BufReader::new(file);
    // Duplicate/conflict index over entry names: one trie
    // node per distinct component path, so judging deep
    // names stays linear in the archive's name bytes, and
    // the shared distinct-component bound keeps the index
    // state bounded however deep or numerous the names run.
    let mut seen = ArchiveNameIndex::new();
    let mut entries = Vec::new();
    let mut control: Option<Vec<u8>> = None;
    let mut control_oversized = false;
    let mut total_size: u64 = 0;
    let mut total_name_bytes: usize = 0;
    let mut files = 0usize;
    loop {
        let mut reader = cpio::NewcReader::new(input)
            .map_err(|error| malformed(format!("is not a newc/crc cpio archive: {error}")))?;
        let entry = reader.entry().clone();
        if entry.is_trailer() {
            if entry.file_size() != 0 {
                return Err(malformed("trailer entry carries data".into()));
            }
            input = reader
                .finish_with_archive_padding()
                .map_err(|error| malformed(format!("trailer cannot be read: {error}")))?;
            if !input
                .fill_buf()
                .map_err(|error| malformed(format!("cannot be read: {error}")))?
                .is_empty()
            {
                return Err(malformed(
                    "content follows the trailer; concatenated archives are not modelled".into(),
                ));
            }
            break;
        }
        if entries.len() >= MAX_ENTRIES {
            return Err(malformed(format!("carries over {MAX_ENTRIES} entries")));
        }
        let raw_name = entry.name().to_owned();
        let named = named_value(&raw_name);
        let mode = entry.mode();
        let directory = match mode & 0o170000 {
            0o100000 => false,
            0o040000 => true,
            0o120000 => {
                return Err(BackendError::Unsupported(format!(
                    "debian.obscpio: entry {named} is a symlink; link entries are not modelled"
                )));
            }
            kind => {
                return Err(BackendError::Unsupported(format!(
                    "debian.obscpio: entry {named} has type {kind:o}; only regular files and directories are modelled"
                )));
            }
        };
        if directory && entry.file_size() != 0 {
            return Err(malformed(format!(
                "entry {} is a directory carrying data",
                named_value(&raw_name)
            )));
        }
        if !directory && entry.nlink() != 1 {
            return Err(BackendError::Unsupported(format!(
                "debian.obscpio: entry {named} has {} links; hardlink entries are not modelled",
                entry.nlink()
            )));
        }
        // Modes the build user cannot traverse or read would
        // leave the overlay silently unusable; setuid,
        // setgid, and sticky bits are never overlay content.
        let usable = if directory {
            mode & 0o700 == 0o700
        } else {
            mode & 0o400 == 0o400
        };
        if !usable || mode & 0o7000 != 0 {
            return Err(BackendError::Unsupported(format!(
                "debian.obscpio: entry {named} mode {mode:o} is not usable overlay content"
            )));
        }
        if raw_name.len() > MAX_NAME_BYTES || raw_name.chars().any(|c| c.is_control()) {
            return Err(malformed(format!(
                "entry {named} name is over the {MAX_NAME_BYTES} byte bound or carries control characters"
            )));
        }
        // Normalised name: current-dir components drop, a
        // directory may carry one trailing slash; absolute,
        // parent, and empty components escape or confuse the
        // overlay root and refuse.
        let trimmed = if directory {
            raw_name.strip_suffix('/').unwrap_or(&raw_name)
        } else {
            &raw_name
        };
        let mut components: Vec<&str> = Vec::new();
        for component in trimmed.split('/') {
            match component {
                "." => {}
                "" | ".." => {
                    return Err(BackendError::Unsupported(format!(
                        "debian.obscpio: entry {named} is not a component-clean relative name under debian/"
                    )));
                }
                part if part.len() > 255 => {
                    return Err(malformed(format!(
                        "entry {named} has a component over 255 bytes"
                    )));
                }
                part => components.push(part),
            }
        }
        if components.first() != Some(&"debian") {
            return Err(BackendError::Unsupported(format!(
                "debian.obscpio: entry {named} is outside debian/; only the debian/ overlay is modelled"
            )));
        }
        if !directory && components.len() == 1 {
            return Err(BackendError::Unsupported(format!(
                "debian.obscpio: entry {named} is a regular file naming debian itself"
            )));
        }
        let name = components.join("/");
        total_name_bytes = total_name_bytes.saturating_add(name.len());
        if total_name_bytes > MAX_TOTAL_NAME_BYTES {
            return Err(malformed(format!(
                "entry names total over the {MAX_TOTAL_NAME_BYTES} byte overlay name bound"
            )));
        }
        // Duplicate and conflicting names extract partially
        // and must refuse up front: the same name twice, a
        // file where a later entry needs a directory, or a
        // directory over an explicit file. An explicit
        // directory over an implied ancestor is the stock
        // archive shape and stands.
        let component_bytes: Vec<&[u8]> = components
            .iter()
            .map(|component| component.as_bytes())
            .collect();
        match seen.record(&component_bytes, directory) {
            Ok(()) => {}
            Err(ArchiveNameConflict::UnderFile { depth }) => {
                let ancestor = components[..depth].join("/");
                return Err(BackendError::Unsupported(format!(
                    "debian.obscpio: entry {named} needs {ancestor:?} as a directory, but the archive carries it as a regular file"
                )));
            }
            Err(ArchiveNameConflict::Duplicate) => {
                return Err(BackendError::Unsupported(format!(
                    "debian.obscpio: entry {named} duplicates an earlier entry"
                )));
            }
            Err(ArchiveNameConflict::FileWhereDirectoryNeeded) => {
                return Err(BackendError::Unsupported(format!(
                    "debian.obscpio: entry {named} is a regular file where earlier entries need a directory"
                )));
            }
            Err(ArchiveNameConflict::ComponentBoundExceeded) => {
                return Err(malformed(format!(
                    "entry names carry over {MAX_ARCHIVE_NAME_COMPONENTS} distinct name components"
                )));
            }
        }
        total_size = total_size.saturating_add(u64::from(entry.file_size()));
        if total_size > MAX_ENTRY_BYTES {
            return Err(malformed(format!(
                "entries total over the {MAX_ENTRY_BYTES} byte overlay bound"
            )));
        }
        // Read the entry data exactly, judging a crc
        // checksum when the archive carries one; a short
        // read is a truncated archive, never a short file.
        let mut remaining = u64::from(entry.file_size());
        let mut checksum: u32 = 0;
        let mut buffer = [0u8; 8192];
        // The control content is captured for the control
        // form's declaration, bounded; every other entry's
        // data is judged and dropped.
        let capture = !directory && name == "debian/control";
        let mut captured: Vec<u8> = Vec::new();
        while remaining > 0 {
            let want = buffer.len().min(remaining as usize);
            let read = reader
                .read(&mut buffer[..want])
                .map_err(|error| malformed(format!("entry {named} cannot be read: {error}")))?;
            if read == 0 {
                return Err(malformed(format!("entry {named} is truncated")));
            }
            checksum = buffer[..read]
                .iter()
                .fold(checksum, |sum, byte| sum.wrapping_add(u32::from(*byte)));
            if capture && captured.len() <= MAX_CONTROL_BYTES {
                captured.extend_from_slice(&buffer[..read]);
            }
            remaining -= read as u64;
        }
        if capture {
            if captured.len() > MAX_CONTROL_BYTES {
                control_oversized = true;
            } else {
                control = Some(captured);
            }
        }
        if let Some(expected) = entry.checksum()
            && checksum != expected
        {
            return Err(malformed(format!(
                "entry {named} checksum does not match its data"
            )));
        }
        input = reader
            .finish()
            .map_err(|error| malformed(format!("entry {named} cannot be read: {error}")))?;
        if !directory {
            files += 1;
        }
        entries.push(ObscpioEntry { name, directory });
    }
    if files == 0 {
        return Err(malformed(
            "carries no regular file; an overlay that changes nothing is not modelled".into(),
        ));
    }
    Ok(ObscpioJudged {
        entries,
        control,
        control_oversized,
    })
}

/// A judged `baselibs-deb.conf`: the packages it names, the
/// targets it declares, and the generation-shaping
/// directives it carries, each with the package section it
/// sits in (`None` before any package section, or in a regex
/// section, where it can apply to any named package). The
/// literal grammar is `opensuse_spec_model::baselibs`; the
/// deb generation policy over it stays here.
#[derive(Debug, Default)]
struct BaselibsConfig {
    named: Vec<BaselibsNamed>,
    blocked: Vec<BaselibsNamed>,
    targets: Vec<BaselibsTarget>,
    shaping: Vec<(Option<String>, String)>,
}

/// Whether one naming (or `block!`) applies to `name` built
/// for `arch` generating for `(targetarch, targettype)`.
fn baselibs_named_matches(
    named: &BaselibsNamed,
    name: &str,
    arch: &str,
    targetarch: &str,
    targettype: &str,
) -> bool {
    named.name == name && named.prefixes.matches(arch, &(targetarch, targettype))
}

/// One baselibs generation the plan runs: the built package
/// and architecture, and the target package stock
/// `mkbaselibs` writes beside it.
#[derive(Debug, Clone)]
struct BaselibsPair {
    package: String,
    arch: String,
    targetarch: String,
    targettype: String,
}

/// Parse a `baselibs-deb.conf` through the spec-model
/// grammar and judge the deb policy over it: directives
/// the deb generation ignores (payload filters, `extension`,
/// `configdir`, `targetname`, `legacyversion`,
/// `autoreqprov`) parse and drop, as stock drops them for
/// debs; generation-shaping directives (relations,
/// maintainer scripts, `prefix`) are recorded for the
/// judge. A line outside the grammar, a naming that is not
/// a valid Debian package name, and a target with no
/// architecture refuse naming it, as stock dies on it.
fn parse_baselibs_config(text: &str, what: &str) -> Result<BaselibsConfig, BackendError> {
    let conf = parse_baselibs_deb_conf(text);
    if let Some(unrecognised) = conf.unrecognised.first() {
        return Err(BackendError::Unsupported(format!(
            "{what}: baselibs-deb.conf line {} is not modelled; stock mkbaselibs cannot read it either",
            named_value(&unrecognised.line)
        )));
    }
    for named in &conf.named {
        if !valid_package_name(&named.name) {
            return Err(BackendError::Unsupported(format!(
                "{what}: baselibs-deb.conf line {} is not modelled; stock mkbaselibs cannot read it either",
                named_value(&named.name)
            )));
        }
    }
    for target in &conf.targets {
        if target.target_arch.is_empty() {
            return Err(BackendError::Unsupported(format!(
                "{what}: baselibs-deb.conf target {} is not modelled; targets are <arch>:<type>",
                named_value(&format!(":{}", target.target_type))
            )));
        }
    }
    let section_name = |section: &BaselibsSection| match section {
        BaselibsSection::Named(name) => Some(name.clone()),
        _ => None,
    };
    let mut shaping: Vec<(usize, Option<String>, String)> = Vec::new();
    for directive in &conf.directives {
        if directive.kind != BaselibsDirectiveKind::AutoreqProv {
            shaping.push((
                directive.order,
                section_name(&directive.section),
                directive.kind.as_str().to_owned(),
            ));
        }
    }
    for line in &conf.shaping {
        if line.kind == BaselibsShapingKind::Prefix {
            shaping.push((
                line.order,
                section_name(&line.section),
                line.kind.as_str().to_owned(),
            ));
        }
    }
    let mut blocked = Vec::new();
    for block in &conf.blocked {
        match &block.section {
            BaselibsSection::Named(name) => blocked.push(BaselibsNamed {
                name: name.clone(),
                prefixes: block.prefixes.clone(),
            }),
            _ => shaping.push((block.order, None, "block!".to_owned())),
        }
    }
    shaping.sort_by_key(|(order, _, _)| *order);
    Ok(BaselibsConfig {
        named: conf.named,
        blocked,
        targets: conf.targets,
        shaping: shaping
            .into_iter()
            .map(|(_, section, directive)| (section, directive))
            .collect(),
    })
}

/// Judge a parsed `baselibs-deb.conf` against the declared
/// outputs (name and `.deb` architecture each): the
/// generations stock runs after the build. Stock forces
/// baselibs when the file is present, then `mkbaselibs`
/// generates only for a named built package whose
/// architecture has a target, from the global deb config
/// plus the targets the local config declares. Where no
/// named output has a target the file is the no-op stock
/// makes of it. The modelled generation is the narrow
/// core: a `32bit` or `64bit` target with no local
/// generation-shaping directive in scope; the global
/// config's own shaping (the `-devel` dependency, the
/// non-`-devel` postinst) is modelled in the step. An `x86`
/// target, a shaping directive, and a generated name
/// colliding with a declared output refuse naming the
/// construct instead of generating a different package.
fn baselibs_pairs(
    config: Option<&BaselibsConfig>,
    outputs: &[(String, String)],
    what: &str,
) -> Result<Vec<BaselibsPair>, BackendError> {
    let Some(config) = config else {
        return Ok(Vec::new());
    };
    // The stock global deb config targets, keyed by the
    // built package architecture.
    const GLOBAL: &[(&str, &str, &str)] = &[
        ("i586", "x86_64", "32bit"),
        ("i586", "ia64", "x86"),
        ("i686", "x86_64", "32bit"),
        ("i686", "ia64", "x86"),
        ("s390", "s390x", "32bit"),
        ("ppc", "ppc64", "32bit"),
        ("ppc64", "ppc", "64bit"),
    ];
    let mut pairs: Vec<BaselibsPair> = Vec::new();
    for (name, arch) in outputs {
        let mut targets: Vec<(String, String)> = GLOBAL
            .iter()
            .filter(|(source, _, _)| source == arch)
            .map(|(_, targetarch, targettype)| ((*targetarch).to_owned(), (*targettype).to_owned()))
            .collect();
        for target in &config.targets {
            if target.source.as_deref().is_none_or(|value| value == arch)
                && !targets.iter().any(|(seen_arch, seen_type)| {
                    seen_arch == &target.target_arch && seen_type == &target.target_type
                })
            {
                targets.push((target.target_arch.clone(), target.target_type.clone()));
            }
        }
        for (targetarch, targettype) in targets {
            if !config
                .named
                .iter()
                .any(|named| baselibs_named_matches(named, name, arch, &targetarch, &targettype))
            {
                continue;
            }
            if config.blocked.iter().any(|blocked| {
                baselibs_named_matches(blocked, name, arch, &targetarch, &targettype)
            }) {
                continue;
            }
            if !matches!(targettype.as_str(), "32bit" | "64bit") {
                return Err(BackendError::Unsupported(format!(
                    "{what}: baselibs-deb.conf generation for {name} ({arch}) to {targetarch}:{targettype} is not modelled; only 32bit and 64bit targets generate"
                )));
            }
            if let Some((_, directive)) = config
                .shaping
                .iter()
                .find(|(section, _)| section.as_deref().is_none_or(|value| value == name))
            {
                return Err(BackendError::Unsupported(format!(
                    "{what}: baselibs-deb.conf {directive} directive shaping {name} generation is not modelled"
                )));
            }
            let generated = format!("{name}-{targettype}");
            if outputs.iter().any(|(output, _)| output == &generated)
                || pairs
                    .iter()
                    .any(|pair| format!("{}-{}", pair.package, pair.targettype) == generated)
            {
                return Err(BackendError::Unsupported(format!(
                    "{what}: baselibs-deb.conf generated package {generated} collides with a declared output"
                )));
            }
            pairs.push(BaselibsPair {
                package: name.clone(),
                arch: arch.clone(),
                targetarch,
                targettype,
            });
        }
    }
    Ok(pairs)
}

/// Judge baselibs generation for the declared outputs and
/// append the generated packages to the declaration, as
/// stock creates them beside the built packages.
fn baselibs_outputs(
    config: Option<&BaselibsConfig>,
    outputs: &mut Vec<Output>,
    arches: &[(String, String)],
    what: &str,
) -> Result<Vec<BaselibsPair>, BackendError> {
    let pairs = baselibs_pairs(config, arches, what)?;
    for pair in &pairs {
        outputs.push(Output {
            name: format!("{}-{}", pair.package, pair.targettype),
            kind: "deb".into(),
            name_is_placeholder: false,
        });
    }
    Ok(pairs)
}

/// Judge a control-form `build.origtar` directory: stock
/// exports every `*.tar` in it beside the source root,
/// recreating through a `<tar>*.delta` pristine-tar delta
/// when one is present and gzipping the tarball otherwise,
/// then removes the directory. The modelled shape is a real
/// directory of regular files with UTF-8 bare names, at
/// least one tarball, at most one delta per tarball, and
/// export names that collide with nothing; anything else
/// (a symlink, a subdirectory, an orphan or ambiguous
/// delta) fails closed naming it. Other regular files are
/// stock-ignored and leave with the directory.
fn judge_origtar(dir: &Path, what: &str) -> Result<Vec<OrigtarEntry>, BackendError> {
    let metadata = dir.symlink_metadata().map_err(|error| {
        BackendError::InvalidRecipe(format!("cannot read {what} directory: {error}"))
    })?;
    if !metadata.is_dir() {
        return Err(BackendError::Unsupported(format!(
            "{what}: sibling build.origtar is not modelled; stock exports a build.origtar directory, this is not one"
        )));
    }
    let entries = std::fs::read_dir(dir).map_err(|error| {
        BackendError::InvalidRecipe(format!("cannot read build.origtar directory: {error}"))
    })?;
    let mut tars = Vec::new();
    let mut deltas = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            BackendError::InvalidRecipe(format!("cannot read build.origtar directory: {error}"))
        })?;
        let name = entry.file_name().into_string().map_err(|name| {
            BackendError::Unsupported(format!(
                "{what}: build.origtar entry {} is not modelled; export names are UTF-8",
                named_value(&name.to_string_lossy())
            ))
        })?;
        validate_bare_filename("build.origtar entry", &name)?;
        let metadata = entry.path().symlink_metadata().map_err(|error| {
            BackendError::InvalidRecipe(format!("cannot read build.origtar directory: {error}"))
        })?;
        if !metadata.is_file() {
            return Err(BackendError::Unsupported(format!(
                "{what}: build.origtar entry {} is not modelled; stock exports regular tarball and delta files",
                named_value(&name)
            )));
        }
        if name.ends_with(".tar") {
            tars.push(name);
        } else if name.ends_with(".delta") {
            deltas.push(name);
        }
    }
    tars.sort();
    deltas.sort();
    if tars.is_empty() {
        return Err(BackendError::Unsupported(format!(
            "{what}: build.origtar carries no tarball; stock exports each *.tar in it and this shape exports nothing"
        )));
    }
    let mut exports = Vec::new();
    let mut outputs = HashSet::new();
    for tar in &tars {
        let matching: Vec<&String> = deltas
            .iter()
            .filter(|delta| delta.starts_with(tar.as_str()))
            .collect();
        let (delta, output) = match matching.as_slice() {
            [] => (None, format!("{tar}.gz")),
            [delta] => (
                Some((*delta).clone()),
                delta.strip_suffix(".delta").unwrap_or(delta).to_owned(),
            ),
            _ => {
                return Err(BackendError::Unsupported(format!(
                    "{what}: build.origtar tarball {} has {} deltas ({}); exactly one pristine-tar delta per tarball is modelled",
                    named_value(tar),
                    matching.len(),
                    matching
                        .iter()
                        .map(|delta| delta.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        };
        validate_bare_filename("build.origtar export", &output)?;
        if !outputs.insert(output.clone()) {
            return Err(BackendError::Unsupported(format!(
                "{what}: build.origtar exports {} twice; export names must be unique",
                named_value(&output)
            )));
        }
        exports.push(OrigtarEntry {
            tar: tar.clone(),
            delta,
            output,
        });
    }
    for delta in &deltas {
        if !tars.iter().any(|tar| delta.starts_with(tar.as_str())) {
            return Err(BackendError::Unsupported(format!(
                "{what}: build.origtar delta {} matches no tarball in the directory; stock recreates a tarball through its delta",
                named_value(delta)
            )));
        }
    }
    Ok(exports)
}

/// A sibling `debian.*` file beside a `.dsc` is the
/// debtransform form, modelled in `declare_transform`; the
/// stock `.dsc` path and the `debian/control` form refuse
/// every `debian.*` sibling naming the file, except the
/// staged inputs themselves (a source named `debian.foo`
/// stages its `.dsc` recipe and tarballs as `debian.*`
/// files), beside `debian/control` the modelled
/// `debian.control` / `debian.changelog` overlay stock moves
/// over the `debian/` copies before building, and beside
/// either form the `debian.obscpio` overlay archive, judged
/// by `judge_obscpio` here and unpacked by the plan (stock
/// and control forms) or the transform step (template
/// form). Ignoring any other sibling would build a
/// different source than
/// the caller staged.
///
/// The same check covers the other stock siblings that
/// change the build without appearing in the recipe: a
/// `baselibs-deb.conf` forces baselibs generation beside
/// either form and a control-form `build.origtar` directory
/// is exported as the upstream tarball, judged here and
/// exported by the plan.
/// A `build.script` beside a `.dsc` replaces the build
/// command and is modelled; stock misses it in the control
/// form (the source tree moves before the test), and
/// refusing it there is deliberate: a file whose name
/// promises a custom build is never silently ignored.
/// Stock exports `build.origtar` only in the control form,
/// so the `.dsc` form ignores it as stock does; the refusal
/// is by name, any type, where stock acts only on a
/// directory. A modelled sibling must be a regular file,
/// not a symlink or directory.
fn check_source_siblings(
    dir: &Path,
    what: &str,
    staged: &[&str],
    control_form: bool,
    refuse_debian_siblings: bool,
) -> Result<SourceSiblings, BackendError> {
    let entries = std::fs::read_dir(dir).map_err(|error| {
        BackendError::InvalidRecipe(format!("cannot read {what} directory: {error}"))
    })?;
    let mut siblings = SourceSiblings::default();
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
        let regular = |entry: &std::fs::DirEntry| -> Result<(), BackendError> {
            let metadata = entry.path().symlink_metadata().map_err(|error| {
                BackendError::InvalidRecipe(format!("cannot read {what} directory: {error}"))
            })?;
            if metadata.is_file() {
                Ok(())
            } else {
                Err(BackendError::InvalidRecipe(format!(
                    "{what}: sibling {} is not a regular file",
                    named_value(&String::from_utf8_lossy(&bytes))
                )))
            }
        };
        // The obscpio overlay is judged in every form:
        // the stock plan unpacks it over the extracted
        // tree, the control plan over the staged source
        // root, the transform step into staging.
        if bytes.as_slice() == b"debian.obscpio"
            && !staged
                .iter()
                .any(|name| name.as_bytes() == bytes.as_slice())
        {
            regular(&entry)?;
            siblings.obscpio = Some(judge_obscpio(&entry.path())?);
            continue;
        }
        if refuse_debian_siblings
            && bytes.starts_with(b"debian.")
            && !staged
                .iter()
                .any(|name| name.as_bytes() == bytes.as_slice())
        {
            if control_form && matches!(bytes.as_slice(), b"debian.control" | b"debian.changelog") {
                regular(&entry)?;
                siblings
                    .overlays
                    .push(String::from_utf8_lossy(&bytes).into_owned());
                continue;
            }
            return Err(BackendError::Unsupported(format!(
                "{what}: sibling {} is not modelled",
                named_value(&String::from_utf8_lossy(&bytes))
            )));
        }
        match bytes.as_slice() {
            b"build.script" if !control_form => {
                regular(&entry)?;
                siblings.build_script = true;
            }
            b"build.script" => {
                return Err(BackendError::Unsupported(format!(
                    "{what}: sibling {} is not modelled; it replaces the build command in stock builds",
                    named_value(&String::from_utf8_lossy(&bytes))
                )));
            }
            b"baselibs-deb.conf" => {
                regular(&entry)?;
                let text = read_bounded_text(&entry.path(), "baselibs-deb.conf")?;
                siblings.baselibs = Some(parse_baselibs_config(&text, what)?);
            }
            b"build.origtar" if control_form => {
                siblings.origtar = judge_origtar(&entry.path(), what)?;
            }
            _ => {}
        }
    }
    siblings.overlays.sort();
    Ok(siblings)
}

/// A declared `.dsc`: the declaration, the release stamp
/// when tagged, the debtransform shape when templated, and
/// the stock shapes the plan carries (a `build.script`
/// replacing the build command, a stock quilt
/// `DEBTRANSFORM-FILES` adding `--include-binaries` to the
/// source rebuild, a judged `debian.obscpio` overlay).
struct DscDeclared {
    declaration: Declaration,
    stamp: Option<ReleaseStamp>,
    build_script: bool,
    include_binaries: bool,
    obscpio: Option<Vec<ObscpioEntry>>,
    transform: Option<Debtransform>,
    baselibs: Vec<BaselibsPair>,
    /// The stock-form source files the `.dsc` lists: stock
    /// links the recipe `.dsc` and these beside the built
    /// packages, so the plan collects them too. Empty for
    /// a debtransform template, whose generated source set
    /// the transform step already places.
    source_files: Vec<String>,
}

/// A parsed `debian/control` (or sibling `debian.control`):
/// the source name, build dependencies, and the binary
/// outputs building for the target architecture with the
/// architecture each `.deb` file name carries.
struct ControlDeclared {
    source: String,
    deps: Vec<Dependency>,
    conflicts: Vec<Dependency>,
    outputs: Vec<Output>,
    output_arches: Vec<String>,
    names: Vec<String>,
    aggregate_architectures: Vec<String>,
}

fn parse_control(text: &str, what: &str, arch: &str) -> Result<ControlDeclared, BackendError> {
    let control = parse(text, what)?;
    let mut source_name = None;
    let mut deps = Vec::new();
    let mut conflicts = Vec::new();
    let mut outputs = Vec::new();
    let mut output_arches = Vec::new();
    let mut names = Vec::new();
    let mut architectures: Vec<String> = Vec::new();
    let mut package_names = HashSet::new();
    for paragraph in control.paragraphs() {
        check_duplicate_fields(&paragraph, what)?;
        if paragraph.get("OBS-DCH-RELEASE").is_some() {
            return Err(BackendError::Unsupported(format!(
                "{what}: OBS-DCH-RELEASE is not modelled in the control form; \
                 the release stamp is a .dsc opt-in"
            )));
        }
        if paragraph.get("Source").is_some() && paragraph.get("Package").is_some() {
            return Err(BackendError::InvalidRecipe(format!(
                "{what}: paragraph has both Source and Package"
            )));
        }
        if let Some(name) = paragraph.get("Source") {
            if source_name.is_some() {
                return Err(BackendError::InvalidRecipe(format!(
                    "{what}: more than one Source paragraph"
                )));
            }
            if !valid_package_name(&name) {
                return Err(BackendError::InvalidRecipe(format!(
                    "{what}: invalid Source name"
                )));
            }
            source_name = Some(name);
            let (paragraph_deps, paragraph_conflicts) = build_dependencies(&paragraph, what)?;
            deps.extend(paragraph_deps);
            conflicts.extend(paragraph_conflicts);
        } else if let Some(name) = paragraph.get("Package") {
            if !valid_package_name(&name) {
                return Err(BackendError::InvalidRecipe(format!(
                    "{what}: invalid Package name"
                )));
            }
            // Uniqueness is over all binary paragraphs, not
            // only the ones building for this architecture.
            check_unique(
                &mut package_names,
                &format!("{what} Package paragraph"),
                &name,
            )?;
            names.push(name.clone());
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
                        "{what}: {field} in a binary paragraph is not read; \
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
                return Err(BackendError::Unsupported(format!(
                    "{what}: Build-Profiles in a binary paragraph is not modelled; the output set depends on the active build profiles"
                )));
            }
            if let Some(package_type) = paragraph.get("Package-Type")
                && package_type.trim() != "deb"
            {
                return Err(BackendError::Unsupported(format!(
                    "{what}: Package-Type in a binary paragraph is not modelled; only deb outputs are declared"
                )));
            }
            let architecture = paragraph.get("Architecture");
            for value in architecture
                .as_deref()
                .unwrap_or_default()
                .split_whitespace()
            {
                if !architectures.iter().any(|seen| seen == value) {
                    architectures.push(value.to_owned());
                }
            }
            if arch_matches(
                &format!("{what} binary paragraph"),
                architecture.as_deref(),
                arch,
            )? {
                // `all` combines with nothing (arch_matches
                // refuses the combination), so a matched
                // package naming `all` is
                // architecture-independent; every other
                // matched package builds for the target.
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
                    name,
                    kind: "deb".into(),
                    name_is_placeholder: false,
                });
            }
        } else {
            return Err(BackendError::InvalidRecipe(format!(
                "{what}: paragraph with neither Source nor Package"
            )));
        }
    }
    let Some(source) = source_name else {
        return Err(BackendError::InvalidRecipe(format!(
            "{what}: no Source paragraph"
        )));
    };
    if outputs.is_empty() {
        return Err(BackendError::Unsupported(format!(
            "no binary package in {what} builds for the target architecture"
        )));
    }
    Ok(ControlDeclared {
        source,
        deps,
        conflicts,
        outputs,
        output_arches,
        names,
        aggregate_architectures: aggregate_architectures(architectures),
    })
}

/// The modelled debtransform shape: everything the in-root
/// transform step and the artifact specs need, judged at
/// declaration. The generated source package is the stock
/// one: an orig tarball, a `1.0` diff or a quilt debian
/// tarball, and a rewritten `.dsc` whose checksum fields the
/// transform step appends once the generated files exist.
struct Debtransform {
    source: String,
    /// Final version without epoch, as files are named.
    version_without_epoch: String,
    quilt: bool,
    orig_name: String,
    dsc_name: String,
    /// Per output, the architecture its `.deb` name carries
    /// when declaration knows it (`debian.control` or
    /// `Package-List`); `None` keeps the deb artifact spec a
    /// glob rather than inventing a name.
    output_arches: Vec<Option<String>>,
    manifest: String,
    /// Zstd archives converted host-side at declaration,
    /// as stock debtransform runs on the worker host: the
    /// build root carries libzstd but no `zstd` binary, so
    /// a `.tar.zst` upstream or debian archive travels as
    /// base64 plain tar in a config file the transform
    /// step decodes. (config file name, base64 contents)
    converted: Vec<(String, String)>,
    dsc_skeleton: String,
    generated_changelog: Option<String>,
    generated_series: Option<String>,
}

/// One entry beside the recipe: its name and whether it is
/// a regular file (not a symlink, directory, or other type).
struct Sibling {
    name: String,
    regular: bool,
    /// The name is valid UTF-8; a lossy name cannot travel
    /// in the transform manifest or name an input.
    utf8: bool,
}

fn list_siblings(dir: &Path, what: &str) -> Result<Vec<Sibling>, BackendError> {
    let entries = std::fs::read_dir(dir).map_err(|error| {
        BackendError::InvalidRecipe(format!("cannot read {what} directory: {error}"))
    })?;
    let mut siblings = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            BackendError::InvalidRecipe(format!("cannot read {what} directory: {error}"))
        })?;
        let file_name = entry.file_name();
        let utf8 = file_name.to_str().is_some();
        let name = file_name.to_string_lossy().into_owned();
        let regular = entry
            .file_type()
            .map(|kind| kind.is_file())
            .unwrap_or(false);
        siblings.push(Sibling {
            name,
            regular,
            utf8,
        });
    }
    siblings.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(siblings)
}

/// The archive extension debtransform recognises on a
/// source or debian tarball name, longest first.
fn archive_extension(name: &str) -> Option<&'static str> {
    [
        ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tar", ".zip",
    ]
    .into_iter()
    .find(|extension| name.ends_with(extension))
}

/// A name the transform manifest can carry: no tab, newline,
/// or control characters, and no leading dash the in-root
/// tools would read as an option.
fn validate_manifest_name(what: &str, name: &str) -> Result<(), BackendError> {
    if name.is_empty() || name.starts_with('-') || name.chars().any(|c| c.is_control() || c == '\t')
    {
        return Err(BackendError::Unsupported(format!(
            "{what} {} is not modelled; debtransform file names carry no control characters or leading dash",
            named_value(name)
        )));
    }
    Ok(())
}

/// A transform input name stock joins onto the source
/// directory: a relative path of clean components, so a
/// named tarball, debian archive, series, or patch may sit
/// in a subdirectory of the sources. Absolute, traversal,
/// dot, empty, space, backslash, or leading-dash components
/// fail closed naming the field.
fn validate_transform_path(what: &str, name: &str) -> Result<(), BackendError> {
    let clean = !name.is_empty()
        && name.split('/').all(|part| {
            !part.is_empty()
                && !matches!(part, "." | "..")
                && !part.starts_with('-')
                && !part.contains([' ', '\\'])
        });
    if !clean {
        return Err(BackendError::Unsupported(format!(
            "{what} {name:?} is not modelled; transform file names are relative paths without spaces or dot components"
        )));
    }
    validate_manifest_name(what, name)
}

/// A regular file beside the `.dsc`, declared as an input:
/// the source-tree-relative path and the physical path.
fn beside_input(
    request: &BuildRequest,
    parent: &Path,
    name: &str,
    what: &str,
) -> Result<PathBuf, BackendError> {
    let path = parent.join(name);
    let physical = inside_sources(request, &path, what)?;
    if !physical.is_file() {
        return Err(BackendError::InvalidRecipe(format!(
            "{what} {name:?} is not a regular file beside the .dsc"
        )));
    }
    Ok(path)
}

/// Stock `changelog2spec` `.changes` selection
/// (`map_changes`): the file the converter reads for a
/// recipe stem among the `.changes` names beside it.
/// Several files are the flavour shape (one recipe per
/// flavour sharing a directory), not an ambiguity: the
/// stem is tried as `<stem>.changes`, then with its last
/// `-`/`.` component stripped, repeatedly, keeping the
/// names containing that spelling; the shortest remaining
/// name (then alphabetical) wins, and with no match at
/// any strip the shortest name overall wins. A
/// `_service:<service>:` prefix is stripped for matching
/// on both sides and the original name returned. `None`
/// only when no candidate exists.
pub fn select_changes_file(stem: &str, candidates: &[String]) -> Option<String> {
    fn stripped(name: &str) -> &str {
        match name.strip_prefix("_service:") {
            Some(rest) => match rest.rfind(':') {
                Some(index) => &rest[index + 1..],
                None => name,
            },
            None => name,
        }
    }
    fn by_length_then_name(a: &&str, b: &&str) -> std::cmp::Ordering {
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    }
    // Stock builds a hash keyed by the stripped name over
    // the length-sorted candidates, so a later original
    // with the same stripped name replaces an earlier one.
    let mut sorted: Vec<&String> = candidates.iter().collect();
    sorted.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    let mut by_key: BTreeMap<&str, &String> = BTreeMap::new();
    for name in sorted {
        by_key.insert(stripped(name), name);
    }
    let mut keys: Vec<&str> = by_key.keys().copied().collect();
    keys.sort_by(by_length_then_name);
    if keys.is_empty() {
        return None;
    }
    let mut remaining = keys.clone();
    if keys.len() > 1 {
        let mut file = stripped(stem).to_owned();
        while !file.is_empty() {
            let needle = format!("{file}.changes");
            let matched: Vec<&str> = keys
                .iter()
                .copied()
                .filter(|key| key.contains(&needle))
                .collect();
            if !matched.is_empty() {
                remaining = matched;
                break;
            }
            match file.rfind(['-', '.']) {
                Some(index) => file.truncate(index),
                None => break,
            }
        }
    }
    remaining.sort_by(by_length_then_name);
    by_key.get(remaining[0]).map(|name| (*name).clone())
}

/// Wall bound for one host `zstd` conversion: the
/// archive and its decompression are each byte-capped,
/// and a hung tool refuses at the bound instead of
/// blocking declaration, as every step execution is
/// bounded.
const ZSTD_CONVERSION_BOUND: std::time::Duration = std::time::Duration::from_secs(300);

/// Convert one `.tar.zst` transform archive to base64
/// plain tar with the host `zstd`, bounded on both sides
/// and in wall time: stock debtransform decompresses on
/// the worker host, and the build root has no `zstd`
/// binary to do it in-root. The archive travels on the
/// tool's stdin, never as a path argument, so no host
/// path spelling (spaces, a leading dash, a Windows
/// drive path) is the tool's to parse; the harness
/// readers feed stdin the same way. A missing host tool,
/// an over-bound archive, a corrupt stream, or a tool
/// that does not finish inside the bound refuses naming
/// the file, with the tool's bounded stderr in the
/// refusal when it fails.
fn convert_zst_archive(path: &Path, name: &str) -> Result<String, BackendError> {
    convert_zst_archive_with(path, name, Path::new("zstd"), ZSTD_CONVERSION_BOUND)
}

fn convert_zst_archive_with(
    path: &Path,
    name: &str,
    program: &Path,
    bound: std::time::Duration,
) -> Result<String, BackendError> {
    use std::io::Read;
    const MAX_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_STDERR_BYTES: usize = 4096;
    // The bound covers the whole conversion from entry --
    // open, spawn retry, wait, and drains -- so no phase
    // before the wait loop can spend unbounded time the
    // deadline never sees.
    let deadline = std::time::Instant::now() + bound;
    let hung = || {
        BackendError::Unsupported(format!(
            ".dsc: host zstd conversion of {name} did not finish within \
             {bound:?}; refusing instead of blocking declaration"
        ))
    };
    // Descriptor-judged like every judged read: a FIFO or
    // device swapped in after the caller's regular-file
    // check refuses at the non-blocking open instead of
    // blocking it before any deadline could fire, and the
    // bound judges the opened file's length.
    let input = open_regular(path, false).map_err(|error| {
        BackendError::InvalidRecipe(match error {
            OpenRegularError::Io(error) => format!("cannot read {name}: {error}"),
            OpenRegularError::NotRegular => format!("cannot read {name}: not a regular file"),
        })
    })?;
    let len = input
        .metadata()
        .map_err(|error| BackendError::InvalidRecipe(format!("cannot read {name}: {error}")))?
        .len();
    if len > MAX_BYTES {
        return Err(BackendError::Unsupported(format!(
            ".dsc: {name} is {len} bytes, over the {MAX_BYTES} byte zstd conversion bound"
        )));
    }
    let mut command = std::process::Command::new(program);
    // Host tool, scrubbed environment: only PATH reaches
    // it, so ambient variables cannot change conversion.
    command.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    command
        .args(["-dc", "-q"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // Own process group on unix, so the bound kills the
    // whole group: a grandchild holding a pipe dies with
    // the tool instead of leaving the detached drain
    // threads (and their buffered stdout) blocked until
    // it closes the pipes.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    // The host tool being replaced refuses exec busy
    // transiently, like any step program; retry bounded
    // instead of refusing the archive on the race, and
    // never past the conversion deadline.
    let retry_deadline = std::time::Instant::now()
        .checked_add(SPAWN_BUSY_WAIT)
        .map_or(deadline, |busy| busy.min(deadline));
    let mut child =
        spawn_retry_busy_until(&mut command, Some(retry_deadline)).map_err(|error| {
            if std::time::Instant::now() >= deadline {
                hung()
            } else {
                BackendError::Unsupported(format!(
                    ".dsc: {name} is a zstd archive and the host zstd tool cannot run: {error}"
                ))
            }
        })?;
    let pid = child.id();
    // Feed stdin and drain stdout/stderr on their own
    // threads, reporting over channels: an archive past
    // a pipe buffer on any side must not deadlock the
    // rest, and the deadline below bounds the whole
    // conversion -- a tool that hangs holding a pipe
    // open, closes its pipes and then hangs, or leaves a
    // grandchild holding a pipe after exiting refuses at
    // the bound instead of blocking declaration in a
    // read, a wait, or a join. Stderr keeps only a
    // bounded diagnostic prefix and drains past it, so a
    // flooding tool cannot grow memory through the error
    // path either. A disconnected channel is a thread
    // panic and refuses by name in the same shape on
    // every side, never as empty stderr or a bare
    // not-readable claim.
    let (writer_sender, writer) = std::sync::mpsc::sync_channel(1);
    let mut stdin = child.stdin.take().expect("piped stdin");
    std::thread::spawn(move || {
        let copied = std::io::copy(&mut input.take(MAX_BYTES + 1), &mut stdin);
        drop(stdin);
        let _ = writer_sender.send(copied);
    });
    let (stderr_sender, stderr_reader) = std::sync::mpsc::sync_channel(1);
    let mut stderr_pipe = child.stderr.take().expect("piped stderr");
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match stderr_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    let room = MAX_STDERR_BYTES.saturating_sub(kept.len());
                    kept.extend_from_slice(&chunk[..read.min(room)]);
                }
                Err(_) => break,
            }
        }
        let _ = stderr_sender.send(kept);
    });
    let (stdout_sender, stdout_reader) = std::sync::mpsc::sync_channel(1);
    let mut stdout_pipe = child.stdout.take().expect("piped stdout");
    std::thread::spawn(move || {
        let mut plain = Vec::new();
        let read = stdout_pipe
            .by_ref()
            .take(MAX_BYTES + 1)
            .read_to_end(&mut plain);
        let _ = stdout_sender.send(read.map(|_| plain));
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() >= deadline => {
                kill_process_group(pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(hung());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(error) => {
                kill_process_group(pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(BackendError::Unsupported(format!(
                    ".dsc: host zstd conversion of {name} failed: {error}"
                )));
            }
        }
    };
    let remaining = |deadline: std::time::Instant| {
        deadline.saturating_duration_since(std::time::Instant::now())
    };
    let fed = match writer.recv_timeout(remaining(deadline)) {
        Ok(fed) => fed,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            kill_process_group(pid);
            return Err(hung());
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(std::io::Error::other("zstd stdin writer panicked"))
        }
    };
    let stderr = match stderr_reader.recv_timeout(remaining(deadline)) {
        Ok(stderr) => stderr,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            kill_process_group(pid);
            return Err(hung());
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            return Err(BackendError::Unsupported(format!(
                ".dsc: host zstd conversion of {name} failed: zstd stderr reader panicked"
            )));
        }
    };
    let plain = match stdout_reader.recv_timeout(remaining(deadline)) {
        Ok(Ok(plain)) if plain.len() as u64 <= MAX_BYTES => plain,
        Ok(Ok(_)) => {
            return Err(BackendError::Unsupported(format!(
                ".dsc: {name} decompresses over the {MAX_BYTES} byte zstd conversion bound"
            )));
        }
        Ok(Err(error)) => {
            return Err(BackendError::Unsupported(format!(
                ".dsc: host zstd conversion of {name} failed reading stdout: {error}"
            )));
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            kill_process_group(pid);
            return Err(hung());
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            return Err(BackendError::Unsupported(format!(
                ".dsc: host zstd conversion of {name} failed: zstd stdout reader panicked"
            )));
        }
    };
    if !status.success() {
        let detail = String::from_utf8_lossy(&stderr);
        let detail = detail
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>();
        let detail = detail.trim();
        return Err(BackendError::InvalidRecipe(if detail.is_empty() {
            format!(
                ".dsc: {name} is not a readable zstd archive: host zstd exited with {status} and no stderr"
            )
        } else {
            format!(
                ".dsc: {name} is not a readable zstd archive: host zstd exited with {status}: {detail}"
            )
        }));
    }
    // The tool succeeded, so the feed must have delivered
    // the whole archive inside the bound: a short or
    // over-bound feed (the file grew past the metadata
    // check) fails closed instead of converting a prefix.
    match fed {
        Ok(copied) if copied <= MAX_BYTES => {}
        Ok(_) => {
            return Err(BackendError::Unsupported(format!(
                ".dsc: {name} is over the {MAX_BYTES} byte zstd conversion bound"
            )));
        }
        Err(error) => {
            return Err(BackendError::Unsupported(format!(
                ".dsc: host zstd conversion of {name} failed feeding stdin: {error}"
            )));
        }
    }
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(plain.len().div_ceil(3) * 4);
    for chunk in plain.chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let value = (u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2]);
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if index <= chunk.len() {
                encoded.push(ALPHABET[((value >> shift) & 63) as usize] as char);
            } else {
                encoded.push('=');
            }
        }
    }
    Ok(encoded)
}

/// The debtransform declaration. Stock runs the transformer
/// when any `debian.*` file sits beside the `.dsc`; the
/// `DEBTRANSFORM-*` fields alone trigger it here too, so a
/// field promising a transform is never silently ignored.
/// The transformer generates a non-native source package
/// from the template `.dsc`, the upstream tarball, and the
/// `debian.*` / debian-archive overlay, patching the
/// changelog version to the final version and appending
/// `-1` when the template version carries no Debian
/// revision, plus `+<release>` under a release tag. The
/// declaration judges every shape it can see; archive
/// contents stay opaque and are judged by the transform
/// step in the root, which fails naming the construct
/// rather than building a different source.
#[allow(clippy::too_many_arguments)]
fn declare_transform(
    request: &BuildRequest,
    paragraph: &Paragraph,
    format: &str,
    source: &str,
    version: &str,
    fields: &BTreeMap<String, String>,
    siblings: &[Sibling],
    recipe_dir: &Path,
    recipe_name: &str,
) -> Result<DscDeclared, BackendError> {
    let quilt = match format {
        "3.0 (quilt)" => true,
        "1.0" | "3.0 (native)" => false,
        _ => {
            return Err(BackendError::Unsupported(format!(
                ".dsc: Format {} with debtransform is not modelled; only 1.0, 3.0 (native), and 3.0 (quilt) templates transform",
                named_value(format)
            )));
        }
    };
    // Stock siblings that change the build without a
    // modelled debtransform form refuse naming the file.
    let stock_siblings = check_source_siblings(recipe_dir, ".dsc", &[recipe_name], false, false)?;
    let parent = request.recipe().parent().unwrap_or_else(|| Path::new(""));
    let sibling = |name: &str| siblings.iter().find(|entry| entry.name == name);

    // Final version: `-1` for a template version with no
    // Debian revision, `+<release>` under a release tag.
    let parsed = parse_debian_version(version).expect("version judged by caller");
    let mut final_version = version.to_owned();
    if parsed.debian_revision.is_none() {
        final_version.push_str("-1");
    }
    // Stock debtransform stamps on a truthy tag value
    // (its Perl test: anything but empty or `0`), for
    // both spellings; an empty or `0` tag is no tag and
    // builds unstamped. The stock `.dsc` form keeps the
    // `OBS-DCH-RELEASE: 1` spelling stock greps for.
    let truthy = |value: &str| !matches!(value.trim(), "" | "0");
    let release_tag = fields
        .get("DEBTRANSFORM-RELEASE")
        .is_some_and(|value| truthy(value.as_str()))
        || paragraph
            .get("OBS-DCH-RELEASE")
            .is_some_and(|value| truthy(value.as_str()));
    if release_tag {
        let Some(release) = request.release() else {
            return Err(BackendError::Unsupported(
                ".dsc: debtransform release tag needs a scheduler release to stamp; refusing to build unstamped"
                    .into(),
            ));
        };
        validate_scheduler_release(Some(release), "deb")?;
        final_version = format!("{final_version}+{release}");
    } else {
        validate_scheduler_release(request.release(), "deb")?;
    }
    let (Some(base), Some(final_parsed)) = (
        parse_debian_version(version),
        parse_debian_version(&final_version),
    ) else {
        return Err(BackendError::Unsupported(
            ".dsc: transformed version does not parse as a Debian version".into(),
        ));
    };
    if final_parsed < base {
        return Err(BackendError::Unsupported(
            ".dsc: transformed version orders before the recipe version".into(),
        ));
    }
    let final_without_epoch = version_without_epoch(&final_version).ok_or_else(|| {
        BackendError::Unsupported(
            ".dsc: transformed version does not parse as a Debian version".into(),
        )
    })?;
    // Upstream version for the orig tarball name: the final
    // version without epoch or Debian revision.
    let upstream = match &final_parsed.debian_revision {
        Some(revision) => final_without_epoch
            .strip_suffix(&format!("-{revision}"))
            .unwrap_or(&final_without_epoch)
            .to_owned(),
        None => final_without_epoch.clone(),
    };

    // Classify the `debian.*` siblings. The recipe itself is
    // exempt by exact name; every other `debian.*` entry is
    // a transform input or a named refusal.
    let mut overlays: Vec<String> = Vec::new();
    let mut debian_archives: Vec<String> = Vec::new();
    for entry in siblings {
        let Some(suffix) = entry.name.strip_prefix("debian.") else {
            continue;
        };
        if entry.name == recipe_name {
            continue;
        }
        if !entry.utf8 {
            return Err(BackendError::Unsupported(format!(
                ".dsc: sibling {} is not modelled; debtransform sibling names are UTF-8",
                named_value(&entry.name)
            )));
        }
        if !entry.regular {
            return Err(BackendError::Unsupported(format!(
                ".dsc: sibling {} is not a regular file; debtransform overlays are regular files",
                named_value(&entry.name)
            )));
        }
        validate_bare_filename(".dsc sibling name", &entry.name)?;
        validate_manifest_name(".dsc sibling", &entry.name)?;
        if suffix.is_empty() || suffix.starts_with('.') {
            return Err(BackendError::Unsupported(format!(
                ".dsc: sibling {} is not modelled; the debian/ overlay name is empty or hidden",
                named_value(&entry.name)
            )));
        }
        if entry.name == "debian.obscpio" {
            // The judged overlay archive: the transform step
            // unpacks it into staging like a debian tarball.
            continue;
        }
        if entry.name == "debian.series" {
            continue;
        }
        if entry.name == "debian.tgz"
            || (suffix.starts_with("tar")
                && matches!(
                    archive_extension(&entry.name),
                    Some(".tar" | ".tar.gz" | ".tgz" | ".tar.bz2" | ".tar.xz" | ".tar.zst")
                ))
        {
            debian_archives.push(entry.name.clone());
            continue;
        }
        if suffix.starts_with("tar.") {
            return Err(BackendError::Unsupported(format!(
                ".dsc: sibling {} is not modelled; debian archives are .tar, .tar.gz, .tgz, .tar.bz2, .tar.xz, or .tar.zst",
                named_value(&entry.name)
            )));
        }
        overlays.push(entry.name.clone());
    }

    // Debian archives: the FILES-TAR list, or the single
    // auto-discovered `debian.tar*` / `debian.tgz` sibling.
    // An archive beside the recipe that neither form names
    // would be silently ignored by stock; it refuses here.
    let mut debtars: Vec<String> = Vec::new();
    if let Some(list) = fields.get("DEBTRANSFORM-FILES-TAR") {
        let mut seen = HashSet::new();
        for name in list.split_whitespace() {
            validate_transform_path("DEBTRANSFORM-FILES-TAR file", name)?;
            check_unique(&mut seen, "DEBTRANSFORM-FILES-TAR file", name)?;
            if !matches!(
                archive_extension(name),
                Some(".tar" | ".tar.gz" | ".tgz" | ".tar.bz2" | ".tar.xz" | ".tar.zst")
            ) {
                return Err(BackendError::Unsupported(format!(
                    ".dsc: DEBTRANSFORM-FILES-TAR file {name:?} is not modelled; debian archives are .tar, .tar.gz, .tgz, .tar.bz2, .tar.xz, or .tar.zst"
                )));
            }
            beside_input(request, parent, name, "DEBTRANSFORM-FILES-TAR file")?;
            debtars.push(name.to_owned());
        }
        if debtars.is_empty() {
            return Err(BackendError::InvalidRecipe(
                ".dsc: DEBTRANSFORM-FILES-TAR lists no files".into(),
            ));
        }
    } else if debian_archives.len() > 1 {
        return Err(BackendError::Unsupported(format!(
            ".dsc: more than one debian archive beside the .dsc ({}); name them with DEBTRANSFORM-FILES-TAR",
            debian_archives.join(", ")
        )));
    } else {
        debtars = debian_archives.clone();
    }
    for name in &debian_archives {
        if !debtars.contains(name) {
            return Err(BackendError::Unsupported(format!(
                ".dsc: sibling {name:?} is not named by DEBTRANSFORM-FILES-TAR; refusing to ignore a debian archive"
            )));
        }
    }

    // The upstream tarball: DEBTRANSFORM-TAR, or the single
    // tarball beside the recipe that is not a debian
    // archive. Stock discovery misses `.tar.xz`/`.tar.zst`;
    // a single such tarball is the obvious intent and is
    // discovered here.
    let tarball = if let Some(name) = fields.get("DEBTRANSFORM-TAR") {
        let name = name.trim();
        validate_transform_path("DEBTRANSFORM-TAR file", name)?;
        if archive_extension(name).is_none() {
            return Err(BackendError::Unsupported(format!(
                ".dsc: DEBTRANSFORM-TAR file {name:?} is not modelled; source archives are .tar, .tar.gz, .tgz, .tar.bz2, .tar.xz, .tar.zst, or .zip"
            )));
        }
        beside_input(request, parent, name, "DEBTRANSFORM-TAR file")?;
        name.to_owned()
    } else {
        // A non-UTF-8 discovery candidate refuses like a
        // non-UTF-8 `debian.*` sibling: filtering it out
        // would discover a different (or unambiguous)
        // tarball than the sources carry.
        if let Some(entry) = siblings.iter().find(|entry| {
            entry.regular
                && !entry.utf8
                && entry.name != recipe_name
                && !debtars.contains(&entry.name)
                && !debian_archives.contains(&entry.name)
                && matches!(
                    archive_extension(&entry.name),
                    Some(".tar" | ".tar.gz" | ".tgz" | ".tar.bz2" | ".tar.xz" | ".tar.zst")
                )
        }) {
            return Err(BackendError::Unsupported(format!(
                ".dsc: sibling {} is not modelled; debtransform sibling names are UTF-8",
                named_value(&entry.name)
            )));
        }
        let candidates: Vec<&str> = siblings
            .iter()
            .filter(|entry| {
                entry.regular
                    && entry.utf8
                    && entry.name != recipe_name
                    && !debtars.contains(&entry.name)
                    && !debian_archives.contains(&entry.name)
                    && matches!(
                        archive_extension(&entry.name),
                        Some(".tar" | ".tar.gz" | ".tgz" | ".tar.bz2" | ".tar.xz" | ".tar.zst")
                    )
            })
            .map(|entry| entry.name.as_str())
            .collect();
        match candidates.as_slice() {
            [only] => {
                validate_manifest_name("source tarball", only)?;
                (*only).to_owned()
            }
            [] => {
                return Err(BackendError::Unsupported(
                    ".dsc: debtransform found no source tarball beside the .dsc; name it with DEBTRANSFORM-TAR"
                        .into(),
                ));
            }
            many => {
                return Err(BackendError::Unsupported(format!(
                    ".dsc: debtransform found more than one source tarball beside the .dsc ({}); name it with DEBTRANSFORM-TAR",
                    many.join(", ")
                )));
            }
        }
    };
    if debtars.contains(&tarball) {
        return Err(BackendError::InvalidRecipe(format!(
            ".dsc: source tarball {tarball:?} is also a DEBTRANSFORM-FILES-TAR debian archive"
        )));
    }
    // The orig tarball name stock generates: every
    // compression, a plain tar included, converted to
    // gzip; dpkg-source recognises no bare `.orig.tar`.
    let orig_name = format!("{source}_{upstream}.orig.tar.gz");
    let source_artifact_name = if quilt {
        format!("{source}_{final_without_epoch}.debian.tar.gz")
    } else {
        format!("{source}_{final_without_epoch}.diff.gz")
    };
    let dsc_name = format!("{source}_{final_without_epoch}.dsc");

    // Extra files carried at their own path.
    let mut files: Vec<String> = Vec::new();
    if let Some(list) = fields.get("DEBTRANSFORM-FILES") {
        let mut seen = HashSet::new();
        for name in list.split_whitespace() {
            validate_transform_path(".dsc: DEBTRANSFORM-FILES file", name)?;
            check_unique(&mut seen, "DEBTRANSFORM-FILES file", name)?;
            beside_input(request, parent, name, "DEBTRANSFORM-FILES file")?;
            files.push(name.to_owned());
        }
        if files.is_empty() {
            return Err(BackendError::InvalidRecipe(
                ".dsc: DEBTRANSFORM-FILES lists no files".into(),
            ));
        }
    }

    // The patch series: DEBTRANSFORM-SERIES, else
    // `debian.series`, else `patches.series`, as stock.
    let series_name = if let Some(name) = fields.get("DEBTRANSFORM-SERIES") {
        let name = name.trim();
        validate_transform_path("DEBTRANSFORM-SERIES file", name)?;
        beside_input(request, parent, name, "DEBTRANSFORM-SERIES file")?;
        Some(name.to_owned())
    } else if sibling("debian.series").is_some_and(|entry| entry.regular) {
        Some("debian.series".to_owned())
    } else if let Some(entry) = sibling("patches.series") {
        if !entry.regular {
            return Err(BackendError::Unsupported(
                ".dsc: sibling \"patches.series\" is not a regular file; debtransform series are regular files"
                    .into(),
            ));
        }
        Some("patches.series".to_owned())
    } else {
        None
    };
    // Each patch: its source path under the sources (the
    // series-relative name resolved beside the series file,
    // as stock reads it), the series-relative destination
    // under `debian/patches` in the quilt form, and its
    // strip level for the diff form.
    let mut patches: Vec<(String, String, u32)> = Vec::new();
    if let Some(series_name) = &series_name {
        let series_dir = series_name
            .rsplit_once('/')
            .map(|(dir, _)| dir)
            .unwrap_or_default();
        let physical = inside_sources(request, &parent.join(series_name), "patch series")?;
        let text = read_bounded_text(&physical, "patch series")?;
        let mut seen = HashSet::new();
        for line in text.lines() {
            let line = match line.find('#') {
                Some(index) if index == 0 || line[..index].ends_with(char::is_whitespace) => {
                    &line[..index]
                }
                _ => line,
            };
            let mut tokens = line.split_whitespace();
            let Some(patch) = tokens.next() else {
                continue;
            };
            validate_transform_path("series patch", patch)?;
            check_unique(&mut seen, "series patch", patch)?;
            let mut level = 1;
            let mut options = tokens.peekable();
            while let Some(option) = options.next() {
                // The strip level carries its level joined
                // (`-p0`) or as the next token (`-p 0`), the
                // spellings stock debtransform reads; every
                // other patch option refuses naming it.
                let digits = match option.strip_prefix("-p") {
                    Some("") => options.next(),
                    Some(digits) => Some(digits),
                    None => None,
                };
                match digits.and_then(|digits| digits.parse::<u32>().ok()) {
                    Some(parsed) if parsed <= 16 => level = parsed,
                    _ => {
                        return Err(BackendError::Unsupported(format!(
                            ".dsc: series option {} for patch {patch:?} is not modelled; only -p<level> is",
                            named_value(option)
                        )));
                    }
                }
            }
            let source = if series_dir.is_empty() {
                patch.to_owned()
            } else {
                format!("{series_dir}/{patch}")
            };
            beside_input(request, parent, &source, "series patch")?;
            patches.push((source, patch.to_owned(), level));
        }
    }

    // A `debian.*` sibling claimed by another transform
    // role is that role only, never also a `debian/`
    // overlay: the upstream tarball of a `debian.foo`
    // source, a dotted debian archive, an extra file, the
    // series file, and its patches all keep their one role.
    overlays.retain(|name| {
        name != &tarball
            && !debtars.contains(name)
            && !files.contains(name)
            && series_name.as_deref() != Some(name.as_str())
            && !patches.iter().any(|(patch, _, _)| patch == name)
    });

    // Outputs and dependencies: `debian.control` when the
    // overlay carries it, else the template `Package-List`,
    // else `Binary` + `Architecture` (per-package
    // architectures unknown, so no invented `.deb` names).
    let (mut deps, mut conflicts) = build_dependencies(paragraph, ".dsc")?;
    let (mut outputs, output_arches, control_names, control_aggregate) = if overlays
        .iter()
        .any(|name| name == "debian.control")
    {
        let physical = inside_sources(
            request,
            &parent.join("debian.control"),
            "debian.control overlay",
        )?;
        let text = read_bounded_text(&physical, "debian.control")?;
        let control = parse_control(&text, "debian.control", dpkg_arch(request.arch()))?;
        if control.source != source {
            return Err(BackendError::InvalidRecipe(format!(
                "debian.control: Source {:?} does not match the .dsc Source {source:?}",
                control.source
            )));
        }
        deps.extend(control.deps);
        conflicts.extend(control.conflicts);
        (
            control.outputs,
            control
                .output_arches
                .into_iter()
                .map(Some)
                .collect::<Vec<_>>(),
            Some(control.names),
            Some(control.aggregate_architectures),
        )
    } else if paragraph.get("Package-List").is_some() {
        let packages = dsc_outputs(paragraph, dpkg_arch(request.arch()))?;
        check_dsc_cross_fields(paragraph, &packages)?;
        (
            packages.outputs,
            packages
                .output_arches
                .into_iter()
                .map(Some)
                .collect::<Vec<_>>(),
            None,
            None,
        )
    } else {
        let binary = required_field(paragraph, "Binary").map_err(|_| {
                BackendError::Unsupported(
                    ".dsc: debtransform template has no debian.control, Package-List, or Binary field; binary outputs cannot be declared"
                        .into(),
                )
            })?;
        let architecture = required_field(paragraph, "Architecture").map_err(|_| {
                BackendError::Unsupported(
                    ".dsc: debtransform template has no Architecture field; binary outputs cannot be declared"
                        .into(),
                )
            })?;
        if !arch_matches(".dsc", Some(&architecture), dpkg_arch(request.arch()))? {
            return Err(BackendError::Unsupported(
                "no binary package in .dsc Architecture builds for the target architecture".into(),
            ));
        }
        let mut names = Vec::new();
        let mut seen = HashSet::new();
        for name in binary.split(',').map(str::trim) {
            if !valid_package_name(name) {
                return Err(BackendError::InvalidRecipe(
                    ".dsc: invalid Binary package name".into(),
                ));
            }
            check_unique(&mut seen, ".dsc Binary package", name)?;
            names.push(name.to_owned());
        }
        let outputs = names
            .iter()
            .map(|name| Output {
                name: name.clone(),
                kind: "deb".into(),
                name_is_placeholder: false,
            })
            .collect::<Vec<_>>();
        let arches = vec![None; outputs.len()];
        (outputs, arches, None, None)
    };

    // Generated changelog: a Debian-format `.changes`
    // beside the recipe becomes `debian/changelog` when no
    // `debian.changelog` overlay or extra file carries one,
    // as stock's `--changelog` generation does, the file
    // chosen among several by stock selection. A SUSE-format
    // `.changes` generates nothing in stock (the converter
    // refuses the debian target and the build proceeds with
    // whatever changelog the overlay or archive carries),
    // so it generates nothing here either.
    let mut generated_changelog = None;
    let mut changes_input = None;
    if !overlays.iter().any(|name| name == "debian.changelog")
        && !files.iter().any(|name| name == "debian/changelog")
    {
        let stem = recipe_name.strip_suffix(".dsc").unwrap_or(recipe_name);
        // A non-UTF-8 or non-regular `.changes` candidate
        // refuses like a non-UTF-8 `debian.*` sibling:
        // filtering it out would select a different file
        // than the sources carry.
        if let Some(entry) = siblings
            .iter()
            .find(|entry| !entry.utf8 && entry.name.ends_with(".changes"))
        {
            return Err(BackendError::Unsupported(format!(
                ".dsc: sibling {} is not modelled; debtransform sibling names are UTF-8",
                named_value(&entry.name)
            )));
        }
        if let Some(entry) = siblings
            .iter()
            .find(|entry| !entry.regular && entry.name.ends_with(".changes"))
        {
            return Err(BackendError::Unsupported(format!(
                ".dsc: sibling {} is not a regular file; debtransform .changes files are regular files",
                named_value(&entry.name)
            )));
        }
        let candidates: Vec<&Sibling> = siblings
            .iter()
            .filter(|entry| entry.regular && entry.utf8 && entry.name.ends_with(".changes"))
            .collect();
        let candidate_names: Vec<String> =
            candidates.iter().map(|entry| entry.name.clone()).collect();
        let chosen = select_changes_file(stem, &candidate_names)
            .and_then(|name| candidates.iter().find(|entry| entry.name == name).copied());
        if let Some(entry) = chosen {
            let physical = inside_sources(request, &parent.join(&entry.name), ".changes file")?;
            let text = read_bounded_text(&physical, ".changes")?;
            if debian_changelog_heading(&text) {
                if text
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                {
                    return Err(BackendError::InvalidRecipe(
                        ".changes carries control characters; refusing".into(),
                    ));
                }
                let mut text = text.replace("\r\n", "\n");
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                generated_changelog = Some(text);
                changes_input = Some(entry.name.clone());
                // The chosen `.changes` is the generated
                // changelog's source, never also an overlay
                // (a `debian.foo` source names it
                // `debian.foo_<version>.changes`).
                overlays.retain(|name| name != &entry.name);
            }
        }
    }

    // The rewritten `.dsc` skeleton: template fields in
    // order, transform fields and stale checksum/package
    // lists dropped, format/version final, and `Binary` /
    // `Architecture` made to match `debian.control` when
    // the overlay carries it. The transform step appends
    // the checksum fields for the generated files.
    let mut skeleton = String::new();
    let mut wrote_binary = false;
    let mut wrote_architecture = false;
    for key in paragraph.keys() {
        let upper = key.to_ascii_uppercase();
        if upper.starts_with("DEBTRANSFORM")
            || upper.starts_with("CHECKSUMS-")
            || matches!(upper.as_str(), "OBS-DCH-RELEASE" | "FILES" | "PACKAGE-LIST")
        {
            continue;
        }
        let value = match upper.as_str() {
            "FORMAT" => {
                if quilt {
                    "3.0 (quilt)".to_owned()
                } else {
                    "1.0".to_owned()
                }
            }
            "VERSION" => final_version.clone(),
            "BINARY" if control_names.is_some() => {
                wrote_binary = true;
                control_names.as_ref().expect("checked").join(", ")
            }
            "ARCHITECTURE" if control_aggregate.is_some() => {
                wrote_architecture = true;
                control_aggregate.as_ref().expect("checked").join(" ")
            }
            _ => paragraph.get(&key).unwrap_or_default(),
        };
        if upper == "BINARY" {
            wrote_binary = true;
        }
        if upper == "ARCHITECTURE" {
            wrote_architecture = true;
        }
        render_dsc_field(&mut skeleton, &key, &value);
    }
    if !wrote_binary && let Some(names) = &control_names {
        render_dsc_field(&mut skeleton, "Binary", &names.join(", "));
    }
    if !wrote_architecture && let Some(aggregate) = &control_aggregate {
        render_dsc_field(&mut skeleton, "Architecture", &aggregate.join(" "));
    }

    let generated_series = if quilt && !patches.is_empty() {
        let mut series = String::new();
        for (_, patch, level) in &patches {
            if *level == 1 {
                series.push_str(&format!("{patch}\n"));
            } else {
                series.push_str(&format!("{patch} -p{level}\n"));
            }
        }
        Some(series)
    } else {
        None
    };

    // Zstd archives convert host-side at declaration (see
    // `converted`): the manifest names the config file
    // carrying each plain tar beside the archive it
    // replaces.
    let mut converted: Vec<(String, String)> = Vec::new();
    let mut tar_converted: Option<String> = None;
    if tarball.ends_with(".tar.zst") {
        let file = format!("converted-{}.b64", converted.len());
        converted.push((
            file.clone(),
            convert_zst_archive(&recipe_dir.join(&tarball), &tarball)?,
        ));
        tar_converted = Some(file);
    }
    let mut debtar_converted: Vec<(String, String)> = Vec::new();
    for name in &debtars {
        if name.ends_with(".tar.zst") {
            let file = format!("converted-{}.b64", converted.len());
            converted.push((
                file.clone(),
                convert_zst_archive(&recipe_dir.join(name), name)?,
            ));
            debtar_converted.push((name.clone(), file));
        }
    }

    let mut manifest = String::new();
    let mut line = |key: &str, value: &str| {
        manifest.push_str(key);
        manifest.push('\t');
        manifest.push_str(value);
        manifest.push('\n');
    };
    line("format", if quilt { "quilt" } else { "diff" });
    line("source", source);
    line("version", &final_version);
    line("version-file", &final_without_epoch);
    line("tar", &tarball);
    line("orig", &orig_name);
    line("artifact", &source_artifact_name);
    line("dsc", &dsc_name);
    if let Some(file) = &tar_converted {
        line("tar-converted", file);
    }
    for name in &debtars {
        line("debtar", name);
    }
    for (name, file) in &debtar_converted {
        line("debtar-converted", &format!("{name}\t{file}"));
    }
    if let Some(judged) = &stock_siblings.obscpio {
        line("obscpio", "debian.obscpio");
        for entry in judged.entries.iter().filter(|entry| !entry.directory) {
            line("obscpio-file", &entry.name);
        }
    }
    for name in &overlays {
        line("overlay", name);
    }
    for name in &files {
        line("file", name);
    }
    for (source, patch, level) in &patches {
        line("patch", &format!("{level}\t{source}\t{patch}"));
    }
    line(
        "changelog",
        if generated_changelog.is_some() {
            "generated"
        } else {
            "none"
        },
    );

    let mut inputs = vec![
        Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        },
        Input {
            name: format!("source:{tarball}"),
            source: InputSource::File(parent.join(&tarball)),
        },
    ];
    for name in &debtars {
        inputs.push(Input {
            name: format!("debian-archive:{name}"),
            source: InputSource::File(parent.join(name)),
        });
    }
    if stock_siblings.obscpio.is_some() {
        inputs.push(Input {
            name: "overlay:debian.obscpio".into(),
            source: InputSource::File(parent.join("debian.obscpio")),
        });
    }
    for name in &overlays {
        inputs.push(Input {
            name: format!("overlay:{name}"),
            source: InputSource::File(parent.join(name)),
        });
    }
    for name in &files {
        inputs.push(Input {
            name: format!("file:{name}"),
            source: InputSource::File(parent.join(name)),
        });
    }
    if let Some(series_name) = &series_name {
        inputs.push(Input {
            name: format!("series:{series_name}"),
            source: InputSource::File(parent.join(series_name)),
        });
        for (patch, _, _) in &patches {
            inputs.push(Input {
                name: format!("patch:{patch}"),
                source: InputSource::File(parent.join(patch)),
            });
        }
    }
    if let Some(name) = &changes_input {
        inputs.push(Input {
            name: format!("changes:{name}"),
            source: InputSource::File(parent.join(name)),
        });
    }
    if stock_siblings.build_script {
        inputs.push(Input {
            name: "build-script".into(),
            source: InputSource::File(parent.join("build.script")),
        });
    }
    // Baselibs generation judges against the outputs whose
    // architecture declaration knows; a named output with an
    // unknown architecture and a target for the request
    // architecture could generate or not depending on its
    // real architecture, so it refuses naming the package.
    let baselibs = if stock_siblings.baselibs.is_some() {
        inputs.push(Input {
            name: "baselibs-deb.conf".into(),
            source: InputSource::File(parent.join("baselibs-deb.conf")),
        });
        let known: Vec<(String, String)> = outputs
            .iter()
            .zip(&output_arches)
            .filter_map(|(output, arch)| arch.clone().map(|arch| (output.name.clone(), arch)))
            .collect();
        let pairs = baselibs_outputs(
            stock_siblings.baselibs.as_ref(),
            &mut outputs,
            &known,
            ".dsc",
        )?;
        if let Some(config) = &stock_siblings.baselibs {
            for (output, arch) in outputs.iter().zip(&output_arches) {
                if arch.is_none()
                    && config.named.iter().any(|named| named.name == output.name)
                    && !baselibs_pairs(
                        Some(config),
                        &[(output.name.clone(), dpkg_arch(request.arch()).to_owned())],
                        ".dsc",
                    )?
                    .is_empty()
                {
                    return Err(BackendError::Unsupported(format!(
                        ".dsc: baselibs-deb.conf generation for {} is not modelled; its architecture is not declared, so whether stock generates is unknown",
                        output.name
                    )));
                }
            }
        }
        pairs
    } else {
        Vec::new()
    };

    Ok(DscDeclared {
        declaration: Declaration {
            inputs,
            dependencies: finish_dependencies(deps),
            conflicts: dedup_conflicts(conflicts),
            outputs,
            ..Default::default()
        },
        stamp: None,
        build_script: stock_siblings.build_script,
        include_binaries: false,
        obscpio: None,
        source_files: Vec::new(),
        transform: Some(Debtransform {
            source: source.to_owned(),
            version_without_epoch: final_without_epoch,
            quilt,
            orig_name,
            dsc_name,
            output_arches,
            manifest,
            converted,
            dsc_skeleton: skeleton,
            generated_changelog,
            generated_series,
        }),
        baselibs,
    })
}

/// Whether `.changes` text opens with a Debian changelog
/// heading (`package (version) distribution; ...`).
fn debian_changelog_heading(text: &str) -> bool {
    let Some(line) = text.lines().find(|line| !line.trim().is_empty()) else {
        return false;
    };
    let mut parts = line.split_whitespace();
    matches!(
        (parts.next(), parts.next()),
        (Some(package), Some(version))
            if valid_package_name(package)
                && version.starts_with('(')
                && version.ends_with(')')
                && line.contains(';')
    )
}

/// One `.dsc` field in the rewritten skeleton: single-line
/// values inline, multi-line values as continuation lines.
fn render_dsc_field(out: &mut String, key: &str, value: &str) {
    let value = value.trim_matches('\n');
    if value.contains('\n') {
        out.push_str(key);
        out.push_str(":\n");
        for line in value.lines() {
            out.push(' ');
            out.push_str(line.trim_start());
            out.push('\n');
        }
    } else {
        out.push_str(key);
        out.push_str(": ");
        out.push_str(value.trim());
        out.push('\n');
    }
}

/// `Binary` and `Architecture` cross-checks against
/// `Package-List`, shared by the native and debtransform
/// forms.
fn check_dsc_cross_fields(
    paragraph: &Paragraph,
    packages: &DscPackages,
) -> Result<(), BackendError> {
    if let Some(binary) = paragraph.get("Binary") {
        let mut listed: Vec<&str> = binary
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        listed.sort_unstable();
        let mut declared: Vec<&str> = packages.names.iter().map(String::as_str).collect();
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
        let mut declared: Vec<&str> = packages
            .aggregate_architectures
            .iter()
            .map(String::as_str)
            .collect();
        declared.sort_unstable();
        if listed != declared {
            return Err(BackendError::InvalidRecipe(
                ".dsc: Architecture field does not match Package-List".into(),
            ));
        }
    }
    Ok(())
}

/// The debtransform step: the typed `DebTransform` op
/// generates the source package the declaration modelled
/// (orig tarball, diff or debian tarball, rewritten
/// `.dsc` with checksums) under the layout build
/// directory, where the extract step then unpacks it
/// with `dpkg-source`. Archive contents extract as
/// found; the op record names member shapes, duplicates,
/// and conflicts instead of refusing them. Every tar the
/// op writes clamps member mtimes to the epoch,
/// preserving older member mtimes.
fn transform_step(
    request: &BuildRequest,
    transform: &Debtransform,
    sources_dir: &Path,
    build_dir: &Path,
) -> Result<Step, BackendError> {
    let _ = transform;
    Ok(Step::op(
        "debtransform",
        StepOp::DebTransform {
            sources_dir: workdir(sources_dir)?,
            build_dir: workdir(build_dir)?,
        },
    )
    .with_env(reproducible_step_env(request)?))
}

fn declare_dsc(request: &BuildRequest) -> Result<DscDeclared, BackendError> {
    validate_request(request)?;
    // A symlinked recipe file refuses: declaration scans
    // the physical target directory while inputs and the
    // staged plan name the lexical tree, which would hide
    // an overlay from the claimed and provider gates.
    let lexical_recipe = if request.recipe().is_absolute() {
        request.recipe().to_owned()
    } else {
        request.sources().join(request.recipe())
    };
    if lexical_recipe
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return Err(BackendError::InvalidRecipe(
            ".dsc recipe is a symlink".into(),
        ));
    }
    let recipe_path = recipe_inside_sources(request)?;
    let text = read_bounded_text(&recipe_path, "recipe")?;
    let text = unsigned_dsc_text(&text)?;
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
    // The debtransform fields, by canonical name. An unknown
    // DEBTRANSFORM* field refuses naming it in either form:
    // a field promising a transform is never silently
    // ignored.
    let mut transform_fields: BTreeMap<String, String> = BTreeMap::new();
    for key in paragraph.keys() {
        let upper = key.to_ascii_uppercase();
        if upper.starts_with("DEBTRANSFORM") {
            match upper.as_str() {
                "DEBTRANSFORM-TAR"
                | "DEBTRANSFORM-FILES-TAR"
                | "DEBTRANSFORM-FILES"
                | "DEBTRANSFORM-SERIES"
                | "DEBTRANSFORM-RELEASE" => {
                    transform_fields.insert(
                        upper,
                        paragraph.get(&key).unwrap_or_default().trim().to_owned(),
                    );
                }
                _ => {
                    return Err(BackendError::Unsupported(format!(
                        ".dsc: {} is not modelled; debtransform is not applied",
                        named_value(&key)
                    )));
                }
            }
        }
    }
    let format = required_field(&paragraph, "Format")?;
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
    let recipe_dir = recipe_path
        .parent()
        .ok_or_else(|| BackendError::InvalidRecipe(".dsc recipe has no parent directory".into()))?;
    let recipe_name = request
        .recipe()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned();
    // The debtransform shape: a DEBTRANSFORM-* field, or a
    // `debian.*` sibling other than the recipe and the
    // staged stock tarballs a `debian.foo` source names by
    // that prefix (its native tarball, or the listed quilt
    // orig/debian set). A `.dsc` listing the complete stock
    // source set for its format (native tarball, quilt
    // orig/debian tarballs) with no other `debian.*` sibling
    // is the stock form instead: a quilt
    // `DEBTRANSFORM-FILES` there only adds
    // `--include-binaries` to the source rebuild, as stock
    // does, and every other DEBTRANSFORM* field on a stock
    // listing refuses naming it. Everything else with the
    // debtransform shape is a template and generates.
    let siblings = list_siblings(recipe_dir, ".dsc")?;
    let dsc_format = match format.as_str() {
        "3.0 (native)" => Some(DscFormat::Native),
        "3.0 (quilt)" => Some(DscFormat::Quilt),
        "1.0" => Some(DscFormat::V1),
        "3.0 (git)" => Some(DscFormat::Git),
        _ => None,
    };
    // A stock-shaped sibling a `debian.foo` source stages
    // by that prefix is a stock source file, not a
    // debtransform trigger, whatever compression it
    // carries: the stock arm judges it and refuses a
    // compression dpkg-source does not recognise naming
    // it, instead of the template arm generating from it.
    // Component orig names are matched by their prefix
    // shape here; the stock arm validates the component.
    let stock_shaped_sibling = |name: &str| {
        // An unlisted format keeps the native-shaped
        // exemption, so its refusal stays the stock
        // format refusal naming the format. A 3.0 (git)
        // source carries no stock tarball role, so it
        // keeps the same exemption: an unlisted
        // native-shaped tarball sibling beside the bundle
        // is a stray stock file, not a debtransform
        // trigger, and the stock arm judges it (the
        // sibling audit refuses it by name) instead of
        // the template arm refusing the git format.
        let format = match dsc_format {
            Some(DscFormat::Git) | None => DscFormat::Native,
            Some(format) => format,
        };
        let signed = name.strip_suffix(".asc").unwrap_or(name);
        let prefixes = stock_role_prefixes(&source, &version_without_epoch, format);
        if prefixes.iter().any(|prefix| {
            signed == prefix
                || signed
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('.'))
                // The `.tgz` spelling of a tarball role.
                || prefix
                    .strip_suffix(".tar")
                    .is_some_and(|stem| signed == format!("{stem}.tgz"))
        }) {
            return true;
        }
        // Component orig: `<source>_<upstream>.orig-<component>.tar`
        // with an optional compression suffix.
        format == DscFormat::Quilt
            && version_without_epoch
                .rsplit_once('-')
                .and_then(|(upstream, _)| {
                    signed.strip_prefix(&format!("{source}_{upstream}.orig-"))
                })
                .and_then(|rest| rest.split_once(".tar").or_else(|| rest.split_once(".tgz")))
                .is_some_and(|(component, suffix)| {
                    !component.is_empty() && (suffix.is_empty() || suffix.starts_with('.'))
                })
    };
    let stock_files: Vec<String> = dsc_format
        .and_then(|format| {
            dsc_source_files(&paragraph, &source, &version_without_epoch, format).ok()
        })
        .map(|files| files.names)
        .unwrap_or_default();
    let stock_listing = !stock_files.is_empty();
    let debian_sibling = siblings.iter().any(|entry| {
        entry.name.starts_with("debian.")
            && entry.name != recipe_name
            && !stock_shaped_sibling(&entry.name)
            && !stock_files.contains(&entry.name)
            // A `debian.obscpio` beside a complete stock
            // listing is the stock overlay archive, not a
            // template trigger; beside anything else it is
            // a transform debian archive.
            && (entry.name != "debian.obscpio" || !stock_listing)
    });
    let mut include_binaries = false;
    if stock_listing && !debian_sibling && !transform_fields.is_empty() {
        if dsc_format == Some(DscFormat::Quilt)
            && transform_fields.len() == 1
            && transform_fields.contains_key("DEBTRANSFORM-FILES")
        {
            if transform_fields["DEBTRANSFORM-FILES"].trim().is_empty() {
                return Err(BackendError::InvalidRecipe(
                    ".dsc: DEBTRANSFORM-FILES lists no files".into(),
                ));
            }
            include_binaries = true;
        } else {
            let field = transform_fields.keys().next().expect("non-empty fields");
            return Err(BackendError::Unsupported(format!(
                ".dsc: {field} is not modelled on a stock {} source listing; debtransform templates carry no complete stock source set",
                named_value(&format)
            )));
        }
    }
    let transform_shape = !include_binaries
        && (!transform_fields.is_empty() || debian_sibling)
        && !(stock_listing && !debian_sibling);
    if transform_shape {
        // A clearsigned template generates like an unsigned
        // one: declaration read the unsigned body, and the
        // generated .dsc the transform writes carries no
        // signature, as stock debtransform strips the armor.
        let declared = declare_transform(
            request,
            &paragraph,
            &format,
            &source,
            &version,
            &transform_fields,
            &siblings,
            recipe_dir,
            &recipe_name,
        )?;
        return Ok(declared);
    }
    let Some(format) = dsc_format else {
        return Err(BackendError::Unsupported(format!(
            ".dsc: Format {} is not modelled; only 1.0, 3.0 (native), 3.0 (quilt), and 3.0 (git) stock sources and 1.0, 3.0 (native), and 3.0 (quilt) debtransform templates are declared (3.0 (custom) names no format a generated .dsc carries)",
            named_value(&format)
        )));
    };
    let (deps, conflicts) = build_dependencies(&paragraph, ".dsc")?;
    let DscPackages {
        mut outputs,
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
    let DscSourceFiles {
        names: source_files,
        debian_tarball,
    } = dsc_source_files(&paragraph, &source, &version_without_epoch, format)?;
    let parent = request.recipe().parent().unwrap_or_else(|| Path::new(""));
    let mut inputs = vec![Input {
        name: "recipe".into(),
        source: InputSource::File(request.recipe().to_owned()),
    }];
    for file in &source_files {
        let path = parent.join(file);
        let physical = inside_sources(request, &path, ".dsc source file")?;
        if !physical.is_file() {
            return Err(BackendError::InvalidRecipe(format!(
                ".dsc: source file {file:?} is not beside the .dsc"
            )));
        }
        inputs.push(Input {
            name: format!("source:{file}"),
            source: InputSource::File(path),
        });
    }
    let recipe_dir = recipe_path
        .parent()
        .ok_or_else(|| BackendError::InvalidRecipe(".dsc recipe has no parent directory".into()))?;
    let recipe_name = request
        .recipe()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let mut staged: Vec<&str> = vec![recipe_name];
    staged.extend(source_files.iter().map(String::as_str));
    let siblings = check_source_siblings(recipe_dir, ".dsc", &staged, false, true)?;
    if siblings.build_script {
        inputs.push(Input {
            name: "build-script".into(),
            source: InputSource::File(parent.join("build.script")),
        });
    }
    if siblings.obscpio.is_some() {
        inputs.push(Input {
            name: "overlay:debian.obscpio".into(),
            source: InputSource::File(parent.join("debian.obscpio")),
        });
    }
    let baselibs_arches: Vec<(String, String)> = outputs
        .iter()
        .map(|output| output.name.clone())
        .zip(output_arches.iter().cloned())
        .collect();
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
        Some(value) if value.trim() == "1" => {
            // The stamped source artifacts: native rebuilds
            // its single tarball under the stamped version;
            // quilt keeps the orig tarballs by exact name and
            // rebuilds the debian tarball under the stamped
            // version.
            let release = request.release().unwrap_or_default();
            let stamped_without_epoch = format!("{version_without_epoch}+{release}");
            let source_artifacts = match format {
                DscFormat::Native => {
                    vec![format!("{source}_{stamped_without_epoch}.tar.*")]
                }
                DscFormat::Git => {
                    vec![format!("{source}_{stamped_without_epoch}.git")]
                }
                DscFormat::V1 if debian_tarball.is_none() => {
                    vec![format!("{source}_{stamped_without_epoch}.tar.*")]
                }
                DscFormat::Quilt | DscFormat::V1 => {
                    // Exact-name exclusion of the rebuilt
                    // file (debian tarball or diff): an
                    // upstream version carrying the substring
                    // `.debian.tar` keeps its orig artifacts.
                    let mut artifacts: Vec<String> = source_files
                        .iter()
                        .filter(|file| Some(file.as_str()) != debian_tarball.as_deref())
                        .cloned()
                        .collect();
                    artifacts.push(if format == DscFormat::Quilt {
                        format!("{source}_{stamped_without_epoch}.debian.tar.*")
                    } else {
                        format!("{source}_{stamped_without_epoch}.diff.*")
                    });
                    artifacts
                }
            };
            Some(release_stamp(
                &source,
                &version,
                request.release(),
                outputs
                    .iter()
                    .map(|output| output.name.clone())
                    .zip(output_arches)
                    .collect(),
                dpkg_arch(request.arch()),
                source_artifacts,
            )?)
        }
        Some(value) => {
            return Err(BackendError::Unsupported(format!(
                ".dsc: OBS-DCH-RELEASE {} is not modelled; only OBS-DCH-RELEASE: 1 stamps",
                named_value(value.trim())
            )));
        }
    };
    let baselibs = if siblings.baselibs.is_some() {
        inputs.push(Input {
            name: "baselibs-deb.conf".into(),
            source: InputSource::File(parent.join("baselibs-deb.conf")),
        });
        baselibs_outputs(
            siblings.baselibs.as_ref(),
            &mut outputs,
            &baselibs_arches,
            ".dsc",
        )?
    } else {
        Vec::new()
    };
    Ok(DscDeclared {
        declaration: Declaration {
            inputs,
            dependencies: finish_dependencies(deps),
            conflicts: dedup_conflicts(conflicts),
            outputs,
            ..Default::default()
        },
        stamp,
        build_script: siblings.build_script,
        include_binaries,
        obscpio: siblings.obscpio.map(|judged| judged.entries),
        transform: None,
        source_files,
        baselibs,
    })
}

/// The control-form declaration with its judged siblings:
/// overlay names, origtar exports, baselibs generations,
/// and the judged `debian.obscpio` overlay entries.
type ControlDeclaration = (
    Declaration,
    Vec<String>,
    Vec<OrigtarEntry>,
    Vec<BaselibsPair>,
    Option<Vec<ObscpioEntry>>,
);

fn declare_control(request: &BuildRequest) -> Result<ControlDeclaration, BackendError> {
    validate_request(request)?;
    // The control form carries no stamp opt-in: a scheduler
    // release counter is accepted and the recipe version
    // builds, as stock. The stamp shape still validates.
    validate_scheduler_release(request.release(), "deb")?;
    let overlay_spelling = overlay_recipe(request);
    if !overlay_spelling {
        validate_recipe_name(request, "debian/control")?;
    }
    // A symlinked recipe file refuses: declaration scans
    // the physical target directory while inputs and the
    // staged plan name the lexical tree, which would hide
    // an overlay from the claimed and provider gates. A
    // symlinked debian/ component in the debian/control
    // spelling refuses the same way, mirroring the tree
    // guard beside the debian.control spelling below: the
    // physical source root is then the target's parent,
    // not the lexical root, so the sibling scan misses the
    // lexical root's overlay, baselibs config, origtar and
    // build.script. A symlinked ancestor above debian/
    // shifts nothing, as the lexical and scanned roots
    // then name the same files.
    let lexical_recipe = if request.recipe().is_absolute() {
        request.recipe().to_owned()
    } else {
        request.sources().join(request.recipe())
    };
    if lexical_recipe
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return Err(BackendError::InvalidRecipe(format!(
            "{} recipe is a symlink",
            if overlay_spelling {
                "debian.control"
            } else {
                "debian/control"
            }
        )));
    }
    if !overlay_spelling
        && lexical_recipe.parent().is_some_and(|tree| {
            tree.symlink_metadata()
                .is_ok_and(|metadata| metadata.file_type().is_symlink())
        })
    {
        return Err(BackendError::InvalidRecipe(
            "debian/ tree named by debian/control recipe is a symlink".into(),
        ));
    }
    let recipe_path = recipe_inside_sources(request)?;
    // The debian/control recipe sits in the tree it names,
    // so the source root is its grandparent; the
    // debian.control recipe sits in the source root beside
    // the tree.
    let source_root = if overlay_spelling {
        recipe_path.parent().ok_or_else(|| {
            BackendError::InvalidRecipe("debian.control recipe has no source root".into())
        })?
    } else {
        recipe_path.parent().and_then(Path::parent).ok_or_else(|| {
            BackendError::InvalidRecipe("debian/control recipe has no source root".into())
        })?
    };
    let what = if overlay_spelling {
        "debian.control"
    } else {
        "debian/control"
    };
    let siblings = check_source_siblings(source_root, what, &[], true, true)?;
    // Without a debian/ tree beside the overlay spelling
    // stock leaves the flat files unbuilt and the build
    // fails in the root, so declaration refuses naming the
    // tree -- unless a judged debian.obscpio creates it,
    // as stock unpacks the archive over the source root
    // before recipe preparation. A symlinked or
    // non-directory tree refuses either way: the overlay
    // unpack must never write through it.
    if overlay_spelling {
        let tree = source_root.join("debian");
        match tree.symlink_metadata() {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(BackendError::InvalidRecipe(
                    "debian/ tree beside debian.control recipe is a symlink".into(),
                ));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(BackendError::InvalidRecipe(
                    "debian/ tree beside debian.control recipe is not a directory".into(),
                ));
            }
            Ok(_) => {}
            Err(_) if siblings.obscpio.is_some() => {}
            Err(_) => {
                return Err(BackendError::InvalidRecipe(
                    "debian.control recipe has no debian/ tree beside it".into(),
                ));
            }
        }
    }
    // Declaration reads the control stock builds with, in
    // stock's order: the debian.obscpio unpack merges over
    // the staged tree, then a sibling debian.control moves
    // over the merged copy. The overlay wins; else the
    // obscpio control; else the staged debian/control.
    let (control_text, control_what) = if siblings
        .overlays
        .iter()
        .any(|name| name == "debian.control")
    {
        (
            read_bounded_text(
                &source_root.join("debian.control"),
                "debian.control overlay",
            )?,
            "debian.control",
        )
    } else if let Some(judged) = &siblings.obscpio
        && (judged.control.is_some() || judged.control_oversized)
    {
        if judged.control_oversized {
            return Err(BackendError::Unsupported(
                "debian.obscpio: debian/control is over the capture bound; \
                 declaration cannot read the control stock builds with"
                    .into(),
            ));
        }
        let bytes = judged.control.as_deref().unwrap_or_default();
        (
            String::from_utf8(bytes.to_owned()).map_err(|_| {
                BackendError::InvalidRecipe("debian.obscpio: debian/control is not UTF-8".into())
            })?,
            "debian/control",
        )
    } else {
        (read_recipe(request)?, "debian/control")
    };
    let control = parse_control(&control_text, control_what, dpkg_arch(request.arch()))?;
    let root = if overlay_spelling {
        request.recipe().parent().unwrap_or_else(|| Path::new(""))
    } else {
        request
            .recipe()
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new(""))
    };
    let mut inputs = vec![Input {
        name: "recipe".into(),
        source: InputSource::File(request.recipe().to_owned()),
    }];
    for overlay in &siblings.overlays {
        inputs.push(Input {
            name: format!("overlay:{overlay}"),
            source: InputSource::File(root.join(overlay)),
        });
    }
    if siblings.obscpio.is_some() {
        inputs.push(Input {
            name: "overlay:debian.obscpio".into(),
            source: InputSource::File(root.join("debian.obscpio")),
        });
    }
    for entry in &siblings.origtar {
        inputs.push(Input {
            name: format!("origtar:{}", entry.tar),
            source: InputSource::File(root.join("build.origtar").join(&entry.tar)),
        });
        if let Some(delta) = &entry.delta {
            inputs.push(Input {
                name: format!("origtar:{delta}"),
                source: InputSource::File(root.join("build.origtar").join(delta)),
            });
        }
    }
    let mut outputs = control.outputs;
    let baselibs = if siblings.baselibs.is_some() {
        inputs.push(Input {
            name: "baselibs-deb.conf".into(),
            source: InputSource::File(root.join("baselibs-deb.conf")),
        });
        let arches: Vec<(String, String)> = outputs
            .iter()
            .map(|output| output.name.clone())
            .zip(control.output_arches.iter().cloned())
            .collect();
        baselibs_outputs(siblings.baselibs.as_ref(), &mut outputs, &arches, what)?
    } else {
        Vec::new()
    };
    Ok((
        Declaration {
            inputs,
            dependencies: finish_dependencies(control.deps),
            conflicts: dedup_conflicts(control.conflicts),
            outputs,
            ..Default::default()
        },
        siblings.overlays,
        siblings.origtar,
        baselibs,
        siblings.obscpio.map(|judged| judged.entries),
    ))
}

/// The overlay step for the control form: the typed
/// `DebOverlay` op moves each staged `debian.*` sibling
/// over its `debian/` copy, replacing a symlink
/// destination itself; a directory destination fails the
/// step with the overlay left put.
fn overlay_step(overlays: &[String], source_dir: &Path) -> Result<Step, BackendError> {
    Ok(Step::op(
        "deb-overlay",
        StepOp::DebOverlay {
            source_dir: workdir(source_dir)?,
            overlays: overlays.to_vec(),
        },
    ))
}

/// The `build.origtar` export step for the control form:
/// the typed `DebOrigtar` op exports each tarball beside
/// the source root before the build, gzipped or
/// recreated through its pristine-tar delta; a delta the
/// host tool cannot apply refuses naming the tool
/// instead of exporting a gzipped substitute, and the
/// directory leaves the tree only after every declared
/// export stands, staying as the only copy on failure.
fn origtar_step(entries: &[OrigtarEntry], source_dir: &Path) -> Result<Step, BackendError> {
    Ok(Step::op(
        "deb-origtar",
        StepOp::DebOrigtar {
            source_dir: workdir(source_dir)?,
            entries: entries
                .iter()
                .map(|entry| OrigtarEntryOp {
                    tar: entry.tar.clone(),
                    delta: entry.delta.clone(),
                    output: entry.output.clone(),
                })
                .collect(),
        },
    ))
}

fn linked_sources_step(
    request: &BuildRequest,
    source_files: &[String],
    artifact_dir: &Path,
) -> Result<Step, BackendError> {
    let recipe_name = request
        .recipe()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned();
    let mut files = vec![recipe_name];
    files.extend(source_files.iter().cloned());
    Ok(Step::op(
        "deb-linked-sources",
        StepOp::DebLinkedSources {
            sources_dir: workdir(&staged_recipe_dir(request))?,
            artifact_dir: workdir(artifact_dir)?,
            files,
        },
    ))
}

/// The `debian.obscpio` overlay step: the typed
/// `DebObscpio` operation unpacks the staged archive
/// over the extracted tree (`.dsc` form) or the staged
/// source root (control form), as stock unpacks it
/// before recipe preparation, so its `debian/` contents
/// replace the debian-in-archive copies file by file
/// and create the ones the base lacks. The listing was
/// judged at declaration; the operation still guards
/// every destination in the root at build time, because
/// the base tree is archive content too. An archive
/// staged in the tree it unpacks over (the control
/// form) is removed after unpacking, as stock removes
/// each unpacked `.obscpio` from SOURCES, so the
/// regenerated source tarball does not carry it; the
/// plan decides removal (`archive_dir == extracted`)
/// and passes it as a flag.
fn obscpio_step(archive_dir: &Path, extracted: &Path) -> Result<Step, BackendError> {
    Ok(Step::op(
        "deb-obscpio-overlay",
        StepOp::DebObscpio {
            archive_dir: workdir(archive_dir)?,
            extracted: workdir(extracted)?,
            remove_archive: archive_dir == extracted,
        },
    ))
}

/// The deb reproducible profile environment for the build
/// steps: canonical build environment, dpkg-buildflags
/// reproducible area asserted on, dpkg-deb threads pinned.
/// A declared epoch travels as `SOURCE_DATE_EPOCH`; without
/// one the map carries every profile value but the epoch,
/// which the step derives from the final `debian/changelog`
/// latest entry in the root (the epoch op) before
/// building. A deb source always carries that changelog --
/// control tree, `debian.changelog` overlay, generated
/// `.changes`, or inside the `.dsc` tarballs, diff, bundle,
/// obscpio overlay, or transform archive -- and only in
/// the root is the final form readable by dpkg's own
/// parser across every form, so no deb build runs
/// epoch-less and none invents an epoch host-side.
/// Provider-owns-root mode refuses a declared epoch
/// outright, since sbuild derives its own and would drop
/// this one; the profile map never reaches that plan.
fn reproducible_step_env(
    request: &BuildRequest,
) -> Result<BTreeMap<String, StepText>, BackendError> {
    let env = match request.source_date_epoch() {
        Some(epoch) => buildcrab_core::reproducible::deb_profile_environment(epoch)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?,
        None => buildcrab_core::reproducible::deb_changelog_profile_environment(),
    };
    Ok(env
        .into_iter()
        .map(|(key, value)| (key, value.into()))
        .collect())
}

/// The Build-Date pin step after the build step: derive
/// the epoch from the same final changelog and pin the
/// bookkeeping artifacts beside the source root to it
/// (the date-pin op). Required after
/// dpkg-buildpackage, which always writes the pair;
/// optional after a `build.script`, which may write
/// neither, but never exactly one of them.
fn build_date_pin_step(
    request: &BuildRequest,
    source_dir: &Path,
    required: bool,
) -> Result<Step, BackendError> {
    Ok(Step::op(
        "deb-build-date-pin",
        StepOp::DebBuildDatePin {
            source_dir: workdir(source_dir)?,
            changelog: workdir(&source_dir.join("debian/changelog"))?,
            required,
        },
    )
    .with_env(reproducible_step_env(request)?))
}

/// The epoch derivation step before a build step: the
/// typed op records the declared and changelog epochs
/// and exports the effective one to later steps.
fn epoch_step(request: &BuildRequest, source_dir: &Path) -> Result<Step, BackendError> {
    Ok(Step::op(
        "deb-epoch",
        StepOp::DebEpoch {
            changelog: workdir(&source_dir.join("debian/changelog"))?,
        },
    )
    .with_env(reproducible_step_env(request)?))
}

/// The build-script step for the `.dsc` form: source the
/// staged `build.script` in the extracted tree instead of
/// running dpkg-buildpackage, as stock sources it in the
/// build user's login shell (bash in a Debian root) with no
/// script argument. The staged path travels as a positional
/// parameter and is shifted away before sourcing, so the
/// script sees bash and no positional parameters, as in
/// stock; no login shell is entered, as for the other deb
/// steps.
fn build_script_step(request: &BuildRequest, extracted: &Path) -> Result<Vec<Step>, BackendError> {
    let script_path = staged_recipe_dir(request).join("build.script");
    let mut options = Vec::new();
    if let Some(jobs) = request.jobs() {
        options.push(format!("parallel={jobs}"));
    }
    if request.checks() == Some(false) {
        options.push("nocheck".into());
    }
    let mut env = reproducible_step_env(request)?;
    if !options.is_empty() {
        env.insert("DEB_BUILD_OPTIONS".into(), options.join(" ").into());
    }
    // The recipe's own build.script is inherent shell;
    // it is sourced as typed argv under bash in the
    // extracted tree, after the epoch op exports the
    // epoch. The staged path rides as $1 and shifts
    // away before sourcing, so the script sees $0 as
    // bash, no positional parameters, and a top-level
    // `return` ends it with that status, as in stock.
    let script = Step::build(
        "build-script",
        BuildCommand::new_typed(
            "/bin/bash",
            vec![
                StepText::literal("-c"),
                StepText::literal("script=$1; shift; . \"$script\""),
                StepText::literal("bash"),
                StepText::root_path(workdir(&script_path)?),
            ],
        )?,
    )
    .with_workdir(workdir(extracted)?)
    .with_env(env)
    .with_umask(0o022);
    Ok(vec![epoch_step(request, extracted)?, script])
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
    Ok(Step::op(
        "deb-release-stamp",
        StepOp::DebStamp {
            extracted: workdir(extracted)?,
            source: stamp.source.clone(),
            version: stamp.version.clone(),
            stamped: stamp.stamped.clone(),
        },
    ))
}

/// The baselibs generation step: for each judged pair,
/// repackage the built `.deb` in the artifact directory as
/// stock `mkbaselibs` does for debs — payload unchanged, the
/// control package renamed `<name>-<targettype>`, the
/// architecture forced to the target, relation fields reset
/// (the global config's `-devel` dependency on the base
/// package at the same version is the one relation kept;
/// reset relations are dropped, not written empty as stock
/// `mkbaselibs` writes them — the empty fields in hash
/// order intermittently segfault `dpkg-deb` while stock
/// still exits 0 with no generated package), maintainer
/// scripts and conffiles dropped (a `-devel` package's
/// postinst too: stock keeps it through a `postins` typo
/// in its cleanup
/// list), `md5sums` kept as stock keeps it (the payload is
/// unchanged, so the sums stay valid), and the global
/// config's postinst written for non-`-devel` packages. The
/// built `.deb` is the single `<package>_*_<arch>.deb`
/// beside the source; zero or several refuse naming the
/// package, as does an export name already present. Values
/// travel as positional parameters, package/arch/targetarch/
/// targettype quadruples, never interpolated.
fn baselibs_step(
    request: &BuildRequest,
    pairs: &[BaselibsPair],
    artifact_dir: &Path,
    changelog_dir: &Path,
) -> Result<Step, BackendError> {
    Ok(Step::op(
        "deb-baselibs",
        StepOp::DebBaselibs {
            artifact_dir: workdir(artifact_dir)?,
            changelog: workdir(&changelog_dir.join("debian/changelog"))?,
            pairs: pairs
                .iter()
                .map(|pair| BaselibsPairOp {
                    package: pair.package.clone(),
                    arch: pair.arch.clone(),
                    targetarch: pair.targetarch.clone(),
                    targettype: pair.targettype.clone(),
                })
                .collect(),
        },
    )
    .with_env(reproducible_step_env(request)?))
}

/// The post-build lintian step: typed argv `lintian -i`
/// over the `.changes` file, findings recorded as a
/// machine JSON record in the log and never failing the
/// build (`AllowAny`: the step is wholly optional and
/// owes no artifact, unlike a validator fallback owing
/// a verdict record). The stamped form names its
/// `.changes` exactly;
/// the other forms glob `*.changes` through executor
/// argv expansion. Runs as the build user, no login
/// shell.
fn lintian_step(artifact_dir: &Path, exact_changes: Option<String>) -> Result<Step, BackendError> {
    // Typed argv with executor glob expansion for the
    // unnamed form; findings are a machine JSON record
    // in the log and never fail the build.
    let changes = exact_changes.unwrap_or_else(|| "*.changes".to_owned());
    let mut step = Step::build(
        "lintian",
        BuildCommand::new("lintian", vec!["-i".into(), changes])?,
    )
    .with_failure_policy(buildcrab_core::install::FailurePolicy::AllowAny)
    .with_output_record("lintian")
    .with_expand_argv_globs(true);
    if !artifact_dir.as_os_str().is_empty() && artifact_dir.as_os_str() != "." {
        step = step.with_workdir(workdir(artifact_dir)?);
    }
    Ok(step)
}

/// The sbuild `--dist` value for the request target.
/// A codename-shaped value (alphabetic segments joined
/// by hyphens, `trixie`, `bookworm-backports`) passes
/// through to sbuild from the distro id itself or from
/// a `debian`/`ubuntu` id with its release: sbuild
/// selects its chroot tarball and archive by dist and
/// fails closed on a dist it does not carry, so an
/// older or newer codename needs no local allowlist.
/// A numeric release maps only where the codename is
/// known (`debian` `13`, `ubuntu` `24.04`); an unknown
/// numeric shape, a family id with no release, a
/// release codename known to belong to the other
/// family (`debian` with `jammy`), and an id/release
/// pair naming different distributions refuse naming
/// the target instead of guessing one.
fn sbuild_dist(request: &BuildRequest) -> Result<String, BackendError> {
    fn codename_shape(value: &str) -> Option<String> {
        let lower = value.to_ascii_lowercase();
        let shaped = lower.len() >= 2
            && lower.split('-').all(|segment| {
                !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_alphabetic())
            });
        shaped.then_some(lower)
    }
    fn numeric_codename(family: &str, release: &str) -> Option<&'static str> {
        match (family, release) {
            ("debian", "11") => Some("bullseye"),
            ("debian", "12") => Some("bookworm"),
            ("debian", "13") => Some("trixie"),
            ("debian", "14") => Some("forky"),
            ("ubuntu", "22.04") => Some("jammy"),
            ("ubuntu", "24.04") => Some("noble"),
            ("ubuntu", "25.04") => Some("plucky"),
            _ => None,
        }
    }
    fn codename(value: &str) -> Option<String> {
        codename_shape(value).filter(|name| name != "debian" && name != "ubuntu")
    }
    fn known_family(name: &str) -> Option<&'static str> {
        match name.split('-').next().unwrap_or_default() {
            "bullseye" | "bookworm" | "trixie" | "forky" | "sid" | "unstable" | "testing"
            | "stable" | "oldstable" | "experimental" => Some("debian"),
            "jammy" | "noble" | "plucky" => Some("ubuntu"),
            _ => None,
        }
    }
    let id = request.distro().id();
    let release = request.distro().release();
    let family = id.to_ascii_lowercase();
    let mapped = if family == "debian" || family == "ubuntu" {
        release.and_then(|release| {
            numeric_codename(&family, release)
                .map(str::to_owned)
                .or_else(|| {
                    if release
                        .bytes()
                        .next()
                        .is_some_and(|byte| byte.is_ascii_digit())
                    {
                        None
                    } else {
                        codename(release)
                            .filter(|name| known_family(name).is_none_or(|known| known == family))
                    }
                })
        })
    } else {
        codename(id).and_then(|name| match release {
            None => Some(name),
            Some(release)
                if codename(release).as_deref() == Some(name.as_str())
                    || numeric_codename("debian", release) == Some(name.as_str())
                    || numeric_codename("ubuntu", release) == Some(name.as_str()) =>
            {
                Some(name)
            }
            Some(_) => None,
        })
    };
    mapped.ok_or_else(|| {
        BackendError::Unsupported(format!(
            "deb distro {id:?} release {:?} has no sbuild --dist \
             mapping; provider-owns-root refuses instead of building against \
             a guessed distribution",
            release.unwrap_or_default()
        ))
    })
}

/// The staged control-form source directory: the recipe
/// directory's parent for `debian/control`, the recipe
/// directory itself for the `debian.control` spelling,
/// whose recipe sits in the source root.
fn staged_control_dir(request: &BuildRequest) -> Result<PathBuf, BackendError> {
    let recipe_dir = staged_recipe_dir(request);
    if overlay_recipe(request) {
        Ok(recipe_dir)
    } else {
        recipe_dir.parent().map(PathBuf::from).ok_or_else(|| {
            BackendError::Unsupported("staged debian directory has no parent".into())
        })
    }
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
/// A `build.script`, a `debian.control` /
/// `debian.changelog` overlay, a `debian.obscpio` overlay,
/// a `build.origtar` export, and a debtransform template
/// refuse the same way. A
/// `source_date_epoch` refuses too: sbuild derives its
/// own epoch from the changelog inside the chroot, so the
/// requested epoch has no honoured spelling there and
/// would be silently dropped.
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
    let (declaration, stamp, build_script, overlays, obscpio, transform, origtar, baselibs) =
        match form {
            RecipeForm::Control => {
                let (declaration, overlays, origtar, baselibs, obscpio) = declare_control(request)?;
                (
                    declaration,
                    None,
                    false,
                    overlays,
                    obscpio.is_some(),
                    false,
                    origtar,
                    baselibs,
                )
            }
            RecipeForm::Dsc => {
                let declared = declare_dsc(request)?;
                // A quilt DEBTRANSFORM-FILES only adds
                // --include-binaries to the source rebuild;
                // sbuild runs --no-source, so nothing is dropped.
                (
                    declared.declaration,
                    declared.stamp,
                    declared.build_script,
                    Vec::new(),
                    declared.obscpio.is_some(),
                    declared.transform.is_some(),
                    Vec::new(),
                    declared.baselibs,
                )
            }
        };
    if request.source_date_epoch().is_some() {
        return Err(BackendError::Unsupported(
            "deb source_date_epoch cannot be honoured in \
             provider-owns-root mode: sbuild derives its own \
             epoch from the changelog inside the chroot and \
             has no option carrying the requested epoch"
                .into(),
        ));
    }
    if transform {
        return Err(BackendError::Unsupported(
            "deb debtransform template cannot be honoured in \
             provider-owns-root mode: the source package is \
             generated engine-side and sbuild has no equivalent \
             option"
                .into(),
        ));
    }
    if stamp.is_some() {
        return Err(BackendError::Unsupported(
            "deb release stamp (OBS-DCH-RELEASE: 1) cannot be honoured in \
             provider-owns-root mode: the stamp rewrites the extracted \
             changelog engine-side and sbuild has no equivalent option"
                .into(),
        ));
    }
    if build_script {
        return Err(BackendError::Unsupported(
            "deb build.script cannot be honoured in provider-owns-root \
             mode: stock sources it in the extracted tree in place of \
             the build command and sbuild has no equivalent option"
                .into(),
        ));
    }
    if let Some(overlay) = overlays.first() {
        return Err(BackendError::Unsupported(format!(
            "deb {overlay} overlay cannot be honoured in \
             provider-owns-root mode: stock moves it over debian/ \
             before the build and sbuild has no equivalent option"
        )));
    }
    if obscpio {
        return Err(BackendError::Unsupported(
            "deb debian.obscpio overlay cannot be honoured in \
             provider-owns-root mode: stock unpacks it over debian/ \
             before the build and sbuild has no equivalent option"
                .into(),
        ));
    }
    if !baselibs.is_empty() {
        return Err(BackendError::Unsupported(
            "deb baselibs-deb.conf generation cannot be honoured in \
             provider-owns-root mode: stock generates the baselibs \
             packages after the build and sbuild has no equivalent \
             option"
                .into(),
        ));
    }
    if !origtar.is_empty() {
        return Err(BackendError::Unsupported(
            "deb build.origtar cannot be honoured in \
             provider-owns-root mode: stock exports it beside the \
             source root before the build and sbuild has no \
             equivalent option"
                .into(),
        ));
    }
    provider_declaration_check(&declaration, "deb")?;
    let other = request.root_layout().other().to_owned();
    let source = match form {
        RecipeForm::Control => staged_control_dir(request)?,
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
        StepText::literal(format!("--arch={}", dpkg_arch(request.arch()))),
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
        &["debian/control", "debian.control", "*.dsc"]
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
            // A declared epoch must agree with the
            // changelog latest entry the steps derive from;
            // the transform fake entry and the
            // dpkg-buildpackage reproducible metadata date
            // at that epoch.
            "source_date_epoch",
            buildcrab_core::sccache::FIELD_STORE,
            buildcrab_core::sccache::FIELD_CREATE_ARCHIVE,
            "jobs",
        ]
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        refuse_modulemd_sidecar(request)?;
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
        // Declaration judgement runs at init on every
        // tuple when the recipe is present, so an
        // unmodelled shape refuses before an adapter
        // touches the build root; declare and plan
        // re-judge through the same code. A recipe not
        // yet materialized is judged at declare.
        let path = recipe_inside_sources(request)?;
        if path.exists() {
            self.declare(request)?;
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
        refuse_modulemd_sidecar(request)?;
        validate_request(request)?;
        super::validate_metadata(request)?;
        let mut declaration = match recipe_form(request)? {
            RecipeForm::Control => {
                declare_control(request).map(|(declaration, _, _, _, _)| declaration)
            }
            RecipeForm::Dsc => declare_dsc(request).map(|declared| declared.declaration),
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
        // Claimed entry: deb on Debian 13 x86_64. Claimed
        // shapes: plain control/native, control-form
        // debian.control/debian.changelog overlay,
        // control-form build.origtar export (gzip and
        // pristine-tar delta forms), quilt (component orig
        // included), 1.0, clearsigned, build.script,
        // debtransform (diff, quilt, debian-in-archive, and
        // zstd debian archive forms), the release stamp and
        // include-binaries rebuild combined on one quilt
        // source, the 3.0 (git) bundle, the
        // debian.obscpio overlay in either form, and
        // baselibs generation in either form. The waived
        // differences are the intentional divergences from
        // stock for this entry.
        static CLAIMED: &[Claimed] = &[Claimed {
            format: "deb",
            distro: "debian",
            release: Some("13"),
            arches: &["x86_64"],
            mode: ExecutionMode::EngineRoot,
            waived_differences: &[
                "scheduler release incarnation in binary names and modelled meta fields",
                "buildinfo Build-Date and SOURCE_DATE_EPOCH wall-clock and the changes checksums carrying them",
                "regenerated source tarball compared by payload entries, not entry prefix, modes, or mtimes",
                "dsc, changes and buildinfo checksum lines naming the source tarball, dsc, or buildinfo",
                "_statistics values and download subtree, shape compared per arm",
                "_buildenv content beyond presence and per-arm identity checks",
                "build log text beyond canonical stage markers",
                "payload mtimes and linked source artifact mtimes stock preserves",
                "deb Installed-Size and control-meta length and digest",
                "build.origtar gzip-form header timestamp, exported tar payload compared; delta form byte-identical",
                "3.0 (git) bundle compared by heads, not bytes",
                "baselibs generated .deb control field order and empty relation fields stock mkbaselibs writes",
            ],
        }];
        CLAIMED
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        refuse_modulemd_sidecar(context.request())?;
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
        let (
            mut declaration,
            stamp,
            build_script,
            include_binaries,
            overlays,
            obscpio,
            transform,
            origtar,
            baselibs,
            source_files,
        ) = match form {
            RecipeForm::Control => {
                let (declaration, overlays, origtar, baselibs, obscpio) = declare_control(request)?;
                (
                    declaration,
                    None,
                    false,
                    false,
                    overlays,
                    obscpio,
                    None,
                    origtar,
                    baselibs,
                    Vec::new(),
                )
            }
            RecipeForm::Dsc => {
                let declared = declare_dsc(request)?;
                (
                    declared.declaration,
                    declared.stamp,
                    declared.build_script,
                    declared.include_binaries,
                    Vec::new(),
                    declared.obscpio,
                    declared.transform,
                    Vec::new(),
                    declared.baselibs,
                    declared.source_files,
                )
            }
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
                InstallPhase::Prepare,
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

        // Both forms build source-inclusive, as stock
        // build-recipe-dsc does: no binary-only --build
        // restriction and no -sa/-sd override, so
        // dpkg-buildpackage's own source-inclusion default
        // decides whether .changes lists the orig tarball
        // (full upload at a -1 revision, excluded after).
        // The control
        // form's source build reads the exported
        // build.origtar tarball beside the source root when
        // the format needs an orig.
        let mut args = vec!["--unsigned-source".into(), "--unsigned-changes".into()];
        if include_binaries || transform.as_ref().is_some_and(|transform| transform.quilt) {
            // A stock quilt DEBTRANSFORM-FILES, and binary
            // files in a generated quilt debian tarball (a
            // DEBTRANSFORM-FILES binary, a binary overlay):
            // stock adds --include-binaries to the source
            // rebuild so they are kept.
            args.push("--source-option=--include-binaries".into());
        }
        if let Some(jobs) = request.jobs() {
            args.push(format!("--jobs={jobs}"));
        }
        let buildpackage = |source_dir: &Path| -> Result<Vec<Step>, BackendError> {
            // The epoch op derives and exports the epoch
            // from the final changelog; dpkg-buildpackage
            // then runs as typed argv. The Build-Date pin
            // follows as its own op.
            let mut env = reproducible_step_env(request)?;
            if request.checks() == Some(false) {
                env.insert("DEB_BUILD_OPTIONS".into(), "nocheck".into());
            }
            let step = Step::build(
                "dpkg-buildpackage",
                BuildCommand::new("dpkg-buildpackage", args.clone())?,
            )
            .with_workdir(workdir(source_dir)?)
            .with_env(env)
            // The epoch environment cannot set process
            // creation modes; the canonical mask is
            // declared on the step itself.
            .with_umask(0o022);
            Ok(vec![epoch_step(request, source_dir)?, step])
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
        let mut config_files: Vec<ConfigFile> = Vec::new();
        let (mut build_steps, artifact_dir, mut directories, changelog_dir) = match form {
            RecipeForm::Control => {
                let source_dir = staged_control_dir(request)?;
                let artifact_dir = source_dir.parent().map(PathBuf::from).unwrap_or_default();
                let mut steps = Vec::new();
                if obscpio.is_some() {
                    // Stock unpacks the archive over the
                    // source root before recipe preparation:
                    // before the origtar export and the
                    // overlay move, so the overlay still wins
                    // over the merged tree.
                    steps.push(obscpio_step(&source_dir, &source_dir)?);
                }
                if !origtar.is_empty() {
                    steps.push(origtar_step(&origtar, &source_dir)?);
                }
                if !overlays.is_empty() {
                    steps.push(overlay_step(&overlays, &source_dir)?);
                }
                steps.extend(buildpackage(&source_dir)?);
                steps.push(build_date_pin_step(request, &source_dir, true)?);
                let changelog_dir = source_dir.clone();
                (steps, artifact_dir, Vec::new(), changelog_dir)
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
                let mut steps = Vec::new();
                let dsc_path = if let Some(transform) = &transform {
                    // The transform step generates the source
                    // package under the build directory from
                    // the staged recipe directory; the
                    // generated manifest, .dsc skeleton, and
                    // generated changelog/series travel as
                    // config files beside it.
                    let transform_dir = layout.build().join("deb-transform");
                    config_files.push(ConfigFile {
                        path: transform_dir.join("manifest"),
                        contents: transform.manifest.clone(),
                        mode: 0o644,
                    });
                    config_files.push(ConfigFile {
                        path: transform_dir.join(&transform.dsc_name),
                        contents: transform.dsc_skeleton.clone(),
                        mode: 0o644,
                    });
                    for (name, contents) in &transform.converted {
                        config_files.push(ConfigFile {
                            path: transform_dir.join(name),
                            contents: contents.clone(),
                            mode: 0o644,
                        });
                    }
                    if let Some(changelog) = &transform.generated_changelog {
                        config_files.push(ConfigFile {
                            path: transform_dir.join("generated-changelog"),
                            contents: changelog.clone(),
                            mode: 0o644,
                        });
                    }
                    if let Some(series) = &transform.generated_series {
                        config_files.push(ConfigFile {
                            path: transform_dir.join("generated-series"),
                            contents: series.clone(),
                            mode: 0o644,
                        });
                    }
                    steps.push(transform_step(
                        request,
                        transform,
                        &staged_recipe_dir(request),
                        layout.build(),
                    )?);
                    transform_dir.join(&transform.dsc_name)
                } else {
                    let recipe_name = request
                        .recipe()
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or_default();
                    staged_recipe_dir(request).join(recipe_name)
                };
                // Extraction modes feed the regenerated
                // source tarball, so the canonical umask
                // pins here as on the build step.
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
                )
                .with_umask(0o022);
                steps.push(extract);
                if obscpio.is_some() {
                    // The overlay lands on the extracted
                    // debian/ base before the stamp judges
                    // the changelog and before the build, as
                    // stock unpacks it before recipe
                    // preparation. A template carries its
                    // obscpio inside the transform instead, so
                    // this is the stock form only.
                    steps.push(obscpio_step(&staged_recipe_dir(request), &extracted)?);
                }
                if let Some(stamp) = &stamp {
                    steps.push(stamp_step(stamp, &extracted)?);
                }
                if build_script {
                    // Stock sources build.script in the
                    // extracted tree instead of running
                    // dpkg-buildpackage.
                    steps.extend(build_script_step(request, &extracted)?);
                    steps.push(build_date_pin_step(request, &extracted, false)?);
                } else {
                    steps.extend(buildpackage(&extracted)?);
                    steps.push(build_date_pin_step(request, &extracted, true)?);
                }
                let artifact_dir = extracted.parent().map(PathBuf::from).unwrap_or_default();
                if transform.is_none() && stamp.is_none() && !source_files.is_empty() {
                    // Stock links the used sources beside
                    // the built packages; a stamped build
                    // rebuilt the source set and links
                    // nothing, and a transform's generated
                    // set is already placed.
                    steps.push(linked_sources_step(request, &source_files, &artifact_dir)?);
                }
                let mut directories = vec![layout.build().to_owned()];
                if transform.is_some() {
                    directories.push(layout.build().join("deb-transform"));
                }
                (steps, artifact_dir, directories, extracted.clone())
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
            directories.push(artifact_dir.to_path_buf());
        }
        // Lintian after the build, unless post-build checks
        // are off: stock gates it on DO_CHECKS, and a lintian
        // failure flips the build to failed.
        if request.checks() != Some(false) {
            let exact_changes = if let Some(transform) = &transform {
                Some(format!(
                    "{}_{}_{}.changes",
                    transform.source,
                    transform.version_without_epoch,
                    dpkg_arch(request.arch())
                ))
            } else {
                stamp.as_ref().map(|stamp| {
                    format!(
                        "{}_{}_{}.changes",
                        stamp.source,
                        stamp.stamped_without_epoch,
                        dpkg_arch(request.arch())
                    )
                })
            };
            build_steps.push(lintian_step(&artifact_dir, exact_changes)?);
        }
        // Baselibs generation after the build and lintian,
        // as stock creates the packages after the recipe
        // build: each generated .deb lands beside the built
        // packages in the artifact directory.
        if !baselibs.is_empty() {
            build_steps.push(baselibs_step(
                request,
                &baselibs,
                &artifact_dir,
                &changelog_dir,
            )?);
        }
        // A stamped build declares its artifact names
        // exactly, stamped version and all, and requires the
        // rebuilt .dsc, .changes, and source tarball
        // listed; a build that produces other names fails
        // collection instead of misfiling. The tarball
        // compression is dpkg-source's choice, so its name
        // stays a glob over the stamped prefix.
        let mut artifact_specs = if let Some(transform) = &transform {
            // A transformed build declares the generated
            // source package and .changes exactly; .deb names
            // are exact where declaration knows each output
            // architecture and a glob where the template
            // Binary/Architecture form does not say. The diff
            // form may generate no diff (an archive already
            // carrying the final debian/ tree), so its spec
            // is optional; the quilt debian tarball always
            // regenerates. The generated artifact is gzip,
            // but dpkg-buildpackage rebuilds the source under
            // the compression `debian/source/options` names
            // (xz by default), so the spec globs the suffix:
            // both the generated and the rebuilt artifact
            // collect, as stock keeps both.
            let version = &transform.version_without_epoch;
            let mut specs = Vec::new();
            let mut glob_deb = false;
            for (output, arch) in declaration.outputs.iter().zip(&transform.output_arches) {
                match arch {
                    Some(arch) => specs.push(spec(
                        &artifact_dir,
                        "deb",
                        &format!("{}_{version}_{arch}.deb", output.name),
                    )?),
                    None => glob_deb = true,
                }
            }
            if glob_deb {
                specs.push(spec(&artifact_dir, "deb", "*.deb")?);
            }
            specs.push(spec(
                &artifact_dir,
                "changes",
                &format!(
                    "{}_{version}_{}.changes",
                    transform.source,
                    dpkg_arch(request.arch())
                ),
            )?);
            specs.push(spec(&artifact_dir, "dsc", &transform.dsc_name)?);
            specs.push(spec(&artifact_dir, "source-tarball", &transform.orig_name)?);
            let source_artifact = spec(
                &artifact_dir,
                "source-tarball",
                &if transform.quilt {
                    format!("{}_{version}.debian.tar.*", transform.source)
                } else {
                    format!("{}_{version}.diff.*", transform.source)
                },
            )?;
            specs.push(if transform.quilt {
                source_artifact
            } else {
                source_artifact.optional()
            });
            specs.push(spec(&artifact_dir, "buildinfo", "*.buildinfo")?.optional());
            specs
        } else {
            match &stamp {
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
                    for pattern in &stamp.source_artifacts {
                        specs.push(spec(&artifact_dir, "source-tarball", pattern)?);
                    }
                    specs.push(spec(&artifact_dir, "source-tarball", "*.gitshallow")?.optional());
                    specs.push(spec(&artifact_dir, "source-tarball", "*.tar.*.asc")?.optional());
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
                    // The rebuilt source set by format:
                    // tarballs (native/quilt/1.0), the 1.0
                    // diff, the git bundle and its shallow
                    // file, and orig signatures, in both
                    // forms.
                    for glob in ["*.tar.*", "*.diff.*", "*.git", "*.gitshallow"] {
                        specs.push(spec(&artifact_dir, "source-tarball", glob)?.optional());
                    }
                    // The exported build.origtar tarballs are
                    // required artifacts by exact name; the
                    // optional globs above may also match
                    // them, collection deduplicates.
                    for entry in &origtar {
                        specs.push(spec(&artifact_dir, "source-tarball", &entry.output)?);
                    }
                    specs
                }
            }
        };
        for pair in &baselibs {
            artifact_specs.push(spec(
                &artifact_dir,
                "deb",
                &format!(
                    "{}-{}_*_{}.deb",
                    pair.package, pair.targettype, pair.targetarch
                ),
            )?);
        }
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install)
            .with_config_files(config_files)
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
    fn reproducible_profile_env_on_build_steps() {
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let backend = DebBackend::new();
        let plan = |request: &BuildRequest| {
            backend.plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
        };
        // No declared epoch: the profile still arms, with
        // the epoch derived from the final changelog in
        // the root, so the map carries every profile value
        // but SOURCE_DATE_EPOCH and the step script derives
        // and exports it under the canonical umask. The
        // Build-Date pin follows the build step.
        let plain = plan(&request).unwrap();
        let step = plain
            .build_steps()
            .iter()
            .find(|step| step.id == "dpkg-buildpackage")
            .unwrap();
        assert!(!step.env.contains_key("SOURCE_DATE_EPOCH"));
        for (key, value) in [
            ("TZ", "UTC"),
            ("LC_ALL", "C.UTF-8"),
            ("HOSTNAME", "reproducible"),
            (
                "DEB_BUILD_MAINT_OPTIONS",
                "reproducible=+timeless,+fixfilepath,+fixdebugpath",
            ),
            ("DPKG_DEB_THREADS_MAX", "1"),
        ] {
            assert_eq!(
                step.env.get(key).map(|v| v.resolve("/")),
                Some(value.to_owned()),
                "{key}"
            );
        }
        assert_eq!(step.command.program(), "dpkg-buildpackage");
        let epoch_step = plain
            .build_steps()
            .iter()
            .find(|step| step.id == "deb-epoch")
            .unwrap();
        assert!(matches!(epoch_step.op, Some(StepOp::DebEpoch { .. })));
        let pin = plain
            .build_steps()
            .iter()
            .find(|step| step.id == "deb-build-date-pin")
            .unwrap();
        assert!(matches!(
            pin.op,
            Some(StepOp::DebBuildDatePin { required: true, .. })
        ));
        assert_eq!(step.umask, Some(0o022));
        assert!(!pin.env.contains_key("SOURCE_DATE_EPOCH"));
        // Declared epoch: canonical environment, reproducible
        // buildflags area, pinned dpkg-deb threads; nocheck
        // still travels beside them.
        let epoch = request
            .clone()
            .with_source_date_epoch(1_767_225_600)
            .unwrap()
            .with_checks(false);
        let built = plan(&epoch).unwrap();
        let step = built
            .build_steps()
            .iter()
            .find(|step| step.id == "dpkg-buildpackage")
            .unwrap();
        for (key, value) in [
            ("SOURCE_DATE_EPOCH", "1767225600"),
            ("TZ", "UTC"),
            ("LC_ALL", "C.UTF-8"),
            ("HOSTNAME", "reproducible"),
            (
                "DEB_BUILD_MAINT_OPTIONS",
                "reproducible=+timeless,+fixfilepath,+fixdebugpath",
            ),
            ("DPKG_DEB_THREADS_MAX", "1"),
            ("DEB_BUILD_OPTIONS", "nocheck"),
        ] {
            assert_eq!(
                step.env.get(key).map(|v| v.resolve("/")),
                Some(value.to_owned()),
                "{key}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The pin op executed against a staged root:
    /// Build-Date pins to the changelog epoch, the
    /// `.changes` checksum rows recompute, a second run
    /// is byte-identical, and a declared epoch disagreeing
    /// with the changelog is recorded while the declared
    /// epoch wins.
    #[cfg(unix)]
    #[test]
    fn build_date_pin_derives_epoch_and_recomputes_checksums() {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-deb-pin-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let source = dir.join("hello");
        std::fs::create_dir_all(source.join("debian")).unwrap();
        std::fs::write(
            source.join("debian/changelog"),
            "hello (1.0) unstable; urgency=medium\n\n  * Initial.\n\n -- A <a@example.org>  Mon, 01 Jan 2024 00:00:00 +0000\n",
        )
        .unwrap();
        let buildinfo = "Format: 1.0\nSource: hello\nBuild-Date: Mon, 28 Dec 2026 06:42:24 +0000\nEnvironment:\n SOURCE_DATE_EPOCH=\"1704067200\"\n";
        std::fs::write(dir.join("hello_1.0_amd64.buildinfo"), buildinfo).unwrap();
        let changes = "Format: 1.8\nSource: hello\nChecksums-Sha1:\n 0123456789012345678901234567890123456789 999 hello_1.0_amd64.buildinfo\nChecksums-Sha256:\n 0123456789012345678901234567890123456789012345678901234567890123 999 hello_1.0_amd64.buildinfo\nFiles:\n 01234567890123456789012345678901 999 misc optional hello_1.0_amd64.buildinfo\n";
        std::fs::write(dir.join("hello_1.0_amd64.changes"), changes).unwrap();
        let run = |declared: Option<&str>| {
            let step = buildcrab_core::install::Step::op(
                "deb-build-date-pin",
                StepOp::DebBuildDatePin {
                    source_dir: buildcrab_core::runner::PosixPath::new("/hello").unwrap(),
                    changelog: buildcrab_core::runner::PosixPath::new("/hello/debian/changelog")
                        .unwrap(),
                    required: true,
                },
            );
            let mut env = std::collections::BTreeMap::new();
            if let Some(epoch) = declared {
                env.insert("SOURCE_DATE_EPOCH".to_owned(), epoch.to_owned());
            }
            buildcrab_core::step_op::run_op(&step, &dir, &env, None).unwrap()
        };
        let output = run(None);
        assert_eq!(output.exit_code, Some(0), "{}", output.output);
        assert!(
            output
                .output
                .contains("\"pinned\":\"hello_1.0_amd64.buildinfo\"")
        );
        let pinned = std::fs::read_to_string(dir.join("hello_1.0_amd64.buildinfo")).unwrap();
        assert!(
            pinned.contains("Build-Date: Mon, 01 Jan 2024 00:00:00 +0000\n"),
            "{pinned}"
        );
        let recomputed = std::fs::read_to_string(dir.join("hello_1.0_amd64.changes")).unwrap();
        assert!(!recomputed.contains(" 999 "), "{recomputed}");
        assert!(
            recomputed.contains(&format!(" {} hello_1.0_amd64.buildinfo", pinned.len())),
            "{recomputed}"
        );
        let output = run(None);
        assert_eq!(output.exit_code, Some(0));
        assert_eq!(
            std::fs::read_to_string(dir.join("hello_1.0_amd64.buildinfo")).unwrap(),
            pinned
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("hello_1.0_amd64.changes")).unwrap(),
            recomputed
        );
        // A declared epoch disagreeing with the changelog
        // is recorded; the declared epoch pins.
        std::fs::write(dir.join("hello_1.0_amd64.buildinfo"), buildinfo).unwrap();
        std::fs::write(dir.join("hello_1.0_amd64.changes"), changes).unwrap();
        let output = run(Some("1767225600"));
        assert_eq!(output.exit_code, Some(0), "{}", output.output);
        assert!(
            output.output.contains("\"epoch_agrees\":false"),
            "{}",
            output.output
        );
        assert!(
            std::fs::read_to_string(dir.join("hello_1.0_amd64.buildinfo"))
                .unwrap()
                .contains("Build-Date: Thu, 01 Jan 2026 00:00:00 +0000\n")
        );
        // A multiplied pair fails the required policy and
        // leaves both files; a signed buildinfo is left.
        std::fs::write(dir.join("hello_1.0_amd64.buildinfo"), buildinfo).unwrap();
        std::fs::write(dir.join("hello_1.0_amd64.changes"), changes).unwrap();
        std::fs::write(dir.join("stale_1.0_amd64.buildinfo"), buildinfo).unwrap();
        let output = run(None);
        assert_eq!(output.exit_code, Some(1), "{}", output.output);
        assert!(
            output.output.contains("found 2 .buildinfo"),
            "{}",
            output.output
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("hello_1.0_amd64.buildinfo")).unwrap(),
            buildinfo
        );
        std::fs::remove_file(dir.join("stale_1.0_amd64.buildinfo")).unwrap();
        let signed = format!("-----BEGIN PGP SIGNED MESSAGE-----\n{buildinfo}");
        std::fs::write(dir.join("hello_1.0_amd64.buildinfo"), &signed).unwrap();
        let output = run(None);
        assert_eq!(output.exit_code, Some(0));
        assert!(output.output.contains("signed"), "{}", output.output);
        assert_eq!(
            std::fs::read_to_string(dir.join("hello_1.0_amd64.buildinfo")).unwrap(),
            signed
        );
        let _ = std::fs::remove_dir_all(dir);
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
        assert_eq!(plan.build_steps()[0].id, "deb-epoch");
        assert_eq!(plan.build_steps()[1].id, "dpkg-buildpackage");
        assert_eq!(plan.build_steps()[1].command.program(), "dpkg-buildpackage");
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
        let request = request
            .with_dependencies([preinstall, bulk].into_iter().collect())
            .unwrap();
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
        // Preinstall extraction is Prepare (payload only,
        // no proc/sys mount in the executor); the install
        // transaction is Bulk and configure Finalize.
        assert_eq!(steps[0].phase, Some(InstallPhase::Prepare));
        assert_eq!(steps[1].phase, Some(InstallPhase::Bulk));
        assert_eq!(steps[2].phase, Some(InstallPhase::Finalize));
        for step in steps {
            assert_eq!(step.workdir, None);
            assert_eq!(step.effective_workdir().as_str(), "/");
        }
        assert_eq!(plan.build_steps()[0].id, "deb-epoch");
        assert_eq!(
            plan.build_steps()[1].effective_workdir().as_str(),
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
            assert_eq!(invocations.len(), 2, "{mount}");
            let args = &invocations[0].args;
            assert!(
                args.contains(&format!("--workdir={mount}/usr/src/packages/SOURCES")),
                "{mount}: {args:?}"
            );
            assert!(
                args.iter().any(|arg| arg == "dpkg-buildpackage"),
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
        // engine-root; sbuild is not claimed.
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
            .unwrap()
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
                "/buildroot/usr/src/packages/SOURCES",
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

        // A scheduler arch spelling reaches sbuild as the
        // Debian architecture, like every other deb path.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let request = request.with_arch("x86_64").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap();
        let args = plan.build_steps()[1]
            .command
            .resolved_args("/buildroot")
            .unwrap();
        assert!(args.contains(&"--arch=amd64".to_owned()), "{args:?}");
        let _ = std::fs::remove_dir_all(dir);

        // A quilt DEBTRANSFORM-FILES plans in provider mode:
        // it only adds --include-binaries to the source
        // rebuild, and sbuild runs --no-source.
        let files = QUILT.replace(
            "Version: 1.0-1\n",
            "Version: 1.0-1\nDEBTRANSFORM-FILES: data.bin\n",
        );
        let (dir, request) = dsc_fixture(&files, QUILT_FILES);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap();
        let args = plan.build_steps()[1]
            .command
            .resolved_args("/buildroot")
            .unwrap();
        assert!(args.contains(&"--no-source".to_owned()), "{args:?}");
        assert!(
            !args.iter().any(|arg| arg.contains("--include-binaries")),
            "{args:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn provider_owns_root_sbuild_dist_codename_passthrough() {
        use buildcrab_core::contract::DistroConfig;
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let provider = |distro: DistroConfig| {
            DebBackend::new().plan(&PlanContext::new(
                &request.clone().with_distro(distro),
                ExecutionMode::ProviderOwnsRoot,
            ))
        };
        let distro = |id: &str, release: Option<&str>| {
            let config = DistroConfig::new(id).unwrap();
            match release {
                Some(release) => config.with_release(release).unwrap(),
                None => config,
            }
        };
        // Codename-shaped targets pass through to sbuild,
        // which fails closed on a dist it does not carry:
        // older and newer codenames, suites, and
        // capitalised spellings need no local allowlist,
        // and a numeric release naming the same codename
        // agrees with it.
        for (id, release, dist) in [
            ("buster", None, "buster"),
            ("debian", Some("buster"), "buster"),
            ("Debian", Some("Buster"), "buster"),
            ("resolute", None, "resolute"),
            ("ubuntu", Some("resolute"), "resolute"),
            ("bookworm-backports", None, "bookworm-backports"),
            ("debian", Some("bookworm-backports"), "bookworm-backports"),
            ("Trixie", None, "trixie"),
            ("sid", None, "sid"),
            ("jammy", Some("22.04"), "jammy"),
            ("trixie", Some("13"), "trixie"),
            ("debian", Some("sid"), "sid"),
            ("ubuntu", Some("plucky"), "plucky"),
            ("example", None, "example"),
        ] {
            let plan = provider(distro(id, release))
                .unwrap_or_else(|error| panic!("{id}/{release:?} plans: {error}"));
            let args = plan.build_steps()[1]
                .command
                .resolved_args("/buildroot")
                .unwrap();
            assert!(
                args.contains(&format!("--dist={dist}")),
                "{id}/{release:?}: {args:?}"
            );
        }
        // Unknown numeric shapes, a family id naming
        // itself as its release, and id/release pairs
        // naming different distributions refuse.
        for (id, release) in [
            ("debian", Some("10")),
            ("ubuntu", Some("26.04")),
            ("debian", Some("debian")),
            ("ubuntu", Some("ubuntu")),
            ("DEBIAN", None),
            ("13", None),
            ("trixie", Some("bookworm")),
            ("trixie", Some("12")),
            ("debian", Some("jammy")),
            ("ubuntu", Some("trixie")),
            ("debian", Some("noble-backports")),
        ] {
            let error = provider(distro(id, release)).unwrap_err();
            assert!(
                error.to_string().contains("--dist"),
                "{id}/{release:?}: {error}"
            );
        }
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
        // A family target with no release and an unknown
        // numeric release refuse naming the dist: the
        // codename for a numeric shape is not guessed.
        for distro in [
            DistroConfig::new("debian").unwrap(),
            DistroConfig::new("ubuntu").unwrap(),
            DistroConfig::new("debian")
                .unwrap()
                .with_release("99")
                .unwrap(),
            DistroConfig::new("ubuntu")
                .unwrap()
                .with_release("20.04")
                .unwrap(),
            DistroConfig::new("debian-13").unwrap(),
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
                .with_dependencies([dependency].into_iter().collect())
                .unwrap();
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
                .with_dependencies([dependency].into_iter().collect())
                .unwrap();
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

        // A build.script beside a .dsc refuses in provider
        // mode: sbuild would build without sourcing it.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz", "build.script"]);
        let error = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(error.to_string().contains("build.script"), "{error}");
        let _ = std::fs::remove_dir_all(dir);

        // A debian.control overlay refuses in provider mode:
        // sbuild would build the debian/ copy it replaces.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        std::fs::write(
            dir.join("debian.control"),
            "Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n",
        )
        .unwrap();
        let error = provider(&request).unwrap_err();
        assert!(error.to_string().contains("debian.control"), "{error}");
        let _ = std::fs::remove_dir_all(dir);

        // A source_date_epoch refuses in provider mode:
        // sbuild derives its own epoch from the changelog
        // inside the chroot, so the requested epoch would
        // be silently dropped.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let error = provider(&request).unwrap_err();
        assert!(error.to_string().contains("source_date_epoch"), "{error}");
        let _ = std::fs::remove_dir_all(dir);

        // A debtransform template refuses in provider mode:
        // sbuild would build the template .dsc ungenerated.
        let (dir, request) = transform_fixture(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        let error = provider(&request).unwrap_err();
        assert!(error.to_string().contains("debtransform"), "{error}");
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
        let request = request
            .with_dependencies([dependency].into_iter().collect())
            .unwrap();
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
    fn recipe_name_must_be_control_spelling_or_dsc() {
        let control = "Source: hello\n\nPackage: hello\nArchitecture: amd64\n";
        let (dir, mut request) = fixture(control);
        std::fs::write(dir.join("custom"), control).unwrap();
        std::fs::write(dir.join("debian/custom"), control).unwrap();
        std::fs::write(dir.join("control"), control).unwrap();
        for recipe in ["custom", "debian/custom", "control", "hello.DSC", ".dsc"] {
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
        std::fs::write(dir.join("debian.control"), control).unwrap();
        std::fs::write(dir.join("sub/debian.control"), control).unwrap();
        for recipe in [
            "debian/control",
            "sub/debian/control",
            "debian.control",
            "sub/debian.control",
        ] {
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
        // recipe_name_must_be_control_spelling_or_dsc).
        use buildcrab_core::backend::{Registry, validate_backend_init};
        let control = "Source: hello\n\nPackage: hello\nArchitecture: amd64\n";
        let (dir, mut request) = fixture(control);
        for recipe in [
            "debian/control",
            "sub/debian/control",
            "debian.control",
            "sub/debian.control",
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
    fn build_conflicts_carried() {
        // Build-Conflicts* carries on the declaration
        // surface for the caller's solver to exclude, in
        // any case.
        for (field, value) in [
            ("Build-Conflicts", "gcc-12"),
            ("Build-Conflicts-Arch", "gcc-12"),
            ("Build-Conflicts-Indep", "gcc-12"),
            ("build-conflicts", "gcc-12"),
        ] {
            let control =
                format!("Source: hello\n{field}: {value}\n\nPackage: hello\nArchitecture: amd64\n");
            let (dir, request) = fixture(&control);
            let declaration = DebBackend::new().declare(&request).unwrap();
            assert_eq!(declaration.conflicts.len(), 1, "{field}");
            assert_eq!(declaration.conflicts[0].name, "gcc-12", "{field}");
            let _ = std::fs::remove_dir_all(dir);
        }
        // In a binary paragraph the field is not read.
        assert!(declare_err(
            "Source: hello\n\nPackage: hello\nArchitecture: amd64\nBuild-Conflicts: gcc-12\n"
        ));
        // A malformed entry names its field, conflicts
        // included: the diagnostic identifies which field
        // to fix, not a generic build dependency.
        for (field, value) in [
            ("Build-Depends", "!"),
            ("Build-Depends-Arch", "!"),
            ("Build-Depends-Indep", "!"),
            ("Build-Conflicts", "gcc-12,,clang"),
            ("Build-Conflicts-Arch", "!"),
            ("Build-Conflicts-Indep", "${substvar}"),
        ] {
            let control =
                format!("Source: hello\n{field}: {value}\n\nPackage: hello\nArchitecture: amd64\n");
            let (dir, request) = fixture(&control);
            let error = DebBackend::new().declare(&request).unwrap_err();
            assert!(
                error.to_string().contains(field),
                "{field}: {value}: {error}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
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
            let path = dir.join(sibling);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, "opaque").unwrap();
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
    fn dsc_package_list_essential_is_modelled() {
        // hostname's real .dsc carries essential=yes; it is
        // binary metadata, not an output-set change. A bad
        // value and a repeat refuse by name.
        for value in ["yes", "no"] {
            let essential = DSC.replace(
                "hello deb misc optional arch=amd64",
                &format!("hello deb misc optional arch=amd64 essential={value}"),
            );
            let (dir, request) = dsc_fixture(&essential, &["hello_1.0.tar.gz"]);
            let declaration = DebBackend::new()
                .declare(&request)
                .unwrap_or_else(|error| panic!("essential={value} modelled: {error}"));
            assert_eq!(declaration.outputs.len(), 2);
            let _ = std::fs::remove_dir_all(dir);
        }
        for bad in ["essential=maybe", "essential=yes essential=no"] {
            let dsc = DSC.replace(
                "hello deb misc optional arch=amd64",
                &format!("hello deb misc optional arch=amd64 {bad}"),
            );
            let error = dsc_err(&dsc, &["hello_1.0.tar.gz"]);
            assert!(
                error.to_string().contains("essential"),
                "{bad} must refuse naming essential: {error}"
            );
        }
    }

    #[test]
    fn debian_control_recipe_spelling_builds_overlay() {
        // Stock accepts debian.control as the dsc recipe
        // name and builds the same control form, moving the
        // overlay over debian/; declaration reads the
        // overlay, the claimed tuple covers the overlay
        // shape, and provider-owns-root refuses it as
        // sbuild honours no overlay.
        assert!(
            DebBackend::new()
                .recipe_patterns()
                .contains(&"debian.control")
        );
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        std::fs::write(
            dir.join("debian.control"),
            "Source: hello\n\nPackage: hello-overlay\nArchitecture: amd64\nDescription: hi\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("debian.changelog"),
            "hello (1.0) trixie; urgency=low\n",
        )
        .unwrap();
        let request = request.with_recipe("debian.control").unwrap();
        let backend = DebBackend::new();
        let declaration = backend.declare(&request).unwrap();
        assert_eq!(
            declaration
                .outputs
                .iter()
                .map(|output| output.name.as_str())
                .collect::<Vec<_>>(),
            ["hello-overlay"]
        );
        let inputs: Vec<&str> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert!(inputs.contains(&"overlay:debian.control"), "{inputs:?}");
        assert!(inputs.contains(&"overlay:debian.changelog"), "{inputs:?}");
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].id, "deb-overlay");
        assert_eq!(
            plan.build_steps()[0].workdir,
            None,
            "op paths are root-relative"
        );
        let build = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "dpkg-buildpackage")
            .unwrap();
        assert_eq!(
            build.effective_workdir().as_str(),
            "/usr/src/packages/SOURCES"
        );
        assert_eq!(plan.artifact_specs()[0].kind(), "deb");
        // The overlay shape is claimed: the claimed tuple
        // accepts it in either recipe spelling.
        assert!(backend.validate_init(&request).is_ok());
        let claimed = request.clone().with_arch("x86_64").unwrap().with_distro(
            buildcrab_core::contract::DistroConfig::new("debian")
                .unwrap()
                .with_release("13")
                .unwrap(),
        );
        assert!(backend.validate_init(&claimed).is_ok());
        let error = backend
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(
            error.to_string().contains("overlay cannot be honoured"),
            "{error}"
        );
        // The overlay creates debian/control where the tree
        // carries none, as stock moves it in.
        std::fs::remove_file(dir.join("debian/control")).unwrap();
        assert!(backend.declare(&request).is_ok());
        // A subdir overlay recipe derives its inputs and
        // staged workdir from the subdir root, and a
        // baselibs config beside the spelling is judged
        // like beside debian/control.
        std::fs::create_dir_all(dir.join("sub/debian")).unwrap();
        std::fs::write(
            dir.join("sub/debian/control"),
            "Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("sub/debian.control"),
            "Source: hello\n\nPackage: hello-sub\nArchitecture: amd64\nDescription: hi\n",
        )
        .unwrap();
        std::fs::write(dir.join("sub/baselibs-deb.conf"), "hello-sub\n").unwrap();
        let sub = request.clone().with_recipe("sub/debian.control").unwrap();
        let declaration = backend.declare(&sub).unwrap();
        assert_eq!(declaration.outputs[0].name, "hello-sub");
        assert!(
            declaration.inputs.iter().any(|input| {
                input.name == "overlay:debian.control"
                    && matches!(&input.source, InputSource::File(path) if path == &PathBuf::from("sub/debian.control"))
            }),
            "{:?}",
            declaration.inputs
        );
        assert!(
            declaration.inputs.iter().any(|input| {
                input.name == "baselibs-deb.conf"
                    && matches!(&input.source, InputSource::File(path) if path == &PathBuf::from("sub/baselibs-deb.conf"))
            }),
            "{:?}",
            declaration.inputs
        );
        let plan = backend
            .plan(&PlanContext::new(&sub, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(
            plan.build_steps()[0].workdir,
            None,
            "op paths are root-relative"
        );
        // A symlinked recipe file refuses: declaration
        // would scan the physical target directory while
        // inputs and the staged plan name the lexical
        // tree, hiding the overlay from the claimed and
        // provider gates.
        #[cfg(unix)]
        {
            std::fs::create_dir_all(dir.join("sub/debian")).unwrap();
            std::fs::write(
                dir.join("sub/realfile"),
                "Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n",
            )
            .unwrap();
            std::fs::create_dir_all(dir.join("debian")).unwrap();
            std::fs::remove_file(dir.join("debian.control")).unwrap();
            std::os::unix::fs::symlink("sub/realfile", dir.join("debian.control")).unwrap();
            let error = backend.declare(&request).unwrap_err();
            assert!(error.to_string().contains("symlink"), "{error}");
            std::fs::remove_file(dir.join("debian.control")).unwrap();
            std::fs::write(
                dir.join("debian.control"),
                "Source: hello\n\nPackage: hello-overlay\nArchitecture: amd64\nDescription: hi\n",
            )
            .unwrap();
            // A symlinked debian/ tree refuses naming the
            // symlink, not a missing tree.
            std::fs::remove_dir_all(dir.join("debian")).unwrap();
            std::os::unix::fs::symlink("sub/debian", dir.join("debian")).unwrap();
            let error = backend.declare(&request).unwrap_err();
            assert!(
                error.to_string().contains("debian/ tree") && error.to_string().contains("symlink"),
                "{error}"
            );
            std::fs::remove_file(dir.join("debian")).unwrap();
            // The debian/control and .dsc recipe spellings
            // refuse a symlinked recipe the same way.
            std::fs::create_dir_all(dir.join("debian")).unwrap();
            let _ = std::fs::remove_file(dir.join("debian/control"));
            std::os::unix::fs::symlink("../sub/realfile", dir.join("debian/control")).unwrap();
            let control_request = request.clone().with_recipe("debian/control").unwrap();
            let error = backend.declare(&control_request).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("debian/control recipe is a symlink"),
                "{error}"
            );
            std::fs::remove_file(dir.join("debian/control")).unwrap();
            std::os::unix::fs::symlink("sub/realfile", dir.join("hello_1.0.dsc")).unwrap();
            let dsc_request = request.clone().with_recipe("hello_1.0.dsc").unwrap();
            let error = backend.declare(&dsc_request).unwrap_err();
            assert!(
                error.to_string().contains(".dsc recipe is a symlink"),
                "{error}"
            );
            std::fs::remove_file(dir.join("hello_1.0.dsc")).unwrap();
            std::fs::remove_dir_all(dir.join("debian")).unwrap();
        }
        // No debian/ tree beside the recipe: stock leaves
        // the flat files unbuilt, declaration refuses
        // naming the missing tree instead.
        let _ = std::fs::remove_dir_all(dir.join("debian"));
        let error = backend.declare(&request).unwrap_err();
        assert!(
            error.to_string().contains("has no debian/ tree beside it"),
            "{error}"
        );
        std::fs::write(dir.join("debian"), "file\n").unwrap();
        let error = backend.declare(&request).unwrap_err();
        assert!(error.to_string().contains("is not a directory"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_debian_tree_in_control_recipe_refuses() {
        // A symlinked debian/ component shifts the physical
        // source root away from the lexical root the inputs
        // and staged plan name, hiding root siblings (the
        // debian.control/debian.changelog overlay,
        // baselibs-deb.conf, build.origtar, build.script)
        // from declaration judgement. It refuses like
        // the symlinked tree beside the debian.control
        // spelling, at the root and in a subdir.
        let control = "Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n";
        let overlay =
            "Source: hello\n\nPackage: hello-overlay\nArchitecture: amd64\nDescription: hi\n";
        let backend = DebBackend::new();
        let claimed = |request: &BuildRequest| {
            request.clone().with_arch("x86_64").unwrap().with_distro(
                buildcrab_core::contract::DistroConfig::new("debian")
                    .unwrap()
                    .with_release("13")
                    .unwrap(),
            )
        };
        let assert_refuses = |request: &BuildRequest| {
            let error = backend.declare(request).unwrap_err();
            assert!(
                error.to_string().contains("debian/ tree") && error.to_string().contains("symlink"),
                "{error}"
            );
            let error = backend.validate_init(&claimed(request)).unwrap_err();
            assert!(error.to_string().contains("symlink"), "{error}");
            let error = backend
                .plan(&PlanContext::new(request, ExecutionMode::ProviderOwnsRoot))
                .unwrap_err();
            assert!(error.to_string().contains("symlink"), "{error}");
            let error = backend
                .plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
                .unwrap_err();
            assert!(error.to_string().contains("symlink"), "{error}");
        };
        // debian -> sub/realdebian, overlay at the lexical root.
        let (dir, request) = fixture(control);
        std::fs::write(dir.join("debian.control"), overlay).unwrap();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::rename(dir.join("debian"), dir.join("sub/realdebian")).unwrap();
        std::os::unix::fs::symlink("sub/realdebian", dir.join("debian")).unwrap();
        assert_refuses(&request);
        // Without the overlay a root build.script is the
        // hidden sibling; the refusal names the symlink, not
        // the sibling shape.
        std::fs::remove_file(dir.join("debian.control")).unwrap();
        std::fs::write(dir.join("build.script"), "true\n").unwrap();
        assert_refuses(&request);
        let _ = std::fs::remove_dir_all(&dir);
        // sub/debian -> sub/inner/realdebian, overlay in sub/.
        let (dir, request) = fixture(control);
        std::fs::create_dir_all(dir.join("sub/inner/realdebian")).unwrap();
        std::fs::write(dir.join("sub/inner/realdebian/control"), control).unwrap();
        std::fs::write(dir.join("sub/debian.control"), overlay).unwrap();
        std::os::unix::fs::symlink("inner/realdebian", dir.join("sub/debian")).unwrap();
        let sub = request.clone().with_recipe("sub/debian/control").unwrap();
        assert_refuses(&sub);
        let _ = std::fs::remove_dir_all(&dir);
        // A symlinked ancestor above debian/ shifts nothing:
        // the lexical root and the scanned root name the same
        // files, so the overlay is read, not hidden.
        let (dir, request) = fixture(control);
        std::fs::create_dir_all(dir.join("elsewhere/debian")).unwrap();
        std::fs::write(dir.join("elsewhere/debian/control"), control).unwrap();
        std::fs::write(dir.join("elsewhere/debian.control"), overlay).unwrap();
        std::os::unix::fs::symlink("elsewhere", dir.join("sub")).unwrap();
        let sub = request.with_recipe("sub/debian/control").unwrap();
        let declaration = backend.declare(&sub).unwrap();
        assert_eq!(declaration.outputs[0].name, "hello-overlay");
        let _ = std::fs::remove_dir_all(dir);
    }

    const QUILT: &str = "Format: 3.0 (quilt)\nSource: hello\nBinary: hello\nArchitecture: amd64\nVersion: 1.0-1\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n hello deb misc optional arch=amd64\nChecksums-Sha256:\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0-1.debian.tar.xz\nFiles:\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef 1234 hello_1.0-1.debian.tar.xz\n";
    const QUILT_FILES: &[&str] = &["hello_1.0.orig.tar.gz", "hello_1.0-1.debian.tar.xz"];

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
        assert_eq!(steps.len(), 6);
        assert_eq!(steps[0].id, "dpkg-source");
        assert_eq!(steps[0].command.program(), "dpkg-source");
        assert_eq!(
            steps[0].command.resolved_args("/buildroot").unwrap(),
            [
                "--extract",
                "/buildroot/SOURCES/hello_1.0.dsc",
                "/buildroot/BUILD/deb-source"
            ]
        );
        assert_eq!(steps[1].id, "deb-epoch");
        assert_eq!(steps[2].id, "dpkg-buildpackage");
        assert_eq!(steps[2].command.program(), "dpkg-buildpackage");
        assert_eq!(steps[3].id, "deb-build-date-pin");
        assert_eq!(steps[2].effective_workdir().as_str(), "/BUILD/deb-source");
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
    fn dsc_non_modelled_formats_refused_naming_format() {
        // `3.0 (custom)` names no format a generated `.dsc`
        // carries; unlisted formats refuse the same way.
        for format in ["3.0 (custom)", "3.0 (bzr)", "2.0"] {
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
    fn dsc_stock_compressions_match_dpkg_source_per_role() {
        // dpkg-source 1.22.22 (Debian 13) extraction probe,
        // per role: 3.0 native and quilt debian/orig/component
        // tarballs accept gz/bz2/lzma/xz and reject zst and a
        // bare .tar as unrecognized; 1.0 single/orig/diff
        // accept gz only. A rejected compression refuses at
        // declaration naming it, never declares and fails in
        // the root. The debtransform debian.tar.zst archive
        // shape is a different surface and stays modelled.
        fn stock_dsc(format: &str, source: &str, version: &str, files: &[&str]) -> String {
            let mut dsc = format!(
                "Format: {format}\nSource: {source}\nBinary: hello\nArchitecture: amd64\nVersion: {version}\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n hello deb misc optional arch=amd64\nFiles:\n"
            );
            for file in files {
                dsc.push_str(&format!(" 0123456789abcdef0123456789abcdef 1234 {file}\n"));
            }
            dsc
        }
        // Accepted 3.0 compressions declare, lzma included.
        for (format, version, files) in [
            ("3.0 (native)", "1.0", vec!["hello_1.0.tar.lzma"]),
            ("3.0 (native)", "1.0", vec!["hello_1.0.tar.bz2"]),
            (
                "3.0 (quilt)",
                "1.0-1",
                vec!["hello_1.0.orig.tar.lzma", "hello_1.0-1.debian.tar.lzma"],
            ),
            (
                "3.0 (quilt)",
                "1.0-1",
                vec![
                    "hello_1.0.orig.tar.gz",
                    "hello_1.0.orig-foo.tar.lzma",
                    "hello_1.0-1.debian.tar.xz",
                ],
            ),
        ] {
            let dsc = stock_dsc(format, "hello", version, &files);
            let (dir, request) = dsc_fixture(&dsc, &files);
            assert!(
                DebBackend::new().declare(&request).is_ok(),
                "{format} {files:?}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // Rejected compressions refuse naming the compression.
        for (format, source, version, files, compression) in [
            (
                "3.0 (native)",
                "hello",
                "1.0",
                vec!["hello_1.0.tar.zst"],
                "zst",
            ),
            (
                "3.0 (native)",
                "hello",
                "1.0",
                vec!["hello_1.0.tar"],
                "none",
            ),
            ("3.0 (native)", "hello", "1.0", vec!["hello_1.0.tgz"], "tgz"),
            (
                "3.0 (quilt)",
                "hello",
                "1.0-1",
                vec!["hello_1.0.orig.tar.gz", "hello_1.0-1.debian.tgz"],
                "tgz",
            ),
            (
                "3.0 (quilt)",
                "hello",
                "1.0-1",
                vec!["hello_1.0.orig.tar.gz", "hello_1.0-1.debian.tar.zst"],
                "zst",
            ),
            (
                "3.0 (quilt)",
                "hello",
                "1.0-1",
                vec!["hello_1.0.orig.tar.zst", "hello_1.0-1.debian.tar.xz"],
                "zst",
            ),
            (
                "3.0 (quilt)",
                "hello",
                "1.0-1",
                vec![
                    "hello_1.0.orig.tar.gz",
                    "hello_1.0.orig-foo.tar.zst",
                    "hello_1.0-1.debian.tar.xz",
                ],
                "zst",
            ),
            (
                "3.0 (quilt)",
                "hello",
                "1.0-1",
                vec![
                    "hello_1.0.orig.tar.gz",
                    "hello_1.0-1.debian.tar.xz",
                    "hello_1.0.orig.tar.zst.asc",
                ],
                "zst",
            ),
            ("1.0", "hello", "1.0", vec!["hello_1.0.tar.bz2"], "bz2"),
            ("1.0", "hello", "1.0", vec!["hello_1.0.tar.lzma"], "lzma"),
            ("1.0", "hello", "1.0", vec!["hello_1.0.tar.xz"], "xz"),
            ("1.0", "hello", "1.0", vec!["hello_1.0.tar.zst"], "zst"),
            (
                "1.0",
                "hello",
                "1.0-1",
                vec!["hello_1.0.orig.tar.xz", "hello_1.0-1.diff.gz"],
                "xz",
            ),
            (
                "1.0",
                "hello",
                "1.0-1",
                vec!["hello_1.0.orig.tar.gz", "hello_1.0-1.diff.bz2"],
                "bz2",
            ),
            (
                "1.0",
                "hello",
                "1.0-1",
                vec!["hello_1.0.orig.tar.gz", "hello_1.0-1.diff.lzma"],
                "lzma",
            ),
            (
                "1.0",
                "hello",
                "1.0-1",
                vec!["hello_1.0.orig.tar.gz", "hello_1.0-1.diff.zst"],
                "zst",
            ),
            (
                "1.0",
                "hello",
                "1.0-1",
                vec![
                    "hello_1.0.orig.tar.gz",
                    "hello_1.0-1.diff.gz",
                    "hello_1.0.orig.tar.xz.asc",
                ],
                "xz",
            ),
            // A debian.foo source stages its stock tarballs as
            // debian.* siblings; a rejected compression there
            // is still the stock refusal, not a debtransform
            // template trigger.
            (
                "3.0 (native)",
                "debian.foo",
                "1.0",
                vec!["debian.foo_1.0.tar.zst"],
                "zst",
            ),
            (
                "3.0 (quilt)",
                "debian.foo",
                "1.0-1",
                vec![
                    "debian.foo_1.0.orig.tar.gz",
                    "debian.foo_1.0-1.debian.tar.zst",
                ],
                "zst",
            ),
        ] {
            let dsc = stock_dsc(format, source, version, &files);
            let error = dsc_err(&dsc, &files);
            assert!(
                matches!(&error, BackendError::Unsupported(message)
                    if message.contains(&format!("compression {compression:?}"))
                        && message.contains("not recognised by dpkg-source")),
                "{format} {files:?}: {error}"
            );
        }
    }

    #[test]
    fn dsc_v1_and_git_formats_declare_plan_and_stamp() {
        // `1.0` non-native: orig tarball plus diff, the orig
        // signature beside the orig tarball.
        let v1 = "Format: 1.0\nSource: hello\nBinary: hello\nArchitecture: amd64\nVersion: 1.0-1\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n hello deb misc optional arch=amd64\nChecksums-Sha256:\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0-1.diff.gz\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz.asc\nFiles:\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef 1234 hello_1.0-1.diff.gz\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz.asc\n";
        let v1_files = &[
            "hello_1.0.orig.tar.gz",
            "hello_1.0-1.diff.gz",
            "hello_1.0.orig.tar.gz.asc",
        ];
        let (dir, request) = dsc_fixture(v1, v1_files);
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.inputs.len(), 4);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert!(patterns.contains(&"BUILD/*.diff.*"), "{patterns:?}");
        let _ = std::fs::remove_dir_all(dir);

        // Stamped `1.0`: the orig set keeps its exact names,
        // the diff carries the stamp.
        let tagged = v1.replace("Version: 1.0-1\n", "Version: 1.0-1\nOBS-DCH-RELEASE: 1\n");
        let (dir, request) = dsc_fixture(&tagged, v1_files);
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        for pattern in [
            "BUILD/hello_1.0.orig.tar.gz",
            "BUILD/hello_1.0.orig.tar.gz.asc",
            "BUILD/hello_1.0-1+6.1.diff.*",
        ] {
            assert!(patterns.contains(&pattern), "{pattern}: {patterns:?}");
        }
        let _ = std::fs::remove_dir_all(dir);

        // `1.0` native single tarball.
        let v1_native = DSC.replace("3.0 (native)", "1.0");
        let (dir, request) = dsc_fixture(&v1_native, &["hello_1.0.tar.gz"]);
        assert_eq!(DebBackend::new().declare(&request).unwrap().inputs.len(), 2);
        let _ = std::fs::remove_dir_all(dir);

        // `1.0` shapes outside the modelled set refuse: diff
        // without orig, orig without diff, a signature
        // signing nothing listed, a second diff.
        for files in [
            vec!["hello_1.0-1.diff.gz"],
            vec!["hello_1.0.orig.tar.gz"],
            vec![
                "hello_1.0.orig.tar.gz",
                "hello_1.0-1.diff.gz",
                "hello_1.0-1.diff.gz.asc",
            ],
            vec![
                "hello_1.0.orig.tar.gz",
                "hello_1.0-1.diff.gz",
                "hello_1.0-1.diff.xz",
            ],
        ] {
            let mut dsc = String::from(
                "Format: 1.0\nSource: hello\nBinary: hello\nArchitecture: amd64\nVersion: 1.0-1\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n hello deb misc optional arch=amd64\nFiles:\n",
            );
            for file in &files {
                dsc.push_str(&format!(" 0123456789abcdef0123456789abcdef 1234 {file}\n"));
            }
            assert!(
                matches!(dsc_err(&dsc, &files), BackendError::Unsupported(_)),
                "{files:?}"
            );
        }

        // `3.0 (git)`: bundle plus shallow file; a missing
        // bundle or an extra file refuses.
        let git = DSC
            .replace("3.0 (native)", "3.0 (git)")
            .replace("hello_1.0.tar.gz", "hello_1.0.git");
        let git = git.replace(
            "hello_1.0.git\nFiles:",
            "hello_1.0.git\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.gitshallow\nFiles:",
        );
        let git = format!("{git} 0123456789abcdef0123456789abcdef 1234 hello_1.0.gitshallow\n");
        let (dir, request) = dsc_fixture(&git, &["hello_1.0.git", "hello_1.0.gitshallow"]);
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.inputs.len(), 3);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert!(patterns.contains(&"BUILD/*.git"), "{patterns:?}");
        assert!(patterns.contains(&"BUILD/*.gitshallow"), "{patterns:?}");
        let _ = std::fs::remove_dir_all(dir);
        let no_bundle = git.replace("hello_1.0.git\n", "hello_1.0.tar.gz\n");
        assert!(matches!(
            dsc_err(&no_bundle, &["hello_1.0.tar.gz", "hello_1.0.gitshallow"]),
            BackendError::Unsupported(_)
        ));

        // A `debian.foo` 3.0 (git) source with an unlisted
        // native-shaped tarball sibling routes to the
        // stock arm, not the debtransform template arm:
        // the stray tarball is a stock-shaped sibling, so
        // the sibling audit refuses it by name instead of
        // the template arm refusing the git format. The
        // bundle alone declares (above).
        let git_foo = "Format: 3.0 (git)\nSource: debian.foo\nBinary: debian.foo\nArchitecture: amd64\nVersion: 1.0\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n debian.foo deb misc optional arch=amd64\nFiles:\n 0123456789abcdef0123456789abcdef 1234 debian.foo_1.0.git\n";
        for stray in [
            "debian.foo_1.0.tar.gz",
            "debian.foo_1.0.tar.zst",
            "debian.foo_1.0.tgz",
        ] {
            let error = dsc_err(git_foo, &["debian.foo_1.0.git", stray]);
            assert!(
                matches!(&error, BackendError::Unsupported(message)
                    if message.contains(stray) && !message.contains("debtransform")),
                "{stray}: {error}"
            );
        }

        // A quilt orig signature beside its orig tarball
        // declares; signing the debian tarball refuses.
        let quilt_asc = format!(
            "{} 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz.asc\n",
            QUILT.replace(
                "hello_1.0-1.debian.tar.xz\nFiles:",
                "hello_1.0-1.debian.tar.xz\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz.asc\nFiles:",
            )
        );
        let (dir, request) = dsc_fixture(
            &quilt_asc,
            &[
                "hello_1.0.orig.tar.gz",
                "hello_1.0-1.debian.tar.xz",
                "hello_1.0.orig.tar.gz.asc",
            ],
        );
        assert_eq!(DebBackend::new().declare(&request).unwrap().inputs.len(), 4);
        let _ = std::fs::remove_dir_all(dir);
        let debian_asc =
            quilt_asc.replace("hello_1.0.orig.tar.gz.asc", "hello_1.0-1.debian.tar.xz.asc");
        assert!(matches!(
            dsc_err(
                &debian_asc,
                &[
                    "hello_1.0.orig.tar.gz",
                    "hello_1.0-1.debian.tar.xz",
                    "hello_1.0-1.debian.tar.xz.asc",
                ],
            ),
            BackendError::Unsupported(_)
        ));
    }

    #[test]
    fn dsc_clearsigned_declares_and_malformed_armor_refused() {
        // A clearsigned .dsc declares from its body, as
        // dpkg-source extracts the signed file itself.
        let signed = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{DSC}-----BEGIN PGP SIGNATURE-----\n\niQEcBAABCgAGBQJexample\n=abcd\n-----END PGP SIGNATURE-----\n"
        );
        let (dir, request) = dsc_fixture(&signed, &["hello_1.0.tar.gz"]);
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 2);
        assert!(
            DebBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_ok()
        );
        let _ = std::fs::remove_dir_all(dir);
        // Dash-escaping is undone before declaration: a body
        // line carrying the escape declares as the literal
        // line.
        let escaped = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{}-----BEGIN PGP SIGNATURE-----\n\niQEcBAABCgAGBQJexample\n=abcd\n-----END PGP SIGNATURE-----\n",
            DSC.replace("Source: hello", "- Source: hello")
        );
        let (dir, request) = dsc_fixture(&escaped, &["hello_1.0.tar.gz"]);
        assert_eq!(
            DebBackend::new().declare(&request).unwrap().outputs.len(),
            2
        );
        let _ = std::fs::remove_dir_all(dir);
        // The signature markers are line-anchored: a marker
        // inside a field value does not split the body, so a
        // field after it still reaches declaration and
        // refuses, and a marker inside a signature armor
        // header does not end the signature block.
        let in_field = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{DSC}X-Note: -----BEGIN PGP SIGNATURE-----\nDEBTRANSFORM-TAR: evil.tar.gz\n-----BEGIN PGP SIGNATURE-----\n\niQEcBAABCgAGBQJexample\n=abcd\n-----END PGP SIGNATURE-----\n"
        );
        let error = dsc_err(&in_field, &["hello_1.0.tar.gz"]);
        assert!(
            matches!(&error, BackendError::Unsupported(message)
                if message.contains("DEBTRANSFORM-TAR")),
            "{error}"
        );
        let in_signature = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{DSC}-----BEGIN PGP SIGNATURE-----\nComment: -----END PGP SIGNATURE-----\n\niQEcBAABCgAGBQJexample\n=abcd\n-----END PGP SIGNATURE-----\n"
        );
        let (dir, request) = dsc_fixture(&in_signature, &["hello_1.0.tar.gz"]);
        assert_eq!(
            DebBackend::new().declare(&request).unwrap().outputs.len(),
            2
        );
        let _ = std::fs::remove_dir_all(dir);
        // Malformed armor and non-clearsigned PGP forms fail
        // closed naming the construct: no signature block, no
        // armor headers, a non-clearsigned form, armor not at
        // the file start, an empty signature, junk after the
        // end marker, and a begin marker that is not a whole
        // line.
        // A PGP-signed debtransform template generates like
        // an unsigned one: stock strips the armor and the
        // rewritten .dsc carries no signature.
        let signed_template = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{}-----BEGIN PGP SIGNATURE-----\n\niQEcBAABCgAGBQJexample\n=abcd\n-----END PGP SIGNATURE-----\n",
            TRANSFORM_DSC
        );
        let (dir, request) = transform_fixture(
            &signed_template,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        assert_eq!(
            DebBackend::new().declare(&request).unwrap().outputs.len(),
            2
        );
        let _ = std::fs::remove_dir_all(dir);
        for bad in [
            format!("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{DSC}"),
            format!(
                "-----BEGIN PGP SIGNED MESSAGE-----\n\n{DSC}-----BEGIN PGP SIGNATURE-----\n\nx\n-----END PGP SIGNATURE-----\n"
            ),
            format!("-----BEGIN PGP MESSAGE-----\n\n{DSC}"),
            format!(" \n-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{DSC}"),
            format!(
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{DSC}-----BEGIN PGP SIGNATURE-----\n-----END PGP SIGNATURE-----\n"
            ),
            format!(
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{DSC}-----BEGIN PGP SIGNATURE-----\n\nx\n-----END PGP SIGNATURE-----\njunk\n"
            ),
            format!(
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{DSC}-----BEGIN PGP SIGNATURE-----junk\n\nx\n-----END PGP SIGNATURE-----\n"
            ),
        ] {
            let error = dsc_err(&bad, &["hello_1.0.tar.gz"]);
            assert!(error.to_string().contains("PGP"), "{error}");
        }
    }

    #[test]
    fn dsc_overlay_siblings_refused() {
        // A debian.tar.* archive beside a stock .dsc listing
        // is the debtransform shape: the template generates
        // from the listed tarball and the debian archive. A
        // debian.obscpio that is not a cpio archive refuses
        // as malformed, never ignored.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz", "debian.tar.bz2"]);
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert!(
            declaration
                .inputs
                .iter()
                .any(|input| input.name == "debian-archive:debian.tar.bz2"),
            "{:?}",
            declaration
                .inputs
                .iter()
                .map(|input| &input.name)
                .collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(dir);
        let error = dsc_err(DSC, &["hello_1.0.tar.gz", "debian.obscpio"]);
        assert!(
            matches!(&error, BackendError::InvalidRecipe(message)
                if message.contains("debian.obscpio")),
            "{error}"
        );
    }

    /// A newc obscpio fixture: (name, mode, nlink, data)
    /// entries plus the trailer, built with the same `cpio`
    /// crate declaration judges with.
    fn obscpio_bytes(entries: &[(&str, u32, u32, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        let mut bytes = Vec::new();
        for (index, (name, mode, nlink, data)) in entries.iter().enumerate() {
            let mut writer = cpio::NewcBuilder::new(name)
                .ino(index as u32 + 1)
                .mode(*mode)
                .nlink(*nlink)
                .write(&mut bytes, data.len() as u32);
            writer.write_all(data).unwrap();
            writer.finish().unwrap();
        }
        cpio::newc::trailer(&mut bytes).unwrap();
        bytes
    }

    fn obscpio_fixture(bytes: &[u8]) -> (PathBuf, BuildRequest) {
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        std::fs::write(dir.join("debian.obscpio"), bytes).unwrap();
        (dir, request)
    }

    #[test]
    fn dsc_obscpio_overlay_modelled() {
        // Stock unpacks a sibling debian.obscpio over the
        // extracted debian/ tree: the archive is a declared
        // input, its listing is judged at declaration, and
        // the plan unpacks it after dpkg-source extraction
        // and before the build.
        let bytes = obscpio_bytes(&[
            ("debian", 0o040755, 2, b""),
            ("debian/control", 0o100644, 1, b"Source: hello\n"),
            ("debian/rules", 0o100755, 1, b"#!/usr/bin/make -f\n"),
            ("./debian/changelog", 0o100644, 1, b"hello (1.0) trixie\n"),
            ("debian/patches/series", 0o100644, 1, b"fix.patch\n"),
        ]);
        let (dir, request) = obscpio_fixture(&bytes);
        let declaration = DebBackend::new().declare(&request).unwrap();
        let input_names: Vec<_> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert_eq!(
            input_names,
            [
                "recipe",
                "source:hello_1.0.tar.gz",
                "overlay:debian.obscpio"
            ]
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        let ids: Vec<_> = steps.iter().map(|step| step.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "dpkg-source",
                "deb-obscpio-overlay",
                "deb-epoch",
                "dpkg-buildpackage",
                "deb-build-date-pin",
                "deb-linked-sources",
                "lintian"
            ]
        );
        assert_eq!(steps[1].workdir, None, "op paths are root-relative");
        assert!(matches!(steps[1].op, Some(StepOp::DebObscpio { .. })));
        let _ = std::fs::remove_dir_all(dir);

        // The crc spelling with a matching checksum declares
        // the same way.
        use std::io::Write as _;
        let data = b"Source: hello\n";
        let checksum = data.iter().fold(0u32, |sum, byte| sum + u32::from(*byte));
        let mut bytes = Vec::new();
        let mut writer = cpio::NewcBuilder::new("debian/control")
            .ino(1)
            .mode(0o100644)
            .nlink(1)
            .write_crc(&mut bytes, data.len() as u32, checksum);
        writer.write_all(data).unwrap();
        writer.finish().unwrap();
        cpio::newc::trailer(&mut bytes).unwrap();
        let (dir, request) = obscpio_fixture(&bytes);
        assert!(DebBackend::new().declare(&request).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // The overlay lands before the release stamp judges
        // the changelog and before a build.script replaces
        // the build command.
        let stamped = DSC.replace(
            "Build-Depends: debhelper-compat (= 13)\n",
            "Build-Depends: debhelper-compat (= 13)\nOBS-DCH-RELEASE: 1\n",
        );
        let (dir, request) = dsc_fixture(&stamped, &["hello_1.0.tar.gz", "build.script"]);
        std::fs::write(
            dir.join("debian.obscpio"),
            obscpio_bytes(&[("debian/changelog", 0o100644, 1, b"hello (1.0) trixie\n")]),
        )
        .unwrap();
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<_> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(
            ids,
            [
                "dpkg-source",
                "deb-obscpio-overlay",
                "deb-release-stamp",
                "deb-epoch",
                "build-script",
                "deb-build-date-pin",
                "lintian"
            ]
        );
        let _ = std::fs::remove_dir_all(dir);

        // Provider-owns-root refuses the overlay: sbuild
        // would build the debian-in-archive base without it.
        let (dir, request) = obscpio_fixture(&obscpio_bytes(&[(
            "debian/control",
            0o100644,
            1,
            b"Source: hello\n",
        )]));
        let error = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(error.to_string().contains("debian.obscpio"), "{error}");
        assert!(error.to_string().contains("provider-owns-root"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dsc_obscpio_listing_refusals() {
        // Traversal, absolute, outside-debian/, link, device,
        // fifo, duplicate, conflicting, and unusable-mode
        // entries refuse naming the entry or construct; an
        // archive with no regular file, no trailer, trailing
        // content, or a crc mismatch refuses as malformed.
        let file = 0o100644;
        let dir_mode = 0o040755;
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (
                obscpio_bytes(&[("../evil", file, 1, b"x")]),
                "component-clean",
            ),
            (
                obscpio_bytes(&[("debian/../evil", file, 1, b"x")]),
                "component-clean",
            ),
            (
                obscpio_bytes(&[("/debian/control", file, 1, b"x")]),
                "component-clean",
            ),
            (
                obscpio_bytes(&[("control", file, 1, b"x")]),
                "outside debian/",
            ),
            (
                obscpio_bytes(&[("foo/control", file, 1, b"x")]),
                "outside debian/",
            ),
            (
                obscpio_bytes(&[("debian/control", 0o120777, 1, b"/etc/passwd")]),
                "symlink",
            ),
            (
                obscpio_bytes(&[("debian/control", file, 2, b"x")]),
                "hardlink",
            ),
            (
                obscpio_bytes(&[("debian/control", 0o010644, 1, b"")]),
                "only regular files",
            ),
            (
                obscpio_bytes(&[("debian/control", 0o020644, 1, b"")]),
                "only regular files",
            ),
            (
                obscpio_bytes(&[("debian/control", 0o060644, 1, b"")]),
                "only regular files",
            ),
            (
                obscpio_bytes(&[("debian/control", 0o140755, 1, b"")]),
                "only regular files",
            ),
            (
                obscpio_bytes(&[
                    ("debian/control", file, 1, b"x"),
                    ("./debian/control", file, 1, b"y"),
                ]),
                "duplicates",
            ),
            (
                obscpio_bytes(&[
                    ("debian/patches", file, 1, b"x"),
                    ("debian/patches/series", file, 1, b"y"),
                ]),
                "needs",
            ),
            (
                obscpio_bytes(&[
                    ("debian/patches/series", file, 1, b"y"),
                    ("debian/patches", file, 1, b"x"),
                ]),
                "where earlier entries need a directory",
            ),
            (
                obscpio_bytes(&[("debian", file, 1, b"x")]),
                "naming debian itself",
            ),
            (
                obscpio_bytes(&[("debian/rules", 0o104755, 1, b"x")]),
                "not usable",
            ),
            (
                obscpio_bytes(&[("debian/control", 0o100000, 1, b"x")]),
                "not usable",
            ),
            (
                obscpio_bytes(&[("debian", dir_mode, 2, b"")]),
                "no regular file",
            ),
            (Vec::new(), "not a newc/crc cpio"),
        ];
        for (bytes, needle) in cases {
            let (dir, request) = obscpio_fixture(&bytes);
            let error = DebBackend::new().declare(&request).unwrap_err();
            assert!(
                error.to_string().contains("debian.obscpio") && error.to_string().contains(needle),
                "{needle}: {error}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // No trailer: the archive ends after the entry.
        let mut bytes = obscpio_bytes(&[("debian/control", file, 1, b"x")]);
        bytes.truncate(bytes.len() - 124);
        let (dir, request) = obscpio_fixture(&bytes);
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("debian.obscpio"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
        // Content after the trailer refuses; zero padding
        // after it is the stock block padding and stands.
        let mut bytes = obscpio_bytes(&[("debian/control", file, 1, b"x")]);
        bytes.extend_from_slice(b"junk");
        let (dir, request) = obscpio_fixture(&bytes);
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("trailer"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
        let mut bytes = obscpio_bytes(&[("debian/control", file, 1, b"x")]);
        bytes.extend_from_slice(&[0u8; 512]);
        let (dir, request) = obscpio_fixture(&bytes);
        assert!(DebBackend::new().declare(&request).is_ok());
        let _ = std::fs::remove_dir_all(dir);
        // A crc checksum mismatch refuses.
        use std::io::Write as _;
        let mut bytes = Vec::new();
        let mut writer = cpio::NewcBuilder::new("debian/control")
            .ino(1)
            .mode(file)
            .nlink(1)
            .write_crc(&mut bytes, 1, 999);
        writer.write_all(b"x").unwrap();
        writer.finish().unwrap();
        cpio::newc::trailer(&mut bytes).unwrap();
        let (dir, request) = obscpio_fixture(&bytes);
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("checksum"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dsc_obscpio_deep_names_judged() {
        // Deep names near the 4096-byte cap, each under its
        // own subtree so no ancestor is shared: judging cost
        // and stored state stay linear in the archive's name
        // bytes, never quadratic in name depth. An explicit
        // directory over a deep implied ancestor still
        // stands after its contents.
        let deep = "a/".repeat(1900);
        let mut owned: Vec<(String, u32, u32, &[u8])> = (0..32)
            .map(|index| {
                (
                    format!("debian/d{index}/{deep}control"),
                    0o100644,
                    1,
                    &b"x"[..],
                )
            })
            .collect();
        owned.push((
            format!("debian/d0/{}a", "a/".repeat(1899)),
            0o040755,
            2,
            b"",
        ));
        let entries: Vec<(&str, u32, u32, &[u8])> = owned
            .iter()
            .map(|(name, mode, nlink, data)| (name.as_str(), *mode, *nlink, *data))
            .collect();
        let (dir, request) = obscpio_fixture(&obscpio_bytes(&entries));
        assert!(DebBackend::new().declare(&request).is_ok());
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let step = &plan.build_steps()[1];
        assert_eq!(step.id, "deb-obscpio-overlay");
        assert!(matches!(step.op, Some(StepOp::DebObscpio { .. })));
        let _ = std::fs::remove_dir_all(dir);

        // The same deep shape past the total judged
        // name-byte bound refuses naming the bound instead
        // of reaching the plan step with argv past ARG_MAX.
        let owned: Vec<(String, u32, u32, &[u8])> = (0..40)
            .map(|index| {
                (
                    format!("debian/d{index}/{deep}control"),
                    0o100644,
                    1,
                    &b"x"[..],
                )
            })
            .collect();
        let entries: Vec<(&str, u32, u32, &[u8])> = owned
            .iter()
            .map(|(name, mode, nlink, data)| (name.as_str(), *mode, *nlink, *data))
            .collect();
        let (dir, request) = obscpio_fixture(&obscpio_bytes(&entries));
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(
            error.to_string().contains("131072") && error.to_string().contains("name"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn obscpio_overlay_destination_guarded() {
        // The overlay op replaces regular base files and
        // creates missing ones. A destination symlink is
        // replaced itself, never followed; an ancestor
        // symlink member is skipped and recorded in the
        // divergence notes, absent from the file list; a
        // directory where a file lands
        // fails the op. The outside tree is untouched.
        let bytes = obscpio_bytes(&[
            ("debian", 0o040755, 2, b""),
            ("debian/control", 0o100644, 1, b"overlay control\n"),
            ("debian/rules", 0o100755, 1, b"#!/usr/bin/make -f\n"),
            ("debian/patches/series", 0o100644, 1, b"fix.patch\n"),
        ]);
        let run = |root: &Path| {
            let step = buildcrab_core::install::Step::op(
                "deb-obscpio-overlay",
                StepOp::DebObscpio {
                    archive_dir: buildcrab_core::runner::PosixPath::new("/src").unwrap(),
                    extracted: buildcrab_core::runner::PosixPath::new("/tree").unwrap(),
                    remove_archive: false,
                },
            );
            buildcrab_core::step_op::run_op(&step, root, &std::collections::BTreeMap::new(), None)
                .unwrap()
        };
        let fixture_root = |name: &str| {
            let root = std::env::temp_dir().join(format!(
                "buildcrab-deb-obscpio-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("src")).unwrap();
            std::fs::create_dir_all(root.join("tree/debian")).unwrap();
            std::fs::write(root.join("src/debian.obscpio"), &bytes).unwrap();
            root
        };
        let root = fixture_root("base");
        std::fs::write(root.join("tree/debian/control"), "base control\n").unwrap();
        let output = run(&root);
        assert_eq!(output.exit_code, Some(0), "{}", output.output);
        assert_eq!(
            std::fs::read_to_string(root.join("tree/debian/control")).unwrap(),
            "overlay control\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("tree/debian/patches/series")).unwrap(),
            "fix.patch\n"
        );
        use std::os::unix::fs::PermissionsExt as _;
        let rules_mode = std::fs::metadata(root.join("tree/debian/rules"))
            .unwrap()
            .permissions()
            .mode();
        assert!(rules_mode & 0o100 != 0, "{rules_mode:o}");
        assert!(root.join("src/debian.obscpio").exists());
        let _ = std::fs::remove_dir_all(&root);
        // Destination symlink to an outside file.
        let root = fixture_root("linked");
        std::fs::write(root.join("outside"), "outside\n").unwrap();
        std::os::unix::fs::symlink("../../outside", root.join("tree/debian/control")).unwrap();
        let output = run(&root);
        assert_eq!(output.exit_code, Some(0), "{}", output.output);
        assert_eq!(
            std::fs::read_to_string(root.join("outside")).unwrap(),
            "outside\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("tree/debian/control")).unwrap(),
            "overlay control\n"
        );
        let _ = std::fs::remove_dir_all(&root);
        // Ancestor symlink to an outside directory.
        let root = fixture_root("ancestor");
        std::fs::create_dir(root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("../../elsewhere", root.join("tree/debian/patches")).unwrap();
        let output = run(&root);
        assert_eq!(output.exit_code, Some(0), "{}", output.output);
        assert!(!root.join("elsewhere/series").exists());
        assert!(
            output
                .output
                .contains("member debian/patches/series skipped"),
            "{}",
            output.output
        );
        assert!(
            !output.output.contains("\"debian/patches/series\""),
            "{}",
            output.output
        );
        let _ = std::fs::remove_dir_all(&root);
        // Directory where a file lands.
        let root = fixture_root("conflict");
        std::fs::create_dir(root.join("tree/debian/control")).unwrap();
        assert_eq!(run(&root).exit_code, Some(1));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn obscpio_overlay_dash_component_guarded() {
        // A `-` component is an ordinary directory name;
        // extraction lands in the extracted tree whether
        // `debian/-/` already exists there or not.
        let bytes = obscpio_bytes(&[
            ("debian", 0o040755, 2, b""),
            ("debian/-", 0o040755, 2, b""),
            ("debian/-/control", 0o100644, 1, b"overlay control\n"),
        ]);
        for (name, present) in [("dash-present", true), ("dash-absent", false)] {
            let root = std::env::temp_dir().join(format!(
                "buildcrab-deb-obscpio-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("src")).unwrap();
            std::fs::create_dir_all(root.join("tree/debian")).unwrap();
            if present {
                std::fs::create_dir(root.join("tree/debian/-")).unwrap();
            }
            std::fs::write(root.join("src/debian.obscpio"), &bytes).unwrap();
            let step = buildcrab_core::install::Step::op(
                "deb-obscpio-overlay",
                StepOp::DebObscpio {
                    archive_dir: buildcrab_core::runner::PosixPath::new("/src").unwrap(),
                    extracted: buildcrab_core::runner::PosixPath::new("/tree").unwrap(),
                    remove_archive: false,
                },
            );
            let output = buildcrab_core::step_op::run_op(
                &step,
                &root,
                &std::collections::BTreeMap::new(),
                None,
            )
            .unwrap();
            assert_eq!(output.exit_code, Some(0), "{name}: {}", output.output);
            assert_eq!(
                std::fs::read_to_string(root.join("tree/debian/-/control")).unwrap(),
                "overlay control\n",
                "{name}"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[cfg(unix)]
    #[test]
    fn obscpio_overlay_removed_under_symlinked_tree() {
        // Removal is decided at plan time (`archive_dir ==
        // extracted`): the control-form archive staged in
        // the tree it unpacks over is removed after
        // unpacking; the .dsc-form archive staged outside
        // the extracted tree stays.
        let bytes = obscpio_bytes(&[
            ("debian", 0o040755, 2, b""),
            (
                "debian/control",
                0o100644,
                1,
                b"Source: hello\nBuild-Depends: cmake\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n",
            ),
            ("debian/rules", 0o100755, 1, b"#!/usr/bin/make -f\n"),
            ("debian/changelog", 0o100644, 1, b"hello (1.0) trixie\n"),
        ]);
        let run = |root: &Path, archive_dir: &str, remove: bool| {
            let step = buildcrab_core::install::Step::op(
                "deb-obscpio-overlay",
                StepOp::DebObscpio {
                    archive_dir: buildcrab_core::runner::PosixPath::new(archive_dir).unwrap(),
                    extracted: buildcrab_core::runner::PosixPath::new("/tree").unwrap(),
                    remove_archive: remove,
                },
            );
            buildcrab_core::step_op::run_op(&step, root, &std::collections::BTreeMap::new(), None)
                .unwrap()
        };
        let root = std::env::temp_dir().join(format!(
            "buildcrab-deb-obscpio-remove-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("tree/debian")).unwrap();
        std::fs::write(root.join("tree/debian.obscpio"), &bytes).unwrap();
        let output = run(&root, "/tree", true);
        assert_eq!(output.exit_code, Some(0), "{}", output.output);
        assert!(
            std::fs::read_to_string(root.join("tree/debian/control"))
                .unwrap()
                .contains("Build-Depends: cmake")
        );
        assert!(!root.join("tree/debian.obscpio").exists());
        let _ = std::fs::remove_dir_all(&root);

        let root = std::env::temp_dir().join(format!(
            "buildcrab-deb-obscpio-keep-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tree/debian")).unwrap();
        std::fs::write(root.join("src/debian.obscpio"), &bytes).unwrap();
        let output = run(&root, "/src", false);
        assert_eq!(output.exit_code, Some(0), "{}", output.output);
        assert!(root.join("src/debian.obscpio").exists());
        let _ = std::fs::remove_dir_all(&root);

        // The planner decision itself: equal archive and
        // extracted paths remove, distinct paths keep.
        for (archive_dir, extracted, expected) in [("tree", "tree", true), ("src", "tree", false)] {
            let step = obscpio_step(Path::new(archive_dir), Path::new(extracted)).unwrap();
            match step.op {
                Some(StepOp::DebObscpio { remove_archive, .. }) => {
                    assert_eq!(remove_archive, expected, "{archive_dir} {extracted}");
                }
                other => panic!("obscpio op: {other:?}"),
            }
        }

        // An aliased tree: the archive directory is a
        // symlink to the extracted tree, so the planner
        // paths differ and remove_archive is false, yet
        // the archive stands in the tree it unpacked
        // over and leaves with it.
        let root = std::env::temp_dir().join(format!(
            "buildcrab-deb-obscpio-alias-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("tree/debian")).unwrap();
        std::fs::write(root.join("tree/debian.obscpio"), &bytes).unwrap();
        std::os::unix::fs::symlink("tree", root.join("alias")).unwrap();
        let step = obscpio_step(Path::new("alias"), Path::new("tree")).unwrap();
        let output =
            buildcrab_core::step_op::run_op(&step, &root, &std::collections::BTreeMap::new(), None)
                .unwrap();
        assert_eq!(output.exit_code, Some(0), "{}", output.output);
        assert!(
            !root.join("tree/debian.obscpio").exists(),
            "aliased archive removed: {}",
            output.output
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn build_script_step_sources_with_return_semantics() {
        // The planned step sources the script with the
        // path shifted away: $0 is bash, no positional
        // parameters, and a top-level `return` ends the
        // script with that status instead of erroring
        // as it would under `bash path`.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz", "build.script"]);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "build-script")
            .expect("build-script step");
        assert_eq!(step.command.program(), "/bin/bash");
        let args: Vec<String> = step
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect();
        assert_eq!(args[0], "-c", "{args:?}");
        assert_eq!(args[1], "script=$1; shift; . \"$script\"", "{args:?}");
        assert_eq!(args[2], "bash", "{args:?}");
        assert!(args[3].ends_with("build.script"), "{args:?}");
        // Execute the exact planned argv shape against a
        // script using return and checking $0/$#.
        let script = dir.join("probe.script");
        std::fs::write(
            &script,
            "test \"$0\" = bash && test $# -eq 0 || return 9\nreturn 7\n",
        )
        .unwrap();
        let status = std::process::Command::new("/bin/bash")
            .args(["-c", &args[1], "bash"])
            .arg(&script)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(7));
        let _ = std::fs::remove_dir_all(dir);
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
        // package is rebuilt and listed: the source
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
        assert_eq!(steps.len(), 6);
        assert_eq!(steps[0].id, "dpkg-source");
        assert_eq!(steps[1].id, "deb-release-stamp");
        assert_eq!(steps[1].workdir, None, "op paths are root-relative");
        assert!(matches!(
            &steps[1].op,
            Some(StepOp::DebStamp { source, version, stamped, .. })
                if source == "hello" && version == "1.0" && stamped == "1.0+6.1"
        ));
        assert_eq!(steps[2].id, "deb-epoch");
        assert_eq!(steps[3].id, "dpkg-buildpackage");
        let build_args = format!("{:?}", steps[3].command.args());
        assert!(!build_args.contains("-sa"), "{build_args}");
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
                ("source-tarball", "BUILD/*.gitshallow", false),
                ("source-tarball", "BUILD/*.tar.*.asc", false),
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
        assert_eq!(plan.build_steps().len(), 6);
        assert_eq!(plan.build_steps()[5].id, "lintian");
        let build_args = format!("{:?}", plan.build_steps()[2].command.args());
        assert!(!build_args.contains("--build=any,all"), "{build_args}");
        assert!(!build_args.contains("-sa"), "{build_args}");
        assert_eq!(plan.artifact_specs()[0].pattern(), "BUILD/*.deb");
        let _ = std::fs::remove_dir_all(dir);

        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 4);
        assert_eq!(plan.build_steps()[3].id, "lintian");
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

        // An unknown DEBTRANSFORM field refuses naming it;
        // the modelled fields transform instead.
        let transform = DSC.replace(
            "Version: 1.0\n",
            "Version: 1.0\nDEBTRANSFORM-BOGUS: hello.tar.gz\n",
        );
        let error = dsc_err(&transform, &["hello_1.0.tar.gz"]);
        assert!(
            matches!(&error, BackendError::Unsupported(message)
                if message.contains("DEBTRANSFORM-BOGUS")),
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
        assert!(matches!(
            &plan.build_steps()[1].op,
            Some(StepOp::DebStamp { stamped, .. }) if stamped == "2:1.0-3+6.1"
        ));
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
    fn modelled_shapes_pass_init() {
        // The claimed entry covers the plain
        // control/native shapes, the control-form overlay
        // and build.origtar export, the stamped
        // include-binaries quilt rebuild, the 3.0 (git)
        // bundle, baselibs generation in either form, and
        // the quilt, 1.0, clearsigned, build.script, and
        // debtransform shapes: every
        // modelled shape passes init on every tuple,
        // declaration judgement at init
        // is de-keyed from the claimed entry.
        use buildcrab_core::contract::DistroConfig;
        let backend = DebBackend::new();
        let claimed = |request: &BuildRequest| {
            request.clone().with_arch("x86_64").unwrap().with_distro(
                DistroConfig::new("debian")
                    .unwrap()
                    .with_release("13")
                    .unwrap(),
            )
        };
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        let (dir, request) = dsc_fixture(QUILT, QUILT_FILES);
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        let signed = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{DSC}-----BEGIN PGP SIGNATURE-----\n\niQEcBAABCgAGBQJexample\n=abcd\n-----END PGP SIGNATURE-----\n"
        );
        let (dir, request) = dsc_fixture(&signed, &["hello_1.0.tar.gz"]);
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz", "build.script"]);
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        std::fs::write(
            dir.join("baselibs-deb.conf"),
            "arch amd64 targets arm64:64bit\nhello\n",
        )
        .unwrap();
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        assert!(backend.validate_init(&request).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        let (dir, request) = transform_fixture(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // Baselibs generation beside the control form is
        // claimed the same way.
        let (dir, request) = fixture(
            "Source: hello\nBuild-Depends: debhelper-compat (= 13)\n\nPackage: hello\nArchitecture: any\nDescription: hi\n",
        );
        std::fs::write(
            dir.join("baselibs-deb.conf"),
            "arch amd64 targets arm64:64bit\nhello\n",
        )
        .unwrap();
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        assert!(backend.validate_init(&request).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // A plain control form on the claimed tuple passes,
        // and a baselibs config generating nothing is the
        // proven no-op it plans as.
        let (dir, request) = fixture(
            "Source: hello\nBuild-Depends: debhelper-compat (= 13)\n\nPackage: hello\nArchitecture: any\nDescription: hi\n",
        );
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        std::fs::write(dir.join("baselibs-deb.conf"), "hello\n").unwrap();
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // The control-form overlay siblings are claimed
        // shapes: stock builds them from a source tree,
        // which the flat OBS corpus upload cannot carry.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        std::fs::write(
            dir.join("debian.control"),
            "Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("debian.changelog"),
            "hello (1.0) trixie; urgency=low\n",
        )
        .unwrap();
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // Each single-overlay subset is claimed: the
        // fixture carries both overlays, and each subset
        // declares exactly its own
        // overlay input and passes the claimed tuple, as
        // stock moves each present file independently.
        for (overlay, content) in [
            (
                "debian.control",
                "Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n",
            ),
            ("debian.changelog", "hello (1.0) trixie; urgency=low\n"),
        ] {
            let (dir, request) =
                fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
            std::fs::write(dir.join(overlay), content).unwrap();
            assert!(
                backend.validate_init(&claimed(&request)).is_ok(),
                "{overlay} subset on the claimed tuple"
            );
            let declaration = backend.declare(&request).unwrap();
            let inputs: Vec<&str> = declaration
                .inputs
                .iter()
                .map(|input| input.name.as_str())
                .collect();
            assert_eq!(
                inputs,
                ["recipe", &format!("overlay:{overlay}")],
                "{overlay}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }

        // The control-form build.origtar export is a
        // claimed shape: stock builds it from a source
        // tree, which the flat OBS corpus upload cannot
        // carry. The
        // declared input is exactly the exported tarball.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        std::fs::create_dir(dir.join("build.origtar")).unwrap();
        std::fs::write(dir.join("build.origtar/hello_1.0.orig.tar"), "tar").unwrap();
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let declaration = backend.declare(&request).unwrap();
        let inputs: Vec<&str> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert_eq!(inputs, ["recipe", "origtar:hello_1.0.orig.tar"]);
        let _ = std::fs::remove_dir_all(dir);

        // The pristine-tar delta form is claimed, mixed
        // with a
        // gzip-only tarball in one directory as stock
        // exports each tarball by its own form. The
        // declared inputs are exactly the tarballs and the
        // delta.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        std::fs::create_dir(dir.join("build.origtar")).unwrap();
        std::fs::write(dir.join("build.origtar/hello_1.0.orig.tar"), "tar").unwrap();
        std::fs::write(
            dir.join("build.origtar/hello_1.0.orig.tar.gz.delta"),
            "delta",
        )
        .unwrap();
        std::fs::write(dir.join("build.origtar/data_1.0.tar"), "tar").unwrap();
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let declaration = backend.declare(&request).unwrap();
        let inputs: Vec<&str> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert_eq!(
            inputs,
            [
                "recipe",
                "origtar:data_1.0.tar",
                "origtar:hello_1.0.orig.tar",
                "origtar:hello_1.0.orig.tar.gz.delta",
            ]
        );
        let _ = std::fs::remove_dir_all(dir);

        // A control-form build.script refuses at init
        // declaration judgement.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        std::fs::write(dir.join("build.script"), "true\n").unwrap();
        let error = backend.validate_init(&claimed(&request)).unwrap_err();
        assert!(error.to_string().contains("build.script"), "{error}");
        let error = backend.declare(&request).unwrap_err();
        assert!(error.to_string().contains("build.script"), "{error}");
        let _ = std::fs::remove_dir_all(dir);

        // The debian.obscpio overlay beside a stock .dsc
        // is claimed: stock unpacks it over the extracted
        // tree.
        let (dir, request) = obscpio_fixture(&obscpio_bytes(&[
            ("debian", 0o040755, 2, b""),
            ("debian/control", 0o100644, 1, b"Source: hello\n"),
        ]));
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // The release stamp (OBS-DCH-RELEASE: 1) is
        // claimed: the stamped quilt rebuild.
        let tagged = DSC.replace("Version: 1.0\n", "Version: 1.0\nOBS-DCH-RELEASE: 1\n");
        let (dir, request) = dsc_fixture(&tagged, &["hello_1.0.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // The 1.0 source formats pass: orig plus diff, and
        // the single-tarball form.
        let v1 = "Format: 1.0\nSource: hello\nBinary: hello\nArchitecture: amd64\nVersion: 1.0-1\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n hello deb misc optional arch=amd64\nChecksums-Sha256:\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0-1.diff.gz\nFiles:\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef 1234 hello_1.0-1.diff.gz\n";
        let (dir, request) = dsc_fixture(v1, &["hello_1.0.orig.tar.gz", "hello_1.0-1.diff.gz"]);
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);
        let v1_native = DSC.replace("3.0 (native)", "1.0");
        let (dir, request) = dsc_fixture(&v1_native, &["hello_1.0.tar.gz"]);
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // The 3.0 (git) bundle is claimed: bundle extract
        // and rebuild.
        let git = DSC
            .replace("3.0 (native)", "3.0 (git)")
            .replace("hello_1.0.tar.gz", "hello_1.0.git");
        let git = git.replace(
            "hello_1.0.git\nFiles:",
            "hello_1.0.git\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.gitshallow\nFiles:",
        );
        let git = format!("{git} 0123456789abcdef0123456789abcdef 1234 hello_1.0.gitshallow\n");
        let (dir, request) = dsc_fixture(&git, &["hello_1.0.git", "hello_1.0.gitshallow"]);
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // A stock quilt DEBTRANSFORM-FILES names the
        // include-binaries shape it adds; the stamped
        // include-binaries rebuild is claimed, alone and
        // combined with the release stamp.
        let include = QUILT.replace(
            "Format: 3.0 (quilt)\n",
            "Format: 3.0 (quilt)\nDEBTRANSFORM-FILES: hello_1.0.orig.tar.gz hello_1.0-1.debian.tar.xz\n",
        );
        let (dir, request) = dsc_fixture(&include, QUILT_FILES);
        assert!(backend.validate_init(&claimed(&request)).is_ok());
        let _ = std::fs::remove_dir_all(dir);
        let stamped_include =
            include.replace("Version: 1.0-1\n", "Version: 1.0-1\nOBS-DCH-RELEASE: 1\n");
        let (dir, request) = dsc_fixture(&stamped_include, QUILT_FILES);
        let request = request.with_release("6.1").unwrap();
        assert!(backend.validate_init(&claimed(&request)).is_ok());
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
    fn control_sibling_debian_overlay_modelled() {
        // Stock moves a sibling `debian.control` /
        // `debian.changelog` over `debian/` before building:
        // declaration reads the overlay control, both files
        // are declared inputs, and the plan moves them over
        // before dpkg-buildpackage. Every other `debian.*`
        // sibling still refuses naming the file.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        std::fs::write(
            dir.join("debian.control"),
            "Source: hello\nBuild-Depends: cmake\n\nPackage: hello\nArchitecture: amd64\n\nPackage: hello-data\nArchitecture: all\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("debian.changelog"),
            "hello (1.0) trixie; urgency=low\n",
        )
        .unwrap();
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 2);
        assert!(
            declaration
                .dependencies
                .iter()
                .any(|dep| dep.name == "cmake")
        );
        let input_names: Vec<_> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert_eq!(
            input_names,
            [
                "recipe",
                "overlay:debian.changelog",
                "overlay:debian.control"
            ]
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps[0].id, "deb-overlay");
        assert_eq!(steps[0].workdir, None, "op paths are root-relative");
        assert!(matches!(
            &steps[0].op,
            Some(StepOp::DebOverlay { overlays, .. })
                if overlays.iter().any(|name| name == "debian.control")
                    && overlays.iter().any(|name| name == "debian.changelog")
        ));
        assert_eq!(steps[1].id, "deb-epoch");
        assert_eq!(steps[2].id, "dpkg-buildpackage");
        assert_eq!(steps[2].command.program(), "dpkg-buildpackage");
        let _ = std::fs::remove_dir_all(dir);

        for sibling in ["debian.tar.xz", "debian.rules"] {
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
        // An overlay that is not a regular file refuses.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        std::fs::create_dir(dir.join("debian.control")).unwrap();
        assert!(DebBackend::new().declare(&request).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn control_obscpio_overlay_modelled() {
        // Stock unpacks a sibling `debian.obscpio` over the
        // source root before recipe preparation, so in the
        // control form its `debian/` entries merge over the
        // staged tree file by file (creating the tree where
        // none is staged) and the `debian.control` overlay
        // then moves over the merged copy. Declaration reads
        // the control that order leaves, the archive is a
        // declared input, and the plan unpacks it before the
        // overlay move and the build; provider-owns-root
        // refuses it as sbuild honours no overlay.
        let control = "Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n";
        let obscpio_control = "Source: hello\nBuild-Depends: cmake\n\nPackage: hello\nArchitecture: amd64\n\nPackage: hello-data\nArchitecture: all\n";
        let bytes = obscpio_bytes(&[
            ("debian", 0o040755, 2, b""),
            ("debian/control", 0o100644, 1, obscpio_control.as_bytes()),
            ("debian/rules", 0o100755, 1, b"#!/usr/bin/make -f\n"),
            ("debian/changelog", 0o100644, 1, b"hello (1.0) trixie\n"),
        ]);
        let (dir, request) = fixture(control);
        std::fs::write(dir.join("debian.obscpio"), &bytes).unwrap();
        let backend = DebBackend::new();
        let declaration = backend.declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 2);
        assert!(
            declaration
                .dependencies
                .iter()
                .any(|dep| dep.name == "cmake")
        );
        let input_names: Vec<_> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert_eq!(input_names, ["recipe", "overlay:debian.obscpio"]);
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<_> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(
            ids,
            [
                "deb-obscpio-overlay",
                "deb-epoch",
                "dpkg-buildpackage",
                "deb-build-date-pin",
                "lintian"
            ]
        );
        assert_eq!(
            plan.build_steps()[0].workdir,
            None,
            "op paths are root-relative"
        );
        assert!(matches!(
            plan.build_steps()[0].op,
            Some(StepOp::DebObscpio { .. })
        ));
        // A tuple with a claimed entry carries the shape;
        // a tuple without one stays plannable.
        let claimed = request.clone().with_arch("x86_64").unwrap().with_distro(
            buildcrab_core::contract::DistroConfig::new("debian")
                .unwrap()
                .with_release("13")
                .unwrap(),
        );
        assert!(backend.validate_init(&claimed).is_ok());
        assert!(backend.validate_init(&request).is_ok());
        // Provider-owns-root refuses it.
        let error = backend
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(error.to_string().contains("debian.obscpio"), "{error}");
        assert!(error.to_string().contains("provider-owns-root"), "{error}");
        // The debian.control overlay moves over the merged
        // tree, so it wins over the obscpio control.
        std::fs::write(
            dir.join("debian.control"),
            "Source: hello\n\nPackage: hello-overlay\nArchitecture: amd64\nDescription: hi\n",
        )
        .unwrap();
        let declaration = backend.declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 1);
        assert_eq!(declaration.outputs[0].name, "hello-overlay");
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<_> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(ids[0], "deb-obscpio-overlay");
        assert_eq!(ids[1], "deb-overlay");
        let _ = std::fs::remove_dir_all(&dir);

        // Without a staged tree, the obscpio creates it:
        // the debian.control recipe beside the archive is
        // the scmsync spelling of the control form.
        let (dir, request) = fixture(control);
        std::fs::remove_dir_all(dir.join("debian")).unwrap();
        std::fs::write(dir.join("debian.control"), control).unwrap();
        std::fs::write(dir.join("debian.obscpio"), &bytes).unwrap();
        let request = request.with_recipe("debian.control").unwrap();
        let declaration = backend.declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 1);
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].id, "deb-obscpio-overlay");
        assert_eq!(plan.build_steps()[1].id, "deb-overlay");
        let _ = std::fs::remove_dir_all(&dir);

        // An archive that is not a cpio refuses naming it,
        // and an obscpio control that is not UTF-8 refuses
        // instead of declaring from the staged copy stock
        // would not build.
        let (dir, request) = fixture(control);
        std::fs::write(dir.join("debian.obscpio"), "opaque").unwrap();
        let error = backend.declare(&request).unwrap_err();
        assert!(error.to_string().contains("debian.obscpio"), "{error}");
        std::fs::write(
            dir.join("debian.obscpio"),
            obscpio_bytes(&[("debian/control", 0o100644, 1, b"\xff\xfe")]),
        )
        .unwrap();
        let error = backend.declare(&request).unwrap_err();
        assert!(error.to_string().contains("debian.obscpio"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn control_overlay_destination_guarded() {
        // The overlay op replaces a destination symlink
        // itself rather than following it, and a destination
        // directory is recorded as a failed op with the
        // overlay left put. A regular or missing destination
        // is replaced/created.
        fn run_overlay(dir: &Path, overlays: &[&str]) -> i32 {
            let step = buildcrab_core::install::Step::op(
                "deb-overlay",
                StepOp::DebOverlay {
                    source_dir: buildcrab_core::runner::PosixPath::new("/src").unwrap(),
                    overlays: overlays.iter().map(|name| (*name).to_owned()).collect(),
                },
            );
            buildcrab_core::step_op::run_op(&step, dir, &std::collections::BTreeMap::new(), None)
                .unwrap()
                .exit_code
                .unwrap()
        }
        let control = "Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n";
        let fixture_dir = |name: &str| {
            let dir = std::env::temp_dir().join(format!(
                "buildcrab-deb-overlay-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("src/debian")).unwrap();
            std::fs::write(dir.join("src/debian/control"), control).unwrap();
            dir
        };
        // Destination symlink to a directory: replaced,
        // nothing lands inside the target.
        let dir = fixture_dir("link-dir");
        std::fs::write(dir.join("src/debian.control"), control).unwrap();
        std::fs::create_dir(dir.join("elsewhere")).unwrap();
        std::fs::remove_file(dir.join("src/debian/control")).unwrap();
        std::os::unix::fs::symlink("../../elsewhere", dir.join("src/debian/control")).unwrap();
        assert_eq!(run_overlay(&dir, &["debian.control"]), 0);
        assert!(!dir.join("src/debian.control").exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("src/debian/control")).unwrap(),
            control
        );
        assert!(!dir.join("elsewhere/control").exists());
        let _ = std::fs::remove_dir_all(&dir);
        // Destination symlink to a regular file: replaced,
        // target untouched.
        let dir = fixture_dir("link-file");
        std::fs::write(dir.join("src/debian.control"), control).unwrap();
        std::fs::write(dir.join("outside"), "outside\n").unwrap();
        std::fs::remove_file(dir.join("src/debian/control")).unwrap();
        std::os::unix::fs::symlink("../../outside", dir.join("src/debian/control")).unwrap();
        assert_eq!(run_overlay(&dir, &["debian.control"]), 0);
        assert_eq!(
            std::fs::read_to_string(dir.join("outside")).unwrap(),
            "outside\n"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("src/debian/control")).unwrap(),
            control
        );
        let _ = std::fs::remove_dir_all(&dir);
        // Destination directory: op fails, overlay stays.
        let dir = fixture_dir("dir");
        std::fs::write(dir.join("src/debian.control"), control).unwrap();
        std::fs::remove_file(dir.join("src/debian/control")).unwrap();
        std::fs::create_dir(dir.join("src/debian/control")).unwrap();
        assert_eq!(run_overlay(&dir, &["debian.control"]), 1);
        assert!(dir.join("src/debian.control").is_file());
        assert!(!dir.join("src/debian/control/debian.control").exists());
        let _ = std::fs::remove_dir_all(&dir);
        // Regular destination replaced; missing created.
        let dir = fixture_dir("regular");
        std::fs::write(
            dir.join("src/debian.control"),
            "Source: hello\nBuild-Depends: cmake\n\nPackage: hello\nArchitecture: amd64\n",
        )
        .unwrap();
        assert_eq!(run_overlay(&dir, &["debian.control"]), 0);
        assert!(
            std::fs::read_to_string(dir.join("src/debian/control"))
                .unwrap()
                .contains("cmake")
        );
        std::fs::write(dir.join("src/debian.changelog"), "hello (1.0) trixie\n").unwrap();
        assert_eq!(run_overlay(&dir, &["debian.changelog"]), 0);
        assert!(dir.join("src/debian/changelog").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dsc_debian_prefixed_source_declares() {
        // A source named `debian.foo` stages its recipe and
        // tarball as `debian.*` files; those staged inputs are
        // not debtransform siblings.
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
        // An unrelated debian.* sibling beside them is the
        // debtransform shape, declared as an overlay input.
        for sibling in ["debian.changelog", "debian.foo_2.0.dsc"] {
            std::fs::write(dir.join(sibling), "opaque").unwrap();
            let declaration = DebBackend::new().declare(&request).unwrap();
            assert!(
                declaration
                    .inputs
                    .iter()
                    .any(|input| input.name == format!("overlay:{sibling}")),
                "{sibling}: {:?}",
                declaration.inputs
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
        assert!(matches!(
            plan.build_steps()[1].op,
            Some(StepOp::DebStamp { .. })
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lintian_step_all_forms_and_checks_off() {
        // Lintian runs over the .changes after a
        // successful build, findings recorded and never
        // failing it; DO_CHECKS=false skips it. Every form carries
        // the step last, no step enters a login shell, and
        // checks off removes the step and sets nocheck.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps.len(), 4);
        assert_eq!(steps[2].id, "deb-build-date-pin");
        assert_eq!(steps[3].id, "lintian");
        assert_eq!(steps[3].command.program(), "lintian");
        assert_eq!(
            steps[3].failure_policy,
            buildcrab_core::install::FailurePolicy::AllowAny
        );
        assert_eq!(steps[3].output_record.as_deref(), Some("lintian"));
        assert!(steps[3].expand_argv_globs);
        assert!(steps.iter().all(|step| !step.login_shell));
        assert_eq!(steps[3].effective_workdir().as_str(), "/usr/src/packages");
        let off = request.clone().with_checks(false);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&off, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 3);
        assert_eq!(plan.build_steps()[0].id, "deb-epoch");
        assert_eq!(plan.build_steps()[1].id, "dpkg-buildpackage");
        assert_eq!(plan.build_steps()[2].id, "deb-build-date-pin");
        let env = format!("{:?}", plan.build_steps()[1].env);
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
        assert_eq!(steps[0].umask, Some(0o022));
        assert_eq!(steps[2].umask, Some(0o022));
        assert!(matches!(
            steps[3].op,
            Some(StepOp::DebBuildDatePin { required: true, .. })
        ));
        assert_eq!(steps[5].id, "lintian");
        assert_eq!(steps[5].effective_workdir().as_str(), "/BUILD");
        let _ = std::fs::remove_dir_all(dir);

        // The stamped form lints its exact .changes name.
        let tagged = DSC.replace("Version: 1.0\n", "Version: 1.0\nOBS-DCH-RELEASE: 1\n");
        let (dir, request) = dsc_fixture(&tagged, &["hello_1.0.tar.gz"]);
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps[5].id, "lintian");
        assert_eq!(steps[5].effective_workdir().as_str(), "/BUILD");
        let args = format!("{:?}", steps[5].command.args());
        assert!(args.contains("hello_1.0+6.1_amd64.changes"), "{args}");
        assert!(steps.iter().all(|step| !step.login_shell));
        let off = request.clone().with_checks(false);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&off, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 5);
        assert!(plan.build_steps().iter().all(|step| step.id != "lintian"));
        let _ = std::fs::remove_dir_all(dir);
    }

    const TRANSFORM_DSC: &str = "Format: 1.0\nSource: hello\nBinary: hello\nArchitecture: any\nVersion: 1.0\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nDEBTRANSFORM-TAR: hello-1.0.tar.gz\nFiles:\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n";
    const TRANSFORM_CONTROL: &str = "Source: hello\nBuild-Depends: debhelper-compat (= 13), libfoo-dev\n\nPackage: hello\nArchitecture: any\nDescription: hi\n\nPackage: hello-data\nArchitecture: all\nDescription: data\n";
    const TRANSFORM_CHANGELOG: &str = "hello (1.0-1) unstable; urgency=medium\n\n  * Initial release.\n\n -- A <a@example.org>  Mon, 01 Dec 2025 10:00:00 +0000\n";

    fn transform_fixture(dsc: &str, files: &[(&str, &str)]) -> (PathBuf, BuildRequest) {
        let names: Vec<&str> = files.iter().map(|(name, _)| *name).collect();
        let (dir, request) = dsc_fixture(dsc, &names);
        for (name, content) in files {
            let path = dir.join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, content).unwrap();
        }
        (dir, request)
    }

    fn write_zstd(path: &Path, payload: &[u8]) {
        use std::io::Write;
        // Stdin-fed like the production conversion, with
        // stderr captured into the assert: a failing host
        // tool names itself instead of inheriting the
        // test's stderr or vanishing. The writer runs on
        // its own thread so a payload past a pipe buffer
        // cannot deadlock against the undrained stdout.
        let mut child = std::process::Command::new("zstd")
            .args(["-q", "-c"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("host zstd for the fixture");
        let mut stdin = child.stdin.take().unwrap();
        let payload = payload.to_vec();
        let writer = std::thread::spawn(move || {
            let written = stdin.write_all(&payload);
            drop(stdin);
            written
        });
        let output = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        assert!(
            output.status.success(),
            "host zstd fixture failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::write(path, output.stdout).unwrap();
    }

    #[test]
    fn convert_zst_archive_feeds_stdin_and_names_tool_stderr() {
        // The archive travels on stdin, never as a path
        // argument: a host path spelling (spaces, a leading
        // dash component, a Windows drive path) is then not
        // the tool's to parse. A corrupt archive refuses
        // with the tool's own stderr in the error, never a
        // bare not-readable claim with the diagnostic nulled.
        let (dir, _request) = transform_fixture(TRANSFORM_DSC, &[]);
        let odd = dir.join("-odd name").join("debian.tar.zst");
        std::fs::create_dir_all(odd.parent().unwrap()).unwrap();
        write_zstd(&odd, b"plain tar payload");
        assert_eq!(
            convert_zst_archive(&odd, "debian.tar.zst").unwrap(),
            "cGxhaW4gdGFyIHBheWxvYWQ="
        );
        // An incompressible payload past every pipe
        // buffer converts whole: feeding stdin and
        // draining stdout/stderr run concurrently.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let large: Vec<u8> = (0..512 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect();
        let large_path = dir.join("large.tar.zst");
        write_zstd(&large_path, &large);
        let converted = convert_zst_archive(&large_path, "large.tar.zst").unwrap();
        assert_eq!(converted.len(), large.len().div_ceil(3) * 4);
        let corrupt = dir.join("debian.tar.zst");
        std::fs::write(&corrupt, b"not a zstd archive").unwrap();
        let error = convert_zst_archive(&corrupt, "debian.tar.zst").unwrap_err();
        assert!(
            matches!(&error, BackendError::InvalidRecipe(message)
                if message.contains("debian.tar.zst")
                    && message.contains("zstd")
                    && message.contains("unsupported format")),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn convert_zst_archive_refuses_a_hung_host_tool_at_the_bound() {
        // A host tool that hangs holding its pipes open
        // refuses at the conversion bound instead of
        // blocking declaration in the stdout read or the
        // wait.
        use std::os::unix::fs::PermissionsExt;
        let (dir, _request) = transform_fixture(TRANSFORM_DSC, &[]);
        let archive = dir.join("debian.tar.zst");
        write_zstd(&archive, b"plain tar payload");
        let fake = dir.join("fake-zstd");
        std::fs::write(&fake, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let started = std::time::Instant::now();
        let error = convert_zst_archive_with(
            &archive,
            "debian.tar.zst",
            &fake,
            std::time::Duration::from_millis(300),
        )
        .unwrap_err();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "conversion took {:?}",
            started.elapsed()
        );
        assert!(error.to_string().contains("did not finish"), "{error}");
        // A tool that exits leaving a grandchild holding
        // stdout open refuses at the same bound instead
        // of blocking in the drain, and the bound kills
        // the whole process group: the grandchild never
        // survives to write its marker, so no detached
        // drain thread or buffered stdout leaks per
        // attempt.
        let marker = dir.join("grandchild-ran");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\n(sleep 1; touch '{}') &\nexit 0\n",
                marker.display()
            ),
        )
        .unwrap();
        let started = std::time::Instant::now();
        let error = convert_zst_archive_with(
            &archive,
            "debian.tar.zst",
            &fake,
            std::time::Duration::from_millis(300),
        )
        .unwrap_err();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "conversion took {:?}",
            started.elapsed()
        );
        assert!(error.to_string().contains("did not finish"), "{error}");
        std::thread::sleep(std::time::Duration::from_millis(1500));
        assert!(!marker.exists(), "grandchild survived the bound");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn convert_zst_archive_refuses_a_fifo_archive_at_the_open() {
        // An archive swapped for a FIFO after the caller's
        // regular-file judgement refuses at the
        // non-blocking, descriptor-judged open instead of
        // blocking in it before any deadline exists.
        let (dir, _request) = transform_fixture(TRANSFORM_DSC, &[]);
        let fifo = dir.join("debian.tar.zst");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success(), "mkfifo fixture failed with {made}");
        let started = std::time::Instant::now();
        let error = convert_zst_archive_with(
            &fifo,
            "debian.tar.zst",
            Path::new("zstd"),
            std::time::Duration::from_millis(300),
        )
        .unwrap_err();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "conversion took {:?}",
            started.elapsed()
        );
        assert!(error.to_string().contains("not a regular file"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn debtransform_diff_form_declares_and_plans() {
        // The stock debtransform shape: a 1.0 template .dsc,
        // the upstream tarball named by DEBTRANSFORM-TAR, and
        // debian.* overlay files. Outputs come from
        // debian.control, the version gains the -1 revision,
        // and the plan generates the source package before
        // extracting and building it.
        let (dir, request) = transform_fixture(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("debian.rules", "#!/usr/bin/make -f\n%:\n\tdh $@\n"),
            ],
        );
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(
            declaration
                .outputs
                .iter()
                .map(|output| output.name.as_str())
                .collect::<Vec<_>>(),
            ["hello", "hello-data"]
        );
        assert!(
            declaration
                .dependencies
                .iter()
                .any(|dep| dep.name == "libfoo-dev")
        );
        let input_names: Vec<_> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert!(
            input_names.contains(&"source:hello-1.0.tar.gz"),
            "{input_names:?}"
        );
        assert!(
            input_names.contains(&"overlay:debian.control"),
            "{input_names:?}"
        );
        assert!(
            input_names.contains(&"overlay:debian.rules"),
            "{input_names:?}"
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let step_ids: Vec<_> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(
            step_ids,
            [
                "debtransform",
                "dpkg-source",
                "deb-epoch",
                "dpkg-buildpackage",
                "deb-build-date-pin",
                "lintian"
            ]
        );
        let skeleton = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("hello_1.0-1.dsc"))
            .expect("generated .dsc skeleton");
        assert!(
            skeleton.contents.contains("Format: 1.0\n"),
            "{}",
            skeleton.contents
        );
        assert!(
            skeleton.contents.contains("Version: 1.0-1\n"),
            "{}",
            skeleton.contents
        );
        assert!(
            skeleton.contents.contains("Binary: hello, hello-data\n"),
            "{}",
            skeleton.contents
        );
        assert!(
            !skeleton.contents.contains("DEBTRANSFORM"),
            "{}",
            skeleton.contents
        );
        assert!(
            !skeleton.contents.contains("Files:"),
            "{}",
            skeleton.contents
        );
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        for expected in [
            "BUILD/hello_1.0-1_amd64.deb",
            "BUILD/hello-data_1.0-1_all.deb",
            "BUILD/hello_1.0-1_amd64.changes",
            "BUILD/hello_1.0-1.dsc",
            "BUILD/hello_1.0.orig.tar.gz",
            "BUILD/hello_1.0-1.diff.*",
        ] {
            assert!(patterns.contains(&expected), "{expected}: {patterns:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn debtransform_quilt_series_files_tar_and_release() {
        // Quilt template with every transform field: the
        // release tag stamps +<release> after the template
        // revision, FILES-TAR names both debian archives,
        // FILES carries a binary file, and the series patch
        // keeps its -p0 level in the generated series.
        let dsc = "Format: 3.0 (quilt)\nSource: hello\nBinary: hello\nArchitecture: any\nVersion: 1.0-2\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nDEBTRANSFORM-TAR: go.tar.bz2\nDEBTRANSFORM-FILES-TAR: debian.tar.gz debian1.tar.gz\nDEBTRANSFORM-FILES: binary.dat\nDEBTRANSFORM-SERIES: patches.series\nDEBTRANSFORM-RELEASE: 1\n";
        let (dir, request) = transform_fixture(
            dsc,
            &[
                ("go.tar.bz2", "opaque"),
                ("debian.tar.gz", "opaque"),
                ("debian1.tar.gz", "opaque"),
                ("binary.dat", "opaque"),
                ("patches.series", "fix.patch -p0 # comment\n"),
                ("fix.patch", "--- a/x\n+++ b/x\n"),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        let request = request.with_release("6.1").unwrap();
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 1);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let series = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("generated-series"))
            .expect("generated series");
        assert_eq!(series.contents, "fix.patch -p0\n");
        let manifest = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("manifest"))
            .expect("transform manifest");
        assert!(
            manifest.contents.contains("format\tquilt\n"),
            "{}",
            manifest.contents
        );
        assert!(
            manifest.contents.contains("version\t1.0-2+6.1\n"),
            "{}",
            manifest.contents
        );
        assert!(
            manifest.contents.contains("debtar\tdebian1.tar.gz\n"),
            "{}",
            manifest.contents
        );
        let build_args = format!("{:?}", plan.build_steps()[3].command.args());
        assert!(
            build_args.contains("--source-option=--include-binaries"),
            "{build_args}"
        );
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        for expected in [
            "BUILD/*.deb",
            "BUILD/hello_1.0-2+6.1_amd64.changes",
            "BUILD/hello_1.0-2+6.1.dsc",
            "BUILD/hello_1.0.orig.tar.gz",
            "BUILD/hello_1.0-2+6.1.debian.tar.*",
        ] {
            assert!(patterns.contains(&expected), "{expected}: {patterns:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn debtransform_release_tag_values_follow_stock() {
        // Stock debtransform stamps when the release tag
        // value is truthy in its Perl test: any value but
        // empty or `0`, for both DEBTRANSFORM-RELEASE and
        // OBS-DCH-RELEASE in a template. An empty or `0`
        // tag builds unstamped and needs no scheduler
        // release; a truthy tag without one refuses.
        for (field, value, stamped) in [
            ("DEBTRANSFORM-RELEASE", "yes", true),
            ("DEBTRANSFORM-RELEASE", "0", false),
            ("DEBTRANSFORM-RELEASE", "", false),
            ("OBS-DCH-RELEASE", "yes", true),
            ("OBS-DCH-RELEASE", "0", false),
        ] {
            let dsc = TRANSFORM_DSC.replace(
                "DEBTRANSFORM-TAR:",
                &format!("{field}: {value}\nDEBTRANSFORM-TAR:"),
            );
            let (dir, request) = transform_fixture(
                &dsc,
                &[
                    ("hello-1.0.tar.gz", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                    ("debian.changelog", TRANSFORM_CHANGELOG),
                ],
            );
            let request = if stamped {
                let error = DebBackend::new().declare(&request).unwrap_err();
                assert!(
                    error.to_string().contains("needs a scheduler release"),
                    "{field}: {value}: {error}"
                );
                request.with_release("6.1").unwrap()
            } else {
                request
            };
            let plan = DebBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            let version = if stamped { "1.0-1+6.1" } else { "1.0-1" };
            let skeleton = plan
                .config_files()
                .iter()
                .find(|file| file.path.ends_with(format!("hello_{version}.dsc")))
                .unwrap_or_else(|| panic!("{field}: {value}: generated .dsc skeleton"));
            assert!(
                skeleton.contents.contains(&format!("Version: {version}\n")),
                "{field}: {value}: {}",
                skeleton.contents
            );
            assert!(
                !skeleton.contents.contains(field),
                "{field}: {value}: {}",
                skeleton.contents
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn debtransform_signed_template_and_relative_paths() {
        // Stock debtransform strips a clearsigned template's
        // armor and generates an unsigned .dsc, and joins
        // DEBTRANSFORM-TAR / DEBTRANSFORM-FILES-TAR /
        // DEBTRANSFORM-SERIES names onto the source directory,
        // so each may carry a relative path; series patches
        // resolve beside the series file and keep their
        // series-relative path under debian/patches.
        let body = "Format: 3.0 (quilt)\nSource: hello\nBinary: hello\nArchitecture: any\nVersion: 1.0-2\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nDEBTRANSFORM-TAR: upstream/hello-1.0.tar.gz\nDEBTRANSFORM-FILES-TAR: archives/debian.tar.gz\nDEBTRANSFORM-SERIES: patches/series\n";
        let dsc = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{body}-----BEGIN PGP SIGNATURE-----\n\niQEcBAABCgAGBQJexample\n=abcd\n-----END PGP SIGNATURE-----\n"
        );
        let (dir, request) = transform_fixture(
            &dsc,
            &[
                ("upstream/hello-1.0.tar.gz", "opaque"),
                ("archives/debian.tar.gz", "opaque"),
                ("patches/series", "sub/fix.patch -p0\n"),
                ("patches/sub/fix.patch", "--- a/x\n+++ b/x\n"),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        let declaration = DebBackend::new().declare(&request).unwrap();
        let input_names: Vec<_> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        for expected in [
            "source:upstream/hello-1.0.tar.gz",
            "debian-archive:archives/debian.tar.gz",
            "series:patches/series",
            "patch:patches/sub/fix.patch",
        ] {
            assert!(
                input_names.contains(&expected),
                "{expected}: {input_names:?}"
            );
        }
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let skeleton = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("hello_1.0-2.dsc"))
            .expect("generated .dsc skeleton");
        assert!(!skeleton.contents.contains("PGP"), "{}", skeleton.contents);
        assert!(
            !skeleton.contents.contains("DEBTRANSFORM"),
            "{}",
            skeleton.contents
        );
        let series = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("generated-series"))
            .expect("generated series");
        assert_eq!(series.contents, "sub/fix.patch -p0\n");
        let manifest = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("manifest"))
            .expect("transform manifest");
        assert!(
            manifest
                .contents
                .contains("tar\tupstream/hello-1.0.tar.gz\n"),
            "{}",
            manifest.contents
        );
        assert!(
            manifest
                .contents
                .contains("patch\t0\tpatches/sub/fix.patch\tsub/fix.patch\n"),
            "{}",
            manifest.contents
        );
        let _ = std::fs::remove_dir_all(dir);

        // Traversal, absolute, and dot-component paths refuse
        // naming the field instead of escaping the sources.
        for (field, value) in [
            ("DEBTRANSFORM-TAR", "../hello-1.0.tar.gz"),
            ("DEBTRANSFORM-TAR", "/hello-1.0.tar.gz"),
            ("DEBTRANSFORM-FILES-TAR", "archives/../debian.tar.gz"),
            ("DEBTRANSFORM-SERIES", "./patches/series"),
        ] {
            let dsc = TRANSFORM_DSC.replace(
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\n",
                &format!("DEBTRANSFORM-TAR: hello-1.0.tar.gz\n{field}: {value}\n"),
            );
            let dsc = if field == "DEBTRANSFORM-TAR" {
                TRANSFORM_DSC.replace("hello-1.0.tar.gz", value)
            } else {
                dsc
            };
            let (dir, request) = transform_fixture(
                &dsc,
                &[
                    ("hello-1.0.tar.gz", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                    ("debian.changelog", TRANSFORM_CHANGELOG),
                ],
            );
            let error = DebBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(field), "{field}: {error}");
            let _ = std::fs::remove_dir_all(dir);
        }
        // A series patch escaping its series directory refuses.
        let dsc = TRANSFORM_DSC.replace(
            "DEBTRANSFORM-TAR: hello-1.0.tar.gz\n",
            "DEBTRANSFORM-TAR: hello-1.0.tar.gz\nDEBTRANSFORM-SERIES: patches/series\n",
        );
        let (dir, request) = transform_fixture(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("patches/series", "../fix.patch\n"),
                ("fix.patch", "--- a/x\n+++ b/x\n"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("series patch"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn debtransform_zst_debian_archive_and_series_strip_spelling() {
        // A zstd debian archive is the debtransform shape,
        // distinct from a stock .debian.tar.zst listing
        // (which refuses naming the compression, as
        // dpkg-source rejects it): discovered as the single
        // debian.tar.zst sibling, or named by
        // DEBTRANSFORM-FILES-TAR. A series strip level may
        // carry its level as the next token (`-p 0`), the
        // spelling stock debtransform reads. An unlisted
        // debian.tar.* compression refuses naming it instead
        // of overlaying as debian/tar.*.
        let dsc = "Format: 3.0 (quilt)\nSource: hello\nBinary: hello\nArchitecture: any\nVersion: 1.0-2\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nDEBTRANSFORM-TAR: hello-1.0.tar.gz\nDEBTRANSFORM-SERIES: patches.series\n";
        let (dir, request) = transform_fixture(
            dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.tar.zst", "opaque"),
                ("patches.series", "fix.patch -p 0 # comment\n"),
                ("fix.patch", "--- a/x\n+++ b/x\n"),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        write_zstd(&dir.join("debian.tar.zst"), b"plain tar payload");
        let declaration = DebBackend::new().declare(&request).unwrap();
        let input_names: Vec<_> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert!(
            input_names.contains(&"debian-archive:debian.tar.zst"),
            "{input_names:?}"
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let series = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("generated-series"))
            .expect("generated series");
        assert_eq!(series.contents, "fix.patch -p0\n");
        let manifest = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("manifest"))
            .expect("transform manifest");
        assert!(
            manifest.contents.contains("debtar\tdebian.tar.zst\n"),
            "{}",
            manifest.contents
        );
        // The zstd archive converts host-side: the manifest
        // names its converted config file, whose base64 is
        // the plain payload.
        assert!(
            manifest
                .contents
                .contains("debtar-converted\tdebian.tar.zst\tconverted-0.b64\n"),
            "{}",
            manifest.contents
        );
        let converted = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("converted-0.b64"))
            .expect("converted zstd archive");
        assert_eq!(converted.contents, "cGxhaW4gdGFyIHBheWxvYWQ=");
        let _ = std::fs::remove_dir_all(dir);

        // Named by DEBTRANSFORM-FILES-TAR under a path.
        let dsc = dsc.replace(
            "DEBTRANSFORM-SERIES: patches.series\n",
            "DEBTRANSFORM-FILES-TAR: archives/debian.tar.zst\n",
        );
        let (dir, request) = transform_fixture(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("archives/debian.tar.zst", "opaque"),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        write_zstd(&dir.join("archives/debian.tar.zst"), b"plain tar payload");
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert!(
            declaration
                .inputs
                .iter()
                .any(|input| input.name == "debian-archive:archives/debian.tar.zst"),
            "{:?}",
            declaration.inputs
        );
        let _ = std::fs::remove_dir_all(dir);

        // An unlisted debian.tar.* compression refuses.
        let (dir, request) = transform_fixture(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.tar.lzma", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(
            matches!(&error, BackendError::Unsupported(message)
                if message.contains("debian.tar.lzma")),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(dir);

        // A strip level with no level, or past the bound,
        // still refuses naming the option.
        for series in ["fix.patch -p\n", "fix.patch -p 99\n", "fix.patch -R\n"] {
            let dsc = "Format: 3.0 (quilt)\nSource: hello\nBinary: hello\nArchitecture: any\nVersion: 1.0-2\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nDEBTRANSFORM-TAR: hello-1.0.tar.gz\nDEBTRANSFORM-SERIES: patches.series\n";
            let (dir, request) = transform_fixture(
                dsc,
                &[
                    ("hello-1.0.tar.gz", "opaque"),
                    ("patches.series", series),
                    ("fix.patch", "--- a/x\n+++ b/x\n"),
                    ("debian.changelog", TRANSFORM_CHANGELOG),
                ],
            );
            let error = DebBackend::new().declare(&request).unwrap_err();
            assert!(
                matches!(&error, BackendError::Unsupported(message)
                    if message.contains("series option")),
                "{series:?}: {error}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn debtransform_discovery_and_generated_changelog() {
        // No DEBTRANSFORM-TAR: the single tarball beside the
        // recipe is discovered, and a Debian-format .changes
        // generates debian/changelog when no overlay carries
        // one. A SUSE-format .changes generates nothing, as
        // stock's converter refuses the debian target and
        // the build proceeds with the archive changelog.
        let dsc = TRANSFORM_DSC.replace("DEBTRANSFORM-TAR: hello-1.0.tar.gz\n", "");
        let (dir, request) = transform_fixture(
            &dsc,
            &[
                ("go.tar.xz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("hello_1.0.changes", TRANSFORM_CHANGELOG),
            ],
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let generated = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("generated-changelog"))
            .expect("generated changelog");
        assert_eq!(generated.contents, TRANSFORM_CHANGELOG);
        let manifest = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("manifest"))
            .expect("transform manifest");
        assert!(
            manifest.contents.contains("tar\tgo.tar.xz\n"),
            "{}",
            manifest.contents
        );
        assert!(
            manifest.contents.contains("changelog\tgenerated\n"),
            "{}",
            manifest.contents
        );
        let _ = std::fs::remove_dir_all(dir);

        let (dir, request) = transform_fixture(
            &dsc,
            &[
                ("go.tar.xz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                (
                    "hello_1.0.changes",
                    "Mon Dec  1 10:00:00 UTC 2025 - a@example.org\n\n- fix\n",
                ),
            ],
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            !plan
                .config_files()
                .iter()
                .any(|file| file.path.ends_with("generated-changelog"))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn debtransform_generated_changelog_selects_among_changes_files() {
        // Several `.changes` files beside the template (the
        // flavour shape stock `changelog2spec` selection
        // exists for): the recipe stem `hello_1.0` strips
        // its last component to `hello_1`, so
        // `hello_1.changes` generates the changelog even
        // though `hello.changes` is shorter, and the other
        // file is not read. Refusing the shape as ambiguous
        // builds nothing stock builds.
        let other = TRANSFORM_CHANGELOG.replace("hello (1.0-1)", "hello (9.9-1)");
        let (dir, request) = transform_fixture(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("hello_1.changes", TRANSFORM_CHANGELOG),
                ("hello.changes", other.as_str()),
            ],
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let generated = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("generated-changelog"))
            .expect("generated changelog");
        assert_eq!(generated.contents, TRANSFORM_CHANGELOG);
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert!(
            declaration
                .inputs
                .iter()
                .any(|input| input.name == "changes:hello_1.changes"),
            "{:?}",
            declaration
                .inputs
                .iter()
                .map(|input| input.name.as_str())
                .collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(dir);

        // A non-regular `.changes` candidate refuses naming
        // it instead of being filtered out of selection.
        let (dir, request) = transform_fixture(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("hello.changes", TRANSFORM_CHANGELOG),
            ],
        );
        std::fs::create_dir(dir.join("other.changes")).unwrap();
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("other.changes"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn select_changes_file_follows_stock_selection() {
        // Stock `changelog2spec --selftest` cases: flavour
        // stem strips to the base file, a versioned stem
        // with no match falls back to the shortest name,
        // and `_service:` prefixes strip for matching with
        // the original name returned.
        let names = |list: &[&str]| list.iter().map(|name| name.to_string()).collect::<Vec<_>>();
        assert_eq!(
            select_changes_file("hello-foo", &names(&["hello.changes", "hello-bar.changes"])),
            Some("hello.changes".to_owned())
        );
        assert_eq!(
            select_changes_file("hello_1.0", &names(&["hello.changes", "other.changes"])),
            Some("hello.changes".to_owned())
        );
        assert_eq!(
            select_changes_file("hello_1.0", &names(&["zz.changes", "a.changes"])),
            Some("a.changes".to_owned())
        );
        assert_eq!(
            select_changes_file(
                "_service:tar_scm:hello",
                &names(&["_service:tar_scm:hello.changes", "other.changes"])
            ),
            Some("_service:tar_scm:hello.changes".to_owned())
        );
        assert_eq!(select_changes_file("hello", &[]), None);
        assert_eq!(
            select_changes_file("hello", &names(&["only.changes"])),
            Some("only.changes".to_owned())
        );
    }

    #[test]
    fn debtransform_debian_tgz_and_checksums_fields() {
        // A `debian.tgz` sibling is a debian archive, as
        // `debian.tar*` is, never an overlay file landing at
        // `debian/tgz`; the same holds for `debian.tar.tgz`.
        // Every `Checksums-*` field is stale in the rewritten
        // skeleton, not only Sha1/Sha256: the transform step
        // appends fresh checksum fields for the generated
        // files.
        for archive in ["debian.tgz", "debian.tar.tgz"] {
            let dsc = TRANSFORM_DSC.replace(
                "Files:\n",
                "Checksums-Sha512:\n 0123456789abcdef 1234 hello_1.0.orig.tar.gz\nChecksums-Sha1:\n 0123456789abcdef0123456789abcdef01234567 1234 hello_1.0.orig.tar.gz\nFiles:\n",
            );
            let (dir, request) = transform_fixture(
                &dsc,
                &[
                    ("hello-1.0.tar.gz", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                    ("debian.changelog", TRANSFORM_CHANGELOG),
                    (archive, "opaque"),
                ],
            );
            let declaration = DebBackend::new().declare(&request).unwrap();
            let input_names: Vec<_> = declaration
                .inputs
                .iter()
                .map(|input| input.name.as_str())
                .collect();
            assert!(
                input_names.contains(&format!("debian-archive:{archive}").as_str()),
                "{archive}: {input_names:?}"
            );
            assert!(
                !input_names.contains(&format!("overlay:{archive}").as_str()),
                "{archive}: {input_names:?}"
            );
            let plan = DebBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            let manifest = plan
                .config_files()
                .iter()
                .find(|file| file.path.ends_with("manifest"))
                .expect("transform manifest");
            assert!(
                manifest.contents.contains(&format!("debtar\t{archive}\n")),
                "{archive}: {}",
                manifest.contents
            );
            let skeleton = plan
                .config_files()
                .iter()
                .find(|file| file.path.ends_with("hello_1.0-1.dsc"))
                .expect("generated .dsc skeleton");
            assert!(
                !skeleton.contents.contains("Checksums-"),
                "{}",
                skeleton.contents
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    // The tab-name case below is unix-only, so `cases`
    // is only mutated there.
    #[cfg_attr(not(unix), allow(unused_mut))]
    #[test]
    fn debtransform_refusals_name_the_construct() {
        // Unknown transform field, obscpio overlay, ambiguous
        // discovery, an unlisted debian archive, a series
        // option outside -p<level>, a release tag with no
        // release, a non-transform format, and a control
        // source mismatch all refuse naming the construct.
        type Case<'a> = (String, Vec<(&'a str, &'a str)>, &'a str);
        let mut cases: Vec<Case<'_>> =
            vec![
            (
                TRANSFORM_DSC.replace(
                    "DEBTRANSFORM-TAR:",
                    "DEBTRANSFORM-BOGUS: x\nDEBTRANSFORM-TAR:",
                ),
                vec![("hello-1.0.tar.gz", "opaque"), ("debian.control", TRANSFORM_CONTROL)],
                "DEBTRANSFORM-BOGUS",
            ),
            (
                TRANSFORM_DSC.to_owned(),
                vec![
                    ("hello-1.0.tar.gz", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                    ("debian.obscpio", "opaque"),
                ],
                "debian.obscpio",
            ),
            (
                TRANSFORM_DSC.replace("DEBTRANSFORM-TAR: hello-1.0.tar.gz\n", ""),
                vec![
                    ("a.tar.gz", "opaque"),
                    ("b.tar.gz", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                ],
                "more than one source tarball",
            ),
            (
                TRANSFORM_DSC.replace(
                    "DEBTRANSFORM-TAR: hello-1.0.tar.gz\n",
                    "DEBTRANSFORM-TAR: hello-1.0.tar.gz\nDEBTRANSFORM-FILES-TAR: debian1.tar.gz\n",
                ),
                vec![
                    ("hello-1.0.tar.gz", "opaque"),
                    ("debian.tar.gz", "opaque"),
                    ("debian1.tar.gz", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                ],
                "not named by DEBTRANSFORM-FILES-TAR",
            ),
            (
                TRANSFORM_DSC.to_owned(),
                vec![
                    ("hello-1.0.tar.gz", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                    ("debian.series", "fix.patch --fuzz=0\n"),
                    ("fix.patch", "--- a/x\n+++ b/x\n"),
                ],
                "series option",
            ),
            (
                TRANSFORM_DSC.replace(
                    "DEBTRANSFORM-TAR:",
                    "DEBTRANSFORM-RELEASE: 1\nDEBTRANSFORM-TAR:",
                ),
                vec![("hello-1.0.tar.gz", "opaque"), ("debian.control", TRANSFORM_CONTROL)],
                "needs a scheduler release",
            ),
            (
                TRANSFORM_DSC.replace("Format: 1.0", "Format: 3.0 (git)"),
                vec![("hello-1.0.tar.gz", "opaque"), ("debian.control", TRANSFORM_CONTROL)],
                "3.0 (git)",
            ),
            (
                TRANSFORM_DSC.to_owned(),
                vec![
                    ("hello-1.0.tar.gz", "opaque"),
                    (
                        "debian.control",
                        "Source: other\n\nPackage: hello\nArchitecture: any\n",
                    ),
                ],
                "does not match",
            ),
            (
                TRANSFORM_DSC.replace(
                    "DEBTRANSFORM-TAR:",
                    "DEBTRANSFORM-FILES:\nDEBTRANSFORM-TAR:",
                ),
                vec![
                    ("hello-1.0.tar.gz", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                ],
                "DEBTRANSFORM-FILES lists no files",
            ),
            (
                TRANSFORM_DSC.replace(
                    "DEBTRANSFORM-TAR:",
                    "DEBTRANSFORM-FILES-TAR:\nDEBTRANSFORM-TAR:",
                ),
                vec![
                    ("hello-1.0.tar.gz", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                ],
                "DEBTRANSFORM-FILES-TAR lists no files",
            ),
        ];
        // A tab in a file name cannot be created on
        // Windows; the refusal itself is platform-free.
        #[cfg(unix)]
        cases.push((
            TRANSFORM_DSC.replace("DEBTRANSFORM-TAR: hello-1.0.tar.gz\n", ""),
            vec![
                ("go\tbar.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
            ],
            "control characters or leading dash",
        ));
        for (dsc, files, needle) in cases {
            let (dir, request) = transform_fixture(&dsc, &files);
            let error = DebBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// Run the planned transform op against a real orig
    /// tarball staged under a root layout: sources under
    /// `root/SOURCES`, config files under
    /// `root/BUILD/deb-transform`, generated files read
    /// back through `dir/build`.
    #[cfg(unix)]
    fn run_transform(
        dsc: &str,
        files: &[(&str, &str)],
        tarball: &str,
        orig_files: &[(&str, &str)],
        orig_links: &[(&str, &str)],
    ) -> (PathBuf, std::process::Output) {
        run_transform_inner(
            dsc,
            files,
            tarball,
            orig_files,
            orig_links,
            false,
            None,
            None,
            &[],
        )
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn run_transform_inner(
        dsc: &str,
        files: &[(&str, &str)],
        tarball: &str,
        orig_files: &[(&str, &str)],
        orig_links: &[(&str, &str)],
        corrupt_bz2: bool,
        obscpio: Option<&[u8]>,
        declared_epoch: Option<&str>,
        prebuilt: &[(&str, &[u8])],
    ) -> (PathBuf, std::process::Output) {
        let (dir, request) = transform_fixture(dsc, files);
        if let Some(bytes) = obscpio {
            std::fs::write(dir.join("debian.obscpio"), bytes).unwrap();
        }
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let step = plan.build_steps()[0].clone();
        assert_eq!(step.id, "debtransform");
        assert!(matches!(step.op, Some(StepOp::DebTransform { .. })));
        let orig_src = dir.join("orig-src");
        if !prebuilt.iter().any(|(name, _)| *name == tarball) {
            for (name, content) in orig_files {
                let path = orig_src.join("hello-1.0").join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, content).unwrap();
            }
            for (name, target) in orig_links {
                let path = orig_src.join("hello-1.0").join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(target, path).unwrap();
            }
            if tarball.ends_with(".zip") {
                write_stored_zip(&dir.join(tarball), &orig_src);
            } else {
                let status = std::process::Command::new("tar")
                    .args([if corrupt_bz2 {
                        "-cjf"
                    } else if tarball.ends_with(".tar") {
                        "-cf"
                    } else {
                        "-czf"
                    }])
                    .arg(dir.join(tarball))
                    .arg("-C")
                    .arg(&orig_src)
                    .arg("hello-1.0")
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            if corrupt_bz2 {
                // Corrupt the stream tail: the tar payload still
                // decompresses whole, so only the decompressor's
                // own exit status carries the failure.
                let mut data = std::fs::read(dir.join(tarball)).unwrap();
                let index = data.len() - 5;
                data[index] ^= 0xff;
                std::fs::write(dir.join(tarball), data).unwrap();
            }
        }
        let _ = std::fs::remove_dir_all(&orig_src);
        for (name, bytes) in prebuilt {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        // Stage the fixture sources and the plan config
        // files under a root layout and run the op there.
        let root = dir.join("root");
        let sources = root.join("SOURCES");
        std::fs::create_dir_all(&sources).unwrap();
        fn copy_tree(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name();
                if name == "root" || name == "build" || name == "orig-src" {
                    continue;
                }
                let source = entry.path();
                let destination = to.join(&name);
                let metadata = std::fs::symlink_metadata(&source).unwrap();
                if metadata.is_dir() && !metadata.file_type().is_symlink() {
                    copy_tree(&source, &destination);
                } else if metadata.file_type().is_symlink() {
                    let target = std::fs::read_link(&source).unwrap();
                    std::os::unix::fs::symlink(target, &destination).unwrap();
                } else {
                    std::fs::copy(&source, &destination).unwrap();
                }
            }
        }
        copy_tree(&dir, &sources);
        let transform_dir = root.join("BUILD/deb-transform");
        std::fs::create_dir_all(&transform_dir).unwrap();
        for file in plan.config_files() {
            let name = file.path.file_name().unwrap();
            std::fs::write(transform_dir.join(name), &file.contents).unwrap();
        }
        let mut env = std::collections::BTreeMap::new();
        if let Some(epoch) = declared_epoch {
            env.insert("SOURCE_DATE_EPOCH".to_owned(), epoch.to_owned());
        }
        let outcome = buildcrab_core::step_op::run_op(&step, &root, &env, None).unwrap();
        std::os::unix::fs::symlink(root.join("BUILD"), dir.join("build")).unwrap();
        use std::os::unix::process::ExitStatusExt as _;
        let output = std::process::Output {
            status: std::process::ExitStatus::from_raw(outcome.exit_code.unwrap_or(1) << 8),
            stdout: outcome.output.clone().into_bytes(),
            stderr: outcome.output.into_bytes(),
        };
        (dir, output)
    }

    #[cfg(unix)]
    fn gunzip(path: &Path) -> String {
        let output = std::process::Command::new("gzip")
            .arg("-dc")
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success(), "gzip -dc {path:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn debtransform_diff_creates_truncates_and_keeps_patch_body() {
        // The canonical diff shape: the orig tarball carries
        // no debian/control or changelog, the overlay creates
        // them, truncates debian/rules to empty, and leaves
        // debian/compat identical. The generated diff must
        // apply with patch(1): creation hunks start at -0,0,
        // the truncation at +0,0, the identical file emits no
        // hunk, and a series patch body line starting with
        // `--- `/`+++ ` is content, not a header to rewrite.
        let (dir, output) = run_transform(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("debian.rules", ""),
                ("debian.compat", "13\n"),
                ("debian.series", "fix.patch\n"),
                (
                    "fix.patch",
                    "--- a/src/hello.txt\n+++ b/src/hello.txt\n@@ -1,2 +1,2 @@\n hello\n--- comment\n+++ foo\n",
                ),
            ],
            "hello-1.0.tar.gz",
            &[
                ("src/hello.txt", "hello\n-- comment\n"),
                ("debian/rules", "#!/usr/bin/make -f\n%:\n\tdh $@\n"),
                ("debian/compat", "13\n"),
            ],
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let diff = gunzip(&dir.join("build/deb-transform/hello_1.0-1.diff.gz"));
        // The generated artifact is collected beside the
        // orig tarball in the build directory.
        assert!(dir.join("build/hello_1.0-1.diff.gz").is_file());
        assert!(dir.join("build/hello_1.0.orig.tar.gz").is_file());
        assert!(diff.contains("@@ -0,0 +1,"), "{diff}");
        assert!(diff.contains("@@ -1,3 +0,0 @@"), "{diff}");
        assert!(!diff.contains("debian/compat"), "{diff}");
        assert!(
            diff.contains("--- hello-1.0.orig/src/hello.txt\n"),
            "{diff}"
        );
        assert!(diff.contains("\n--- comment\n+++ foo\n"), "{diff}");
        // The diff applies to the extracted orig tree.
        let apply = dir.join("apply");
        std::fs::create_dir_all(&apply).unwrap();
        let status = std::process::Command::new("tar")
            .arg("-xzf")
            .arg(dir.join("hello-1.0.tar.gz"))
            .arg("-C")
            .arg(&apply)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::write(dir.join("apply.diff"), &diff).unwrap();
        let patch = std::process::Command::new("patch")
            .args(["-t", "-F", "0", "-N", "-p1", "-u"])
            .current_dir(apply.join("hello-1.0"))
            .stdin(std::fs::File::open(dir.join("apply.diff")).unwrap())
            .output()
            .unwrap();
        assert!(
            patch.status.success(),
            "{}",
            String::from_utf8_lossy(&patch.stdout)
        );
        assert_eq!(
            std::fs::read_to_string(apply.join("hello-1.0/debian/control")).unwrap(),
            TRANSFORM_CONTROL
        );
        let rules = apply.join("hello-1.0/debian/rules");
        assert!(
            !rules.exists() || std::fs::read(&rules).unwrap().is_empty(),
            "rules truncated"
        );
        assert_eq!(
            std::fs::read_to_string(apply.join("hello-1.0/src/hello.txt")).unwrap(),
            "hello\n++ foo\n"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn debtransform_script_relative_paths() {
        // The transform step reads a named tarball and a
        // series in subdirectories of the sources, resolves
        // patches beside the series file, and carries a
        // series-relative patch path under debian/patches
        // in the quilt form; the diff form applies the same
        // patch from its subdirectory source.
        let quilt = "Format: 3.0 (quilt)\nSource: hello\nBinary: hello\nArchitecture: any\nVersion: 1.0-1\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nDEBTRANSFORM-TAR: upstream/hello-1.0.tar.gz\nDEBTRANSFORM-SERIES: patches/series\n";
        let (dir, output) = run_transform(
            quilt,
            &[
                ("upstream/hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("patches/series", "sub/fix.patch\n"),
                (
                    "patches/sub/fix.patch",
                    "--- a/src/hello.txt\n+++ b/src/hello.txt\n@@ -1 +1 @@\n-hello\n+patched\n",
                ),
            ],
            "upstream/hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let listing = std::process::Command::new("tar")
            .args(["-tzf"])
            .arg(dir.join("build/deb-transform/hello_1.0-1.debian.tar.gz"))
            .output()
            .unwrap();
        assert!(listing.status.success());
        let listing = String::from_utf8(listing.stdout).unwrap();
        assert!(
            listing.contains("debian/patches/sub/fix.patch"),
            "{listing}"
        );
        assert!(listing.contains("debian/patches/series"), "{listing}");
        let _ = std::fs::remove_dir_all(dir);

        let diff = quilt.replace("3.0 (quilt)", "1.0");
        let (dir, output) = run_transform(
            &diff,
            &[
                ("upstream/hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("patches/series", "sub/fix.patch\n"),
                (
                    "patches/sub/fix.patch",
                    "--- a/src/hello.txt\n+++ b/src/hello.txt\n@@ -1 +1 @@\n-hello\n+patched\n",
                ),
            ],
            "upstream/hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let diff = gunzip(&dir.join("build/deb-transform/hello_1.0-1.diff.gz"));
        assert!(diff.contains("+patched"), "{diff}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn debtransform_quilt_seeds_orig_debian_and_carries_glob_files() {
        // Quilt extraction removes the orig debian/ tree, so
        // the generated debian tarball must carry it as the
        // overlay base: orig rules/compat/install survive an
        // overlay control/changelog, the overlay control wins
        // over the orig one, and a DEBTRANSFORM-FILES name
        // with glob characters is carried literally, not
        // expanded against its neighbours.
        let dsc = TRANSFORM_DSC
            .replace("Format: 1.0", "Format: 3.0 (quilt)")
            .replace(
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\n",
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\nDEBTRANSFORM-FILES: [a].dat a.dat\n",
            );
        let (dir, output) = run_transform(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("[a].dat", "glob\n"),
                ("a.dat", "plain\n"),
            ],
            "hello-1.0.tar.gz",
            &[
                ("src/hello.txt", "hello\n"),
                (
                    "debian/control",
                    "Source: hello\n\nPackage: hello\nArchitecture: any\nDescription: orig\n",
                ),
                ("debian/rules", "#!/usr/bin/make -f\n%:\n\tdh $@\n"),
                ("debian/compat", "13\n"),
                ("debian/changelog", TRANSFORM_CHANGELOG),
                ("debian/install", "src/hello.txt usr/share/hello\n"),
            ],
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let artifact = dir.join("build/deb-transform/hello_1.0-1.debian.tar.gz");
        assert!(dir.join("build/hello_1.0-1.debian.tar.gz").is_file());
        assert!(dir.join("build/hello_1.0.orig.tar.gz").is_file());
        let listing = std::process::Command::new("tar")
            .arg("-tzf")
            .arg(&artifact)
            .output()
            .unwrap();
        assert!(listing.status.success());
        let listing = String::from_utf8(listing.stdout).unwrap();
        for expected in [
            "debian/control",
            "debian/rules",
            "debian/compat",
            "debian/install",
            "debian/source/format",
            "[a].dat",
            "a.dat",
        ] {
            assert!(
                listing.lines().any(|line| line == expected),
                "{expected}: {listing}"
            );
        }
        let control = std::process::Command::new("tar")
            .arg("-xzOf")
            .arg(&artifact)
            .arg("debian/control")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(control.stdout).unwrap(),
            TRANSFORM_CONTROL
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn debtransform_recorded_shapes_proceed_as_is() {
        // A newly created empty file is unrepresentable in a
        // 1.0 diff, a generated series must not silently
        // overwrite an extra-file debian/patches/series, and
        // a link in the orig debian/ tree refuses in the
        // quilt form like a link in a debian archive.
        let (dir, output) = run_transform(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("debian.compat", ""),
            ],
            "hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(dir);

        let dsc = TRANSFORM_DSC
            .replace("Format: 1.0", "Format: 3.0 (quilt)")
            .replace(
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\n",
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\nDEBTRANSFORM-FILES: debian/patches/series\n",
            );
        let (dir, output) = run_transform(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("debian/patches/series", "extra.patch\n"),
                ("debian.series", "fix.patch\n"),
                ("fix.patch", "--- a/x\n+++ b/x\n"),
            ],
            "hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(dir);

        // A series patch named `series` would be overwritten
        // by the generated series in the quilt form.
        let dsc = TRANSFORM_DSC.replace("Format: 1.0", "Format: 3.0 (quilt)");
        let (dir, output) = run_transform(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("debian.series", "series\n"),
                ("series", "--- a/x\n+++ b/x\n"),
            ],
            "hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(dir);

        // A provided debian/source/format naming another
        // format collides with the generated 3.0 (quilt)
        // format and refuses instead of being silently
        // overwritten, whether an extra file or the orig
        // tree provides it; the identical quilt format is
        // the canonical debian/ shape and builds.
        let dsc = TRANSFORM_DSC
            .replace("Format: 1.0", "Format: 3.0 (quilt)")
            .replace(
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\n",
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\nDEBTRANSFORM-FILES: debian/source/format\n",
            );
        for (content, succeeds) in [("1.0\n", false), ("3.0 (quilt)\n", true)] {
            let (dir, output) = run_transform(
                &dsc,
                &[
                    ("hello-1.0.tar.gz", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                    ("debian.changelog", TRANSFORM_CHANGELOG),
                    ("debian/source/format", content),
                ],
                "hello-1.0.tar.gz",
                &[("src/hello.txt", "hello\n")],
                &[],
            );
            assert_eq!(
                output.status.success(),
                succeeds,
                "{content:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        let dsc = TRANSFORM_DSC.replace("Format: 1.0", "Format: 3.0 (quilt)");
        let (dir, output) = run_transform(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
            "hello-1.0.tar.gz",
            &[
                ("src/hello.txt", "hello\n"),
                ("debian/source/format", "3.0 (native)\n"),
            ],
            &[],
        );
        assert!(
            !output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(dir);

        let (dir, output) = run_transform(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
            "hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[("debian/compat", "../src/hello.txt")],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn debtransform_patches_series_symlink_and_changelog_precedence() {
        // A patches.series that is not a regular file refuses
        // naming it, as debian.series does, instead of
        // silently building without the series; a regular
        // debian.series still wins over it. An extra-file
        // debian/changelog wins over the generated changelog,
        // so no changelog is generated and the .changes is
        // not declared an input.
        let (dir, request) = transform_fixture(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("patches.series", "fix.patch\n"),
                ("fix.patch", "--- a/x\n+++ b/x\n"),
            ],
        );
        std::fs::remove_file(dir.join("patches.series")).unwrap();
        std::os::unix::fs::symlink("fix.patch", dir.join("patches.series")).unwrap();
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("patches.series"), "{error}");
        std::fs::write(dir.join("debian.series"), "fix.patch\n").unwrap();
        assert!(DebBackend::new().declare(&request).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        let dsc = TRANSFORM_DSC.replace(
            "DEBTRANSFORM-TAR: hello-1.0.tar.gz\n",
            "DEBTRANSFORM-TAR: hello-1.0.tar.gz\nDEBTRANSFORM-FILES: debian/changelog\n",
        );
        let (dir, request) = transform_fixture(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian/changelog", TRANSFORM_CHANGELOG),
                ("hello_1.0.changes", TRANSFORM_CHANGELOG),
            ],
        );
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert!(
            !declaration
                .inputs
                .iter()
                .any(|input| input.name.starts_with("changes:")),
            "{:?}",
            declaration
                .inputs
                .iter()
                .map(|input| &input.name)
                .collect::<Vec<_>>()
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            !plan
                .config_files()
                .iter()
                .any(|file| file.path.ends_with("generated-changelog"))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stock_build_siblings_modelled_and_refused() {
        // A build.origtar that is not a directory refuses
        // naming it (the directory form exports, in the
        // origtar test below). A build.script beside a
        // .dsc replaces the build command and is modelled;
        // in the control form, where stock misses it after
        // moving the source tree, it refuses rather than
        // being silently ignored.
        for sibling in ["build.script", "build.origtar"] {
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
        // A baselibs-deb.conf stock cannot read refuses
        // naming the line, beside either form.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        std::fs::write(dir.join("baselibs-deb.conf"), "frobnicate the thing\n").unwrap();
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(
            matches!(&error, BackendError::Unsupported(message)
                if message.contains("baselibs-deb.conf")),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(dir);
        // Stock exports build.origtar only in the control
        // form; beside a .dsc it is ignored, as stock does.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz", "build.origtar"]);
        assert!(DebBackend::new().declare(&request).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // The modelled build.script: declared input, sourced
        // in the extracted tree instead of dpkg-buildpackage,
        // lintian still after it.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz", "build.script"]);
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.inputs[2].name, "build-script");
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps.len(), 6);
        assert_eq!(steps[0].id, "dpkg-source");
        assert_eq!(steps[1].id, "deb-epoch");
        assert_eq!(steps[2].id, "build-script");
        assert_eq!(steps[3].id, "deb-build-date-pin");
        assert_eq!(steps[2].effective_workdir().as_str(), "/BUILD/deb-source");
        assert_eq!(steps[2].command.program(), "/bin/bash");
        assert_eq!(
            steps[2].command.resolved_args("/buildroot").unwrap(),
            [
                "-c",
                "script=$1; shift; . \"$script\"",
                "bash",
                "/buildroot/SOURCES/build.script"
            ]
        );
        assert_eq!(steps[5].id, "lintian");
        let _ = std::fs::remove_dir_all(dir);
        // A build.script that is not a regular file refuses.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        std::fs::create_dir(dir.join("build.script")).unwrap();
        assert!(DebBackend::new().declare(&request).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn baselibs_deb_conf_noop_generation_and_refusals() {
        // No target for the built architecture: the file
        // stock forces baselibs with generates nothing on
        // amd64, declaration carries it as an input and the
        // outputs stay the built packages.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        std::fs::write(dir.join("baselibs-deb.conf"), "hello\n").unwrap();
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 2);
        assert!(
            declaration
                .inputs
                .iter()
                .any(|input| input.name == "baselibs-deb.conf")
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            !plan
                .build_steps()
                .iter()
                .any(|step| step.id == "deb-baselibs")
        );
        let _ = std::fs::remove_dir_all(dir);

        // A declared target for a named package generates:
        // the generated package joins the outputs, the step
        // runs after lintian, and its artifact is required.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        std::fs::write(
            dir.join("baselibs-deb.conf"),
            "arch amd64 targets arm64:64bit\nhello\n",
        )
        .unwrap();
        let declaration = DebBackend::new().declare(&request).unwrap();
        let output_names: Vec<_> = declaration
            .outputs
            .iter()
            .map(|output| output.name.as_str())
            .collect();
        assert_eq!(output_names, ["hello", "hello-data", "hello-64bit"]);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps.last().unwrap().id, "deb-baselibs");
        assert_eq!(steps[steps.len() - 2].id, "lintian");
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert!(
            patterns.contains(&"BUILD/hello-64bit_*_arm64.deb"),
            "{patterns:?}"
        );
        // Provider-owns-root refuses generation.
        assert!(matches!(
            DebBackend::new().plan(&PlanContext::new(
                &request,
                ExecutionMode::ProviderOwnsRoot
            )),
            Err(BackendError::Unsupported(message)) if message.contains("baselibs")
        ));
        let _ = std::fs::remove_dir_all(dir);

        // A blocked package generates nothing, as stock.
        let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
        std::fs::write(
            dir.join("baselibs-deb.conf"),
            "arch amd64 targets arm64:64bit\nhello\nblock!\n",
        )
        .unwrap();
        assert_eq!(
            DebBackend::new().declare(&request).unwrap().outputs.len(),
            2
        );
        let _ = std::fs::remove_dir_all(dir);

        // Generation shapes outside the narrow core refuse
        // naming the construct: an x86 target, a shaping
        // directive in the package section, a generated name
        // colliding with a declared output.
        for config in [
            "arch amd64 targets ia64:x86\nhello\n",
            "arch amd64 targets arm64:64bit\nhello\nrequires \"libc6\"\n",
        ] {
            let (dir, request) = dsc_fixture(DSC, &["hello_1.0.tar.gz"]);
            std::fs::write(dir.join("baselibs-deb.conf"), config).unwrap();
            assert!(
                matches!(
                    DebBackend::new().declare(&request),
                    Err(BackendError::Unsupported(_))
                ),
                "{config}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // A generated name colliding with a declared output
        // refuses instead of shadowing it.
        let (dir, request) = fixture(
            "Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n\nPackage: hello-64bit\nArchitecture: amd64\nDescription: hi\n",
        );
        std::fs::write(
            dir.join("baselibs-deb.conf"),
            "arch amd64 targets arm64:64bit\nhello\n",
        )
        .unwrap();
        assert!(matches!(
            DebBackend::new().declare(&request),
            Err(BackendError::Unsupported(message)) if message.contains("collides")
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn control_origtar_exports_and_builds_source_inclusive() {
        // A build.origtar directory: the plain tarball
        // gzips beside the source root, the delta tarball
        // recreates through pristine-tar, both are declared
        // inputs and required artifacts, and the control
        // build is source-inclusive, as stock.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let origtar = dir.join("build.origtar");
        std::fs::create_dir(&origtar).unwrap();
        std::fs::write(origtar.join("hello_1.0.orig.tar"), "tar").unwrap();
        std::fs::write(origtar.join("hello_1.0.orig.tar.xz.delta"), "delta").unwrap();
        std::fs::write(origtar.join("data_1.0.tar"), "tar").unwrap();
        std::fs::write(origtar.join("README"), "ignored").unwrap();
        let declaration = DebBackend::new().declare(&request).unwrap();
        let input_names: Vec<_> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert_eq!(
            input_names,
            [
                "recipe",
                "origtar:data_1.0.tar",
                "origtar:hello_1.0.orig.tar",
                "origtar:hello_1.0.orig.tar.xz.delta",
            ]
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.build_steps();
        assert_eq!(steps[0].id, "deb-origtar");
        assert!(matches!(steps[0].op, Some(StepOp::DebOrigtar { .. })));
        assert_eq!(steps[1].id, "deb-epoch");
        assert_eq!(steps[2].id, "dpkg-buildpackage");
        assert_eq!(steps[2].command.program(), "dpkg-buildpackage");
        let build_args = format!("{:?}", steps[2].command.args());
        assert!(!build_args.contains("-sa"), "{build_args}");
        assert!(!build_args.contains("--build=any,all"), "{build_args}");
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        for pattern in [
            "usr/src/packages/data_1.0.tar.gz",
            "usr/src/packages/hello_1.0.orig.tar.xz",
        ] {
            assert!(patterns.contains(&pattern), "{pattern}: {patterns:?}");
        }
        // Provider-owns-root refuses the export: sbuild
        // honours none of it.
        assert!(matches!(
            DebBackend::new().plan(&PlanContext::new(
                &request,
                ExecutionMode::ProviderOwnsRoot
            )),
            Err(BackendError::Unsupported(message)) if message.contains("build.origtar")
        ));
        let _ = std::fs::remove_dir_all(dir);

        // Shapes outside the modelled set refuse naming the
        // construct: no tarball, an orphan delta, two deltas
        // for one tarball, a subdirectory entry.
        for files in [
            vec!["README"],
            vec!["hello_1.0.tar", "other_1.0.tar.gz.delta"],
            vec![
                "hello_1.0.tar",
                "hello_1.0.tar.gz.delta",
                "hello_1.0.tar.xz.delta",
            ],
        ] {
            let (dir, request) =
                fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
            let origtar = dir.join("build.origtar");
            std::fs::create_dir(&origtar).unwrap();
            for file in &files {
                std::fs::write(origtar.join(file), "x").unwrap();
            }
            assert!(
                matches!(
                    DebBackend::new().declare(&request),
                    Err(BackendError::Unsupported(_))
                ),
                "{files:?}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        std::fs::create_dir_all(dir.join("build.origtar/sub")).unwrap();
        std::fs::write(dir.join("build.origtar/hello_1.0.tar"), "x").unwrap();
        assert!(matches!(
            DebBackend::new().declare(&request),
            Err(BackendError::Unsupported(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dsc_quilt_declares_plans_and_stamps() {
        let (dir, request) = dsc_fixture(QUILT, QUILT_FILES);
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs[0].name, "hello");
        let input_names: Vec<_> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert_eq!(
            input_names,
            [
                "recipe",
                "source:hello_1.0.orig.tar.gz",
                "source:hello_1.0-1.debian.tar.xz"
            ]
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].id, "dpkg-source");
        assert_eq!(plan.build_steps()[1].id, "deb-epoch");
        assert_eq!(plan.build_steps()[2].id, "dpkg-buildpackage");
        let _ = std::fs::remove_dir_all(dir);

        // A component orig tarball is part of the quilt set.
        let component = QUILT
            .replace(
                "Checksums-Sha256:
 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz
 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0-1.debian.tar.xz
",
                "",
            )
            .replace(
                "hello_1.0.orig.tar.gz
",
                "hello_1.0.orig.tar.gz
 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig-docs.tar.gz
",
            );
        let (dir, request) = dsc_fixture(
            &component,
            &[
                "hello_1.0.orig.tar.gz",
                "hello_1.0.orig-docs.tar.gz",
                "hello_1.0-1.debian.tar.xz",
            ],
        );
        assert_eq!(DebBackend::new().declare(&request).unwrap().inputs.len(), 4);
        let _ = std::fs::remove_dir_all(dir);

        // Stamped quilt: orig tarballs keep their exact
        // names, the debian tarball carries the stamp.
        let tagged = QUILT.replace("Version: 1.0-1\n", "Version: 1.0-1\nOBS-DCH-RELEASE: 1\n");
        let (dir, request) = dsc_fixture(&tagged, QUILT_FILES);
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        for pattern in [
            "BUILD/hello_1.0-1+6.1_amd64.deb",
            "BUILD/hello_1.0-1+6.1.dsc",
            "BUILD/hello_1.0.orig.tar.gz",
            "BUILD/hello_1.0-1+6.1.debian.tar.*",
        ] {
            assert!(patterns.contains(&pattern), "{pattern}: {patterns:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dsc_quilt_integrity_and_debtransform_files() {
        // Missing debian or orig tarball, a renamed file,
        // and a native version all fail closed.
        let no_debian = QUILT.replace("hello_1.0-1.debian.tar.xz", "hello_1.0-1.tar.xz");
        assert!(matches!(
            dsc_err(&no_debian, QUILT_FILES),
            BackendError::Unsupported(_)
        ));
        let no_orig = QUILT.replace("hello_1.0.orig.tar.gz", "hello_1.0.tar.gz");
        assert!(matches!(
            dsc_err(&no_orig, QUILT_FILES),
            BackendError::Unsupported(_)
        ));
        let native_version = QUILT.replace("Version: 1.0-1", "Version: 1.0");
        assert!(
            dsc_err(&native_version, QUILT_FILES)
                .to_string()
                .contains("quilt")
        );
        // A listed tarball absent beside the .dsc refuses.
        assert!(matches!(
            dsc_err(QUILT, &["hello_1.0.orig.tar.gz"]),
            BackendError::InvalidRecipe(_)
        ));

        // DEBTRANSFORM-FILES on quilt adds --include-binaries
        // to the source rebuild, as stock does; on native
        // and every other DEBTRANSFORM* field refuse.
        let files = QUILT.replace(
            "Version: 1.0-1\n",
            "Version: 1.0-1\nDEBTRANSFORM-FILES: data.bin\n",
        );
        let (dir, request) = dsc_fixture(&files, QUILT_FILES);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let build_args = format!("{:?}", plan.build_steps()[2].command.args());
        assert!(
            build_args.contains("--source-option=--include-binaries"),
            "{build_args}"
        );
        let _ = std::fs::remove_dir_all(dir);
        let native_files = DSC.replace(
            "Version: 1.0\n",
            "Version: 1.0\nDEBTRANSFORM-FILES: data.bin\n",
        );
        assert!(matches!(
            dsc_err(&native_files, &["hello_1.0.tar.gz"]),
            BackendError::Unsupported(message) if message.contains("DEBTRANSFORM-FILES")
        ));
        // A bare uncompressed native tarball is not a
        // dpkg-source shape either.
        let bare_native = DSC.replace("hello_1.0.tar.gz", "hello_1.0.tar");
        assert!(matches!(
            dsc_err(&bare_native, &["hello_1.0.tar"]),
            BackendError::Unsupported(_)
        ));
        let series = QUILT.replace(
            "Version: 1.0-1\n",
            "Version: 1.0-1\nDEBTRANSFORM-SERIES: series\n",
        );
        assert!(matches!(
            dsc_err(&series, QUILT_FILES),
            BackendError::Unsupported(message) if message.contains("DEBTRANSFORM-SERIES")
        ));
    }

    #[test]
    fn dsc_debian_named_source_stock_quilt_is_not_a_template() {
        // A source named `debian.foo` stages its stock quilt
        // tarballs as `debian.*` siblings; the listed
        // orig/debian set is the stock form, not a
        // debtransform template, and a quilt
        // DEBTRANSFORM-FILES on it only adds
        // --include-binaries as on any stock listing.
        let dsc = QUILT
            .replace("Source: hello", "Source: debian.foo")
            .replace("hello_1.0.orig.tar.gz", "debian.foo_1.0.orig.tar.gz")
            .replace(
                "hello_1.0-1.debian.tar.xz",
                "debian.foo_1.0-1.debian.tar.xz",
            );
        let files = &[
            "debian.foo_1.0.orig.tar.gz",
            "debian.foo_1.0-1.debian.tar.xz",
        ];
        let (dir, request) = dsc_fixture(&dsc, files);
        let declaration = DebBackend::new().declare(&request).unwrap();
        let input_names: Vec<_> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert_eq!(
            input_names,
            [
                "recipe",
                "source:debian.foo_1.0.orig.tar.gz",
                "source:debian.foo_1.0-1.debian.tar.xz"
            ]
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].id, "dpkg-source");
        let _ = std::fs::remove_dir_all(dir);

        let with_files = dsc.replace(
            "Version: 1.0-1\n",
            "Version: 1.0-1\nDEBTRANSFORM-FILES: data.bin\n",
        );
        let (dir, request) = dsc_fixture(&with_files, files);
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].id, "dpkg-source");
        let build_args = format!("{:?}", plan.build_steps()[2].command.args());
        assert!(
            build_args.contains("--source-option=--include-binaries"),
            "{build_args}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    fn quilt_dsc(version: &str, extra: &str, files: &[&str]) -> String {
        let mut dsc = format!(
            "Format: 3.0 (quilt)\nSource: hello\nBinary: hello\nArchitecture: amd64\nVersion: {version}\n{extra}Maintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n hello deb misc optional arch=amd64\nChecksums-Sha256:\n"
        );
        for file in files {
            dsc.push_str(&format!(
                " 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 {file}\n"
            ));
        }
        dsc.push_str("Files:\n");
        for file in files {
            dsc.push_str(&format!(" 0123456789abcdef0123456789abcdef 1234 {file}\n"));
        }
        dsc
    }

    #[test]
    fn dsc_quilt_role_uniqueness_and_component_shape() {
        // Exactly one tarball per role: a second debian, main
        // orig, or component orig tarball in another
        // compression refuses, as does a component name that
        // starts or ends with a hyphen. A set with no debian
        // or no orig tarball refuses on the count.
        for files in [
            vec![
                "hello_1.0.orig.tar.gz",
                "hello_1.0-1.debian.tar.xz",
                "hello_1.0-1.debian.tar.gz",
            ],
            vec![
                "hello_1.0.orig.tar.gz",
                "hello_1.0.orig.tar.xz",
                "hello_1.0-1.debian.tar.xz",
            ],
            vec![
                "hello_1.0.orig.tar.gz",
                "hello_1.0.orig-docs.tar.gz",
                "hello_1.0.orig-docs.tar.xz",
                "hello_1.0-1.debian.tar.xz",
            ],
            vec![
                "hello_1.0.orig.tar.gz",
                "hello_1.0.orig-docs-.tar.gz",
                "hello_1.0-1.debian.tar.xz",
            ],
            vec![
                "hello_1.0.orig.tar.gz",
                "hello_1.0.orig--docs.tar.gz",
                "hello_1.0-1.debian.tar.xz",
            ],
            vec!["hello_1.0.orig.tar.gz"],
            vec!["hello_1.0-1.debian.tar.xz"],
            // Uncompressed tarballs are not a dpkg-source
            // shape in any role: orig, debian, or component.
            vec!["hello_1.0.orig.tar", "hello_1.0-1.debian.tar.xz"],
            vec!["hello_1.0.orig.tar.gz", "hello_1.0-1.debian.tar"],
            vec![
                "hello_1.0.orig.tar.gz",
                "hello_1.0.orig-docs.tar",
                "hello_1.0-1.debian.tar.xz",
            ],
        ] {
            let dsc = quilt_dsc("1.0-1", "", &files);
            let error = dsc_err(&dsc, &files);
            assert!(
                matches!(&error, BackendError::Unsupported(_)),
                "{files:?}: {error}"
            );
        }
        // Distinct components and a hyphenated component name
        // declare.
        let files = [
            "hello_1.0.orig.tar.gz",
            "hello_1.0.orig-docs.tar.gz",
            "hello_1.0.orig-extra-data.tar.xz",
            "hello_1.0-1.debian.tar.xz",
        ];
        let (dir, request) = dsc_fixture(&quilt_dsc("1.0-1", "", &files), &files);
        assert_eq!(DebBackend::new().declare(&request).unwrap().inputs.len(), 5);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dsc_checksum_lists_agree_as_sets() {
        // The checksum lists agree as sets: the same files in
        // a different order in Checksums-Sha256 and
        // Checksums-Sha1 declare, a listed file twice in one
        // list refuses, and lists naming different files
        // refuse as disagreeing.
        let reversed = "Format: 3.0 (quilt)\nSource: hello\nBinary: hello\nArchitecture: amd64\nVersion: 1.0-1\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n hello deb misc optional arch=amd64\nChecksums-Sha256:\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0-1.debian.tar.xz\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\nChecksums-Sha1:\n 0123456789abcdef0123456789abcdef01234567 1234 hello_1.0-1.debian.tar.xz\n 0123456789abcdef0123456789abcdef01234567 1234 hello_1.0.orig.tar.gz\nFiles:\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef 1234 hello_1.0-1.debian.tar.xz\n";
        let (dir, request) = dsc_fixture(reversed, QUILT_FILES);
        assert_eq!(DebBackend::new().declare(&request).unwrap().inputs.len(), 3);
        let _ = std::fs::remove_dir_all(dir);

        let duplicated = QUILT.replace(
            "Files:\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef 1234 hello_1.0-1.debian.tar.xz\n",
            "Files:\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n",
        );
        let error = dsc_err(&duplicated, QUILT_FILES);
        assert!(
            matches!(&error, BackendError::InvalidRecipe(message)
                if message.contains("twice")),
            "{error}"
        );

        let disagreeing = QUILT.replace(
            "Files:\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef 1234 hello_1.0-1.debian.tar.xz\n",
            "Files:\n 0123456789abcdef0123456789abcdef 1234 hello_1.0.orig.tar.gz\n 0123456789abcdef0123456789abcdef 1234 hello_1.0-1.debian.tar.gz\n",
        );
        let error = dsc_err(&disagreeing, QUILT_FILES);
        assert!(
            matches!(&error, BackendError::InvalidRecipe(message)
                if message.contains("disagree")),
            "{error}"
        );
    }

    #[test]
    fn dsc_stamped_quilt_orig_selected_by_exact_name() {
        // The stamped orig set is every listed file except the
        // exact debian tarball: an upstream version carrying
        // the substring `.debian.tar` keeps its orig artifact.
        let files = [
            "hello_1.debian.tar.orig.tar.gz",
            "hello_1.debian.tar-1.debian.tar.xz",
        ];
        let dsc = quilt_dsc("1.debian.tar-1", "OBS-DCH-RELEASE: 1\n", &files);
        let (dir, request) = dsc_fixture(&dsc, &files);
        let request = request.with_release("6.1").unwrap();
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let patterns: Vec<_> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        for pattern in [
            "BUILD/hello_1.debian.tar.orig.tar.gz",
            "BUILD/hello_1.debian.tar-1+6.1.debian.tar.*",
        ] {
            assert!(patterns.contains(&pattern), "{pattern}: {patterns:?}");
        }
        // The unstamped debian tarball is not an artifact:
        // the exclusion is the exact debian name, not a
        // substring filter in either direction.
        assert!(
            !patterns.contains(&"BUILD/hello_1.debian.tar-1.debian.tar.xz"),
            "{patterns:?}"
        );
        let source_tarballs = plan
            .artifact_specs()
            .iter()
            .filter(|spec| spec.kind() == "source-tarball")
            .count();
        assert_eq!(source_tarballs, 4, "{patterns:?}"); // orig, stamped debian, optional shallow/signature companions
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn debtransform_claimed_roles_are_not_overlays() {
        // A `debian.*` file claimed by another transform role
        // is that role only, never also a `debian/` overlay:
        // the upstream tarball of a `debian.foo` source, a
        // series file and patch with `debian.` names, an
        // extra file, and a debian archive with a dotted
        // name. The unclaimed `debian.control` still overlays.
        let dsc = "Format: 3.0 (quilt)\nSource: debian.foo\nBinary: hello\nArchitecture: any\nVersion: 1.0\nMaintainer: A <a@example.org>\nDEBTRANSFORM-TAR: debian.foo_1.0.tar.gz\nDEBTRANSFORM-FILES-TAR: debian.extra.tar.gz\nDEBTRANSFORM-FILES: debian.extra\nDEBTRANSFORM-SERIES: debian.myseries\n";
        let control = TRANSFORM_CONTROL.replace("Source: hello", "Source: debian.foo");
        let changelog = TRANSFORM_CHANGELOG.replace("hello (", "debian.foo (");
        let (dir, request) = transform_fixture(
            dsc,
            &[
                ("debian.foo_1.0.tar.gz", "opaque"),
                ("debian.extra.tar.gz", "opaque"),
                ("debian.extra", "extra\n"),
                ("debian.myseries", "debian.patch\n"),
                ("debian.patch", "--- a/x\n+++ b/x\n"),
                ("debian.control", &control),
                ("debian.changelog", &changelog),
            ],
        );
        let declaration = DebBackend::new().declare(&request).unwrap();
        let names: Vec<_> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        for claimed in [
            "overlay:debian.foo_1.0.tar.gz",
            "overlay:debian.extra.tar.gz",
            "overlay:debian.extra",
            "overlay:debian.myseries",
            "overlay:debian.patch",
        ] {
            assert!(!names.contains(&claimed), "{claimed}: {names:?}");
        }
        assert!(names.contains(&"overlay:debian.control"), "{names:?}");
        assert!(names.contains(&"source:debian.foo_1.0.tar.gz"), "{names:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    // Linux-only: non-UTF-8 file names.
    #[cfg(target_os = "linux")]
    #[test]
    fn debtransform_non_utf8_debian_sibling_refused() {
        // A `debian.*` sibling whose name is not UTF-8 cannot
        // travel in the manifest; it refuses naming the
        // construct instead of declaring a phantom overlay
        // input under its lossy name.
        use std::os::unix::ffi::OsStrExt;
        let (dir, request) = transform_fixture(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        let name = std::ffi::OsStr::from_bytes(b"debian.\xff");
        std::fs::write(dir.join(name), "opaque").unwrap();
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("UTF-8"), "{error}");
        let _ = std::fs::remove_dir_all(dir);

        // Discovery candidates are judged the same way: a
        // non-UTF-8 tarball beside a UTF-8 one would make
        // discovery ambiguous, and a non-UTF-8 .changes
        // would generate the changelog; filtering either
        // out silently builds a different source.
        let dsc = TRANSFORM_DSC.replace("DEBTRANSFORM-TAR: hello-1.0.tar.gz\n", "");
        let (dir, request) = transform_fixture(
            &dsc,
            &[
                ("go.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
        );
        let name = std::ffi::OsStr::from_bytes(b"other\xff.tar.gz");
        std::fs::write(dir.join(name), "opaque").unwrap();
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("UTF-8"), "{error}");
        let _ = std::fs::remove_dir_all(dir);

        let (dir, request) = transform_fixture(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
            ],
        );
        let name = std::ffi::OsStr::from_bytes(b"hello\xff.changes");
        std::fs::write(dir.join(name), TRANSFORM_CHANGELOG).unwrap();
        let error = DebBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("UTF-8"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn debtransform_plain_tar_orig_converts_to_gzip() {
        // A plain .tar upstream archive converts to the
        // gzip orig tarball dpkg-source recognises, like
        // every other compression; a bare .orig.tar is
        // refused by dpkg-source as unrecognized.
        let dsc = TRANSFORM_DSC.replace(
            "DEBTRANSFORM-TAR: hello-1.0.tar.gz",
            "DEBTRANSFORM-TAR: hello-1.0.tar",
        );
        let (dir, output) = run_transform(
            &dsc,
            &[
                ("hello-1.0.tar", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
            "hello-1.0.tar",
            &[("src/hello.txt", "hello\n")],
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(dir.join("build/hello_1.0.orig.tar.gz").is_file());
        assert!(!dir.join("build/hello_1.0.orig.tar").exists());
        let listing = std::process::Command::new("tar")
            .arg("-tzf")
            .arg(dir.join("build/hello_1.0.orig.tar.gz"))
            .output()
            .unwrap();
        assert!(listing.status.success());
        assert!(
            String::from_utf8(listing.stdout)
                .unwrap()
                .contains("hello-1.0/src/hello.txt")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn debtransform_declared_epoch_disagreeing_with_changelog_recorded() {
        // A declared epoch naming another instant than
        // the changelog is recorded, and the declared
        // epoch dates the fake entry.
        let (dir, output) = run_transform_inner(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
            "hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[],
            false,
            None,
            Some("1767225600"),
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("\"epoch_agrees\":false"), "{stderr}");
        assert!(stderr.contains("\"epoch\":1767225600"), "{stderr}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn debtransform_script_corrupt_archive_and_leading_blank_changelog() {
        // A compressed source archive whose stream is corrupt
        // after the payload fails the transform: the
        // decompressor's exit status is not masked by the
        // gzip it feeds. A changelog with a leading blank
        // line, which dpkg-parsechangelog accepts, transforms.
        let dsc = TRANSFORM_DSC.replace(
            "DEBTRANSFORM-TAR: hello-1.0.tar.gz",
            "DEBTRANSFORM-TAR: go.tar.bz2",
        );
        let (dir, output) = run_transform_inner(
            &dsc,
            &[
                ("go.tar.bz2", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
            "go.tar.bz2",
            &[("src/hello.txt", "hello\n")],
            &[],
            true,
            None,
            None,
            &[],
        );
        assert!(
            !output.status.success(),
            "corrupt archive transformed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(dir);

        let changelog = format!("\n{TRANSFORM_CHANGELOG}");
        let (dir, output) = run_transform(
            TRANSFORM_DSC,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", &changelog),
            ],
            "hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn debtransform_obscpio_unpacks_into_staging() {
        // A judged debian.obscpio beside a template is a
        // debian archive: the transform step unpacks it into
        // staging, so its files land in the generated debian
        // tarball, and a sibling naming the same debian/
        // path is the archive conflict, as with a debian
        // tarball.
        let dsc = TRANSFORM_DSC.replace("Format: 1.0", "Format: 3.0 (quilt)");
        let bytes = obscpio_bytes(&[
            ("debian/compat", 0o100644, 1, b"13\n"),
            (
                "debian/install",
                0o100644,
                1,
                b"src/hello.txt usr/share/hello\n",
            ),
        ]);
        let (dir, output) = run_transform_inner(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("debian.obscpio", "opaque"),
            ],
            "hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[],
            false,
            Some(&bytes),
            None,
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let artifact = dir.join("build/deb-transform/hello_1.0-1.debian.tar.gz");
        let listing = std::process::Command::new("tar")
            .arg("-tzf")
            .arg(&artifact)
            .output()
            .unwrap();
        assert!(listing.status.success());
        let listing = String::from_utf8(listing.stdout).unwrap();
        for expected in ["debian/compat", "debian/install"] {
            assert!(
                listing.lines().any(|line| line == expected),
                "{expected}: {listing}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);

        let (dir, output) = run_transform_inner(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("debian.compat", "13\n"),
                ("debian.obscpio", "opaque"),
            ],
            "hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[],
            false,
            Some(&bytes),
            None,
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("exists in both"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A stored (uncompressed) zip of the tree under
    /// `root`, written by hand so the fixture needs no
    /// host zip tool. Entry timestamps sit after the
    /// stubbed changelog epoch, except a file named
    /// `old.txt`, whose entry predates it: the clamp
    /// must cap the former and preserve the latter.
    #[cfg(unix)]
    fn write_stored_zip(path: &Path, root: &Path) {
        fn collect(root: &Path, dir: &Path, entries: &mut Vec<(String, u32, Vec<u8>)>) {
            let mut names: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            names.sort();
            for entry in names {
                let rel = entry
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                if entry.is_dir() {
                    entries.push((format!("{rel}/"), 0o40755, Vec::new()));
                    collect(root, &entry, entries);
                } else {
                    entries.push((rel, 0o100644, std::fs::read(&entry).unwrap()));
                }
            }
        }
        let mut entries = Vec::new();
        collect(root, root, &mut entries);
        std::fs::write(path, zip_bytes(&entries)).unwrap();
    }

    /// Stored-zip bytes for raw `(name, mode, content)`
    /// members in the given order, so a symlink member
    /// and a member through it can be planted exactly.
    #[cfg(unix)]
    fn zip_bytes(entries: &[(String, u32, Vec<u8>)]) -> Vec<u8> {
        fn crc32(data: &[u8]) -> u32 {
            let mut crc = 0xffff_ffffu32;
            for byte in data {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    crc = if crc & 1 == 1 {
                        (crc >> 1) ^ 0xedb8_8320
                    } else {
                        crc >> 1
                    };
                }
            }
            !crc
        }
        let mut zip = Vec::new();
        let mut central = Vec::new();
        for (name, mode, data) in entries {
            let (dos_date, dos_time) = if name.ends_with("old.txt") {
                (((2020 - 1980) << 9) | (1 << 5) | 2, 12 << 11)
            } else {
                (((2026 - 1980) << 9) | (12 << 5) | 28, 12 << 11)
            };
            let crc = crc32(data);
            let offset = zip.len() as u32;
            zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            zip.extend_from_slice(&20u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&(dos_time as u16).to_le_bytes());
            zip.extend_from_slice(&(dos_date as u16).to_le_bytes());
            zip.extend_from_slice(&crc.to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(name.as_bytes());
            zip.extend_from_slice(data);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&(3u16 << 8 | 20).to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&(dos_time as u16).to_le_bytes());
            central.extend_from_slice(&(dos_date as u16).to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&(mode << 16).to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let central_offset = zip.len() as u32;
        zip.extend_from_slice(&central);
        zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        zip.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        zip.extend_from_slice(&(central.len() as u32).to_le_bytes());
        zip.extend_from_slice(&central_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip
    }

    /// Ustar bytes for raw `(name, typeflag, mode,
    /// linkname, content)` members in the given order,
    /// so a symlink member and a member through it can
    /// be planted exactly as an archive would carry
    /// them.
    #[cfg(unix)]
    fn tar_bytes(members: &[(&str, u8, u32, &str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, typeflag, mode, link, content) in members {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            header[124..136].copy_from_slice(format!("{:011o}\0", content.len()).as_bytes());
            header[136..148].copy_from_slice(format!("{:011o}\0", 1_704_067_200u32).as_bytes());
            header[156] = *typeflag;
            header[157..157 + link.len()].copy_from_slice(link.as_bytes());
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            for byte in &mut header[148..156] {
                *byte = b' ';
            }
            let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
            header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&header);
            tar.extend_from_slice(content);
            let padding = (512 - content.len() % 512) % 512;
            tar.resize(tar.len() + padding, 0);
        }
        tar.resize(tar.len() + 1024, 0);
        tar
    }

    #[cfg(unix)]
    #[test]
    fn debtransform_member_judging_refuses_planted_symlink_escapes() {
        // A symlink member with a later member through it
        // refuses before extraction in every archive the
        // transform extracts (orig tar, debian tar, zip),
        // and the file outside the extraction tree the
        // member names is untouched. A hard link naming
        // an outside file and a setuid member refuse the
        // same way; an internal symlink and a hard link
        // to an earlier regular file member build.
        let outside = std::env::temp_dir().join(format!(
            "buildcrab-deb-escape-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.txt");
        std::fs::write(&victim, "original\n").unwrap();
        let target = outside.to_str().unwrap().to_owned();
        let refused = |output: &std::process::Output, needle: &str| {
            assert!(!output.status.success(), "escape transformed");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(needle), "{needle}: {stderr}");
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original\n");
        };

        // Orig tar: symlink member, then a file through it.
        let dsc = TRANSFORM_DSC.replace(
            "DEBTRANSFORM-TAR: hello-1.0.tar.gz",
            "DEBTRANSFORM-TAR: hello-1.0.tar",
        );
        let tar = tar_bytes(&[
            ("hello-1.0/", b'5', 0o755, "", b""),
            ("hello-1.0/escape", b'2', 0o777, &target, b""),
            ("hello-1.0/escape/victim.txt", b'0', 0o644, "", b"pwned\n"),
        ]);
        let (dir, output) = run_transform_inner(
            &dsc,
            &[
                ("hello-1.0.tar", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
            "hello-1.0.tar",
            &[],
            &[],
            false,
            None,
            None,
            &[("hello-1.0.tar", &tar)],
        );
        refused(&output, "traverses symlink member");
        let _ = std::fs::remove_dir_all(dir);

        // Debian tar: the same shape under debian/.
        let quilt = TRANSFORM_DSC
            .replace("Format: 1.0", "Format: 3.0 (quilt)")
            .replace(
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\n",
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\nDEBTRANSFORM-FILES-TAR: debian.tar\n",
            );
        let debtar = tar_bytes(&[
            ("debian/", b'5', 0o755, "", b""),
            ("debian/escape", b'2', 0o777, &target, b""),
            ("debian/escape/victim.txt", b'0', 0o644, "", b"pwned\n"),
        ]);
        let (dir, output) = run_transform_inner(
            &quilt,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.tar", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
            "hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n")],
            &[],
            false,
            None,
            None,
            &[("debian.tar", &debtar)],
        );
        refused(&output, "traverses symlink member");
        let _ = std::fs::remove_dir_all(dir);

        // Zip: judged before unzip extracts anything, and
        // an absolute member refuses instead of being
        // silently rewritten into the tree.
        let zip_dsc = TRANSFORM_DSC.replace(
            "DEBTRANSFORM-TAR: hello-1.0.tar.gz",
            "DEBTRANSFORM-TAR: hello-1.0.zip",
        );
        let zip = zip_bytes(&[
            ("hello-1.0/".into(), 0o40755, Vec::new()),
            (
                "hello-1.0/escape".into(),
                0o120777,
                target.clone().into_bytes(),
            ),
            (
                "hello-1.0/escape/victim.txt".into(),
                0o100644,
                b"pwned\n".to_vec(),
            ),
        ]);
        let (dir, output) = run_transform_inner(
            &zip_dsc,
            &[
                ("hello-1.0.zip", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
            "hello-1.0.zip",
            &[],
            &[],
            false,
            None,
            None,
            &[("hello-1.0.zip", &zip)],
        );
        assert!(!output.status.success(), "escape transformed");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original\n");
        let _ = std::fs::remove_dir_all(dir);
        let absolute = zip_bytes(&[
            (
                victim.to_str().unwrap().into(),
                0o100644,
                b"pwned\n".to_vec(),
            ),
            ("hello-1.0/ok.txt".into(), 0o100644, b"ok\n".to_vec()),
        ]);
        let (dir, _output) = run_transform_inner(
            &zip_dsc,
            &[
                ("hello-1.0.zip", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
            "hello-1.0.zip",
            &[],
            &[],
            false,
            None,
            None,
            &[("hello-1.0.zip", &absolute)],
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original\n");
        let _ = std::fs::remove_dir_all(dir);

        // Hard link to an outside file, then a regular
        // member at the same path; and a setuid member.
        for members in [
            vec![
                ("hello-1.0/", b'5', 0o755, "", b"".as_slice()),
                (
                    "hello-1.0/victim.txt",
                    b'1',
                    0o644,
                    victim.to_str().unwrap(),
                    b"".as_slice(),
                ),
                (
                    "hello-1.0/victim.txt",
                    b'0',
                    0o644,
                    "",
                    b"pwned\n".as_slice(),
                ),
            ],
            vec![
                ("hello-1.0/", b'5', 0o755, "", b"".as_slice()),
                ("hello-1.0/setuid", b'0', 0o4755, "", b"x".as_slice()),
            ],
        ] {
            let tar = tar_bytes(&members);
            let (dir, output) = run_transform_inner(
                &dsc,
                &[
                    ("hello-1.0.tar", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                    ("debian.changelog", TRANSFORM_CHANGELOG),
                ],
                "hello-1.0.tar",
                &[],
                &[],
                false,
                None,
                None,
                &[("hello-1.0.tar", &tar)],
            );
            assert_eq!(
                std::fs::read_to_string(&victim).unwrap(),
                "original\n",
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let _ = std::fs::remove_dir_all(dir);
        }

        // Benign links build: an internal symlink and a
        // hard link to an earlier regular file member.
        let tar = tar_bytes(&[
            ("hello-1.0/", b'5', 0o755, "", b""),
            ("hello-1.0/real.txt", b'0', 0o644, "", b"hello\n"),
            ("hello-1.0/link", b'2', 0o777, "real.txt", b""),
            ("hello-1.0/hard", b'1', 0o644, "hello-1.0/real.txt", b""),
        ]);
        let (dir, output) = run_transform_inner(
            &dsc,
            &[
                ("hello-1.0.tar", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
            ],
            "hello-1.0.tar",
            &[],
            &[],
            false,
            None,
            None,
            &[("hello-1.0.tar", &tar)],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[cfg(unix)]
    #[test]
    fn control_origtar_delta_judges_members_before_extraction() {
        // The delta form extracts the tarball in the
        // root: a symlink member with a later member
        // through it is recorded as a skipped export, the
        // outside file is untouched, and no export lands
        // beside the source root.
        let outside = std::env::temp_dir().join(format!(
            "buildcrab-deb-origtar-escape-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.txt");
        std::fs::write(&victim, "original\n").unwrap();
        let root = std::env::temp_dir().join(format!(
            "buildcrab-deb-origtar-root-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let source = root.join("usr/src/packages/SOURCES");
        let origtar = source.join("build.origtar");
        std::fs::create_dir_all(&origtar).unwrap();
        let tar = tar_bytes(&[
            ("hello-1.0/", b'5', 0o755, "", b""),
            (
                "hello-1.0/escape",
                b'2',
                0o777,
                outside.to_str().unwrap(),
                b"",
            ),
            ("hello-1.0/escape/victim.txt", b'0', 0o644, "", b"pwned\n"),
        ]);
        std::fs::write(origtar.join("hello_1.0.orig.tar"), tar).unwrap();
        std::fs::write(origtar.join("hello_1.0.orig.tar.xz.delta"), "delta").unwrap();
        let step = buildcrab_core::install::Step::op(
            "deb-origtar",
            StepOp::DebOrigtar {
                source_dir: buildcrab_core::runner::PosixPath::new("/usr/src/packages/SOURCES")
                    .unwrap(),
                entries: vec![OrigtarEntryOp {
                    tar: "hello_1.0.orig.tar".to_owned(),
                    delta: Some("hello_1.0.orig.tar.xz.delta".to_owned()),
                    output: "hello_1.0.orig.tar.xz".to_owned(),
                }],
            },
        );
        let output =
            buildcrab_core::step_op::run_op(&step, &root, &std::collections::BTreeMap::new(), None)
                .unwrap();
        assert_eq!(output.exit_code, Some(0), "{}", output.output);
        assert!(
            output.output.contains("traverses symlink member"),
            "{}",
            output.output
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original\n");
        assert!(
            !root.join("usr/src/packages/hello_1.0.orig.tar.xz").exists(),
            "export landed beside the source root"
        );
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    // Linux-only: the listing uses GNU tar --full-time.
    #[cfg(target_os = "linux")]
    #[test]
    fn debtransform_tar_members_clamp_to_the_epoch() {
        // Every tar the transform writes -- the quilt
        // debian tarball and the zip-converted orig
        // tarball -- clamps member mtimes (directories
        // and files) to the epoch, declared or derived
        // from the changelog, preserving older member
        // mtimes instead of restamping them. The stubbed
        // changelog epoch is 1704067200 (2024-01-01 UTC);
        // staging and zip entries carry later wall/entry
        // times, so an unclamped writer shows those.
        fn listing(path: &Path) -> String {
            let output = std::process::Command::new("tar")
                .args(["--full-time", "-tvzf"])
                .arg(path)
                .env("TZ", "UTC")
                .output()
                .unwrap();
            assert!(output.status.success(), "tar -tvzf {path:?}");
            String::from_utf8(output.stdout).unwrap()
        }
        let dsc = TRANSFORM_DSC
            .replace("Format: 1.0", "Format: 3.0 (quilt)")
            .replace(
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\n",
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz\nDEBTRANSFORM-FILES: data.bin\nDEBTRANSFORM-SERIES: patches.series\n",
            );
        let (dir, output) = run_transform_inner(
            &dsc,
            &[
                ("hello-1.0.tar.gz", "opaque"),
                ("debian.control", TRANSFORM_CONTROL),
                ("debian.changelog", TRANSFORM_CHANGELOG),
                ("data.bin", "data\n"),
                ("patches.series", "fix.patch\n"),
                ("fix.patch", "--- a/x\n+++ b/x\n"),
            ],
            "hello-1.0.tar.gz",
            &[("src/hello.txt", "hello\n"), ("debian/compat", "13\n")],
            &[],
            false,
            None,
            Some("1704067200"),
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let listing_text = listing(&dir.join("build/deb-transform/hello_1.0-1.debian.tar.gz"));
        for expected in [
            "debian/",
            "debian/changelog",
            "debian/patches/",
            "debian/patches/fix.patch",
            "debian/patches/series",
            "debian/source/format",
            "data.bin",
        ] {
            assert!(
                listing_text.lines().any(|line| line.ends_with(expected)),
                "{expected}: {listing_text}"
            );
        }
        for line in listing_text.lines() {
            assert!(
                line.contains("2024-01-01 00:00:00"),
                "member not clamped to the epoch: {line}\n{listing_text}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);

        // The zip-converted orig tarball is the sibling
        // writer: clamped under a declared epoch and
        // under the changelog-derived epoch alike, with
        // an entry older than the epoch preserved.
        for (declared, epoch_text) in [
            (Some("1704067200"), "2024-01-01 00:00:00"),
            (None, "2025-12-01 10:00:00"),
        ] {
            let dsc = TRANSFORM_DSC.replace(
                "DEBTRANSFORM-TAR: hello-1.0.tar.gz",
                "DEBTRANSFORM-TAR: hello-1.0.zip",
            );
            let (dir, output) = run_transform_inner(
                &dsc,
                &[
                    ("hello-1.0.zip", "opaque"),
                    ("debian.control", TRANSFORM_CONTROL),
                    ("debian.changelog", TRANSFORM_CHANGELOG),
                ],
                "hello-1.0.zip",
                &[("src/hello.txt", "hello\n"), ("src/old.txt", "old\n")],
                &[],
                false,
                None,
                declared,
                &[],
            );
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let listing_text = listing(&dir.join("build/hello_1.0.orig.tar.gz"));
            for line in listing_text.lines() {
                let expected = if line.ends_with("src/old.txt") {
                    "2020-01-02 12:00:00"
                } else {
                    epoch_text
                };
                assert!(
                    line.contains(expected),
                    "declared {declared:?}: member not clamped: {line}\n{listing_text}"
                );
            }
            assert!(listing_text.contains("src/hello.txt"), "{listing_text}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
