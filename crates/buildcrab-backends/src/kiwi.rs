//! Kiwi backend: image build delegated to `kiwi-ng` in
//! the prepared root over the caller-resolved rpm closure.
//!
//! Modelled core: one appliance type (or several types
//! with exactly one `primary`), the stock virtuals for
//! that chosen type (`kiwi-image:<type>` from schema
//! 5.6, `kiwi-filesystem:<filesystem>`,
//! `kiwi-packagemanager:<packagemanager>`) as
//! dependencies, `bootstrap`/`image` and
//! matching build-type package sets as dependencies,
//! `delete`/`uninstall` sets as removals that are not
//! dependencies, and `arch` filters on `preferences`
//! blocks and `package` entries judged against the
//! target arch, as stock `Build::Kiwi` judges package
//! filters against the wanted platform and the plan
//! pins that arch for `kiwi-ng --target-arch`.
//! Stock collects every type's virtuals and ignores
//! build-type sets; the engine builds one `--type`, so
//! unbuilt types contribute no virtuals and the matching
//! build-type set is a dependency. Description,
//! certificates, users, drivers, and strip
//! sections delegate to kiwi-ng over the staged
//! description. The one modelled repository shape is
//! `obsrepositories:/`: the scheduler expands it to the
//! project repository search path, so the caller-resolved
//! closure is exactly what it names, and the plan passes
//! `--ignore-repos-used-for-build` so kiwi-ng never tries
//! to fetch the pseudo-url. Without that element the
//! scheduler image pool is empty and every image package
//! is unresolvable, however the project path is provisioned.
//! The scheduler `--kiwi-parameter` repository wiring
//! travels as the `kiwi-parameters` distro setting and is
//! judged whole: `--ignore-repos` plus
//! `--add-repo`/`--add-repotype rpm-md`/`--add-repoprio`
//! triples naming staged offline repositories
//! (`dir:///./repos/...`) in priority order. The plan
//! emits the stock `build-recipe-kiwi` translation of
//! that kiwi8 shape, never verbatim: the ignore flag as
//! `--ignore-repos-used-for-build` (once, beside any
//! `obsrepositories:/` element) and each triple as one
//! `--add-repo <source>,rpm-md,,<priority>` after
//! `--target-dir`. Any other kiwi
//! parameter, a repository outside the staged tree, a
//! non-rpm-md type, or priorities out of sequence refuse
//! by name instead of changing where kiwi-ng resolves
//! packages unmodelled.
//! Product type, every other repository shape, instsource
//! elements, profiles anywhere, containerconfig,
//! derived containers, include (the included description
//! is not a declared input), and containers (registry
//! fetch) refuse by name. SBOM generation is modelled: each
//! `sbom:<format>` buildflag (spdx/cyclonedx/spdx3,
//! sorted unique as stock) generates its sidecar from
//! the built image root through the stock
//! `generate_sbom` host-side, as stock runs it, with metadata
//! vcs/disturl/buildtime stamps; stock copies the
//! result beside each bundle `.packages` file under
//! that file's stem and silently drops it when the
//! bundle carries none; the modelled bundle step
//! (`kiwi-ng result bundle` with the scheduler release
//! stamp, unbundled result files replaced, the bundle
//! changes.xz stock does not export dropped) runs
//! before it, and the SBOM step writes beside the
//! bundle `.packages` stem, failing closed on a
//! missing `.packages` or an empty or failed
//! generation instead.
//! Container image types (docker/oci) generate theirs
//! from the saved container archive in the container
//! postprocess below, as stock does. A declared
//! `source_date_epoch` arms the reproducible profile on
//! the offline archive types (`docker`, `oci`, `wsl`,
//! `appx`, `tbz`): the closure install steps and the
//! kiwi-ng step run under the canonical umask, and they
//! and every writer step beside them carry the canonical
//! build environment (epoch, timezone, locale, hostname,
//! hash seeds), and the containerinfo/SBOM buildtime
//! stamps are the judged epoch. Under the
//! profile the archive-internal bytes and the
//! writer-owned output shape pin after kiwi-ng,
//! pin-or-refuse: a docker/oci archive pins its
//! image config `created`/history stamps at the
//! epoch, its layer tar members (order preserved,
//! mtimes clamped to the epoch, owners and modes
//! preserved, owner names empty, gzip headers at
//! the epoch), and every digest naming them
//! (diff_ids, config/manifest digests, blob names,
//! descriptor sizes; a hybrid archive carrying
//! both the docker and oci graphs pins both), then
//! retars the wrapper
//! sorted with zeroed owners, pinned modes, and
//! epoch member mtimes; a `tbz` root archive pins
//! its tar members the same way under a fixed
//! bzip2 recompress; an `appx`/`wsl` zip package
//! sorts its members bytewise, pins DOS and
//! UT/NTFS member timestamps at the epoch, and
//! pins a nested root archive member inside (an
//! unmodelled nested compression refuses by name or
//! by content magic), and a `wsl` root tar.gz pins
//! as a layer does. Travelling checksum sidecars
//! regenerate over the pinned bytes in their
//! modelled shape and SBOM generation reads the
//! pinned archive; a signature sidecar, an
//! archive-name variant beside the modelled
//! archive, and a duplicate JSON key in a
//! canonicalised document refuse. A shape the pin
//! does not model (an unmodelled member, media type,
//! compression, or signed appx shape; a digest or
//! diff_id naming other bytes; a symlinked,
//! non-regular, or hardlinked archive) refuses by
//! name with the original bytes standing instead of
//! pinning as found. After every writer step every
//! top-level regular artifact file, dotfiles
//! included, pins mode 0644 and the epoch mtime, a
//! top-level symlink or directory pins its own
//! mtime, and a top-level special or hardlinked
//! file, an empty target, and a missing or empty
//! beside directory refuse by name; a
//! non-container archive type pins its top-level
//! regular artifact files and the SBOM sidecar the
//! same way. A declared
//! epoch beside a mount-populated filesystem or disk
//! type (`oem`, `iso`, `kis`, `pxe`, a filesystem type,
//! or an unmodelled type) refuses by name: an epoch alone
//! does not make a mounted filesystem image bit-identical;
//! that shape is a gap to fix, not a bound. A judged
//! `container-timestamp` buildflag (numeric epoch, `source_date_epoch`
//! through the typed request field, or `scm` through
//! the sources `_scmsync.obsinfo` mtime) stamps the
//! same environment, closure install steps included,
//! for the docker/oci container types
//! stock stamps (docker only in stock; oci is the same
//! container build); garbage and a missing named input
//! refuse instead of stock warn-and-continue, a flag
//! naming a different epoch than the declared one
//! refuses instead of picking a winner, and a
//! non-container type passes a numeric/`scm` flag
//! unstamped as stock does; the `source_date_epoch`
//! flag beside a mount-populated type is the same stock
//! no-op, unstamped and unrefused, where a typed epoch
//! alone there refuses. The modelled archive-internal
//! shapes pin as above and the unmodelled ones refuse
//! by name; payload content a recipe embeds (a
//! wall-clock string in a file or an unknown config
//! field) stays declared content the perturbed-rerun
//! gate detects only when its perturbations trigger
//! it in the compared outputs.
//! Product type, repository and
//! instsource elements, profiles anywhere,
//! containerconfig, derived containers, include (the
//! included description is not a declared input),
//! containers (registry fetch), extension content,
//! patternType/bootstrap_package package-set attributes
//! and collection/product/archive/ignore/file package
//! entries in an active set,
//! package-set types naming no modelled or declared
//! type, and unknown top-level elements
//! refuse by name instead of building a different image
//! than the recipe describes. Package-summaries
//! enablement (the `package_summaries` request field or
//! the staged stock `repos/.pkgsummaries` marker stock
//! judges with `test -e`) generates
//! `<stem>.pkgsummaries` for the docker/oci container
//! types: a step after kiwi-ng introspects the saved
//! container archive beside each `.packages` in stock
//! `create_container_package_list --summaries` shape;
//! a marker escaping the source tree refuses instead of
//! being followed. Enablement on a non-container type
//! writes no sidecar, as stock judges the marker by
//! type. Container postprocess is modelled for the
//! docker/oci types in stock
//! `postprocess_kiwi_containers` shape: a step after
//! kiwi-ng uncompresses each bundle container archive
//! (`.docker.tar.xz`/`.oci.tar.xz` to `.docker.tar`/
//! `.oci.tar`, regenerating the `.sha256` beside the
//! uncompressed name when the compressed sidecar
//! exists, removing the compressed pair) and writes
//! `<stem>.docker.containerinfo`/
//! `<stem>.oci.containerinfo` in stock
//! `Build::Kiwi::showcontainerinfo` shape (image name,
//! first-preferences version, scheduler release,
//! `OBS-Milestone`/`OBS-Imagerepo` comment fields,
//! disturl/buildtime stamps, archive file name; tags
//! ride only from containerconfig and the profile
//! append only from profiles, both refused, and an
//! `OBS-Profiles` comment on a container type refuses
//! by name). Deliberate divergences, stock fail-open:
//! stock silently removes an empty/failed containerinfo
//! and succeeds, and succeeds with no container
//! archive at all; the modelled step fails closed on
//! a missing, empty, duplicated, or unmodelled-name
//! archive, a pre-existing containerinfo, and any
//! uncompress/sha256/containerinfo write failure, and
//! writes no sidecar it did not generate. The same
//! step then generates each requested SBOM format
//! (sorted unique) from each named archive beside it
//! (`<stem>.docker.spdx.json` / `<stem>.oci.cdx.json`
//! and kin, the stock `${archive%.tar}.<format>.json`
//! naming with cyclonedx shortened to cdx) through
//! `generate_sbom --dist/--configdir/--arch` with the
//! judged-epoch buildtime and metadata vcs/disturl stamps and
//! `--container-docker-archive` or
//! `--container-oci-archive` by archive suffix, as
//! stock `postprocess_kiwi_containers` passes them;
//! the dist/configdir travel as the typed `sbom`
//! request field, required for a container SBOM
//! request and refused where no container generation
//! consumes it (the non-container generation passes
//! none, as stock passes none there). Stock deletes
//! an empty container SBOM result and succeeds, and
//! ignores a failed generation the same way; here an
//! empty or failed generation, a missing tool, or a
//! pre-existing SBOM sidecar fails the step naming
//! the format, removes the containerinfo and SBOM
//! sidecars this run already wrote, and leaves any
//! pre-existing sidecar untouched — a deliberate
//! fail-closed divergence. Artifacts the step writes
//! carry the stock redirect mode (`0666 & ~umask`),
//! not the temporary file's `0600`.
//! Deliberate
//! divergence: stock ignores the introspection exit
//! status and the shell redirection leaves an empty
//! sidecar on failure; the modelled step fails closed
//! and writes no sidecar it did not introspect. The
//! engine never fetches: a repository element naming
//! anything but `obsrepositories:/` would make kiwi-ng
//! resolve outside the offline closure, so it refuses.

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Claimed, Declaration, Dependency, Input, InputSource,
    Output, PlanContext, RecipeBackend, recipe_inside_sources,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::image_operation::{
    ImageOperation, PackageListJob, PackageQuery, PackageSource, SbomSpec, SbomTarget,
};
use buildcrab_core::install::Step;
use buildcrab_core::runner::{RunAs, StepText};

use super::docker_containerinfo::{ContainerInfo, Repo};
use super::{
    BuildflagContext, BuildflagPolicy, CONTAINER_REQUEST_FIELDS, ContainerTimestamp,
    IMAGE_DEPENDENCY_FLAGS, container_timestamp_flag, operation_step, operation_step_as,
    other_artifact_spec, package_identity, package_summaries_enabled, read_recipe,
    rpm_install_plan, scm_timestamp, staged_recipe_dir, validate_bare_name, validate_buildflags,
    validate_distro_settings, validate_image_init, validate_image_plan, workdir,
};

/// The kiwi backend.
#[derive(Debug, Default)]
pub struct KiwiBackend;

impl KiwiBackend {
    pub fn new() -> Self {
        Self
    }
}

/// The modelled kiwi declaration: image name, the single
/// appliance type, and the dependency names (stock
/// virtuals for the chosen type, then package names).
struct KiwiRecipe {
    name: String,
    image_type: String,
    packages: Vec<String>,
    obsrepositories: bool,
    /// First-preferences `<version>`, the stock
    /// containerinfo version source.
    version: Option<String>,
    /// `OBS-Milestone:` comment value, first match.
    milestone: Option<String>,
    /// `OBS-Imagerepo:` comment urls, in order.
    imagerepos: Vec<String>,
    /// An `OBS-Profiles:` comment is present: stock
    /// appends the used profile to the container name
    /// and gates sections by it, neither modelled.
    obs_profiles: bool,
}

/// One stock `OBS-<key>:` comment value from a recipe
/// line, in the anchored shape stock
/// `Build::Kiwi` regexes judge
/// (`^\s*<!--\s+OBS-Key:\s+(.*)\s+-->\s*$`).
fn obs_comment_value(line: &str, key: &str) -> Option<String> {
    let rest = line.trim().strip_prefix("<!--")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start().strip_prefix(key)?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start().strip_suffix("-->")?;
    if !rest.ends_with(char::is_whitespace) {
        return None;
    }
    let value = rest.trim_end();
    (!value.is_empty()).then(|| value.to_owned())
}

/// Judge a `<repository>` element: exactly the
/// `obsrepositories:/` shape is modelled, because the
/// scheduler expands that pseudo-url to the project
/// repository search path the closure was resolved
/// against. Any other source, attribute, or child would
/// name repositories outside that closure.
fn judge_repository(element: roxmltree::Node<'_, '_>) -> Result<(), BackendError> {
    let refuse = || {
        unsupported(
            "kiwi repository is not modelled: only one \
             obsrepositories:/ repository is modelled, the engine builds \
             over the offline closure and never fetches; refusing"
                .into(),
        )
    };
    let mut repository_type = None;
    for attribute in element.attributes() {
        match attribute.name() {
            "type" => repository_type = Some(attribute.value()),
            // Priority orders repositories against each
            // other; with the single modelled repository
            // there is nothing to order.
            "priority"
                if !attribute.value().is_empty()
                    && attribute.value().bytes().all(|byte| byte.is_ascii_digit())
                    && attribute.value().parse::<u32>().is_ok() => {}
            _ => return Err(refuse()),
        }
    }
    if repository_type != Some("rpm-md") {
        return Err(refuse());
    }
    let mut sources = element.children().filter(|node| node.is_element());
    let Some(source) = sources.next() else {
        return Err(refuse());
    };
    if sources.next().is_some()
        || source.tag_name().name() != "source"
        || source.children().any(|node| node.is_element())
        || element
            .children()
            .filter(|node| node.is_text())
            .any(|node| !node.text().unwrap_or_default().trim().is_empty())
        || source
            .children()
            .filter(|node| node.is_text())
            .any(|node| !node.text().unwrap_or_default().trim().is_empty())
    {
        return Err(refuse());
    }
    let mut attributes = source.attributes();
    match (attributes.next(), attributes.next()) {
        (Some(attribute), None)
            if attribute.name() == "path" && attribute.value() == "obsrepositories:/" =>
        {
            Ok(())
        }
        _ => Err(refuse()),
    }
}

/// One `<type>` entry: image type, primary flag, the
/// filesystem virtual it carries, and whether stock
/// would skip it as optional beside other types.
struct KiwiType {
    image: String,
    primary: bool,
    filesystem: Option<String>,
    optional: bool,
}

fn bool_attribute(node: roxmltree::Node<'_, '_>, attribute: &str) -> Result<bool, BackendError> {
    match node.attribute(attribute) {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(BackendError::InvalidRecipe(format!(
            "kiwi <type> {attribute} is not true or false"
        ))),
    }
}

/// Stock emits `kiwi-image:<type>` only from schema 5.6;
/// an absent schema version is pre-5.6, an unparsable one
/// refuses instead of guessing the virtual set.
fn schema_at_least_56(root: roxmltree::Node<'_, '_>) -> Result<bool, BackendError> {
    let Some(version) = root.attribute("schemaversion") else {
        return Ok(false);
    };
    let mut parts = version.split('.');
    let parse = |part: Option<&str>| part.and_then(|part| part.parse::<u32>().ok());
    match (parse(parts.next()), parse(parts.next()), parts.next()) {
        (Some(major), Some(minor), None) => Ok((major, minor) >= (5, 6)),
        _ => Err(BackendError::InvalidRecipe(
            "kiwi schemaversion is not major.minor".into(),
        )),
    }
}

fn unsupported(message: String) -> BackendError {
    BackendError::Unsupported(message)
}

/// Package-set types kiwi installs only when the named
/// image type is built. The modelled image types are
/// named here so a set for a type the recipe does not
/// declare is inactive rather than refused; a set naming
/// any other type the recipe declares is judged the
/// same way once the declared types are known, and a
/// set naming no modelled or declared type refuses.
const BUILD_TYPE_SETS: &[&str] = &[
    "appx", "docker", "iso", "kis", "oci", "oem", "pxe", "tbz", "wsl",
];

/// One entry of a packages set, judged only when the set
/// is active for the chosen type: an inactive build-type
/// set is excluded whole, collection entries included.
enum PackageEntry {
    Package {
        name: Option<String>,
        arch: Option<String>,
    },
    Other(String),
}

/// One `<packages>` set as written, judged after the
/// declared and chosen types are known.
struct PackageSet {
    kind: String,
    /// A `patternType`/`bootstrap_package` attribute the
    /// modelled install does not honour, refused only
    /// when the set is active for the chosen type.
    unmodelled_attribute: Option<&'static str>,
    entries: Vec<PackageEntry>,
}

fn arch_applies(filter: Option<&str>, target_arch: &str) -> Result<bool, BackendError> {
    match filter {
        None => Ok(true),
        Some(list) => {
            let mut applies = false;
            for arch in list.split(',') {
                validate_bare_name("kiwi arch filter", arch)?;
                applies |= arch == target_arch;
            }
            Ok(applies)
        }
    }
}

fn parse_kiwi(text: &str, target_arch: &str) -> Result<KiwiRecipe, BackendError> {
    let document = roxmltree::Document::parse(text)
        .map_err(|error| BackendError::InvalidRecipe(format!("kiwi XML: {error}")))?;
    let root = document.root_element();
    if root.tag_name().name() != "image" {
        return Err(BackendError::InvalidRecipe(
            "kiwi recipe root is not <image>".into(),
        ));
    }
    // Profiles, containerconfig, and derived containers
    // refuse wherever they appear: a profile-gated section
    // the declaration ignored would build a different
    // image than the recipe describes, and the variant
    // that would select it is not modelled.
    for node in root.descendants().filter(|node| node.is_element()) {
        if node.attribute("profiles").is_some()
            || matches!(node.tag_name().name(), "profile" | "profiles")
        {
            return Err(unsupported(
                "kiwi profiles are not modelled; refusing".into(),
            ));
        }
        if node.attribute("containerconfig").is_some()
            || node.tag_name().name() == "containerconfig"
        {
            return Err(unsupported(
                "kiwi containerconfig is not modelled; refusing".into(),
            ));
        }
        if node.attribute("derived_from").is_some() {
            return Err(unsupported(
                "kiwi derived_from container is not modelled; refusing".into(),
            ));
        }
    }
    let mut milestone = None;
    let mut imagerepos = Vec::new();
    let mut obs_profiles = false;
    for line in text.lines() {
        if milestone.is_none() {
            milestone = obs_comment_value(line, "OBS-Milestone:");
        }
        if let Some(url) = obs_comment_value(line, "OBS-Imagerepo:") {
            imagerepos.push(url);
        }
        obs_profiles |= obs_comment_value(line, "OBS-Profiles:").is_some();
    }
    let mut version = None;
    let mut seen_preferences = false;
    let mut obsrepositories = false;
    let name = root
        .attribute("name")
        .ok_or_else(|| BackendError::InvalidRecipe("kiwi <image> carries no name".into()))?;
    validate_bare_name("kiwi image name", name)?;
    let schema_56 = schema_at_least_56(root)?;
    let mut types: Vec<KiwiType> = Vec::new();
    let mut packagemanager: Option<String> = None;
    let mut sets: Vec<PackageSet> = Vec::new();
    // Every declared image type name, arch-gated blocks
    // included: a packages set naming a type declared
    // for another arch is inactive here, not unmodelled.
    // The product type is never modelled and never
    // legitimises a set.
    let mut declared_types: Vec<String> = Vec::new();
    for child in root.children().filter(|node| node.is_element()) {
        match child.tag_name().name() {
            "preferences" => {
                // Stock containerinfo version rides from
                // the first preferences block, arch or
                // profile gating notwithstanding.
                if !seen_preferences {
                    seen_preferences = true;
                    version = child
                        .children()
                        .filter(|node| node.is_element())
                        .find(|node| node.tag_name().name() == "version")
                        .map(|node| node.text().unwrap_or_default().trim().to_owned());
                }
                for pref in child.children().filter(|node| node.is_element()) {
                    if pref.tag_name().name() == "type"
                        && let Some(image_type) = pref.attribute("image")
                        && image_type != "product"
                        && !declared_types.iter().any(|seen| seen == image_type)
                    {
                        declared_types.push(image_type.to_owned());
                    }
                }
                if !arch_applies(child.attribute("arch"), target_arch)? {
                    continue;
                }
                for pref in child.children().filter(|node| node.is_element()) {
                    if pref.tag_name().name() == "packagemanager" {
                        let manager = pref.text().unwrap_or_default().trim();
                        validate_bare_name("kiwi packagemanager", manager)?;
                        if manager.contains(':') {
                            return Err(BackendError::InvalidRecipe(
                                "kiwi packagemanager is not a bare name".into(),
                            ));
                        }
                        match &packagemanager {
                            Some(seen) if seen != manager => {
                                return Err(unsupported(
                                    "kiwi preferences carry conflicting \
                                     packagemanager values; refusing"
                                        .into(),
                                ));
                            }
                            _ => packagemanager = Some(manager.to_owned()),
                        }
                        continue;
                    }
                    if pref.tag_name().name() != "type" {
                        continue;
                    }
                    let image_type = pref.attribute("image").ok_or_else(|| {
                        BackendError::InvalidRecipe("kiwi <type> carries no image attribute".into())
                    })?;
                    if image_type == "product" {
                        return Err(unsupported(
                            "kiwi product type is not modelled; refusing".into(),
                        ));
                    }
                    validate_bare_name("kiwi image type", image_type)?;
                    if image_type.contains(':') {
                        return Err(BackendError::InvalidRecipe(
                            "kiwi image type is not a bare name".into(),
                        ));
                    }
                    // Stock turns a boot reference into a
                    // kiwi-boot virtual or a nested boot
                    // description; neither is modelled.
                    if pref.attribute("boot").is_some() {
                        return Err(unsupported(
                            "kiwi type boot is not modelled; refusing".into(),
                        ));
                    }
                    let filesystem = match pref.attribute("filesystem") {
                        Some(filesystem) => {
                            validate_bare_name("kiwi filesystem", filesystem)?;
                            if filesystem.contains(':') {
                                return Err(BackendError::InvalidRecipe(
                                    "kiwi filesystem is not a bare name".into(),
                                ));
                            }
                            Some(filesystem.to_owned())
                        }
                        None => None,
                    };
                    types.push(KiwiType {
                        image: image_type.to_owned(),
                        primary: bool_attribute(pref, "primary")?,
                        filesystem,
                        optional: bool_attribute(pref, "optional")?,
                    });
                }
            }
            "packages" => {
                // Judged after the loop, once the declared
                // and chosen types are known: whether the
                // set installs, removes, or is inactive
                // decides what in it is judged at all.
                let set = child.attribute("type").unwrap_or_default();
                let unmodelled_attribute = ["patternType", "bootstrap_package"]
                    .iter()
                    .copied()
                    .find(|attribute| child.attribute(*attribute).is_some());
                let mut entries = Vec::new();
                for package in child.children().filter(|node| node.is_element()) {
                    if package.tag_name().name() != "package" {
                        entries.push(PackageEntry::Other(package.tag_name().name().to_owned()));
                        continue;
                    }
                    entries.push(PackageEntry::Package {
                        name: package.attribute("name").map(str::to_owned),
                        arch: package.attribute("arch").map(str::to_owned),
                    });
                }
                sets.push(PackageSet {
                    kind: set.to_owned(),
                    unmodelled_attribute,
                    entries,
                });
            }
            // Delegated to kiwi-ng over the staged
            // description; none of these add dependencies
            // or fetch outside the offline closure.
            "description" | "certificates" | "users" | "drivers" | "strip" => {}
            "repository" => {
                if obsrepositories {
                    return Err(unsupported(
                        "kiwi repository is not modelled: only one \
                         obsrepositories:/ repository is modelled, the engine \
                         builds over the offline closure and never fetches; \
                         refusing"
                            .into(),
                    ));
                }
                judge_repository(child)?;
                obsrepositories = true;
            }
            "instsource" => {
                return Err(unsupported(
                    "kiwi instsource is not modelled: the engine builds over \
                     the offline closure and never fetches; refusing"
                        .into(),
                ));
            }
            "include" => {
                return Err(unsupported(
                    "kiwi include is not modelled: the included description \
                     is not a declared input; refusing"
                        .into(),
                ));
            }
            "containers" => {
                return Err(unsupported(
                    "kiwi containers is not modelled: registry fetch is \
                     outside the offline closure; refusing"
                        .into(),
                ));
            }
            "extension" => {
                return Err(unsupported(
                    "kiwi extension is not modelled; refusing".into(),
                ));
            }
            other => {
                return Err(unsupported(format!(
                    "kiwi element {other:?} is not modelled; refusing"
                )));
            }
        }
    }
    let chosen = match types.len() {
        1 => types.remove(0),
        _ => {
            let mut primaries = types.iter().filter(|entry| entry.primary);
            match (primaries.next(), primaries.next()) {
                (Some(entry), None) => KiwiType {
                    image: entry.image.clone(),
                    primary: true,
                    filesystem: entry.filesystem.clone(),
                    optional: entry.optional,
                },
                _ => {
                    return Err(unsupported(format!(
                        "kiwi recipe carries {} appliance types; exactly one \
                         type or one primary type is modelled, refusing",
                        types.len()
                    )));
                }
            }
        }
    };
    // An optional type is built only on request; naming it
    // the planned type contradicts the single --type build.
    if chosen.optional {
        return Err(unsupported(
            "kiwi optional type is not the planned type; refusing".into(),
        ));
    }
    let image_type = chosen.image.clone();
    // Stock virtuals for the chosen type only: unbuilt
    // types contribute none, unlike stock's all-types
    // collection for its multi-type scheduler view.
    let mut packages = Vec::new();
    let virtual_count = usize::from(schema_56)
        + usize::from(chosen.filesystem.is_some())
        + usize::from(packagemanager.is_some());
    if schema_56 {
        packages.push(format!("kiwi-image:{image_type}"));
    }
    if let Some(filesystem) = &chosen.filesystem {
        packages.push(format!("kiwi-filesystem:{filesystem}"));
    }
    if let Some(manager) = &packagemanager {
        packages.push(format!("kiwi-packagemanager:{manager}"));
    }
    for set in &sets {
        let installs = matches!(set.kind.as_str(), "bootstrap" | "image") || set.kind == image_type;
        let removes = matches!(set.kind.as_str(), "delete" | "uninstall");
        if !installs && !removes {
            // Inactive for the chosen type: modelled and
            // declared build-type sets are excluded whole;
            // a set naming no modelled or declared type
            // is not a shape the install logic can judge.
            if !BUILD_TYPE_SETS.contains(&set.kind.as_str())
                && !declared_types.iter().any(|declared| declared == &set.kind)
            {
                return Err(unsupported(format!(
                    "kiwi packages type {:?} is not modelled; refusing",
                    set.kind
                )));
            }
            continue;
        }
        if let Some(attribute) = set.unmodelled_attribute {
            return Err(unsupported(format!(
                "kiwi packages {attribute} is not modelled; refusing"
            )));
        }
        for entry in &set.entries {
            match entry {
                PackageEntry::Other(element) => {
                    return Err(unsupported(format!(
                        "kiwi packages element {element:?} is not modelled; refusing"
                    )));
                }
                PackageEntry::Package { name, arch } => {
                    let name = name.as_deref().ok_or_else(|| {
                        BackendError::InvalidRecipe("kiwi <package> carries no name".into())
                    })?;
                    validate_bare_name("kiwi package name", name)?;
                    if installs
                        && arch_applies(arch.as_deref(), target_arch)?
                        && !packages.iter().any(|seen: &String| seen == name)
                    {
                        packages.push(name.to_owned());
                    }
                }
            }
        }
    }
    if packages.len() == virtual_count {
        return Err(BackendError::InvalidRecipe(
            "kiwi recipe declares no modelled install packages for the \
             chosen type and target arch"
                .into(),
        ));
    }
    Ok(KiwiRecipe {
        name: name.to_owned(),
        image_type,
        packages,
        obsrepositories,
        version,
        milestone,
        imagerepos,
        obs_profiles,
    })
}

/// Package summaries introspect through the typed
/// `PackageLists` executor operation: each
/// `.packages` stem pairs with the container archive
/// beside it, and the stock query records render
/// back to the `.pkgsummaries` sidecar shape.
///
/// One staged offline repository the scheduler
/// `--kiwi-parameter` wiring names, in priority order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KiwiRepository {
    source: String,
    priority: u32,
}

impl KiwiRepository {
    /// The staged `dir:///./repos/...` source.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The judged priority, sequential from 1.
    pub fn priority(&self) -> u32 {
        self.priority
    }
}

/// A kiwi parameter named in a refusal: control
/// characters blanked and the spelling bounded, so an
/// untrusted value cannot forge log lines.
fn parameter_name(value: &str) -> String {
    value
        .chars()
        .take(64)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Whether a repository source is a staged offline
/// repository: `dir:///./repos/` plus at least a project
/// and a repository component of plain name characters
/// (the scheduler spells a colon project as a trailing
/// colon component, `repos/buildcrab:/stage2/standard`).
/// Anything else names a repository outside the staged
/// tree the closure was resolved against.
fn staged_repository(source: &str) -> bool {
    let Some(rest) = source.strip_prefix("dir:///./repos/") else {
        return false;
    };
    let components: Vec<&str> = rest.split('/').collect();
    components.len() >= 2
        && components.iter().all(|component| {
            !component.is_empty()
                && *component != "."
                && *component != ".."
                && !component.starts_with('-')
                && component
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | ':'))
        })
}

/// Judge the scheduler `--kiwi-parameter` sequence whole:
/// exactly `--ignore-repos` plus one or more
/// `--add-repo <staged> --add-repotype rpm-md
/// --add-repoprio <n>` triples with priorities sequential
/// from 1 and no duplicate repository. Any other kiwi
/// parameter refuses by name: parameters change where
/// kiwi-ng resolves packages, so none is silently
/// ignored. The OBS adapter judges argv through this
/// same function; the backend re-judges the
/// `kiwi-parameters` setting at init, declare, and plan,
/// so the JSON surface cannot smuggle an unjudged
/// sequence into the plan.
pub fn judge_kiwi_parameters(parameters: &[String]) -> Result<Vec<KiwiRepository>, String> {
    let mut tokens = parameters.iter().map(String::as_str);
    match tokens.next() {
        Some("--ignore-repos") => {}
        Some(other) => {
            return Err(format!(
                "kiwi parameter {} is not supported: only the scheduler --ignore-repos repository wiring is modelled; refusing",
                parameter_name(other)
            ));
        }
        None => {
            return Err(
                "kiwi-parameters setting is empty; refusing instead of dropping it".to_owned(),
            );
        }
    }
    let mut repositories: Vec<KiwiRepository> = Vec::new();
    while let Some(token) = tokens.next() {
        if token != "--add-repo" {
            return Err(format!(
                "kiwi parameter {} is not supported: only the scheduler --ignore-repos repository wiring is modelled; refusing",
                parameter_name(token)
            ));
        }
        let source = tokens.next().ok_or_else(|| {
            "kiwi parameter --add-repo needs a repository value; refusing".to_owned()
        })?;
        if !staged_repository(source) {
            return Err(format!(
                "kiwi repository {} is not a staged offline repository (dir:///./repos/...); refusing instead of resolving outside the staged tree",
                parameter_name(source)
            ));
        }
        if repositories.iter().any(|repo| repo.source == source) {
            return Err(format!(
                "duplicate kiwi repository {}; refusing",
                parameter_name(source)
            ));
        }
        match tokens.next() {
            Some("--add-repotype") => {}
            Some(other) => {
                return Err(format!(
                    "kiwi parameter {} is not supported: --add-repo must be followed by --add-repotype rpm-md; refusing",
                    parameter_name(other)
                ));
            }
            None => {
                return Err(
                    "kiwi parameter --add-repotype is missing after --add-repo; refusing"
                        .to_owned(),
                );
            }
        }
        let repotype = tokens
            .next()
            .ok_or_else(|| "kiwi parameter --add-repotype needs a value; refusing".to_owned())?;
        if repotype != "rpm-md" {
            return Err(format!(
                "kiwi repository type {} is not supported: only rpm-md staged repositories are modelled; refusing",
                parameter_name(repotype)
            ));
        }
        match tokens.next() {
            Some("--add-repoprio") => {}
            Some(other) => {
                return Err(format!(
                    "kiwi parameter {} is not supported: --add-repotype must be followed by --add-repoprio; refusing",
                    parameter_name(other)
                ));
            }
            None => {
                return Err(
                    "kiwi parameter --add-repoprio is missing after --add-repotype; refusing"
                        .to_owned(),
                );
            }
        }
        let priority = tokens
            .next()
            .ok_or_else(|| "kiwi parameter --add-repoprio needs a value; refusing".to_owned())?;
        let expected = u32::try_from(repositories.len() + 1).unwrap_or(u32::MAX);
        if priority.parse::<u32>().ok() != Some(expected) {
            return Err(format!(
                "kiwi repository priority {} is not priority {expected} in sequence; refusing instead of reordering repositories",
                parameter_name(priority)
            ));
        }
        repositories.push(KiwiRepository {
            source: source.to_owned(),
            priority: expected,
        });
    }
    if repositories.is_empty() {
        return Err(
            "kiwi parameter --ignore-repos without --add-repo names no staged repository; refusing instead of dropping the description repositories unreplaced"
                .to_owned(),
        );
    }
    Ok(repositories)
}

/// The judged scheduler repositories the request carries,
/// empty when no `kiwi-parameters` setting travels.
fn kiwi_repositories(request: &BuildRequest) -> Result<Vec<KiwiRepository>, BackendError> {
    match request.distro().settings().get("kiwi-parameters") {
        Some(parameters) => judge_kiwi_parameters(parameters).map_err(BackendError::Unsupported),
        None => Ok(Vec::new()),
    }
}

/// Summaries only generate for container types: stock
/// pairs `.packages` with a container archive, and a
/// non-container type writes no sidecar even with
/// summaries enabled, so output, spec, and step gate
/// on the type. Enablement is scheduler state (the
/// field carries the marker for dispatches whose staged
/// sources do not), judged by type exactly as stock
/// judges the marker.
fn summaries_for(request: &BuildRequest, recipe: &KiwiRecipe) -> Result<bool, BackendError> {
    Ok(package_summaries_enabled(request, "kiwi")? && container_type(recipe))
}

/// Stock `build-recipe-kiwi` repository preparation
/// as a typed operation: link the staged
/// `SOURCES/repos` tree at `/repos` and create rpm-md
/// repodata in each judged repository. The oem loop and
/// partition device nodes come from the kiwi-ng step's
/// devtmpfs chroot `/dev`.
fn repos_prep_step(
    request: &BuildRequest,
    repositories: &[KiwiRepository],
) -> Result<Option<Step>, BackendError> {
    if repositories.is_empty() {
        return Ok(None);
    }
    let sources = request.root_layout().sources().to_owned();
    let rests = repositories
        .iter()
        .map(|repository| {
            repository
                .source()
                .strip_prefix("dir:///./repos/")
                .expect("judged staged repository")
                .to_owned()
        })
        .collect();
    Ok(Some(
        operation_step(
            "kiwi-repos-prep",
            ImageOperation::KiwiReposPrep {
                sources: workdir(&sources)?,
                repositories: rests,
            },
        )?
        .with_run_as(RunAs::Root),
    ))
}

/// The summaries introspection as a typed operation
/// run as the build user, as the docker package-list
/// step does: the same stock introspection tools spawn
/// with that identity, the unpack is rootless, the
/// image rpm chroots through a nested user namespace,
/// and the `.pkgsummaries` sidecar belongs to the
/// build user even under a root engine.
fn pkgsummaries_step(target_dir: &std::path::Path) -> Result<Step, BackendError> {
    operation_step_as(
        "kiwi-pkgsummaries",
        ImageOperation::PackageLists {
            jobs: vec![PackageListJob {
                source: PackageSource::KiwiSummaries {
                    dir: workdir(target_dir)?,
                },
                query: PackageQuery::Summaries,
                output: None,
                rootless: true,
                nested_chroot: true,
            }],
        },
        RunAs::BuildUser,
    )
}

/// The containerinfo document as a machine JSON
/// record in stock `Build::Kiwi::showcontainerinfo`
/// shape: image name, first-preferences version,
/// scheduler release, `OBS-Milestone` and
/// `OBS-Imagerepo` comment fields, disturl/buildtime
/// stamps. The executor operation stamps the `file`
/// field per archive found. Tags ride only from
/// containerconfig and base-registry fields only from a
/// derived container, both refused at parse. Every
/// field judges through the shared containerinfo model
/// at plan time. An `OBS-Profiles` comment refuses:
/// stock appends the used profile to the container
/// name and gates sections by it.
fn containerinfo_record(
    request: &BuildRequest,
    recipe: &KiwiRecipe,
) -> Result<serde_json::Value, BackendError> {
    if recipe.obs_profiles {
        return Err(unsupported(
            "kiwi OBS-Profiles comment is not modelled for a container \
             type; refusing instead of writing a containerinfo name \
             without the stock profile append"
                .into(),
        ));
    }
    let buildtime = match buildtime_stamp(request, recipe)? {
        Some(buildtime) => buildtime,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|_| {
                unsupported("kiwi buildtime clock is before the epoch; refusing".into())
            })?,
    };
    let rendered = ContainerInfo {
        name: Some(recipe.name.clone()),
        version: recipe.version.clone(),
        release: request.release().map(str::to_owned),
        milestone: recipe.milestone.clone(),
        tags: Vec::new(),
        repos: recipe
            .imagerepos
            .iter()
            .map(|url| Repo {
                url: url.clone(),
                priority: None,
            })
            .collect(),
        file: Some("buildcrab-placeholder.tar".into()),
        disturl: request.metadata().disturl().map(str::to_owned),
        buildtime,
        base_registry_refname: None,
        base_registry_digest: None,
        base_registry_fatdigest: None,
    }
    .render()
    .map_err(|error| unsupported(error.to_string()))?;
    serde_json::from_str(&rendered)
        .map_err(|error| unsupported(format!("kiwi containerinfo record: {error}")))
}

/// The SBOM generation parameters the container shapes
/// carry: dist/configdir/arch from the judged request
/// config, the metadata stamps, sorted-unique formats.
fn container_sbom_spec(
    request: &BuildRequest,
    recipe: &KiwiRecipe,
    formats: &[String],
) -> Result<Option<SbomSpec>, BackendError> {
    if formats.is_empty() {
        return Ok(None);
    }
    let (dist, configdir) = match request.sbom() {
        Some(sbom) => (
            Some(sbom.dist().to_owned()),
            Some(sbom.configdir().to_string_lossy().into_owned()),
        ),
        None => (None, None),
    };
    Ok(Some(SbomSpec {
        dist,
        configdir,
        arch: Some(request.arch().to_owned()),
        vcs: request.metadata().vcs().map(str::to_owned),
        disturl: request.metadata().disturl().map(str::to_owned),
        buildtime: buildtime_stamp(request, recipe)?,
        no_files_generation: false,
        formats: formats.to_vec(),
        exclusive: true,
    }))
}

/// Judge the container postprocess fields whole at
/// declare/init, so an unmodelled containerinfo field
/// refuses at init, not only at
/// plan. A non-container type writes no containerinfo,
/// as stock postprocesses containers only.
fn judge_container_postprocess(
    request: &BuildRequest,
    recipe: &KiwiRecipe,
) -> Result<(), BackendError> {
    if container_type(recipe) {
        containerinfo_record(request, recipe)?;
    }
    Ok(())
}

/// The container postprocess as a typed operation,
/// stock `postprocess_kiwi_containers` shape:
/// uncompress each `.docker.tar.xz`/`.oci.tar.xz` to
/// `.docker.tar`/`.oci.tar` regenerating the `.sha256`
/// beside the uncompressed name, write the
/// containerinfo record per archive, then generate
/// each requested SBOM format from that archive. The
/// step declares host execution, as stock runs it
/// host-side over the bundle artifacts, and runs as
/// the build user: the uncompression and SBOM tools
/// spawn with that identity and the published archive,
/// containerinfo, sha256, and SBOM sidecars belong to
/// it, matching the docker SBOM step.
fn container_postprocess_step(
    request: &BuildRequest,
    recipe: &KiwiRecipe,
    target_dir: &std::path::Path,
    sbom_formats: &[String],
) -> Result<Step, BackendError> {
    Ok(operation_step_as(
        "kiwi-container-postprocess",
        ImageOperation::KiwiContainerPostprocess {
            dir: workdir(target_dir)?,
            containerinfo: containerinfo_record(request, recipe)?,
            sbom: container_sbom_spec(request, recipe, sbom_formats)?,
        },
        RunAs::BuildUser,
    )?
    .with_host(true))
}

/// The kiwi archive pin as a typed operation under a
/// judged epoch: on the container types it runs
/// after the container postprocess and before the
/// package summaries, on the other offline archive
/// types (wsl, appx, tbz) after the bundle. Each
/// archive pins its internal bytes and wrapper
/// pin-or-refuse, travelling checksum sidecars
/// regenerate over the pinned bytes in their modelled
/// shape (a signature sidecar or archive-name variant
/// refuses), and every top-level regular artifact
/// file pins mode 0644 and the epoch mtime, a
/// top-level symlink or directory its own mtime.
/// Host execution beside the
/// postprocess.
fn archive_pin_step(target_dir: &std::path::Path, epoch: u64) -> Result<Step, BackendError> {
    Ok(operation_step(
        "kiwi-archive-pin",
        ImageOperation::KiwiArchivePin {
            dir: workdir(target_dir)?,
            epoch,
        },
    )?
    .with_host(true))
}

/// The container SBOM generation as a typed operation
/// under a judged epoch, run after the archive pin so
/// generation reads the retarred archive bytes. It
/// runs as the build user, as the docker SBOM step
/// does: the generator spawns with that identity and
/// the sidecars belong to it.
fn container_sbom_step(
    request: &BuildRequest,
    recipe: &KiwiRecipe,
    target_dir: &std::path::Path,
    sbom_formats: &[String],
) -> Result<Step, BackendError> {
    let spec = container_sbom_spec(request, recipe, sbom_formats)?
        .expect("container sbom step carries formats");
    Ok(operation_step_as(
        "kiwi-container-sbom",
        ImageOperation::SbomGenerate {
            target: SbomTarget::ContainerDir {
                dir: workdir(target_dir)?,
            },
            spec,
        },
        RunAs::BuildUser,
    )?
    .with_host(true))
}

/// The final output pin as a typed operation under a
/// declared epoch, run after every writer step: the
/// top-level regular artifact files in the target
/// directory, and the SBOM sidecar beside it on the
/// non-container types, pin mode 0644 and the epoch
/// mtime, a top-level symlink or directory pins its
/// own mtime, and a special or hardlinked file, an
/// empty target, or a missing or empty beside
/// directory refuses by name. The container shape
/// pins the target alone.
fn output_pin_step(
    target_dir: &std::path::Path,
    other: Option<&std::path::Path>,
    epoch: u64,
) -> Result<Step, BackendError> {
    let mut dirs = vec![workdir(target_dir)?];
    if let Some(other) = other {
        dirs.push(workdir(other)?);
    }
    Ok(operation_step(
        "kiwi-output-pin",
        ImageOperation::OutputPin {
            dirs,
            epoch,
            tree: false,
        },
    )?
    .with_host(true))
}

/// Whether a kiwi recipe text chooses a docker/oci
/// container type for the target arch, judged through
/// the same parse the backend plans from. The OBS
/// adapter uses it to carry the SBOM dist/configdir
/// exactly for the container generation stock passes
/// them to; an unparsable recipe errors here and
/// refuses whole at the backend.
pub fn kiwi_container_type(text: &str, target_arch: &str) -> Result<bool, String> {
    parse_kiwi(text, target_arch)
        .map(|recipe| container_type(&recipe))
        .map_err(|error| error.to_string())
}

/// The kiwi-consumed buildflags judged whole from the
/// `buildflags` distro setting: every flag validates
/// under the kiwi policy (scheduler flags pass, unknown
/// or unmodelled flags refuse naming the flag), then
/// the modelled `sbom:<format>` shapes extract sorted
/// unique as stock `sort -u`. A setting other than
/// `buildflags` or the judged `kiwi-parameters`
/// repository wiring refuses naming the key. The OBS adapter
/// retains the whole validated set (the judged
/// container-timestamp travels in it too); a direct
/// request carrying the whole set judges the same way
/// here.
fn kiwi_sbom_formats(request: &BuildRequest) -> Result<Vec<String>, BackendError> {
    validate_distro_settings(request, &["buildflags", "kiwi-parameters"])?;
    let values: &[String] = request
        .distro()
        .settings()
        .get("buildflags")
        .map_or(&[], Vec::as_slice);
    validate_buildflags(
        values,
        BuildflagPolicy::kiwi(),
        BuildflagContext {
            package: package_identity(request.metadata().package(), request.metadata().disturl()),
            ..Default::default()
        },
    )?;
    let mut formats: Vec<String> = Vec::new();
    for flag in values {
        if let Some(format) = flag.strip_prefix("sbom:")
            && !formats.iter().any(|seen| seen == format)
        {
            formats.push(format.to_owned());
        }
    }
    formats.sort();
    Ok(formats)
}

/// Judge the SBOM dist/configdir leg whole: stock
/// passes `--dist/--configdir/--arch` only to the
/// container generation in
/// `postprocess_kiwi_containers`, so a container SBOM
/// request without the typed config refuses instead
/// of generating against a guessed config, and a
/// config no container generation consumes (a
/// non-container type, whose stock generation passes
/// none, or no requested format) refuses instead of
/// dropping.
fn judge_sbom(
    request: &BuildRequest,
    recipe: &KiwiRecipe,
    formats: &[String],
) -> Result<(), BackendError> {
    match (
        container_type(recipe) && !formats.is_empty(),
        request.sbom(),
    ) {
        (true, None) => Err(unsupported(format!(
            "kiwi {} container sbom generation requires the sbom \
             dist/configdir in the request; refusing instead of \
             generating against a guessed config",
            recipe.image_type
        ))),
        (false, Some(_)) => Err(unsupported(
            "request sbom dist/configdir is consumed only by kiwi \
             container sbom generation; refusing instead of dropping it"
                .into(),
        )),
        _ => Ok(()),
    }
}

/// The SBOM generation step: one `generate_sbom` run per
/// requested format over the built image root, as stock
/// runs it (`--dir KIWIROOT-<type>`), with the metadata
/// vcs/disturl/buildtime stamps the request carries.
/// Stock copies the result beside each bundle
/// `.packages` file, silently dropping it when the
/// bundle carries none, and deletes an empty container
/// SBOM and succeeds; here the named sidecar beside the
/// image artifacts is written directly and an empty or
/// failed generation, or a missing tool or image root,
/// fails the step naming the format instead — a
/// deliberate fail-closed divergence. The sidecar
/// carries the stock redirect mode (`0666 & ~umask`),
/// not the temporary file's `0600`. No
/// `--dist`/`--configdir` is passed, as stock passes
/// none for the non-container types modelled here
/// (the container generation that passes them rides
/// the container postprocess step). Values travel as positional
/// parameters, format/output pairs after the image root
/// and the stamp arguments, never interpolated.
/// Stock `perform_image_bundle`: `kiwi-ng result
/// bundle` stamps the result files with the scheduler
/// release (`-Build<release>`), compresses the image
/// and writes the sha256/report/packages/verified
/// sidecars into a bundle directory; the bundle files
/// then move beside the target directory top level for
/// collection, replacing the unbundled result files
/// kiwi-ng left there; the bundle `.changes.xz` stock
/// does not export is dropped. Without it the target
/// directory carries
/// the uncompressed image, the `.changes` file and the
/// whole `build/image-root` tree, none of which stock
/// exports.
fn bundle_step(request: &BuildRequest, target_dir: &std::path::Path) -> Result<Step, BackendError> {
    let release = request.release().unwrap_or_default();
    if !release
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        return Err(unsupported(format!(
            "kiwi bundle release {release:?} is not a plain release stamp; refusing"
        )));
    }
    Ok(operation_step(
        "kiwi-bundle",
        ImageOperation::KiwiBundle {
            target: workdir(target_dir)?,
            bundle_id: format!("Build{release}"),
        },
    )?
    .with_run_as(RunAs::Root))
}

/// The non-container SBOM step runs as the build
/// user, as the docker SBOM step does: the generator
/// spawns with that identity and the sidecar belongs
/// to it.
fn sbom_step(
    request: &BuildRequest,
    recipe: &KiwiRecipe,
    image_root: &std::path::Path,
    target_dir: &std::path::Path,
    formats: &[String],
) -> Result<Step, BackendError> {
    Ok(operation_step_as(
        "kiwi-sbom",
        ImageOperation::SbomGenerate {
            target: SbomTarget::ImageRoot {
                image_root: workdir(image_root)?,
                target: workdir(target_dir)?,
            },
            spec: SbomSpec {
                dist: None,
                configdir: None,
                arch: None,
                vcs: request.metadata().vcs().map(str::to_owned),
                disturl: request.metadata().disturl().map(str::to_owned),
                buildtime: buildtime_stamp(request, recipe)?,
                no_files_generation: false,
                formats: formats.to_vec(),
                exclusive: true,
            },
        },
        RunAs::BuildUser,
    )?
    .with_host(true))
}

/// The declared kind of a container SBOM sidecar: the
/// format rides in the kind because the declared name is
/// the stable recipe-name prefix (the versioned stem is
/// unknown until kiwi-ng runs), so prefix plus a plain
/// `sbom` kind would repeat for every requested format.
/// The artifact spec for the format suffix carries the
/// same kind, so output validation matches each format
/// against its own sidecar.
fn container_sbom_kind(format: &str) -> String {
    format!("sbom-{format}")
}

fn declaration(
    request: &BuildRequest,
    recipe: &KiwiRecipe,
    summaries: bool,
    sbom_formats: &[String],
) -> Result<Declaration, BackendError> {
    let mut outputs = vec![Output {
        name: recipe.name.clone(),
        kind: "kiwi-image".into(),
        name_is_placeholder: false,
    }];
    if container_type(recipe) {
        // The stem is kiwi-ng's versioned bundle naming
        // (`<name>.x86_64-1.2.3.docker.containerinfo`),
        // unknown until it runs; declared under the
        // stable recipe-name prefix with the containerinfo
        // kind, like the image output, so output
        // validation matches the versioned sidecar and
        // the spec glob collects it.
        outputs.push(Output {
            name: recipe.name.clone(),
            kind: "containerinfo".into(),
            name_is_placeholder: false,
        });
    }
    if summaries {
        // Same versioned stem as the containerinfo
        // (`<name>.x86_64-1.2.3.pkgsummaries`): declared
        // under the recipe-name prefix with the
        // pkgsummaries kind, collected by spec glob.
        outputs.push(Output {
            name: recipe.name.clone(),
            kind: "pkgsummaries".into(),
            name_is_placeholder: false,
        });
    }
    for format in sbom_formats {
        // An SBOM lands beside the bundle archive or
        // `.packages` file under its versioned stem
        // (`<name>.x86_64-1.2.3-Build1.1.spdx.json`),
        // unknown until kiwi-ng runs; declared under
        // the stable recipe-name prefix with the sbom
        // kind, like the containerinfo, so output
        // validation matches the versioned sidecar and
        // the format-suffix spec glob collects it.
        let (name, kind) = (recipe.name.clone(), container_sbom_kind(format));
        outputs.push(Output {
            name,
            kind,
            name_is_placeholder: false,
        });
    }
    Ok(Declaration {
        inputs: vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }],
        dependencies: recipe
            .packages
            .iter()
            .map(|name| Dependency {
                name: name.clone(),
                constraint: None,
            })
            .collect(),
        outputs,
        ..Default::default()
    })
}

/// The epoch the plan stamps, judged whole at every
/// boundary. A declared `source_date_epoch` arms the
/// reproducible profile on the offline archive types,
/// whether or not the `container-timestamp` flag
/// travels; beside a mount-populated filesystem or disk
/// type it refuses by name instead of stamping an epoch
/// that cannot make the mounted image bit-identical. A
/// `source_date_epoch` flag names that same declared
/// epoch and refuses without one instead of stock
/// warn-and-continue; beside a mount-populated
/// non-container type the flag is the stock no-op the
/// scheduler project flag carries, judged and unstamped.
/// A numeric or `scm` flag is the stock container stamp:
/// on a container type it stamps, agreeing with a
/// declared epoch or refusing beside a different one
/// instead of picking a winner between present inputs;
/// on a non-container type it is the same stock no-op,
/// judged and unstamped. Without a declared epoch or a
/// consumed flag, nothing stamps and no profile is
/// invented.
fn kiwi_epoch(request: &BuildRequest, recipe: &KiwiRecipe) -> Result<Option<u64>, BackendError> {
    let container = container_type(recipe);
    let flag = container_timestamp_flag(request, BuildflagPolicy::kiwi())?;
    let declared = request.source_date_epoch();
    if declared.is_some() && !offline_archive_type(recipe) {
        if flag == Some(ContainerTimestamp::SourceDateEpoch) && !container {
            return Ok(None);
        }
        return Err(unsupported(format!(
            "kiwi image type {} is mount-populated; a declared \
             source_date_epoch arms the reproducible profile only on \
             the offline archive types (docker, oci, wsl, appx, tbz); \
             refusing instead of stamping an epoch that cannot make \
             the mounted filesystem image bit-identical",
            recipe.image_type
        )));
    }
    let flagged = match flag {
        None => None,
        Some(ContainerTimestamp::SourceDateEpoch) => Some(declared.ok_or_else(|| {
            unsupported(
                "buildflag container-timestamp:source_date_epoch has no \
                 source_date_epoch on the request; refusing instead of \
                 building unpinned"
                    .into(),
            )
        })?),
        Some(ContainerTimestamp::Epoch(epoch)) if container => Some(epoch),
        Some(ContainerTimestamp::Scm) if container => Some(scm_timestamp(request)?),
        Some(_) => None,
    };
    match (flagged, declared) {
        (Some(flagged), Some(declared)) if flagged != declared => Err(unsupported(format!(
            "container-timestamp epoch {flagged} disagrees with the declared \
             source_date_epoch {declared}; refusing instead of picking a winner"
        ))),
        (Some(flagged), _) => Ok(Some(flagged)),
        (None, declared) => Ok(declared),
    }
}

/// The reproducible profile environment for every plan
/// step, when an epoch stamps: the canonical build
/// environment beside `SOURCE_DATE_EPOCH`, so timezone,
/// locale, hostname, and hash seeds travel with the
/// epoch instead of leaking ambient host values. An
/// explicit zero flag pin is the stock stamp alone --
/// epoch zero arms no profile -- and no epoch stamps
/// nothing.
fn reproducible_step_env(
    epoch: Option<u64>,
) -> Result<std::collections::BTreeMap<String, StepText>, BackendError> {
    match epoch {
        None => Ok(std::collections::BTreeMap::new()),
        Some(0) => Ok(std::collections::BTreeMap::from([(
            "SOURCE_DATE_EPOCH".to_owned(),
            StepText::literal("0"),
        )])),
        Some(epoch) => Ok(
            buildcrab_core::reproducible::kiwi_profile_environment(epoch)
                .map_err(|error| unsupported(error.to_string()))?
                .into_iter()
                .map(|(key, value)| (key, value.into()))
                .collect(),
        ),
    }
}

/// The buildtime stamp the containerinfo and SBOM
/// writers carry: the judged epoch (declared, or a
/// consumed container-timestamp flag on a container
/// type) under the profile, else the scheduler
/// metadata stamp, else empty for the SBOM writer and
/// wall time for the containerinfo document stock
/// stamps at build time.
fn buildtime_stamp(
    request: &BuildRequest,
    recipe: &KiwiRecipe,
) -> Result<Option<u64>, BackendError> {
    Ok(kiwi_epoch(request, recipe)?.or_else(|| request.metadata().buildtime()))
}

/// Whether the chosen type is a container build the
/// container timestamp stamps: stock stamps its docker
/// type, and oci is the same container build under the
/// other archive name.
fn container_type(recipe: &KiwiRecipe) -> bool {
    matches!(recipe.image_type.as_str(), "docker" | "oci")
}

/// Whether the chosen type packs the root tree into an
/// archive offline (`docker`/`oci` container tarballs,
/// `wsl`/`appx` container archives, the `tbz` root
/// archive): the reproducible shape. Every
/// other type creates a filesystem or disk image
/// (`oem`, `iso`, `kis`, `pxe`, the filesystem types)
/// through a mounted image, or is unmodelled; a declared
/// epoch refuses there instead of faking the shape.
fn offline_archive_type(recipe: &KiwiRecipe) -> bool {
    matches!(
        recipe.image_type.as_str(),
        "docker" | "oci" | "wsl" | "appx" | "tbz"
    )
}

impl RecipeBackend for KiwiBackend {
    fn id(&self) -> &'static str {
        "kiwi"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["*.kiwi"]
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["kiwi"]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot]
    }

    fn claimed(&self) -> &'static [Claimed] {
        // The
        // waived differences are the intentional
        // divergences from stock for this entry.
        static CLAIMED: &[Claimed] = &[Claimed {
            format: "kiwi",
            distro: "openSUSE:Factory",
            release: None,
            arches: &["x86_64", "aarch64"],
            mode: ExecutionMode::EngineRoot,
            waived_differences: &[
                "scheduler release incarnation in bundle artifact names",
                "bundle changes.xz dropped as stock does not export it",
                "sbom generation fails closed instead of stock drop-and-succeed",
            ],
        }];
        CLAIMED
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        CONTAINER_REQUEST_FIELDS
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        IMAGE_DEPENDENCY_FLAGS
    }

    fn distro_setting_keys(&self) -> &'static [&'static str] {
        // The buildflags the plan judges whole (the
        // container timestamp among them) and the
        // scheduler kiwi-parameters repository wiring.
        &["buildflags", "kiwi-parameters"]
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        super::refuse_modulemd_sidecar(request, "kiwi")?;
        let formats = kiwi_sbom_formats(request)?;
        validate_image_init(request, "kiwi")?;
        // The scheduler repository wiring judges whole at
        // init, readable recipe or not: an unmodelled
        // parameter changes where kiwi-ng resolves
        // packages and refuses at init.
        kiwi_repositories(request)?;
        // Judge the container timestamp whole at init
        // when the recipe is readable (the chosen type
        // decides consumption); an unreadable recipe
        // judges the flag shape here and refuses whole
        // at declare/plan, where the recipe is read.
        match read_recipe(request) {
            Ok(text) => {
                let recipe = parse_kiwi(&text, request.arch())?;
                kiwi_epoch(request, &recipe)?;
                summaries_for(request, &recipe)?;
                judge_sbom(request, &recipe, &formats)?;
                judge_container_postprocess(request, &recipe)?;
            }
            Err(_) => {
                // No requested format consumes the SBOM
                // dist/configdir whatever the type; with
                // formats the type decides at
                // declare/plan, where the recipe is read.
                if formats.is_empty() && request.sbom().is_some() {
                    return Err(unsupported(
                        "request sbom dist/configdir is consumed only by kiwi \
                         container sbom generation; refusing instead of \
                         dropping it"
                            .into(),
                    ));
                }
                // The type is unknown, so field consumption
                // judges at declare/plan; an escaping marker
                // refuses here regardless of the recipe.
                package_summaries_enabled(request, "kiwi")?;
                // A declared epoch arms the profile on
                // the offline archive types and refuses
                // beside a mount-populated type; the type
                // is unknown here, so that judgement waits
                // for declare/plan. A
                // `source_date_epoch` flag with no declared
                // epoch names a missing input and refuses
                // here, type unknown or not.
                let flag = container_timestamp_flag(request, BuildflagPolicy::kiwi())?;
                if flag == Some(ContainerTimestamp::SourceDateEpoch)
                    && request.source_date_epoch().is_none()
                {
                    return Err(unsupported(
                        "buildflag container-timestamp:source_date_epoch has no \
                         source_date_epoch on the request; refusing instead of \
                         building unpinned"
                            .into(),
                    ));
                }
            }
        }
        if request.variant().is_some() {
            return Err(unsupported(
                "kiwi variant (profile) is not modelled; refusing".into(),
            ));
        }
        Ok(())
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        super::refuse_modulemd_sidecar(request, "kiwi")?;
        kiwi_repositories(request)?;
        let formats = kiwi_sbom_formats(request)?;
        recipe_inside_sources(request)?;
        let recipe = parse_kiwi(&read_recipe(request)?, request.arch())?;
        kiwi_epoch(request, &recipe)?;
        judge_sbom(request, &recipe, &formats)?;
        judge_container_postprocess(request, &recipe)?;
        declaration(request, &recipe, summaries_for(request, &recipe)?, &formats)
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        super::refuse_modulemd_sidecar(context.request(), "kiwi")?;
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "kiwi does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(
            request,
            "kiwi",
            &["buildflags", "kiwi-parameters"],
            CONTAINER_REQUEST_FIELDS,
        )?;
        let formats = kiwi_sbom_formats(request)?;
        self.validate_init(request)?;
        recipe_inside_sources(request)?;
        let recipe = parse_kiwi(&read_recipe(request)?, request.arch())?;
        judge_sbom(request, &recipe, &formats)?;
        let other = request.root_layout().other().to_owned();
        let target_dir = other.join("kiwi");
        // kiwi-ng builds the image from the staged
        // description over the installed closure; the
        // target directory stands under the layout other
        // directory so artifacts collect from there.
        let mut args = vec![
            StepText::literal("--type"),
            StepText::literal(recipe.image_type.clone()),
            // Without --target-arch kiwi-ng builds the
            // host architecture; a modelled cross
            // target must name its arch explicitly.
            StepText::literal("--target-arch"),
            StepText::literal(request.arch()),
            StepText::literal("system"),
            StepText::literal("build"),
        ];
        let repositories = kiwi_repositories(request)?;
        if recipe.obsrepositories || !repositories.is_empty() {
            // The scheduler already expanded
            // obsrepositories:/ to the project search
            // path and the closure was resolved against
            // it; kiwi-ng must not fetch the pseudo-url
            // from the staged description. The scheduler
            // `--ignore-repos` parameter translates to
            // the same flag in stock build-recipe-kiwi,
            // so judged repositories beside the element
            // still pass it once.
            args.push(StepText::literal("--ignore-repos-used-for-build"));
        }
        args.push(StepText::literal("--description"));
        args.push(StepText::root_path(workdir(&staged_recipe_dir(request))?));
        args.push(StepText::literal("--target-dir"));
        args.push(StepText::root_path(workdir(&target_dir)?));
        // The judged scheduler repositories, in the
        // stock build-recipe-kiwi translation shape:
        // one `--add-repo <source>,rpm-md,,<priority>`
        // per repository (the alias field is empty; the
        // scheduler wiring names none), in priority
        // order. kiwi-ng does not take the kiwi8
        // --add-repotype/--add-repoprio triple shape.
        for repository in &repositories {
            args.push(StepText::literal("--add-repo"));
            args.push(StepText::literal(format!(
                "{},rpm-md,,{}",
                repository.source(),
                repository.priority()
            )));
        }
        // The judged epoch and the canonical build
        // environment beside it, on the closure install
        // steps, kiwi-ng, and every writer step: a
        // declared epoch arms the profile on the offline
        // archive types, a consumed container-timestamp
        // flag stamps the same environment, and no epoch
        // stamps nothing. Under the profile the kiwi-ng
        // step also runs under the canonical umask, so
        // archive member modes follow the profile instead
        // of the ambient umask; the epoch-less and
        // explicit-zero shapes keep the stock invocation
        // exactly.
        let epoch = kiwi_epoch(request, &recipe)?;
        let profile_env = reproducible_step_env(epoch)?;
        let profile_armed = matches!(epoch, Some(epoch) if epoch > 0);
        let command = BuildCommand::new_typed("kiwi-ng", args)?;
        let mut step = Step::build("kiwi-ng", command)
            .with_run_as(RunAs::Root)
            .with_devtmpfs(!offline_archive_type(&recipe))
            .with_workdir(workdir(&staged_recipe_dir(request))?)
            .with_env(profile_env.clone());
        if profile_armed {
            // Declared, not wrapped in shell: the
            // executor sets the canonical mask.
            step = step.with_umask(0o022);
        }
        let summaries = summaries_for(request, &recipe)?;
        let mut steps = Vec::new();
        if let Some(prep) = repos_prep_step(request, &repositories)? {
            steps.push(prep);
        }
        steps.push(step);
        steps.push(bundle_step(request, &target_dir)?.with_env(profile_env.clone()));
        let mut specs = Vec::new();
        if container_type(&recipe) {
            // Stock postprocess order: uncompress,
            // containerinfo, and the SBOM from each named
            // archive before the summaries introspection,
            // which then pairs the uncompressed archive.
            // Under the profile the SBOM generation
            // defers past the archive pin so it reads the
            // retarred bytes; epoch-less it rides the
            // postprocess in the stock shape exactly.
            let postprocess_formats: &[String] = if profile_armed { &[] } else { &formats };
            steps.push(
                container_postprocess_step(request, &recipe, &target_dir, postprocess_formats)?
                    .with_env(profile_env.clone()),
            );
            if let Some(epoch) = epoch.filter(|epoch| *epoch > 0) {
                // The archive pin pins internal bytes
                // and wrapper shape before the SBOM
                // generation and the summaries
                // introspect the pinned archive; the
                // epoch-less and
                // explicit-zero shapes keep the stock
                // invocation exactly and pin nothing.
                steps.push(archive_pin_step(&target_dir, epoch)?.with_env(profile_env.clone()));
                if !formats.is_empty() {
                    steps.push(
                        container_sbom_step(request, &recipe, &target_dir, &formats)?
                            .with_env(profile_env.clone()),
                    );
                }
            }
            // Before the kiwi/* spec: the collector takes
            // the first matching kind, and the sidecar
            // must record containerinfo, not kiwi-image.
            specs.push(other_artifact_spec(
                request,
                "containerinfo",
                "kiwi/*.containerinfo",
            )?);
            // The SBOM sidecars land beside each archive
            // under its stem; collected by format suffix
            // ahead of kiwi/* so they record the format
            // kind, not kiwi-image.
            for format in &formats {
                let suffix = match format.as_str() {
                    "cyclonedx" => "cdx",
                    other => other,
                };
                specs.push(other_artifact_spec(
                    request,
                    &container_sbom_kind(format),
                    &format!("kiwi/*.{suffix}.json"),
                )?);
            }
        }
        if !container_type(&recipe)
            && offline_archive_type(&recipe)
            && let Some(epoch) = epoch.filter(|epoch| *epoch > 0)
        {
            // The non-container offline archive
            // (wsl/appx/tbz) pins its internal bytes
            // after the bundle and before the SBOM
            // and final output pin writers.
            steps.push(archive_pin_step(&target_dir, epoch)?.with_env(profile_env.clone()));
        }
        if summaries {
            steps.push(pkgsummaries_step(&target_dir)?.with_env(profile_env.clone()));
            // Before the kiwi/* spec: the collector takes
            // the first matching kind, and the sidecar
            // must record pkgsummaries, not kiwi-image.
            specs.push(other_artifact_spec(
                request,
                "pkgsummaries",
                "kiwi/*.pkgsummaries",
            )?);
        }
        if !formats.is_empty() && !container_type(&recipe) {
            // Stock generates from KIWIROOT-<type>, the
            // compat link to KIWI-<type>/build/image-root;
            // the modelled target dir carries the same
            // image root under build/image-root. The
            // sidecar lands beside the image artifacts
            // under the stock format suffix.
            let image_root = target_dir.join("build/image-root");
            for format in &formats {
                let suffix = match format.as_str() {
                    "cyclonedx" => "cdx",
                    other => other,
                };
                specs.push(other_artifact_spec(
                    request,
                    &container_sbom_kind(format),
                    &format!("kiwi/*.{suffix}.json"),
                )?);
            }
            steps.push(
                sbom_step(request, &recipe, &image_root, &target_dir, &formats)?
                    .with_env(profile_env.clone()),
            );
        }
        if profile_armed {
            // The final top-level pin runs after every
            // writer (the summaries and SBOM sidecars
            // included), so no sidecar publishes the
            // ambient mode or wall time it was written
            // with. The non-container SBOM sidecar lands
            // beside the target directory and pins with
            // it; the container sidecars land inside it.
            let beside = if container_type(&recipe) {
                None
            } else {
                Some(other.as_path())
            };
            // profile_armed above is exactly this filter;
            // an absent epoch pins nothing, never zero.
            if let Some(epoch) = epoch.filter(|epoch| *epoch > 0) {
                steps.push(
                    output_pin_step(&target_dir, beside, epoch)?.with_env(profile_env.clone()),
                );
            }
        }
        specs.push(other_artifact_spec(request, "kiwi-image", "kiwi/*")?);
        let plan = BuildPlan::new(
            declaration(request, &recipe, summaries, &formats)?,
            context.mode(),
        )
        .with_install(rpm_install_plan(request, epoch)?)
        .with_directories(vec![other, target_dir])
        .with_build_steps(steps)
        .with_artifact_specs(specs);
        plan.validate()?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const RECIPE: &str = r#"<?xml version="1.0"?>
<image name="buildcrab-kiwi" schemaversion="7.4">
  <preferences>
    <type image="oem" filesystem="ext4"/>
  </preferences>
  <packages type="bootstrap">
    <package name="filesystem"/>
  </packages>
  <packages type="image">
    <package name="bash"/>
    <package name="filesystem"/>
  </packages>
</image>
"#;

    fn request_with(text: &str) -> (PathBuf, BuildRequest) {
        request_with_arch(text, "x86_64", None)
    }

    /// The typed operation record a step carries, as
    /// text for plan-shape assertions.
    fn step_record(step: &Step) -> String {
        format!("{:?}", step.image_operation)
    }

    /// Run a typed operation against a test root, with
    /// stub tools on `PATH` through the step env.
    #[cfg(unix)]
    fn run_op(
        operation: &ImageOperation,
        root: &std::path::Path,
        path_env: Option<String>,
    ) -> Result<String, String> {
        let mut env = std::collections::BTreeMap::new();
        if let Some(path) = path_env {
            env.insert("PATH".to_owned(), path);
        }
        buildcrab_core::image_operation::run_image_operation(operation, root, &env)
    }

    #[cfg(unix)]
    fn posix(path: &str) -> buildcrab_core::runner::PosixPath {
        buildcrab_core::runner::PosixPath::new(path).unwrap()
    }

    fn request_other_arch(text: &str) -> (PathBuf, BuildRequest) {
        // Unit tests for non-oem shapes run on ppc64le.
        request_with_arch(text, "ppc64le", None)
    }

    fn request_with_arch(
        text: &str,
        arch: &str,
        host_arch: Option<&str>,
    ) -> (PathBuf, BuildRequest) {
        use buildcrab_core::contract::BuildMetadata;
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-kiwi-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("image.kiwi"), text).unwrap();
        let mut request =
            super::super::test_request("image.kiwi", dir.clone(), arch, "openSUSE:Factory");
        if let Some(host_arch) = host_arch {
            request =
                request.with_metadata(BuildMetadata::default().with_host_arch(host_arch).unwrap());
        }
        (dir, request)
    }

    fn flagged(request: &BuildRequest, flags: &[&str]) -> BuildRequest {
        request.clone().with_distro(
            buildcrab_core::contract::DistroConfig::new("openSUSE:Factory")
                .unwrap()
                .with_setting(
                    "buildflags",
                    flags.iter().map(|flag| (*flag).to_owned()).collect(),
                )
                .unwrap(),
        )
    }

    fn deps_of_arch(text: &str, arch: &str, host_arch: Option<&str>) -> Vec<String> {
        let (_dir, request) = request_with_arch(text, arch, host_arch);
        KiwiBackend::new()
            .declare(&request)
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| dep.name.clone())
            .collect()
    }

    #[test]
    fn declare_and_plan_model_one_type_and_package_sets() {
        let (_dir, request) = request_with(RECIPE);
        let backend = KiwiBackend::new();
        assert_eq!(backend.claimed().len(), 1);
        assert_eq!(backend.claimed()[0].distro, "openSUSE:Factory");
        assert_eq!(backend.claimed()[0].arches, ["x86_64", "aarch64"]);
        let declared = backend.declare(&request).unwrap();
        let deps: Vec<&str> = declared
            .dependencies
            .iter()
            .map(|dep| dep.name.as_str())
            .collect();
        assert_eq!(
            deps,
            [
                "kiwi-image:oem",
                "kiwi-filesystem:ext4",
                "filesystem",
                "bash"
            ]
        );
        assert_eq!(declared.outputs[0].name, "buildcrab-kiwi");
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "kiwi-ng");
        assert_eq!(plan.artifact_specs()[0].kind(), "kiwi-image");
    }

    #[test]
    fn non_oem_types_plan_on_every_tuple() {
        for arch in ["x86_64", "aarch64"] {
            let (_dir, request) = request_with_arch(&RECIPE.replace("oem", "docker"), arch, None);
            let backend = KiwiBackend::new();
            backend.validate_init(&request).unwrap();
            backend.declare(&request).unwrap();
            backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
        }
        // The oem shape plans with a
        // devtmpfs kiwi-ng step and no guessed loop nodes
        // in repos prep.
        let (_dir, request) = request_with(RECIPE);
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let kiwi_ng = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "kiwi-ng")
            .unwrap();
        assert!(kiwi_ng.devtmpfs);
        // Repos prep is a typed operation, never a
        // script guessing device nodes.
        assert!(plan.build_steps().iter().all(|step| {
            step.command.program() != "sh"
                || step
                    .command
                    .args()
                    .iter()
                    .all(|arg| !arg.resolve("").contains("mknod"))
        }));
    }

    fn with_buildflags(request: BuildRequest, flags: &[&str]) -> BuildRequest {
        request.with_distro(
            buildcrab_core::contract::DistroConfig::new("openSUSE:Factory")
                .unwrap()
                .with_setting(
                    "buildflags",
                    flags.iter().map(|flag| flag.to_string()).collect(),
                )
                .unwrap(),
        )
    }

    fn plan_epoch(request: &BuildRequest) -> Option<String> {
        KiwiBackend::new()
            .plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
            .unwrap()
            .build_steps()[0]
            .env
            .get("SOURCE_DATE_EPOCH")
            .map(|value| value.resolve(""))
    }

    #[test]
    fn plan_stamps_judged_container_timestamp_for_container_types() {
        for image_type in ["docker", "oci"] {
            let text = RECIPE.replace("oem", image_type);
            let (_dir, request) = request_other_arch(&text);
            let request = with_buildflags(request, &["container-timestamp:1767225600"]);
            assert_eq!(
                plan_epoch(&request).as_deref(),
                Some("1767225600"),
                "{image_type}"
            );
        }
        // source_date_epoch through the typed field, scm
        // through the sources obsinfo.
        let text = RECIPE.replace("oem", "docker");
        let (_dir, request) = request_other_arch(&text);
        let request = with_buildflags(request, &["container-timestamp:source_date_epoch"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        assert_eq!(plan_epoch(&request).as_deref(), Some("1767225600"));
        let (dir, request) = request_other_arch(&text);
        std::fs::write(dir.join("_scmsync.obsinfo"), "mtime: 1767225600\n").unwrap();
        let request = with_buildflags(request, &["container-timestamp:scm"]);
        assert_eq!(plan_epoch(&request).as_deref(), Some("1767225600"));
        let _ = std::fs::remove_dir_all(dir);
        // A non-container type passes the judged flag
        // unstamped, as stock does; no flag, no stamp.
        let (_dir, request) = request_other_arch(RECIPE);
        let request = with_buildflags(request, &["container-timestamp:1767225600"]);
        assert_eq!(plan_epoch(&request), None);
        let (_dir, request) = request_other_arch(&text);
        assert_eq!(plan_epoch(&request), None);
        // Engine init accepts the retained buildflags
        // setting the adapter carries.
        let (_dir, request) = request_other_arch(RECIPE);
        let request = with_buildflags(request, &["genmetaalgo:1"]);
        let mut registry = buildcrab_core::backend::Registry::new();
        registry.register(Box::new(KiwiBackend::new())).unwrap();
        let selected = registry.select("kiwi").unwrap();
        let init = buildcrab_core::backend::validate_backend_init(&request, &selected);
        assert!(init.is_ok(), "{init:?}");
    }

    #[test]
    fn container_timestamp_garbage_and_missing_inputs_refuse() {
        let text = RECIPE.replace("oem", "docker");
        for flags in [
            &["container-timestamp:banana"][..],
            &["container-timestamp:source_date_epoch"][..],
            &["container-timestamp:scm"][..],
        ] {
            let (_dir, request) = request_with(&text);
            let request = with_buildflags(request, flags);
            let backend = KiwiBackend::new();
            assert!(backend.declare(&request).is_err(), "{flags:?}");
            assert!(
                backend
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{flags:?}"
            );
        }
        // Garbage refuses at init whatever the type; a
        // typed epoch no container build consumes refuses
        // instead of dropping.
        let (_dir, request) = request_with(RECIPE);
        let request = with_buildflags(request, &["container-timestamp:banana"]);
        assert!(KiwiBackend::new().validate_init(&request).is_err());
        // A mount-populated type with the flag and the
        // typed epoch is the stock no-op: the scheduler
        // project flag stamps only container types, so
        // the build plans unstamped and unrefused. A
        // typed epoch alone there is a reproducible
        // request the mounted shape cannot honour and
        // refuses by name at every boundary.
        let (_dir, request) = request_with(RECIPE);
        let request = with_buildflags(request, &["container-timestamp:source_date_epoch"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        assert!(KiwiBackend::new().validate_init(&request).is_ok());
        assert!(KiwiBackend::new().declare(&request).is_ok());
        assert_eq!(plan_epoch(&request), None);
        let (_dir, request) = request_with(RECIPE);
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        for error in [
            KiwiBackend::new().validate_init(&request).unwrap_err(),
            KiwiBackend::new().declare(&request).unwrap_err(),
            KiwiBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap_err(),
        ] {
            let error = error.to_string();
            assert!(error.contains("oem"), "{error}");
            assert!(error.contains("mount-populated"), "{error}");
        }
    }

    #[test]
    fn declared_epoch_arms_canonical_environment_on_every_step() {
        // The canonical build environment travels beside
        // SOURCE_DATE_EPOCH on the closure install steps,
        // the kiwi-ng step, and every writer step, for a
        // declared epoch on an offline archive type and
        // for a container-timestamp flag epoch alike; no
        // epoch, no invented profile.
        let canonical =
            buildcrab_core::reproducible::kiwi_profile_environment(1_767_225_600).unwrap();
        // Closure dependencies so both install phases
        // exist: install scriptlets see the same judged
        // epoch environment as the build steps, including
        // when the epoch arrives by flag alone with no
        // declared source_date_epoch.
        let with_closure_deps = |request: &BuildRequest| {
            use buildcrab_core::contract::DependencyRef;
            let dependency = |name: &str, preinstall: bool| {
                DependencyRef::new(name)
                    .unwrap()
                    .with_location(format!("deps/{name}.rpm"))
                    .unwrap()
                    .with_preinstall(preinstall)
            };
            request
                .clone()
                .with_dependencies(
                    [dependency("bash", true), dependency("coreutils", false)]
                        .into_iter()
                        .collect(),
                )
                .unwrap()
        };
        let assert_canonical = |request: &BuildRequest| {
            let request = with_closure_deps(request);
            let plan = KiwiBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            assert!(!plan.build_steps().is_empty());
            assert_eq!(plan.install().steps().len(), 2);
            for step in plan.install().steps().iter().chain(plan.build_steps()) {
                for (key, expected) in &canonical {
                    assert_eq!(
                        step.env.get(key).map(|value| value.resolve("")),
                        Some(expected.to_owned()),
                        "{} {key}",
                        step.id
                    );
                }
                for key in ["HOME", "USER", "PATH", "TMPDIR"] {
                    assert!(!step.env.contains_key(key), "{} {key}", step.id);
                }
            }
            plan
        };
        // Declared epoch, offline archive non-container
        // type, SBOM writer step beside kiwi-ng.
        let (_dir, request) = request_other_arch(&RECIPE.replace("oem", "tbz"));
        let request = flagged(&request, &["sbom:spdx"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        let plan = assert_canonical(&request);
        assert_eq!(plan.build_steps().len(), 5);
        assert_eq!(plan.build_steps()[2].id, "kiwi-archive-pin");
        assert_eq!(plan.build_steps()[4].id, "kiwi-output-pin");
        // Declared epoch, container type: postprocess and
        // summaries writers carry it too, and the
        // containerinfo/SBOM buildtime stamps are the
        // declared epoch, not wall time or a differing
        // metadata stamp.
        let docker = RECIPE.replace("oem", "docker");
        let (_dir, request) = request_other_arch(&docker);
        let request = flagged(&request, &["sbom:spdx"])
            .with_sbom(sbom_config())
            .with_package_summaries(true)
            .with_metadata(
                buildcrab_core::contract::BuildMetadata::default().with_buildtime(1_700_000_000),
            )
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        let plan = assert_canonical(&request);
        let ids: Vec<&str> = plan.build_steps().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "kiwi-ng",
                "kiwi-bundle",
                "kiwi-container-postprocess",
                "kiwi-archive-pin",
                "kiwi-container-sbom",
                "kiwi-pkgsummaries",
                "kiwi-output-pin"
            ],
            "container SBOM generates from the retarred archive and the pkgsummaries sidecar pins after it is written"
        );
        // The tool-spawning sidecar steps run as the
        // build user, matching the docker package-list
        // and SBOM steps; the archive and output pins
        // stay engine-identity writer shape over the
        // bundle files.
        for (index, expected) in [
            (2, RunAs::BuildUser),
            (3, RunAs::Root),
            (4, RunAs::BuildUser),
            (5, RunAs::BuildUser),
            (6, RunAs::Root),
        ] {
            assert_eq!(
                plan.build_steps()[index].run_as,
                expected,
                "step {} identity",
                plan.build_steps()[index].id
            );
        }
        // The postprocess carries no SBOM format under the
        // profile: generation waits for the retarred bytes.
        assert!(
            !step_record(&plan.build_steps()[2]).contains("spdx"),
            "postprocess SBOM formats deferred past the archive pin"
        );
        assert!(
            step_record(&plan.build_steps()[4]).contains("spdx"),
            "container SBOM step carries the format"
        );
        let postprocess = step_record(&plan.build_steps()[2]);
        assert!(
            postprocess.contains("1767225600"),
            "buildtime stamps the declared epoch: {postprocess}"
        );
        // The SBOM step itself, found by ID, carries
        // the flagged epoch as its buildtime.
        let sbom_step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "kiwi-container-sbom")
            .expect("sbom step present");
        assert!(
            step_record(sbom_step).contains("1767225600"),
            "sbom step buildtime stamps the declared epoch"
        );
        assert!(
            !postprocess.contains("1700000000"),
            "metadata buildtime does not win: {postprocess}"
        );
        // Flag epoch alone on a container type (numeric
        // or scm, no declared epoch): the canonical
        // environment travels beside the stamped epoch,
        // and the containerinfo/SBOM buildtime stamps
        // are the flagged epoch, not wall time or a
        // differing metadata stamp.
        for flag in ["container-timestamp:1767225600", "container-timestamp:scm"] {
            let (dir, request) = request_other_arch(&docker);
            std::fs::write(dir.join("_scmsync.obsinfo"), "mtime: 1767225600\n").unwrap();
            let request = with_buildflags(request, &[flag]).with_metadata(
                buildcrab_core::contract::BuildMetadata::default().with_buildtime(1_700_000_000),
            );
            let plan = assert_canonical(&request);
            let postprocess = step_record(&plan.build_steps()[2]);
            assert!(
                postprocess.contains("1767225600"),
                "{flag} containerinfo buildtime stamps the flagged epoch: {postprocess}"
            );
            assert!(
                !postprocess.contains("1700000000"),
                "{flag} metadata buildtime does not win: {postprocess}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // The same flag on a non-container type is the
        // stock no-op: no profile, and the SBOM buildtime
        // stays the metadata stamp, never the flag epoch.
        let (_dir, request) = request_other_arch(RECIPE);
        let request = flagged(&request, &["sbom:spdx", "container-timestamp:1767225600"])
            .with_metadata(
                buildcrab_core::contract::BuildMetadata::default().with_buildtime(1_700_000_000),
            );
        let request = with_closure_deps(&request);
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.install().steps().len(), 2);
        for step in plan.install().steps() {
            assert!(step.env.is_empty(), "install {} env", step.id);
        }
        let sbom = step_record(&plan.build_steps()[2]);
        assert!(
            sbom.contains("1700000000") && !sbom.contains("1767225600"),
            "non-container flag unstamped in sbom buildtime: {sbom}"
        );
        assert!(plan.build_steps()[2].env.is_empty());
        // An explicit zero flag pin stays the stock stamp
        // alone: no profile is armed on epoch zero.
        let (_dir, request) = request_other_arch(&docker);
        let request = with_buildflags(request, &["container-timestamp:0"]);
        let request = with_closure_deps(&request);
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(
            plan.build_steps()[0]
                .env
                .get("SOURCE_DATE_EPOCH")
                .map(|value| value.resolve("")),
            Some("0".to_owned())
        );
        assert!(!plan.build_steps()[0].env.contains_key("TZ"));
        assert_eq!(plan.install().steps().len(), 2);
        for step in plan.install().steps() {
            assert_eq!(
                step.env
                    .get("SOURCE_DATE_EPOCH")
                    .map(|value| value.resolve("")),
                Some("0".to_owned()),
                "install {} env",
                step.id
            );
            assert!(!step.env.contains_key("TZ"), "install {} env", step.id);
        }
        let postprocess = step_record(&plan.build_steps()[2]);
        assert!(
            postprocess.contains("Number(0)"),
            "zero pin stamps containerinfo buildtime: {postprocess}"
        );
        // A flag naming a different epoch than the
        // declared one refuses on a container type
        // instead of picking a winner; the same flag on
        // an offline archive type is the stock no-op and
        // the declared epoch arms the profile.
        let (_dir, request) = request_other_arch(&docker);
        let request = with_buildflags(request, &["container-timestamp:1700000000"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        assert!(KiwiBackend::new().declare(&request).is_err());
        let (_dir, request) = request_other_arch(&RECIPE.replace("oem", "tbz"));
        let request = with_buildflags(request, &["container-timestamp:1700000000"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        assert_eq!(plan_epoch(&request).as_deref(), Some("1767225600"));
        // No epoch at all: no stamp, no profile.
        let (_dir, request) = request_other_arch(&docker);
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(plan.build_steps()[0].env.is_empty());
    }

    #[test]
    fn declared_epoch_refuses_mount_populated_types_and_pins_umask() {
        // Mount-populated filesystem/disk types and an
        // unmodelled type refuse a declared epoch by
        // name; the epoch-less shape still plans, as
        // stock.
        for image_type in ["oem", "iso", "kis", "pxe", "ext4", "squashfs", "banana"] {
            let text = RECIPE.replace("oem", image_type);
            let (_dir, request) = request_other_arch(&text);
            assert!(
                KiwiBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_ok(),
                "{image_type} epoch-less plans"
            );
            let request = request.with_source_date_epoch(1_767_225_600).unwrap();
            let error = KiwiBackend::new()
                .declare(&request)
                .unwrap_err()
                .to_string();
            assert!(error.contains(image_type), "{image_type}: {error}");
            assert!(error.contains("mount-populated"), "{image_type}: {error}");
            assert!(error.contains("offline archive"), "{image_type}: {error}");
        }
        // Offline archive types arm the profile: the
        // canonical environment stamps and the kiwi-ng
        // step runs under the canonical umask. The
        // epoch-less invocation is the stock shape.
        for image_type in ["docker", "oci", "wsl", "appx", "tbz"] {
            let text = RECIPE.replace("oem", image_type);
            let (_dir, request) = request_other_arch(&text);
            let plan = KiwiBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            assert_eq!(plan.build_steps()[0].command.program(), "kiwi-ng");
            let request = request.with_source_date_epoch(1_767_225_600).unwrap();
            let plan = KiwiBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            let step = &plan.build_steps()[0];
            assert_eq!(step.command.program(), "kiwi-ng", "{image_type}");
            assert_eq!(step.umask, Some(0o022), "{image_type} umask");
            assert_eq!(
                step.env.get("TZ").map(|value| value.resolve("")).as_deref(),
                Some("UTC"),
                "{image_type}"
            );
        }
    }

    #[test]
    fn install_environment_follows_the_judged_epoch() {
        // The closure install transactions carry the
        // profile environment exactly when the judged
        // epoch arms the profile: a declared epoch on an
        // offline archive type and a consumed
        // container-timestamp flag stamp it, the
        // mount-populated flag no-op leaves the install
        // steps unstamped as stock, and the explicit zero
        // pin stamps SOURCE_DATE_EPOCH=0 alone.
        use buildcrab_core::contract::DependencyRef;
        let with_deps = |request: BuildRequest| {
            let deps = vec![
                DependencyRef::new("filesystem")
                    .unwrap()
                    .with_location("deps/filesystem.rpm")
                    .unwrap()
                    .with_preinstall(true),
                DependencyRef::new("bash")
                    .unwrap()
                    .with_location("deps/bash.rpm")
                    .unwrap(),
            ];
            request
                .with_dependencies(deps.into_iter().collect())
                .unwrap()
        };
        let install_envs = |request: &BuildRequest| {
            let plan = KiwiBackend::new()
                .plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
                .unwrap();
            assert_eq!(plan.install().steps().len(), 2);
            plan.install()
                .steps()
                .iter()
                .map(|step| {
                    step.env
                        .iter()
                        .map(|(key, value)| (key.clone(), value.resolve("")))
                        .collect::<std::collections::BTreeMap<_, _>>()
                })
                .collect::<Vec<_>>()
        };
        // Mount-populated flag no-op: declared epoch and
        // flag together stamp nothing anywhere.
        let (_dir, request) = request_other_arch(RECIPE);
        let request = with_deps(
            with_buildflags(request, &["container-timestamp:source_date_epoch"])
                .with_source_date_epoch(1_767_225_600)
                .unwrap(),
        );
        for env in install_envs(&request) {
            assert!(env.is_empty(), "{env:?}");
        }
        // Declared epoch on an offline archive type and
        // a consumed flag epoch on a container type
        // stamp the canonical environment.
        let (_dir, request) = request_other_arch(&RECIPE.replace("oem", "tbz"));
        let request = with_deps(request.with_source_date_epoch(1_767_225_600).unwrap());
        for env in install_envs(&request) {
            assert_eq!(
                env.get("SOURCE_DATE_EPOCH").map(String::as_str),
                Some("1767225600")
            );
            assert_eq!(env.get("TZ").map(String::as_str), Some("UTC"));
        }
        let (_dir, request) = request_other_arch(&RECIPE.replace("oem", "docker"));
        let request = with_deps(with_buildflags(
            request,
            &["container-timestamp:1767225600"],
        ));
        for env in install_envs(&request) {
            assert_eq!(
                env.get("SOURCE_DATE_EPOCH").map(String::as_str),
                Some("1767225600")
            );
            assert_eq!(env.get("TZ").map(String::as_str), Some("UTC"));
        }
        // Explicit zero pin: the stock stamp alone on
        // kiwi-ng and the install steps, no profile.
        let (_dir, request) = request_other_arch(&RECIPE.replace("oem", "docker"));
        let request = with_deps(with_buildflags(request, &["container-timestamp:0"]));
        for env in install_envs(&request) {
            assert_eq!(env.len(), 1, "{env:?}");
            assert_eq!(env.get("SOURCE_DATE_EPOCH").map(String::as_str), Some("0"));
        }
        assert_eq!(plan_epoch(&request).as_deref(), Some("0"));
    }

    #[cfg(unix)]
    #[test]
    fn profile_archive_pin_pins_perturbed_archives_identical() {
        use std::os::unix::fs::PermissionsExt;
        // Plan shape: a judged epoch arms the archive pin
        // between postprocess and summaries; the
        // epoch-less and explicit-zero shapes carry no
        // pin step and stay stock.
        let docker = RECIPE.replace("oem", "docker");
        let (_dir, request) = request_other_arch(&docker);
        let request = request
            .clone()
            .with_package_summaries(true)
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<&str> = plan.build_steps().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "kiwi-ng",
                "kiwi-bundle",
                "kiwi-container-postprocess",
                "kiwi-archive-pin",
                "kiwi-pkgsummaries",
                "kiwi-output-pin"
            ]
        );
        for request in [
            request_other_arch(&docker).1,
            with_buildflags(request_other_arch(&docker).1, &["container-timestamp:0"]),
        ] {
            let plan = KiwiBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            assert!(
                !plan
                    .build_steps()
                    .iter()
                    .any(|step| step.id == "kiwi-archive-pin"),
                "no pin without a judged epoch"
            );
        }
        // Writer-level perturbed rerun: two docker
        // archives with the same image but differing
        // wrapper order, member modes, wall mtimes, and
        // config created stamps pin to identical bytes
        // (internal config/layer included), the sha256
        // sidecar regenerates over the pinned bytes, and
        // the top-level artifact files pin mode and
        // mtime.
        let base = std::env::temp_dir().join(format!(
            "buildcrab-kiwi-pin-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let run_pin = |target: &std::path::Path| {
            let root = target.parent().unwrap();
            let name = target.file_name().unwrap().to_string_lossy();
            run_op(
                &ImageOperation::KiwiArchivePin {
                    dir: posix(&format!("/{name}")),
                    epoch: 1_767_225_600,
                },
                root,
                None,
            )
        };
        let sha256 = |path: &std::path::Path| -> String {
            let digest = std::process::Command::new("sha256sum")
                .arg(path)
                .output()
                .unwrap_or_else(|_| {
                    std::process::Command::new("shasum")
                        .args(["-a", "256"])
                        .arg(path)
                        .output()
                        .unwrap()
                });
            String::from_utf8_lossy(&digest.stdout)
                .split_whitespace()
                .next()
                .unwrap()
                .to_owned()
        };
        let mtime = |path: &std::path::Path| {
            std::fs::metadata(path)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        // Build one docker archive fixture: a rootfs
        // layer tar, a config naming its diff_id, and a
        // manifest naming the config digest.
        let docker_fixture = |staging: &std::path::Path, created: &str, stamp: &str| {
            let rootfs = staging.join("rootfs/etc");
            std::fs::create_dir_all(&rootfs).unwrap();
            std::fs::write(rootfs.join("hostname"), "host\n").unwrap();
            for file in [
                staging.join("rootfs"),
                staging.join("rootfs/etc"),
                rootfs.join("hostname"),
            ] {
                let status = std::process::Command::new("touch")
                    .args(["-t", stamp])
                    .arg(&file)
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            std::fs::create_dir_all(staging.join("layer1")).unwrap();
            let status = std::process::Command::new("tar")
                .arg("-cf")
                .arg(staging.join("layer1/layer.tar"))
                .arg("-C")
                .arg(staging.join("rootfs"))
                .arg("etc")
                .status()
                .unwrap();
            assert!(status.success());
            let config = format!(
                "{{\"architecture\":\"x86_64\",\"created\":\"{created}\",\"os\":\"linux\",\
                 \"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"sha256:{}\"]}},\
                 \"history\":[{{\"created\":\"{created}\"}}]}}",
                sha256(&staging.join("layer1/layer.tar"))
            );
            let config_name = format!("{}.json", {
                let path = staging.join("config.tmp");
                std::fs::write(&path, &config).unwrap();
                let digest = sha256(&path);
                std::fs::rename(&path, staging.join(format!("{digest}.json"))).unwrap();
                digest
            });
            std::fs::write(
                staging.join("manifest.json"),
                format!(
                    "[{{\"Config\":\"{config_name}\",\"RepoTags\":[\"img:latest\"],\
                     \"Layers\":[\"layer1/layer.tar\"]}}]"
                ),
            )
            .unwrap();
            std::fs::write(staging.join("layer1/VERSION"), "1.0\n").unwrap();
            config_name
        };
        let mut pinned = Vec::new();
        for (index, (created, stamp)) in [
            ("2027-06-01T12:00:00Z", "202706011200"),
            ("2027-07-02T13:00:00Z", "202707021300"),
        ]
        .iter()
        .enumerate()
        {
            let staging = base.join(format!("staging{index}"));
            std::fs::create_dir_all(&staging).unwrap();
            let config_name = docker_fixture(&staging, created, stamp);
            let mode = if index == 0 { 0o600 } else { 0o644 };
            for file in [
                "manifest.json",
                &config_name,
                "layer1/layer.tar",
                "layer1/VERSION",
            ] {
                std::fs::set_permissions(staging.join(file), std::fs::Permissions::from_mode(mode))
                    .unwrap();
                let status = std::process::Command::new("touch")
                    .args(["-t", stamp])
                    .arg(staging.join(file))
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            let target = base.join(format!("target{index}"));
            std::fs::create_dir_all(&target).unwrap();
            let archive = target.join("img.docker.tar");
            let members: Vec<&str> = if index == 0 {
                vec!["manifest.json", &config_name, "layer1"]
            } else {
                vec!["layer1", &config_name, "manifest.json"]
            };
            let status = std::process::Command::new("tar")
                .arg("-cf")
                .arg(&archive)
                .arg("-C")
                .arg(&staging)
                .args(&members)
                .status()
                .unwrap();
            assert!(status.success());
            std::fs::write(target.join("img.docker.tar.sha256"), "stale\n").unwrap();
            std::fs::write(target.join("img.docker.containerinfo"), "{}").unwrap();
            std::fs::write(target.join("img.packages"), "bash\n").unwrap();
            std::fs::write(target.join(".hidden"), "hidden\n").unwrap();
            std::os::unix::fs::symlink("img.docker.tar", target.join("KIWIROOT-docker")).unwrap();
            // Every top-level regular file starts at
            // 0600, so the 0644 assertion below proves
            // the pin set the mode instead of reading
            // the ambient fixture mode back.
            for file in [
                "img.docker.tar",
                "img.docker.tar.sha256",
                "img.docker.containerinfo",
                "img.packages",
                ".hidden",
            ] {
                std::fs::set_permissions(target.join(file), std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            let output = run_pin(&target);
            assert!(output.is_ok(), "pin run {index}: {output:?}");
            pinned.push(std::fs::read(&archive).unwrap());
            let sha = std::fs::read_to_string(target.join("img.docker.tar.sha256")).unwrap();
            assert_eq!(
                sha,
                format!("{}  img.docker.tar\n", sha256(&archive)),
                "sha256 sidecar regenerated over pinned bytes"
            );
            for file in [
                "img.docker.tar",
                "img.docker.tar.sha256",
                "img.docker.containerinfo",
                "img.packages",
                ".hidden",
            ] {
                let path = target.join(file);
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o644,
                    "{file} mode"
                );
                assert_eq!(mtime(&path), 1_767_225_600, "{file} mtime");
            }
            assert_eq!(
                std::fs::symlink_metadata(target.join("KIWIROOT-docker"))
                    .unwrap()
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                1_767_225_600,
                "top-level symlink mtime pins without following it"
            );
        }
        assert_eq!(
            pinned[0], pinned[1],
            "perturbed docker archives pin identical"
        );
        let listing = std::process::Command::new("tar")
            .arg("-tvf")
            .arg(base.join("target0/img.docker.tar"))
            .output()
            .unwrap();
        let listing = String::from_utf8_lossy(&listing.stdout);
        assert!(listing.contains("2026"), "{listing}");
        assert!(!listing.contains("2027"), "{listing}");
        // The oci shape pins its blobs and index the
        // same way.
        let staging = base.join("staging-oci");
        std::fs::create_dir_all(staging.join("blobs/sha256")).unwrap();
        std::fs::create_dir_all(staging.join("rootfs/etc")).unwrap();
        std::fs::write(staging.join("rootfs/etc/hostname"), "host\n").unwrap();
        let layer_tmp = staging.join("layer.tmp");
        let status = std::process::Command::new("tar")
            .arg("-cf")
            .arg(&layer_tmp)
            .arg("-C")
            .arg(staging.join("rootfs"))
            .arg("etc")
            .status()
            .unwrap();
        assert!(status.success());
        let layer_digest = sha256(&layer_tmp);
        let layer_size = std::fs::metadata(&layer_tmp).unwrap().len();
        std::fs::rename(
            &layer_tmp,
            staging.join(format!("blobs/sha256/{layer_digest}")),
        )
        .unwrap();
        let config = format!(
            "{{\"architecture\":\"x86_64\",\"created\":\"2027-06-01T12:00:00Z\",\
             \"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"sha256:{layer_digest}\"]}}}}"
        );
        let config_tmp = staging.join("config.tmp");
        std::fs::write(&config_tmp, &config).unwrap();
        let config_digest = sha256(&config_tmp);
        std::fs::rename(
            &config_tmp,
            staging.join(format!("blobs/sha256/{config_digest}")),
        )
        .unwrap();
        let manifest = format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
             \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{config_digest}\",\"size\":{}}},\
             \"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar\",\
             \"digest\":\"sha256:{layer_digest}\",\"size\":{layer_size}}}]}}",
            config.len()
        );
        let manifest_tmp = staging.join("manifest.tmp");
        std::fs::write(&manifest_tmp, &manifest).unwrap();
        let manifest_digest = sha256(&manifest_tmp);
        std::fs::rename(
            &manifest_tmp,
            staging.join(format!("blobs/sha256/{manifest_digest}")),
        )
        .unwrap();
        std::fs::write(
            staging.join("index.json"),
            format!(
                "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\
                 \"manifests\":[{{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
                 \"digest\":\"sha256:{manifest_digest}\",\"size\":{}}}]}}",
                manifest.len()
            ),
        )
        .unwrap();
        std::fs::write(
            staging.join("oci-layout"),
            "{\"imageLayoutVersion\":\"1.0.0\"}",
        )
        .unwrap();
        let target = base.join("target-oci");
        std::fs::create_dir_all(&target).unwrap();
        let status = std::process::Command::new("tar")
            .arg("-cf")
            .arg(target.join("img.oci.tar"))
            .arg("-C")
            .arg(&staging)
            .args(["oci-layout", "blobs", "index.json"])
            .status()
            .unwrap();
        assert!(status.success());
        let output = run_pin(&target);
        assert!(output.is_ok(), "oci pin: {output:?}");
        // Pin-or-refuse shapes: an unmodelled member, a
        // sidecar directory, a hardlinked top-level
        // artifact, and duplicate members refuse by
        // name with the archive bytes standing.
        let refuse = |name: &str, target: &std::path::Path, archive: &str| {
            let before = std::fs::read(target.join(archive)).unwrap();
            let error = run_pin(target).unwrap_err();
            assert_eq!(
                std::fs::read(target.join(archive)).unwrap(),
                before,
                "{name} archive bytes untouched on refusal"
            );
            error
        };
        let staging = base.join("staging-refuse");
        std::fs::create_dir_all(&staging).unwrap();
        let config_name = docker_fixture(&staging, "2027-06-01T12:00:00Z", "202706011200");
        std::os::unix::fs::symlink("manifest.json", staging.join("link")).unwrap();
        let target = base.join("target-symlink-member");
        std::fs::create_dir_all(&target).unwrap();
        let status = std::process::Command::new("tar")
            .arg("-cf")
            .arg(target.join("img.docker.tar"))
            .arg("-C")
            .arg(&staging)
            .args(["manifest.json", &config_name, "layer1", "link"])
            .status()
            .unwrap();
        assert!(status.success(), "symlink-member fixture");
        let error = refuse("symlink-member", &target, "img.docker.tar");
        assert!(error.contains("link"), "{error}");
        // A sha256 sidecar that is a directory refuses
        // instead of the regenerated sidecar landing
        // inside it.
        let target = base.join("target-sha-dir");
        std::fs::create_dir_all(target.join("img.docker.tar.sha256")).unwrap();
        let status = std::process::Command::new("tar")
            .arg("-cf")
            .arg(target.join("img.docker.tar"))
            .arg("-C")
            .arg(&staging)
            .args(["manifest.json", &config_name, "layer1"])
            .status()
            .unwrap();
        assert!(status.success(), "sha-dir fixture");
        let error = refuse("sha-dir", &target, "img.docker.tar");
        assert!(error.contains("img.docker.tar.sha256"), "{error}");
        assert!(target.join("img.docker.tar.sha256").is_dir());
        // A hardlinked top-level artifact refuses
        // instead of pinning the shared inode.
        let target = base.join("target-hardlink");
        std::fs::create_dir_all(&target).unwrap();
        let status = std::process::Command::new("tar")
            .arg("-cf")
            .arg(target.join("img.docker.tar"))
            .arg("-C")
            .arg(&staging)
            .args(["manifest.json", &config_name, "layer1"])
            .status()
            .unwrap();
        assert!(status.success(), "hardlink fixture");
        std::fs::write(base.join("pool-file"), "pool\n").unwrap();
        std::fs::hard_link(base.join("pool-file"), target.join("img.packages")).unwrap();
        let error = refuse("hardlink", &target, "img.docker.tar");
        assert!(error.contains("img.packages"), "{error}");
        // Duplicate members refuse.
        let target = base.join("target-duplicate");
        std::fs::create_dir_all(&target).unwrap();
        for flag in ["-cf", "-rf"] {
            let status = std::process::Command::new("tar")
                .arg(flag)
                .arg(target.join("img.docker.tar"))
                .arg("-C")
                .arg(&staging)
                .arg("manifest.json")
                .status()
                .unwrap();
            assert!(status.success());
        }
        let error = refuse("duplicate", &target, "img.docker.tar");
        assert!(error.contains("duplicate"), "{error}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn profile_output_pin_pins_top_level_files() {
        use std::os::unix::fs::PermissionsExt;
        // Writer-level proof for the non-container
        // offline types: top-level regular artifact
        // files and the SBOM sidecar pin mode 0644 and
        // the epoch mtime, a top-level symlink and
        // directory pin their own mtime, and an empty
        // target, a special file, or a hardlinked
        // artifact refuses by name.
        let (_dir, request) = request_other_arch(&RECIPE.replace("oem", "tbz"));
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<&str> = plan.build_steps().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "kiwi-ng",
                "kiwi-bundle",
                "kiwi-archive-pin",
                "kiwi-output-pin"
            ]
        );
        assert!(plan.build_steps()[2].image_operation.is_some());
        assert!(plan.build_steps()[3].image_operation.is_some());
        let base = std::env::temp_dir().join(format!(
            "buildcrab-kiwi-output-pin-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let run_pin = |dirs: &[&str]| {
            run_op(
                &ImageOperation::OutputPin {
                    dirs: dirs.iter().map(|dir| posix(dir)).collect(),
                    epoch: 1_767_225_600,
                    tree: false,
                },
                &base,
                None,
            )
        };
        let target = base.join("kiwi");
        let other = base.join("other");
        std::fs::create_dir_all(target.join("build")).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(target.join("img.tbz"), "archive").unwrap();
        std::fs::write(target.join("img.packages"), "bash\n").unwrap();
        std::fs::write(target.join("build/keep"), "keep").unwrap();
        std::fs::write(other.join("img.spdx.json"), "{}").unwrap();
        std::fs::write(target.join(".hidden"), "hidden").unwrap();
        std::fs::write(other.join(".hidden"), "hidden").unwrap();
        for file in [
            target.join(".hidden"),
            other.join(".hidden"),
            target.join("img.packages"),
        ] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        for file in [target.join("img.tbz"), other.join("img.spdx.json")] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            let status = std::process::Command::new("touch")
                .args(["-t", "202001010000"])
                .arg(&file)
                .status()
                .unwrap();
            assert!(status.success());
        }
        std::fs::set_permissions(
            target.join("build/keep"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::os::unix::fs::symlink("img.tbz", target.join("KIWIROOT-tbz")).unwrap();
        let output = run_pin(&["/kiwi", "/other"]);
        assert!(output.is_ok(), "output pin: {output:?}");
        for file in [
            target.join("img.tbz"),
            target.join("img.packages"),
            target.join(".hidden"),
            other.join("img.spdx.json"),
            other.join(".hidden"),
        ] {
            let metadata = std::fs::metadata(&file).unwrap();
            assert_eq!(
                metadata.permissions().mode() & 0o777,
                0o644,
                "{file:?} mode"
            );
            assert_eq!(
                metadata
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                1_767_225_600,
                "{file:?} mtime"
            );
        }
        // The top-level symlink and directory pin
        // their own mtime without following the link.
        for path in [target.join("KIWIROOT-tbz"), target.join("build")] {
            assert_eq!(
                std::fs::symlink_metadata(&path)
                    .unwrap()
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                1_767_225_600,
                "{path:?} mtime"
            );
        }
        // The build tree below the top level is not an
        // artifact file and stays unpinned.
        assert_eq!(
            std::fs::metadata(target.join("build/keep"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // An empty target, a missing beside
        // directory, and a special file refuse by
        // name instead of recording and passing.
        let empty = base.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let error = run_pin(&["/empty", "/other"]).unwrap_err();
        assert!(error.contains("empty"), "{error}");
        let error = run_pin(&["/kiwi", "/missing-beside"]).unwrap_err();
        assert!(error.contains("missing-beside"), "{error}");
        let status = std::process::Command::new("mkfifo")
            .arg(target.join("pipe"))
            .status()
            .unwrap();
        assert!(status.success());
        let error = run_pin(&["/kiwi", "/other"]).unwrap_err();
        assert!(error.contains("pipe"), "{error}");
        std::fs::remove_file(target.join("pipe")).unwrap();
        // A dotfile special file and a hardlinked
        // artifact refuse the same way.
        let status = std::process::Command::new("mkfifo")
            .arg(target.join(".pipe"))
            .status()
            .unwrap();
        assert!(status.success());
        let error = run_pin(&["/kiwi", "/other"]).unwrap_err();
        assert!(error.contains(".pipe"), "{error}");
        std::fs::remove_file(target.join(".pipe")).unwrap();
        std::fs::write(base.join("pool-file"), "pool").unwrap();
        std::fs::hard_link(base.join("pool-file"), target.join("img.linked")).unwrap();
        let error = run_pin(&["/kiwi", "/other"]).unwrap_err();
        assert!(error.contains("img.linked"), "{error}");
        assert!(error.contains("hardlinked"), "{error}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn package_summaries_field_generates_for_container_only() {
        let backend = KiwiBackend::new();
        // Container type: the field alone, no marker,
        // declares and plans the sidecar step.
        let docker = RECIPE.replace("oem", "docker");
        let (dir, request) = request_other_arch(&docker);
        let enabled = request.clone().with_package_summaries(true);
        backend.validate_init(&enabled).unwrap();
        let declared = backend.declare(&enabled).unwrap();
        assert!(
            declared.outputs.iter().any(|o| o.kind == "pkgsummaries"),
            "field declares sidecar: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&enabled, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<&str> = plan.build_steps().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "kiwi-ng",
                "kiwi-bundle",
                "kiwi-container-postprocess",
                "kiwi-pkgsummaries"
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
        // Non-container type: enablement is scheduler
        // state stock judges by type, so the field is the
        // same stock no-op as the marker there -- no
        // sidecar declared or planned, no refusal. The
        // adapter carries a staged marker into the field,
        // so refusing here would break that stock shape.
        let (dir, request) = request_other_arch(RECIPE);
        let enabled = request.clone().with_package_summaries(true);
        backend.validate_init(&enabled).unwrap();
        let declared = backend.declare(&enabled).unwrap();
        assert!(
            !declared.outputs.iter().any(|o| o.kind == "pkgsummaries"),
            "oem field declares no sidecar: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&enabled, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 2);
        assert_eq!(plan.artifact_specs().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plan_generates_sbom_sidecars_as_stock() {
        // Stock generates one SBOM per sbom:<format>
        // buildflag from the image root via generate_sbom
        // (sort -u) and copies it beside each bundle
        // .packages file, silently dropping it when the
        // bundle carries none; the modelled step writes
        // beside the bundle .packages stem and fails
        // closed on a missing .packages, an empty or failed
        // generation. A container type generates from
        // the saved archive in the postprocess below.
        let (_dir, request) = request_other_arch(RECIPE);
        let request = flagged(
            &request,
            &["sbom:spdx", "sbom:cyclonedx", "sbom:spdx3", "sbom:spdx"],
        )
        .with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_buildtime(1_700_000_000)
                .with_disturl("obs://example.invalid/demo/buildcrab-kiwi")
                .unwrap()
                .with_vcs("https://example.invalid/demo.git")
                .unwrap(),
        );
        let backend = KiwiBackend::new();
        let declared = backend.declare(&request).unwrap();
        for kind in ["sbom-spdx", "sbom-cyclonedx", "sbom-spdx3"] {
            assert!(
                declared
                    .outputs
                    .iter()
                    .any(|output| output.kind == kind && output.name == "buildcrab-kiwi"),
                "sbom output {kind} declared: {:?}",
                declared.outputs
            );
        }
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        for suffix in [".spdx.json", ".cdx.json", ".spdx3.json"] {
            assert!(
                plan.artifact_specs()
                    .iter()
                    .any(|spec| spec.pattern().ends_with(suffix)),
                "sbom artifact spec {suffix}: {:?}",
                plan.artifact_specs()
            );
        }
        let step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "kiwi-sbom")
            .expect("sbom generation step");
        assert!(step.host, "stock generate_sbom runs host-side");
        assert_eq!(step.run_as, RunAs::BuildUser, "sbom step identity");
        let spec = match step.image_operation.clone() {
            Some(ImageOperation::SbomGenerate { spec, .. }) => spec,
            other => panic!("sbom operation: {other:?}"),
        };
        // Formats deduplicated and sorted as stock sort -u.
        assert_eq!(spec.formats, ["cyclonedx", "spdx", "spdx3"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir =
                std::env::temp_dir().join(format!("buildcrab-kiwi-sbom-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("root")).unwrap();
            std::fs::create_dir_all(dir.join("target")).unwrap();
            std::fs::write(dir.join("target/img.packages"), "bash\n").unwrap();
            let stub = dir.join("generate_sbom");
            std::fs::write(&stub, "#!/bin/sh\necho '{\"sbom\":true}'\n").unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
            let run_sbom = || {
                let mut env = std::collections::BTreeMap::new();
                env.insert(
                    "BUILDCRAB_GENERATE_SBOM".to_owned(),
                    stub.to_string_lossy().into_owned(),
                );
                buildcrab_core::image_operation::run_image_operation(
                    &ImageOperation::SbomGenerate {
                        target: SbomTarget::ImageRoot {
                            image_root: posix("/root"),
                            target: posix("/target"),
                        },
                        spec: spec.clone(),
                    },
                    &dir,
                    &env,
                )
            };
            let sidecars: Vec<std::path::PathBuf> = ["cdx", "spdx", "spdx3"]
                .iter()
                .map(|suffix| dir.join(format!("target/img.{suffix}.json")))
                .collect();
            let out = run_sbom();
            assert!(out.is_ok(), "{out:?}");
            assert_eq!(sidecars.len(), 3);
            for sidecar in &sidecars {
                assert_eq!(
                    std::fs::metadata(sidecar).unwrap().permissions().mode() & 0o777,
                    0o666 & !buildcrab_core::image_operation::current_umask(),
                    "{sidecar:?} mode"
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
        // An unmodelled format refuses naming the flag.
        let (_dir, request) = request_other_arch(RECIPE);
        let error = backend
            .declare(&flagged(&request, &["sbom:banana"]))
            .unwrap_err();
        assert!(error.to_string().contains("sbom"), "{error}");
        // A container type generates from the saved
        // archive: with the dist/configdir stock passes,
        // the SBOM sidecar declares beside the archive.
        for image_type in ["docker", "oci"] {
            let (_dir, request) = request_other_arch(&RECIPE.replace("oem", image_type));
            let declared = backend
                .declare(
                    &flagged(&request, &["sbom:spdx"]).with_sbom(
                        buildcrab_core::contract::SbomConfig::new(
                            "tumbleweed",
                            "/usr/lib/build/configs",
                        )
                        .unwrap(),
                    ),
                )
                .unwrap();
            assert!(
                declared.outputs.iter().any(|output| {
                    output.kind == "sbom-spdx" && output.name == "buildcrab-kiwi"
                }),
                "{image_type} sbom declared: {:?}",
                declared.outputs
            );
        }
        // Scheduler flags beside the SBOM request pass on a
        // direct request; an unknown flag refuses whole-set
        // naming it instead of dropping beside the SBOM.
        let (_dir, request) = request_other_arch(RECIPE);
        assert!(
            backend
                .declare(&flagged(&request, &["genmetaalgo:1", "sbom:spdx"]))
                .is_ok()
        );
        let error = backend
            .declare(&flagged(&request, &["sbom:spdx", "bananaflag:1"]))
            .unwrap_err();
        assert!(error.to_string().contains("bananaflag"), "{error}");
    }

    fn sbom_config() -> buildcrab_core::contract::SbomConfig {
        buildcrab_core::contract::SbomConfig::new("tumbleweed", "/usr/lib/build/configs").unwrap()
    }

    #[test]
    fn container_sbom_declared_planned_and_judged_whole() {
        // Stock postprocess_kiwi_containers generates
        // each sbom:<format> (sort -u) from the saved
        // archive beside it with --dist/--configdir/
        // --arch; the declaration names the sidecars
        // under the recipe-name prefix, the specs collect
        // them by format suffix ahead of kiwi/*, and
        // generation rides the postprocess step (no
        // separate image-root step).
        let backend = KiwiBackend::new();
        for image_type in ["docker", "oci"] {
            let (dir, request) = request_other_arch(&RECIPE.replace("oem", image_type));
            let request = flagged(
                &request,
                &["sbom:spdx", "sbom:cyclonedx", "sbom:spdx", "sbom:spdx3"],
            )
            .with_sbom(sbom_config())
            .with_package_summaries(true);
            backend.validate_init(&request).unwrap();
            let declared = backend.declare(&request).unwrap();
            let sbom_outputs: Vec<&Output> = declared
                .outputs
                .iter()
                .filter(|output| output.kind.starts_with("sbom-"))
                .collect();
            assert_eq!(sbom_outputs.len(), 3, "{image_type} sbom outputs");
            assert!(
                sbom_outputs
                    .iter()
                    .all(|output| output.name == "buildcrab-kiwi"),
                "{image_type} sbom declared under recipe prefix: {sbom_outputs:?}"
            );
            let plan = backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            let ids: Vec<&str> = plan.build_steps().iter().map(|s| s.id.as_str()).collect();
            assert_eq!(
                ids,
                [
                    "kiwi-ng",
                    "kiwi-bundle",
                    "kiwi-container-postprocess",
                    "kiwi-pkgsummaries"
                ],
                "{image_type} stock postprocess order"
            );
            assert!(
                plan.build_steps()[2].host,
                "{image_type} stock postprocess runs host-side"
            );
            let kinds: Vec<&str> = plan.artifact_specs().iter().map(|s| s.kind()).collect();
            assert_eq!(
                kinds,
                [
                    "containerinfo",
                    "sbom-cyclonedx",
                    "sbom-spdx",
                    "sbom-spdx3",
                    "pkgsummaries",
                    "kiwi-image"
                ],
                "{image_type} spec kinds"
            );
            let patterns: Vec<&str> = plan.artifact_specs().iter().map(|s| s.pattern()).collect();
            assert!(
                patterns[1].ends_with("kiwi/*.cdx.json")
                    && patterns[2].ends_with("kiwi/*.spdx.json")
                    && patterns[3].ends_with("kiwi/*.spdx3.json"),
                "{image_type} sbom spec patterns sorted: {patterns:?}"
            );
            // Formats travel sorted unique as stock sort -u.
            let record = step_record(&plan.build_steps()[2]);
            assert!(
                record.contains("formats: [\"cyclonedx\", \"spdx\", \"spdx3\"]"),
                "{record}"
            );
            assert!(record.contains("tumbleweed"), "{record}");
            assert!(record.contains("/usr/lib/build/configs"), "{record}");
            assert!(record.contains("ppc64le"), "{record}");
            let _ = std::fs::remove_dir_all(dir);
        }
        // A container SBOM request without the
        // dist/configdir refuses at init, declare, and
        // plan instead of guessing a config.
        let (_dir, request) = request_other_arch(&RECIPE.replace("oem", "docker"));
        let request = flagged(&request, &["sbom:spdx"]);
        for error in [
            backend.validate_init(&request).unwrap_err(),
            backend.declare(&request).unwrap_err(),
            backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap_err(),
        ] {
            assert!(error.to_string().contains("dist/configdir"), "{error}");
        }
        // A config no container generation consumes
        // refuses instead of dropping: non-container
        // with a format (stock passes none there),
        // container or not with no format.
        for (text, flags) in [
            (RECIPE.to_owned(), &["sbom:spdx"][..]),
            (RECIPE.replace("oem", "docker"), &[][..]),
            (RECIPE.to_owned(), &[][..]),
        ] {
            let (_dir, request) = request_other_arch(&text);
            let request = flagged(&request, flags).with_sbom(sbom_config());
            assert!(backend.validate_init(&request).is_err(), "{flags:?}");
            let error = backend.declare(&request).unwrap_err();
            assert!(error.to_string().contains("sbom"), "{error}");
            assert!(
                backend
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{flags:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn container_postprocess_generates_sbom_from_archive() {
        use std::os::unix::fs::PermissionsExt;
        // Stub-tool execution like the docker SBOM
        // step: only the generate_sbom path is
        // substituted, the planned script and arguments
        // run as planned.
        let (dir, request) = request_other_arch(&RECIPE.replace("oem", "docker"));
        let request = flagged(&request, &["sbom:spdx", "sbom:cyclonedx", "sbom:spdx"])
            .with_sbom(sbom_config())
            .with_metadata(
                buildcrab_core::contract::BuildMetadata::default()
                    .with_buildtime(1_700_000_000)
                    .with_disturl("obs://example.invalid/demo/buildcrab-kiwi")
                    .unwrap()
                    .with_vcs("https://example.invalid/demo.git")
                    .unwrap(),
            );
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let (containerinfo, sbom) = match plan
            .build_steps()
            .iter()
            .find(|step| step.id == "kiwi-container-postprocess")
            .unwrap()
            .image_operation
            .clone()
        {
            Some(ImageOperation::KiwiContainerPostprocess {
                containerinfo,
                sbom,
                ..
            }) => (containerinfo, sbom),
            other => panic!("postprocess operation: {other:?}"),
        };
        let bin = dir.join("bin");
        let target = dir.join("kiwi");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        let stub = |name: &str, body: &str| {
            let path = bin.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        stub("xzdec", "cat");
        let tool = stub(
            "generate_sbom",
            "echo \"$*\" >> \"$SBOM_LOG\"; echo '{\"sbom\":true}'",
        );
        let log = dir.join("sbom.log");
        let run = |_script: &str, target: &std::path::Path| {
            let root = target.parent().unwrap();
            let name = target.file_name().unwrap().to_string_lossy();
            let mut env = std::collections::BTreeMap::new();
            env.insert(
                "PATH".to_owned(),
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            );
            env.insert("SBOM_LOG".to_owned(), log.to_string_lossy().into_owned());
            env.insert(
                "BUILDCRAB_GENERATE_SBOM".to_owned(),
                tool.to_string_lossy().into_owned(),
            );
            buildcrab_core::image_operation::run_image_operation(
                &ImageOperation::KiwiContainerPostprocess {
                    dir: posix(&format!("/{name}")),
                    containerinfo: containerinfo.clone(),
                    sbom: sbom.clone(),
                },
                root,
                &env,
            )
        };
        let script = "";
        // Compressed docker archive: uncompressed,
        // containerinfo, then both SBOM formats beside
        // the archive under the stock naming.
        std::fs::write(target.join("img.docker.tar.xz"), "archive").unwrap();
        std::fs::write(target.join("img.docker.tar.xz.sha256"), "stale\n").unwrap();
        let out = run(script, &target);
        assert!(out.is_ok(), "{out:?}");
        for name in ["img.docker.cdx.json", "img.docker.spdx.json"] {
            assert_eq!(
                std::fs::read_to_string(target.join(name)).unwrap(),
                "{\"sbom\":true}\n",
                "{name}"
            );
        }
        // The uncompressed archive is pinned 0644;
        // the sidecars carry the stock redirect mode
        // (0666 & ~umask) of the engine process.
        assert_eq!(
            std::fs::metadata(target.join("img.docker.tar"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644,
            "img.docker.tar mode"
        );
        for name in [
            "img.docker.containerinfo",
            "img.docker.cdx.json",
            "img.docker.spdx.json",
            "img.docker.tar.sha256",
        ] {
            assert_eq!(
                std::fs::metadata(target.join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o666 & !buildcrab_core::image_operation::current_umask(),
                "{name} mode"
            );
        }
        let logged = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2, "sorted unique formats: {logged}");
        assert!(
            lines[0].starts_with(
                "--dist tumbleweed --configdir /usr/lib/build/configs \
                 --arch ppc64le --format cyclonedx --buildtime=1700000000 \
                 --vcs=https://example.invalid/demo.git \
                 --disturl=obs://example.invalid/demo/buildcrab-kiwi \
                 --container-docker-archive "
            ) && lines[0].ends_with("img.docker.tar"),
            "stock argv: {}",
            lines[0]
        );
        assert!(lines[1].contains("--format spdx"), "{}", lines[1]);
        // A second run refuses the pre-existing
        // containerinfo; with that removed it refuses
        // the pre-existing SBOM sidecar instead of
        // overwriting either.
        assert!(run(script, &target).is_err());
        std::fs::remove_file(target.join("img.docker.containerinfo")).unwrap();
        let out = run(script, &target);
        assert!(
            out.as_ref().unwrap_err().contains("already exists"),
            "{out:?}"
        );
        // The containerinfo written before the
        // pre-existing sidecar refusal is removed.
        assert!(!target.join("img.docker.containerinfo").exists());
        for name in [
            "img.docker.tar",
            "img.docker.cdx.json",
            "img.docker.spdx.json",
            "img.docker.tar.sha256",
        ] {
            std::fs::remove_file(target.join(name)).unwrap();
        }
        // Oci archive selects the oci archive flag and
        // naming.
        std::fs::write(target.join("img.oci.tar"), "archive").unwrap();
        std::fs::remove_file(&log).unwrap();
        let out = run(script, &target);
        assert!(out.is_ok(), "{out:?}");
        assert!(target.join("img.oci.spdx.json").exists());
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("--container-oci-archive"),
            "oci flag"
        );
        for name in [
            "img.oci.tar",
            "img.oci.containerinfo",
            "img.oci.cdx.json",
            "img.oci.spdx.json",
        ] {
            std::fs::remove_file(target.join(name)).unwrap();
        }
        // Both archive shapes in one bundle each get
        // their SBOMs: the format list survives the
        // per-archive generation argv.
        stub(
            "generate_sbom",
            "echo \"$*\" >> \"$SBOM_LOG\"; echo '{\"sbom\":true}'",
        );
        std::fs::write(target.join("img.docker.tar"), "archive").unwrap();
        std::fs::write(target.join("img.oci.tar"), "archive").unwrap();
        let out = run(script, &target);
        assert!(out.is_ok(), "{out:?}");
        for name in [
            "img.docker.cdx.json",
            "img.docker.spdx.json",
            "img.oci.cdx.json",
            "img.oci.spdx.json",
        ] {
            assert!(target.join(name).exists(), "{name}");
            std::fs::remove_file(target.join(name)).unwrap();
        }
        for name in [
            "img.docker.tar",
            "img.docker.containerinfo",
            "img.oci.tar",
            "img.oci.containerinfo",
        ] {
            std::fs::remove_file(target.join(name)).unwrap();
        }
        // Empty generation fails closed naming the
        // format, leaving no sidecar: stock deletes the
        // empty result and succeeds.
        stub("generate_sbom", "exit 0");
        std::fs::write(target.join("img.docker.tar"), "archive").unwrap();
        let out = run(script, &target);
        assert!(out.is_err(), "empty sbom must fail");
        assert!(
            out.as_ref().unwrap_err().contains("empty cyclonedx SBOM"),
            "{out:?}"
        );
        assert!(!target.join("img.docker.cdx.json").exists());
        assert!(!target.join("img.docker.containerinfo").exists());
        // Failed generation fails closed the same way.
        stub("generate_sbom", "exit 1");
        let out = run(script, &target);
        assert!(out.is_err(), "failed sbom must fail");
        assert!(
            out.as_ref()
                .unwrap_err()
                .contains("generate_sbom failed for cyclonedx"),
            "{out:?}"
        );
        assert!(!target.join("img.docker.cdx.json").exists());
        assert!(!target.join("img.docker.containerinfo").exists());
        // A later format failing removes the sidecars
        // and containerinfo this run already wrote; a
        // pre-existing later sidecar is left untouched
        // while the earlier generated one is removed.
        stub(
            "generate_sbom",
            "case \"$*\" in *'--format spdx '*) exit 1;; \
             *) echo '{\"sbom\":true}';; esac",
        );
        let out = run(script, &target);
        assert!(out.is_err(), "later format must fail");
        assert!(
            out.as_ref()
                .unwrap_err()
                .contains("generate_sbom failed for spdx"),
            "{out:?}"
        );
        assert!(!target.join("img.docker.cdx.json").exists());
        assert!(!target.join("img.docker.containerinfo").exists());
        assert!(target.join("img.docker.tar").exists());
        stub("generate_sbom", "echo '{\"sbom\":true}'");
        std::fs::write(target.join("img.docker.spdx.json"), "pre-existing\n").unwrap();
        let out = run(script, &target);
        assert!(out.is_err(), "existing later sbom must fail");
        assert!(!target.join("img.docker.cdx.json").exists());
        assert!(!target.join("img.docker.containerinfo").exists());
        assert_eq!(
            std::fs::read_to_string(target.join("img.docker.spdx.json")).unwrap(),
            "pre-existing\n"
        );
        std::fs::remove_file(target.join("img.docker.spdx.json")).unwrap();
        // A missing tool fails before any sidecar.
        let mut env = std::collections::BTreeMap::new();
        env.insert(
            "BUILDCRAB_GENERATE_SBOM".to_owned(),
            "/nonexistent/generate_sbom".to_owned(),
        );
        let out = buildcrab_core::image_operation::run_image_operation(
            &ImageOperation::KiwiContainerPostprocess {
                dir: posix("/kiwi"),
                containerinfo: containerinfo.clone(),
                sbom: sbom.clone(),
            },
            &dir,
            &env,
        );
        assert!(
            out.as_ref().unwrap_err().contains("generate_sbom"),
            "{out:?}"
        );
        assert!(!target.join("img.docker.containerinfo").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn container_sbom_generates_each_format_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt;
        // Stub-tool execution of the epoch-deferred
        // container SBOM step, like the postprocess
        // shape: only the generate_sbom path is
        // substituted, the planned script and arguments
        // run as planned, every requested format
        // generates beside the retarred archive, and a
        // later failure removes the sidecars this run
        // already wrote while a pre-existing sidecar
        // stays untouched.
        let (dir, request) = request_other_arch(&RECIPE.replace("oem", "docker"));
        let request = flagged(&request, &["sbom:spdx", "sbom:cyclonedx", "sbom:spdx"])
            .with_sbom(sbom_config())
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "kiwi-container-sbom")
            .expect("epoch defers container SBOM generation past the archive pin");
        assert!(step.host, "stock generate_sbom runs host-side");
        assert_eq!(step.run_as, RunAs::BuildUser, "sbom step identity");
        let spec = match step.image_operation.clone() {
            Some(ImageOperation::SbomGenerate { spec, .. }) => spec,
            other => panic!("container sbom operation: {other:?}"),
        };
        assert_eq!(spec.formats, ["cyclonedx", "spdx"]);
        let bin = dir.join("bin");
        let target = dir.join("kiwi");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        let stub = |body: &str| {
            let path = bin.join("generate_sbom");
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let tool = stub("echo \"$*\" >> \"$SBOM_LOG\"; echo '{\"sbom\":true}'");
        let log = dir.join("sbom.log");
        let run = |tool_path: &std::path::Path| {
            let mut env = std::collections::BTreeMap::new();
            env.insert("SBOM_LOG".to_owned(), log.to_string_lossy().into_owned());
            env.insert(
                "BUILDCRAB_GENERATE_SBOM".to_owned(),
                tool_path.to_string_lossy().into_owned(),
            );
            buildcrab_core::image_operation::run_image_operation(
                &ImageOperation::SbomGenerate {
                    target: SbomTarget::ContainerDir {
                        dir: posix("/kiwi"),
                    },
                    spec: spec.clone(),
                },
                &dir,
                &env,
            )
        };
        let script = tool.as_path();
        // No archive fails closed before any sidecar.
        let out = run(script);
        assert!(out.is_err(), "missing archive must fail");
        // Both formats generate beside the archive under
        // the stock naming, in sorted-unique order, with
        // the declared epoch as the buildtime stamp.
        std::fs::write(target.join("img.docker.tar"), "archive").unwrap();
        let out = run(script);
        assert!(out.is_ok(), "{out:?}");
        for name in ["img.docker.cdx.json", "img.docker.spdx.json"] {
            assert_eq!(
                std::fs::read_to_string(target.join(name)).unwrap(),
                "{\"sbom\":true}\n",
                "{name}"
            );
            std::fs::remove_file(target.join(name)).unwrap();
        }
        let logged = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2, "sorted unique formats: {logged}");
        assert!(
            lines[0].contains("--format cyclonedx")
                && lines[0].contains("--buildtime=1767225600")
                && lines[0].contains("--container-docker-archive")
                && lines[0].ends_with("img.docker.tar"),
            "stock argv: {}",
            lines[0]
        );
        assert!(lines[1].contains("--format spdx"), "{}", lines[1]);
        // A later format failing removes the sidecar
        // this run already wrote; the archive stays.
        stub(
            "case \"$*\" in *'--format spdx '*) exit 1;; \
             *) echo '{\"sbom\":true}';; esac",
        );
        let out = run(script);
        assert!(out.is_err(), "later format must fail");
        assert!(
            out.as_ref()
                .unwrap_err()
                .contains("generate_sbom failed for spdx"),
            "{out:?}"
        );
        assert!(!target.join("img.docker.cdx.json").exists());
        assert!(!target.join("img.docker.spdx.json").exists());
        assert!(target.join("img.docker.tar").exists());
        // A pre-existing later sidecar refuses instead
        // of overwriting, stays untouched, and the
        // earlier generated sidecar is removed.
        stub("echo '{\"sbom\":true}'");
        std::fs::write(target.join("img.docker.spdx.json"), "pre-existing\n").unwrap();
        let out = run(script);
        assert!(out.is_err(), "existing later sbom must fail");
        assert!(
            out.as_ref().unwrap_err().contains("already exists"),
            "{out:?}"
        );
        assert!(!target.join("img.docker.cdx.json").exists());
        assert_eq!(
            std::fs::read_to_string(target.join("img.docker.spdx.json")).unwrap(),
            "pre-existing\n"
        );
        std::fs::remove_file(target.join("img.docker.spdx.json")).unwrap();
        // Empty generation fails closed naming the
        // format, leaving no sidecar.
        stub("exit 0");
        let out = run(script);
        assert!(out.is_err(), "empty sbom must fail");
        assert!(
            out.as_ref().unwrap_err().contains("empty cyclonedx SBOM"),
            "{out:?}"
        );
        assert!(!target.join("img.docker.cdx.json").exists());
        // A missing tool fails before any sidecar.
        let out = run(std::path::Path::new("/nonexistent/generate_sbom"));
        assert!(
            out.as_ref().unwrap_err().contains("generate_sbom"),
            "{out:?}"
        );
        assert!(!target.join("img.docker.cdx.json").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unmodelled_shapes_refuse_by_name() {
        for (text, needle) in [
            (
                RECIPE.replace("oem", "product"),
                "product",
            ),
            (
                RECIPE.replace(
                    "</image>",
                    "<repository type=\"rpm-md\"><source path=\"https://example.invalid/\"/></repository></image>",
                ),
                "repository",
            ),
            (
                RECIPE.replace(
                    "</image>",
                    "<repository type=\"rpm-md\"><source path=\"obs://openSUSE:Factory/standard\"/></repository></image>",
                ),
                "repository",
            ),
            (
                RECIPE.replace(
                    "</image>",
                    "<repository type=\"rpm-md\" imageonly=\"true\"><source path=\"obsrepositories:/\"/></repository></image>",
                ),
                "repository",
            ),
            (
                RECIPE.replace(
                    "</image>",
                    "<repository type=\"yast2\"><source path=\"obsrepositories:/\"/></repository></image>",
                ),
                "repository",
            ),
            (
                RECIPE.replace(
                    "</image>",
                    "<repository><source path=\"obsrepositories:/\"/></repository></image>",
                ),
                "repository",
            ),
            (
                RECIPE.replace(
                    "</image>",
                    "<repository type=\"rpm-md\" priority=\"+3\"><source path=\"obsrepositories:/\"/></repository></image>",
                ),
                "repository",
            ),
            (
                RECIPE.replace(
                    "</image>",
                    "<repository type=\"rpm-md\"><source path=\"obsrepositories:/\"/></repository><repository type=\"rpm-md\"><source path=\"obsrepositories:/\"/></repository></image>",
                ),
                "repository",
            ),
            (
                RECIPE.replace(
                    "<type image=\"oem\" filesystem=\"ext4\"/>",
                    "<type image=\"oem\"/><type image=\"iso\"/>",
                ),
                "exactly one",
            ),
            (
                RECIPE.replace("type=\"image\"", "type=\"systemfiles\""),
                "systemfiles",
            ),
            (
                RECIPE.replace(
                    "</preferences>",
                    "<profile name=\"x\"/></preferences>",
                ),
                "profiles",
            ),
        ] {
            let (_dir, request) = request_with(&text);
            let error = KiwiBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn profiles_attribute_and_target_arch() {
        for text in [
            RECIPE.replace(
                "<type image=\"oem\" filesystem=\"ext4\"/>",
                "<type image=\"oem\" profiles=\"x\"/>",
            ),
            RECIPE.replace(
                "<package name=\"bash\"/>",
                "<package name=\"bash\" profiles=\"x\"/>",
            ),
            RECIPE.replace("<preferences>", "<preferences profiles=\"x\">"),
        ] {
            let (_dir, request) = request_with(&text);
            let error = KiwiBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains("profiles"), "{error}");
        }
        let (_dir, request) = request_with(RECIPE);
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg.contains("--target-arch")),
            "plan must pin the target arch, not default to host"
        );
    }
    fn deps_of(text: &str) -> Vec<String> {
        let (_dir, request) = request_with(text);
        KiwiBackend::new()
            .declare(&request)
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| dep.name.clone())
            .collect()
    }

    #[test]
    fn delete_uninstall_and_build_type_sets_resolve() {
        let text = RECIPE.replace(
            "</image>",
            "<packages type=\"delete\"><package name=\"vim\"/></packages>             <packages type=\"uninstall\"><package name=\"emacs\"/></packages>             <packages type=\"oem\"><package name=\"grub2\"/></packages>             <packages type=\"iso\"><package name=\"isolinux\"/>             <namedCollection name=\"base\"/></packages></image>",
        );
        assert_eq!(
            deps_of(&text),
            [
                "kiwi-image:oem",
                "kiwi-filesystem:ext4",
                "filesystem",
                "bash",
                "grub2"
            ]
        );
    }

    #[test]
    fn build_type_sets_for_modelled_types_install() {
        // A packages set naming the chosen modelled type
        // installs for that type, including the offline
        // archive types and a declared type outside the
        // historical build-type list; a set naming a
        // declared non-primary type is inactive, and a set
        // naming no modelled or declared type refuses.
        for image_type in ["wsl", "appx", "tbz", "qcow2"] {
            let text = RECIPE.replace("oem", image_type).replace(
                "</image>",
                &format!(
                    "<packages type=\"{image_type}\"><package name=\"grub2\"/></packages></image>"
                ),
            );
            let deps = deps_of(&text);
            assert!(
                deps.iter().any(|dep| dep == "grub2"),
                "{image_type}: {deps:?}"
            );
            assert!(
                deps.iter()
                    .any(|dep| dep == &format!("kiwi-image:{image_type}")),
                "{image_type}: {deps:?}"
            );
        }
        // Declared beside the primary type: inactive whole,
        // collection entries and set attributes included.
        let text = RECIPE
            .replace(
                "<type image=\"oem\" filesystem=\"ext4\"/>",
                "<type image=\"oem\" filesystem=\"ext4\" primary=\"true\"/><type image=\"wsl\"/>",
            )
            .replace(
                "</image>",
                "<packages type=\"wsl\" patternType=\"onlyRequired\">                 <package name=\"wsl-only\"/><namedCollection name=\"base\"/></packages></image>",
            );
        assert!(!deps_of(&text).iter().any(|dep| dep == "wsl-only"));
        // No declared or modelled type by that name: refuse.
        let text = RECIPE.replace(
            "</image>",
            "<packages type=\"banana\"><package name=\"grub2\"/></packages></image>",
        );
        let (_dir, request) = request_with(&text);
        let error = KiwiBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("banana"), "{error}");
    }

    #[test]
    fn arch_filters_and_primary_type_resolve() {
        let text = RECIPE
            .replace(
                "<type image=\"oem\" filesystem=\"ext4\"/>",
                "<type image=\"iso\"/><type image=\"oem\" primary=\"true\"/>",
            )
            .replace(
                "<package name=\"bash\"/>",
                "<package name=\"bash\"/><package name=\"shim\" arch=\"aarch64,x86_64\"/>                 <package name=\"grub2-arm64-efi\" arch=\"aarch64\"/>",
            )
            .replace(
                "</image>",
                "<preferences arch=\"aarch64\"><type image=\"product\"/></preferences></image>",
            );
        assert_eq!(
            deps_of(&text),
            ["kiwi-image:oem", "filesystem", "bash", "shim"]
        );
        let (_dir, request) = request_with(&text);
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg.contains("oem")),
            "primary type is the planned type"
        );
    }

    #[test]
    fn cross_arch_filters_judge_the_target_not_the_host() {
        // Host x86_64, target aarch64 (a modelled cross
        // pair): the aarch64 preferences block and package
        // apply, the x86_64 ones do not, matching the
        // --target-arch the plan pins for kiwi-ng.
        let text = r#"<?xml version="1.0"?>
<image name="buildcrab-kiwi" schemaversion="7.4">
  <preferences arch="x86_64">
    <type image="iso" filesystem="ext4"/>
  </preferences>
  <preferences arch="aarch64">
    <type image="oem" filesystem="ext4"/>
  </preferences>
  <packages type="bootstrap">
    <package name="filesystem"/>
  </packages>
  <packages type="image">
    <package name="bash"/>
    <package name="grub2-x86_64-efi" arch="x86_64"/>
    <package name="grub2-arm64-efi" arch="aarch64"/>
  </packages>
</image>
"#;
        let (dir, request) = request_with_arch(text, "aarch64", Some("x86_64"));
        let backend = KiwiBackend::new();
        backend.validate_init(&request).unwrap();
        let deps: Vec<String> = backend
            .declare(&request)
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| dep.name.clone())
            .collect();
        assert_eq!(
            deps,
            [
                "kiwi-image:oem",
                "kiwi-filesystem:ext4",
                "filesystem",
                "bash",
                "grub2-arm64-efi"
            ]
        );
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let args: Vec<String> = plan.build_steps()[0]
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert!(
            args.windows(2).any(|pair| pair == ["--type", "oem"]),
            "planned type is the target-arch type: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--target-arch", "aarch64"]),
            "plan pins the target arch: {args:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unmodelled_top_level_and_attributes_refuse_by_name() {
        for (text, needle) in [
            (
                RECIPE.replace("</image>", "<include from=\"file://other.xml\"/></image>"),
                "include",
            ),
            (
                RECIPE.replace(
                    "</image>",
                    "<containers source=\"registry.example.invalid\" backend=\"podman\"/></image>",
                ),
                "containers",
            ),
            (
                RECIPE.replace("</image>", "<extension><x/></extension></image>"),
                "extension",
            ),
            (RECIPE.replace("</image>", "<bogus/></image>"), "bogus"),
            (
                RECIPE.replace(
                    "</image>",
                    "<users profiles=\"x\"><user name=\"root\"/></users></image>",
                ),
                "profiles",
            ),
            (
                RECIPE.replace(
                    "<packages type=\"image\">",
                    "<packages type=\"image\" patternType=\"onlyRequired\">",
                ),
                "patternType",
            ),
            (
                RECIPE.replace(
                    "<packages type=\"bootstrap\">",
                    "<packages type=\"bootstrap\" bootstrap_package=\"base\">",
                ),
                "bootstrap_package",
            ),
            (
                RECIPE.replace(
                    "<package name=\"bash\"/>",
                    "<namedCollection name=\"base\"/>",
                ),
                "namedCollection",
            ),
        ] {
            let (_dir, request) = request_with(&text);
            let error = KiwiBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn obsrepositories_repository_is_modelled_and_ignored_by_kiwi_ng() {
        // The scheduler expands obsrepositories:/ to the
        // project search path; without it the image pool
        // is empty. The plan must tell kiwi-ng not to
        // fetch the pseudo-url from the description.
        let text = RECIPE.replace(
            "</preferences>",
            "</preferences><repository type=\"rpm-md\" priority=\"1\">\
             <source path=\"obsrepositories:/\"/></repository>",
        );
        assert_eq!(
            deps_of(&text),
            [
                "kiwi-image:oem",
                "kiwi-filesystem:ext4",
                "filesystem",
                "bash"
            ]
        );
        let (_dir, request) = request_with(&text);
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg == "--ignore-repos-used-for-build"),
            "plan must ignore the obsrepositories pseudo-url"
        );
        let (_dir, request) = request_with(RECIPE);
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            !plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg == "--ignore-repos-used-for-build"),
            "no repository element, no ignore flag"
        );
    }

    fn with_kiwi_parameters(request: BuildRequest, parameters: &[&str]) -> BuildRequest {
        request.with_distro(
            buildcrab_core::contract::DistroConfig::new("openSUSE:Factory")
                .unwrap()
                .with_setting(
                    "kiwi-parameters",
                    parameters.iter().map(|value| value.to_string()).collect(),
                )
                .unwrap(),
        )
    }

    #[test]
    fn kiwi_parameters_carry_scheduler_repositories_into_plan() {
        // Scheduler shape for the kiwi corpus fixture:
        // --ignore-repos plus add-repo/add-repotype/
        // add-repoprio triples naming the staged offline
        // repositories in priority order. kiwi-ng does not
        // take that kiwi8 shape: stock build-recipe-kiwi
        // translates it to --ignore-repos-used-for-build
        // plus one --add-repo <source>,rpm-md,,<priority>
        // per repository after --target-dir, and the plan
        // emits that translation, once, whether or not the
        // description also carries obsrepositories:/.
        let parameters = [
            "--ignore-repos",
            "--add-repo",
            "dir:///./repos/buildcrab:/stage2-kiwi/standard",
            "--add-repotype",
            "rpm-md",
            "--add-repoprio",
            "1",
            "--add-repo",
            "dir:///./repos/buildcrab:/stage2-kiwi-tw/standard",
            "--add-repotype",
            "rpm-md",
            "--add-repoprio",
            "2",
        ];
        for text in [
            RECIPE.to_owned(),
            RECIPE.replace(
                "</preferences>",
                "</preferences><repository type=\"rpm-md\" priority=\"1\">\
                 <source path=\"obsrepositories:/\"/></repository>",
            ),
        ] {
            let (_dir, request) = request_with(&text);
            let request = with_kiwi_parameters(request, &parameters);
            let backend = KiwiBackend::new();
            backend.validate_init(&request).unwrap();
            backend.declare(&request).unwrap();
            let plan = backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            assert_eq!(plan.build_steps()[0].id, "kiwi-repos-prep");
            assert_eq!(plan.build_steps()[0].run_as, RunAs::Root);
            let args: Vec<String> = plan.build_steps()[1]
                .command
                .args()
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(
                args.iter()
                    .filter(|arg| *arg == "--ignore-repos-used-for-build")
                    .count(),
                1,
                "{args:?}"
            );
            for verbatim in ["--ignore-repos", "--add-repotype", "--add-repoprio"] {
                assert!(!args.iter().any(|arg| arg == verbatim), "{args:?}");
            }
            let add_repo: Vec<&str> = args
                .windows(2)
                .filter(|pair| pair[0] == "--add-repo")
                .map(|pair| pair[1].as_str())
                .collect();
            assert_eq!(
                add_repo,
                [
                    "dir:///./repos/buildcrab:/stage2-kiwi/standard,rpm-md,,1",
                    "dir:///./repos/buildcrab:/stage2-kiwi-tw/standard,rpm-md,,2",
                ],
                "{args:?}"
            );
            let target_dir = args
                .iter()
                .position(|arg| arg == "--target-dir")
                .expect("target dir");
            let first_add_repo = args
                .iter()
                .position(|arg| arg == "--add-repo")
                .expect("add repo");
            assert!(first_add_repo > target_dir + 1, "{args:?}");
        }
    }

    #[test]
    fn kiwi_parameters_refuse_unmodelled_shapes() {
        let repo = "dir:///./repos/buildcrab:/stage2-kiwi/standard";
        for (parameters, needle) in [
            (vec![], "empty"),
            (
                vec![
                    "--add-repo",
                    repo,
                    "--add-repotype",
                    "rpm-md",
                    "--add-repoprio",
                    "1",
                ],
                "--ignore-repos",
            ),
            (vec!["--ignore-repos"], "--add-repo"),
            (vec!["--ignore-repos", "--profile", "oem"], "--profile"),
            (
                vec![
                    "--ignore-repos",
                    "--add-repo",
                    "https://example.invalid/repo",
                    "--add-repotype",
                    "rpm-md",
                    "--add-repoprio",
                    "1",
                ],
                "staged",
            ),
            (
                vec![
                    "--ignore-repos",
                    "--add-repo",
                    "dir:///./repos/../etc",
                    "--add-repotype",
                    "rpm-md",
                    "--add-repoprio",
                    "1",
                ],
                "staged",
            ),
            (
                vec![
                    "--ignore-repos",
                    "--add-repo",
                    repo,
                    "--add-repotype",
                    "yast2",
                    "--add-repoprio",
                    "1",
                ],
                "rpm-md",
            ),
            (
                vec![
                    "--ignore-repos",
                    "--add-repo",
                    repo,
                    "--add-repotype",
                    "rpm-md",
                    "--add-repoprio",
                    "2",
                ],
                "priority",
            ),
            (
                vec![
                    "--ignore-repos",
                    "--add-repo",
                    repo,
                    "--add-repotype",
                    "rpm-md",
                    "--add-repoprio",
                    "1",
                    "--add-repo",
                    repo,
                    "--add-repotype",
                    "rpm-md",
                    "--add-repoprio",
                    "2",
                ],
                "duplicate",
            ),
            (vec!["--ignore-repos", "--add-repo"], "--add-repo"),
        ] {
            let (_dir, request) = request_with(RECIPE);
            let request = with_kiwi_parameters(request, &parameters);
            let error = KiwiBackend::new().validate_init(&request).unwrap_err();
            assert!(
                error.to_string().contains(needle),
                "{parameters:?}: {error} lacks {needle}"
            );
            assert!(
                KiwiBackend::new().declare(&request).is_err(),
                "{parameters:?} must refuse at declare"
            );
        }
    }

    #[test]
    fn corpus_fixtures_declare_modelled_shapes() {
        // The corpus fixtures stay modelled shapes the
        // backend declares.
        let hello = include_str!(
            "../../../tests/obs-harness/corpus/kiwi/buildcrab-hello/buildcrab-hello.kiwi"
        );
        assert_eq!(
            deps_of(hello),
            [
                "kiwi-image:oem",
                "kiwi-filesystem:ext4",
                "kiwi-packagemanager:zypper",
                "filesystem",
                "bash",
                "kernel-default",
                "shim",
                "grub2-x86_64-efi",
                "dracut-kiwi-oem-repart",
                "dracut"
            ]
        );
        assert_eq!(
            deps_of_arch(hello, "aarch64", Some("x86_64")),
            [
                "kiwi-image:oem",
                "kiwi-filesystem:ext4",
                "kiwi-packagemanager:zypper",
                "filesystem",
                "bash",
                "kernel-default",
                "shim",
                "grub2-arm64-efi",
                "dracut-kiwi-oem-repart",
                "dracut"
            ]
        );
        let extra = include_str!(
            "../../../tests/obs-harness/corpus/kiwi/buildcrab-extra/buildcrab-extra.kiwi"
        );
        assert_eq!(
            deps_of(extra),
            [
                "kiwi-image:oem",
                "kiwi-filesystem:ext4",
                "kiwi-packagemanager:zypper",
                "filesystem",
                "bash",
                "coreutils",
                "kernel-default",
                "shim",
                "grub2-x86_64-efi",
                "dracut-kiwi-oem-repart",
                "dracut",
                "grub2",
                "vim",
                "nano"
            ]
        );
        let failing = include_str!(
            "../../../tests/obs-harness/corpus/kiwi/buildcrab-failing/buildcrab-failing.kiwi"
        );
        assert_eq!(
            deps_of(failing),
            [
                "kiwi-image:oem",
                "kiwi-filesystem:ext4",
                "kiwi-packagemanager:zypper",
                "filesystem",
                "bash",
                "dracut-kiwi-oem-repart",
                "dracut"
            ]
        );
        let unresolvable = include_str!(
            "../../../tests/obs-harness/corpus/kiwi/buildcrab-unresolvable/\
             buildcrab-unresolvable.kiwi"
        );
        assert_eq!(
            deps_of(unresolvable),
            [
                "kiwi-image:oem",
                "kiwi-filesystem:ext4",
                "kiwi-packagemanager:zypper",
                "filesystem",
                "bash",
                "buildcrab-nonexistent-dependency"
            ]
        );
        assert_eq!(KiwiBackend::new().claimed().len(), 1);
    }

    #[test]
    fn stock_virtuals_judge_chosen_type_only() {
        // Pre-5.6 schema: stock emits no kiwi-image virtual.
        let old = RECIPE.replace("schemaversion=\"7.4\"", "schemaversion=\"5.5\"");
        assert_eq!(
            deps_of(&old),
            ["kiwi-filesystem:ext4", "filesystem", "bash"]
        );
        // No schema version is pre-5.6 in stock.
        let absent = RECIPE.replace(" schemaversion=\"7.4\"", "");
        assert_eq!(
            deps_of(&absent),
            ["kiwi-filesystem:ext4", "filesystem", "bash"]
        );
        for (text, needle) in [
            (
                RECIPE.replace("schemaversion=\"7.4\"", "schemaversion=\"x\""),
                "schemaversion",
            ),
            (
                RECIPE.replace(
                    "<type image=\"oem\" filesystem=\"ext4\"/>",
                    "<type image=\"oem\" filesystem=\"ext4\" boot=\"obs://x/y\"/>",
                ),
                "boot",
            ),
            (
                RECIPE.replace(
                    "<type image=\"oem\" filesystem=\"ext4\"/>",
                    "<type image=\"oem\" filesystem=\"ext4\" optional=\"true\"/>",
                ),
                "optional",
            ),
            (
                RECIPE.replace(
                    "<type image=\"oem\" filesystem=\"ext4\"/>",
                    "<type image=\"oem\" filesystem=\"ext4:evil\"/>",
                ),
                "filesystem",
            ),
            (
                RECIPE.replace(
                    "</preferences>",
                    "<packagemanager>zypper</packagemanager></preferences>\
                     <preferences><packagemanager>dnf</packagemanager></preferences>",
                ),
                "packagemanager",
            ),
        ] {
            let (_dir, request) = request_with(&text);
            let error = KiwiBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn delegated_sections_are_accepted() {
        let text = RECIPE.replace(
            "</image>",
            "<description type=\"system\"><author>a</author></description>             <users><user name=\"root\"/></users>             <drivers><file name=\"driver.ko\"/></drivers>             <strip type=\"tools\"><file name=\"/usr/bin/gcc\"/></strip>             <certificates target_distribution=\"suse\">             <certificate name=\"ca.pem\"/></certificates></image>",
        );
        assert_eq!(
            deps_of(&text),
            [
                "kiwi-image:oem",
                "kiwi-filesystem:ext4",
                "filesystem",
                "bash"
            ]
        );
    }

    #[test]
    fn container_postprocess_declared_and_planned_for_container_types() {
        for image_type in ["docker", "oci"] {
            let text = RECIPE.replace("oem", image_type);
            let (dir, request) = request_other_arch(&text);
            let backend = KiwiBackend::new();
            let declared = backend.declare(&request).unwrap();
            assert!(
                declared.outputs.iter().any(|o| o.kind == "containerinfo"),
                "{image_type} declares containerinfo: {:?}",
                declared.outputs
            );
            let plan = backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            let ids: Vec<&str> = plan.build_steps().iter().map(|s| s.id.as_str()).collect();
            assert_eq!(
                ids,
                ["kiwi-ng", "kiwi-bundle", "kiwi-container-postprocess"],
                "{image_type}"
            );
            assert_eq!(plan.artifact_specs()[0].kind(), "containerinfo");
            let _ = std::fs::remove_dir_all(dir);
        }
        // Non-container: no postprocess step or output.
        let (dir, request) = request_other_arch(RECIPE);
        let backend = KiwiBackend::new();
        let declared = backend.declare(&request).unwrap();
        assert!(!declared.outputs.iter().any(|o| o.kind == "containerinfo"));
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn versioned_container_sidecars_satisfy_declared_outputs() {
        // kiwi-ng bundle naming carries arch and version
        // (`<name>.x86_64-1.2.3.docker.tar`), so the
        // containerinfo, pkgsummaries, and SBOM sidecars land
        // under that stem, never under the recipe name
        // and type. The declarations carry the stable
        // recipe-name prefix with the sidecar kind, and
        // the versioned artifacts satisfy them through
        // the engine output validation.
        use buildcrab_core::contract::{ArtifactManifest, ArtifactRef};
        for image_type in ["docker", "oci"] {
            let text = RECIPE.replace("oem", image_type);
            let (dir, request) = request_other_arch(&text);
            let request = flagged(&request, &["sbom:spdx", "sbom:cyclonedx"])
                .with_package_summaries(true)
                .with_sbom(sbom_config());
            let backend = KiwiBackend::new();
            let plan = backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            for kind in ["containerinfo", "pkgsummaries"] {
                let output = plan
                    .declaration()
                    .outputs
                    .iter()
                    .find(|output| output.kind == kind)
                    .unwrap_or_else(|| panic!("{image_type} declares {kind}"));
                assert_eq!(output.name, "buildcrab-kiwi", "{image_type} {kind}");
            }
            let sbom_outputs: Vec<&Output> = plan
                .declaration()
                .outputs
                .iter()
                .filter(|output| output.kind.starts_with("sbom-"))
                .collect();
            assert_eq!(sbom_outputs.len(), 2, "{image_type} sbom outputs");
            assert!(
                sbom_outputs
                    .iter()
                    .all(|output| output.name == "buildcrab-kiwi"),
                "{image_type} sbom declared under recipe prefix: {sbom_outputs:?}"
            );
            let stem = "buildcrab-kiwi.x86_64-1.2.3";
            let artifact =
                |kind: &str, name: String| ArtifactRef::new(kind, format!("kiwi/{name}")).unwrap();
            let manifest = ArtifactManifest::new(
                vec![
                    artifact("kiwi-image", format!("{stem}.{image_type}.tar")),
                    artifact(
                        "containerinfo",
                        format!("{stem}.{image_type}.containerinfo"),
                    ),
                    artifact("pkgsummaries", format!("{stem}.pkgsummaries")),
                    artifact("sbom-spdx", format!("{stem}.{image_type}.spdx.json")),
                    artifact("sbom-cyclonedx", format!("{stem}.{image_type}.cdx.json")),
                ],
                false,
            )
            .unwrap();
            buildcrab_core::engine::validate_declared_outputs(&plan, &manifest)
                .unwrap_or_else(|error| panic!("{image_type} versioned sidecars refused: {error}"));
            // A missing containerinfo still fails naming
            // the kind, never satisfied by the archive.
            let manifest = ArtifactManifest::new(
                vec![
                    artifact("kiwi-image", format!("{stem}.{image_type}.tar")),
                    artifact("pkgsummaries", format!("{stem}.pkgsummaries")),
                    artifact("sbom-spdx", format!("{stem}.{image_type}.spdx.json")),
                    artifact("sbom-cyclonedx", format!("{stem}.{image_type}.cdx.json")),
                ],
                false,
            )
            .unwrap();
            let error =
                buildcrab_core::engine::validate_declared_outputs(&plan, &manifest).unwrap_err();
            assert!(error.contains("containerinfo"), "{image_type}: {error}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn container_postprocess_uncompresses_and_writes_containerinfo() {
        use std::os::unix::fs::PermissionsExt;
        // Stock showcontainerinfo shape, probed against
        // the installed obs-build parser: sorted keys,
        // three-space indent, repos without priority.
        let text = RECIPE
            .replace("oem", "docker")
            .replace(
                "<image ",
                "<!-- OBS-Milestone: Beta1 -->\n\
                 <!-- OBS-Imagerepo: https://example.com/repo -->\n<image ",
            )
            .replace("</preferences>", "<version>1.2.3</version></preferences>");
        let (dir, request) = request_other_arch(&text);
        let request = request.with_release("7").unwrap().with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_buildtime(1_234_567_890)
                .with_disturl("obs://proj/repo/abc")
                .unwrap(),
        );
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let containerinfo = match plan
            .build_steps()
            .iter()
            .find(|step| step.id == "kiwi-container-postprocess")
            .unwrap()
            .image_operation
            .clone()
        {
            Some(ImageOperation::KiwiContainerPostprocess { containerinfo, .. }) => containerinfo,
            other => panic!("postprocess operation: {other:?}"),
        };

        let bin = dir.join("bin");
        let target = dir.join("kiwi");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        let stub = |name: &str, body: &str| {
            let path = bin.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        stub("xzdec", "cat");
        let run = |_target: &std::path::Path| {
            run_op(
                &ImageOperation::KiwiContainerPostprocess {
                    dir: posix("/kiwi"),
                    containerinfo: containerinfo.clone(),
                    sbom: None,
                },
                &dir,
                Some(format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap()
                )),
            )
        };
        // No archive: stock succeeds silently, the
        // modelled step fails closed.
        let out = run(&target);
        assert!(out.is_err(), "missing archive must fail");
        // Compressed docker archive with sha256 sidecar:
        // uncompressed, sha256 regenerated beside the
        // uncompressed name, compressed pair removed,
        // containerinfo in exact stock shape.
        std::fs::write(target.join("img.x86_64-1.2.3.docker.tar.xz"), "archive").unwrap();
        std::fs::write(
            target.join("img.x86_64-1.2.3.docker.tar.xz.sha256"),
            "stale\n",
        )
        .unwrap();
        let out = run(&target);
        assert!(out.is_ok(), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(target.join("img.x86_64-1.2.3.docker.tar")).unwrap(),
            "archive"
        );
        assert!(!target.join("img.x86_64-1.2.3.docker.tar.xz").exists());
        assert!(
            !target
                .join("img.x86_64-1.2.3.docker.tar.xz.sha256")
                .exists()
        );
        let sha =
            std::fs::read_to_string(target.join("img.x86_64-1.2.3.docker.tar.sha256")).unwrap();
        assert!(
            sha.ends_with("  img.x86_64-1.2.3.docker.tar\n") && !sha.starts_with("stale"),
            "regenerated sha256: {sha}"
        );
        assert_eq!(
            std::fs::read_to_string(target.join("img.x86_64-1.2.3.docker.containerinfo")).unwrap(),
            "{\n   \"buildtime\" : 1234567890,\n   \"disturl\" : \
             \"obs://proj/repo/abc\",\n   \"file\" : \
             \"img.x86_64-1.2.3.docker.tar\",\n   \"milestone\" : \
             \"Beta1\",\n   \"name\" : \"buildcrab-kiwi\",\n   \"release\" : \
             \"7\",\n   \"repos\" : [\n      {\n         \"url\" : \
             \"https://example.com/repo\"\n      }\n   ],\n   \
             \"version\" : \"1.2.3\"\n}\n"
        );
        // A second run refuses the pre-existing
        // containerinfo instead of overwriting it.
        let out = run(&target);
        assert!(out.is_err(), "existing containerinfo must fail");
        std::fs::remove_file(target.join("img.x86_64-1.2.3.docker.containerinfo")).unwrap();
        std::fs::remove_file(target.join("img.x86_64-1.2.3.docker.tar")).unwrap();
        std::fs::remove_file(target.join("img.x86_64-1.2.3.docker.tar.sha256")).unwrap();
        // Uncompressed oci archive as built: containerinfo
        // only, no sha256 invented.
        std::fs::write(target.join("img.oci.tar"), "archive").unwrap();
        let out = run(&target);
        assert!(out.is_ok(), "{out:?}");
        assert!(target.join("img.oci.containerinfo").exists());
        assert!(!target.join("img.oci.tar.sha256").exists());
        std::fs::remove_file(target.join("img.oci.tar")).unwrap();
        std::fs::remove_file(target.join("img.oci.containerinfo")).unwrap();
        // Empty archive and tar+xz duplicate fail closed.
        std::fs::write(target.join("img.docker.tar"), "").unwrap();
        assert!(run(&target).is_err(), "empty archive must fail");
        assert!(!target.join("img.docker.containerinfo").exists());
        std::fs::write(target.join("img.docker.tar"), "archive").unwrap();
        std::fs::write(target.join("img.docker.tar.xz"), "archive").unwrap();
        assert!(run(&target).is_err(), "duplicate archive must fail");
        std::fs::remove_file(target.join("img.docker.tar.xz")).unwrap();
        // Uncompress failure leaves no tar or containerinfo.
        std::fs::remove_file(target.join("img.docker.tar")).unwrap();
        std::fs::write(target.join("img.docker.tar.xz"), "archive").unwrap();
        stub("xzdec", "exit 1");
        assert!(run(&target).is_err(), "xzdec failure must fail");
        assert!(!target.join("img.docker.tar").exists());
        assert!(!target.join("img.docker.containerinfo").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn containerinfo_unmodelled_fields_refuse_for_container_types() {
        let docker = RECIPE.replace("oem", "docker");
        for (text, needle) in [
            (
                docker.replace("<image ", "<!-- OBS-Profiles: x -->\n<image "),
                "OBS-Profiles",
            ),
            (
                docker.replace(
                    "<image ",
                    "<!-- OBS-Imagerepo: https://user:pass@example.com/repo -->\n<image ",
                ),
                "containerinfo",
            ),
            (
                docker.replace("<image ", "<!-- OBS-Milestone: Beta 1 -->\n<image "),
                "containerinfo",
            ),
        ] {
            let (dir, request) = request_other_arch(&text);
            let backend = KiwiBackend::new();
            let error = backend.declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{error}");
            assert!(backend.validate_init(&request).is_err());
            let _ = std::fs::remove_dir_all(dir);
        }
        // A non-container type writes no containerinfo,
        // as stock postprocesses containers only.
        let text = RECIPE.replace("<image ", "<!-- OBS-Profiles: x -->\n<image ");
        let (dir, request) = request_other_arch(&text);
        assert!(KiwiBackend::new().declare(&request).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pkgsummaries_sidecar_only_with_stock_marker() {
        let docker = RECIPE.replace("oem", "docker");
        let (dir, request) = request_other_arch(&docker);
        let backend = KiwiBackend::new();
        let declared = backend.declare(&request).unwrap();
        assert!(
            !declared.outputs.iter().any(|o| o.kind == "pkgsummaries"),
            "no marker, no sidecar: {:?}",
            declared.outputs
        );
        std::fs::create_dir_all(dir.join("repos")).unwrap();
        std::fs::write(dir.join("repos/.pkgsummaries"), "").unwrap();
        let declared = backend.declare(&request).unwrap();
        assert!(
            declared.outputs.iter().any(|o| o.kind == "pkgsummaries"),
            "marker declares sidecar: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<&str> = plan.build_steps().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "kiwi-ng",
                "kiwi-bundle",
                "kiwi-container-postprocess",
                "kiwi-pkgsummaries"
            ]
        );
        assert_eq!(
            plan.artifact_specs()[0].kind(),
            "containerinfo",
            "containerinfo spec first, kind not shadowed by kiwi/*"
        );
        assert_eq!(
            plan.artifact_specs()[1].kind(),
            "pkgsummaries",
            "sidecar spec before kiwi/*, kind not shadowed"
        );
        let record = step_record(&plan.build_steps()[3]);
        assert!(
            record.contains("KiwiSummaries") && record.contains("Summaries"),
            "typed summaries operation: {record}"
        );
        let _ = std::fs::remove_dir_all(dir);

        // Non-container type with marker: stock writes no
        // sidecar, so no output, spec, or step either.
        let (dir, request) = request_other_arch(RECIPE);
        std::fs::create_dir_all(dir.join("repos")).unwrap();
        std::fs::write(dir.join("repos/.pkgsummaries"), "").unwrap();
        let declared = backend.declare(&request).unwrap();
        assert!(
            !declared.outputs.iter().any(|o| o.kind == "pkgsummaries"),
            "oem marker declares no sidecar: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 2);
        assert_eq!(plan.artifact_specs().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn pkgsummaries_pairs_archive_and_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-kiwi-summaries-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        let target = dir.join("kiwi");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        let stub = |name: &str, body: &str| {
            let path = bin.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        stub("xzdec", "cat");
        stub("skopeo", "exit 0");
        stub(
            "umoci",
            "mkdir -p \"$5/rootfs/usr/bin\"; \
             printf '#!/bin/sh\\necho \"bash|(none)|5.2|1|x86_64|The GNU Bourne Again Shell\"\\n' \
             > \"$5/rootfs/usr/bin/rpm\"; chmod +x \"$5/rootfs/usr/bin/rpm\"",
        );
        stub("unshare", "shift 2; exec \"$@\"");
        stub(
            "chroot",
            "root=$1; shift 2; exec \"$root/usr/bin/rpm\" \"$@\"",
        );
        stub(
            "rpm",
            "echo \"fallback|(none)|1|1|x86_64|Root rpm fallback\"",
        );
        let summaries_op = ImageOperation::PackageLists {
            jobs: vec![PackageListJob {
                source: PackageSource::KiwiSummaries {
                    dir: posix("/kiwi"),
                },
                query: PackageQuery::Summaries,
                output: None,
                rootless: true,
                nested_chroot: true,
            }],
        };
        let run = |_target: &std::path::Path| {
            run_op(
                &summaries_op,
                &dir,
                Some(format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap()
                )),
            )
        };
        // Docker pair generates the sidecar.
        std::fs::write(target.join("img.packages"), "").unwrap();
        std::fs::write(target.join("img.docker.tar.xz"), "archive").unwrap();
        let out = run(&target);
        assert!(out.is_ok(), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(target.join("img.pkgsummaries")).unwrap(),
            "bash|(none)|5.2|1|x86_64|The GNU Bourne Again Shell\n"
        );
        // A later stem without an archive fails per-stem.
        std::fs::write(target.join("other.packages"), "").unwrap();
        let out = run(&target);
        assert!(out.is_err(), "unpaired stem must fail");
        assert!(!target.join("other.pkgsummaries").exists());
        std::fs::remove_file(target.join("other.packages")).unwrap();
        // Oci archive pairs and selects oci-archive.
        stub("skopeo", "echo \"$2\" > \"$SKOPEO_LOG\"");
        std::fs::remove_file(target.join("img.docker.tar.xz")).unwrap();
        std::fs::write(target.join("img.oci.tar.xz"), "archive").unwrap();
        let log = dir.join("skopeo.log");
        let out = {
            let mut env = std::collections::BTreeMap::new();
            env.insert(
                "PATH".to_owned(),
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            );
            env.insert("SKOPEO_LOG".to_owned(), log.to_string_lossy().into_owned());
            buildcrab_core::image_operation::run_image_operation(&summaries_op, &dir, &env)
        };
        assert!(out.is_ok(), "{out:?}");
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .starts_with("oci-archive:"),
            "oci fmt selected"
        );
        stub("skopeo", "exit 0");
        // Chroot rpm failure falls back to root rpm.
        stub("chroot", "exit 127");
        let out = run(&target);
        assert!(out.is_ok(), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(target.join("img.pkgsummaries")).unwrap(),
            "fallback|(none)|1|1|x86_64|Root rpm fallback\n"
        );
        stub(
            "chroot",
            "root=$1; shift 2; exec \"$root/usr/bin/rpm\" \"$@\"",
        );
        // Introspection failure leaves no sidecar.
        stub("skopeo", "exit 1");
        std::fs::remove_file(target.join("img.pkgsummaries")).unwrap();
        let out = run(&target);
        assert!(out.is_err(), "introspection failure must fail");
        assert!(!target.join("img.pkgsummaries").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pkgsummaries_marker_repos_file_disables() {
        // repos as a regular file: stock test -e on
        // repos/.pkgsummaries is false, summaries off.
        let docker = RECIPE.replace("oem", "docker");
        let (dir, request) = request_other_arch(&docker);
        std::fs::write(dir.join("repos"), "not a directory").unwrap();
        let declared = KiwiBackend::new().declare(&request).unwrap();
        assert!(
            !declared.outputs.iter().any(|o| o.kind == "pkgsummaries"),
            "repos file disables summaries: {:?}",
            declared.outputs
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn pkgsummaries_dangling_marker_disables() {
        // Stock judges the marker with test -e: a dangling
        // marker disables summaries, no sidecar declared.
        let docker = RECIPE.replace("oem", "docker");
        let (dir, request) = request_other_arch(&docker);
        std::fs::create_dir_all(dir.join("repos")).unwrap();
        std::os::unix::fs::symlink("missing", dir.join("repos/.pkgsummaries")).unwrap();
        let declared = KiwiBackend::new().declare(&request).unwrap();
        assert!(
            !declared.outputs.iter().any(|o| o.kind == "pkgsummaries"),
            "dangling marker disables summaries: {:?}",
            declared.outputs
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn pkgsummaries_marker_escaping_sources_refuses() {
        let (dir, request) = request_with(RECIPE);
        std::fs::create_dir_all(dir.join("repos")).unwrap();
        let outside = dir.with_extension("outside");
        std::fs::write(&outside, "").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("repos/.pkgsummaries")).unwrap();
        let error = KiwiBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("pkgsummaries"), "{error}");
        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(dir);
    }
}
