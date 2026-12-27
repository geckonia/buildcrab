//! Docker backend: container recipe delegated to
//! `podman build`/`podman save` in the prepared root,
//! offline.
//!
//! Narrow core: single-stage recipes with `#!BuildTag:`
//! build tags, from `scratch` or from one base image
//! (`FROM <image>`). The base image is declared as the
//! one resolved dependency (name without tag, tag as the
//! constraint) and loaded with `podman load` from the
//! staged noinstall archive before the build; the build
//! itself runs `--pull=never --network=none`, so a base
//! archive whose manifest tag is not the `FROM` reference
//! fails the build instead of pulling or silently
//! building on another base; the archive architecture
//! is judged the same way by the pinned `--platform`.
//! Artifacts carry the stock stem (`docker_containerinfo::
//! stock_file_stem`): `<stem>.tar` beside a
//! `<stem>.containerinfo` sidecar rendered in stock
//! shape from `#!BuildName:` / `#!BuildVersion:` /
//! `#!Milestone:` / `#!BuildTag:` plus the scheduler
//! release and metadata buildtime/disturl. Tag
//! `<VERSION>`/`<RELEASE>` placeholders expand as stock
//! expands them (BuildVersion; scheduler release, else
//! `#!BuildRelease:`), and an unexpandable placeholder
//! refuses instead of shipping literal.
//!
//! Refused by name instead of approximated: multi-stage
//! recipes and `COPY --from=`, a digest or
//! registry-with-port base, build-arg or `%...%`
//! placeholder expansion in `FROM`/tags, remote assets
//! (`ADD https://...`, `#!RemoteAssetUrl:`), OBS
//! repositories (`#!UseOBSRepositories:` and
//! package-manager `RUN` reaching them, `obs_pkg_mgr`
//! included), and every other `#!` directive, SBOM
//! directives included. SBOM generation and build
//! arguments are not modelled: the `sbom:<format>` and
//! `dockerarg:NAME=value` buildflags the stock recipe
//! consumes refuse by name in the shared buildflag
//! policy instead of being consumed and dropped.
//! Containerinfo repos/base-registry fields stay empty
//! because the shapes filling them refuse above.
//! A metadata disturl stamps the image label stock
//! appends to the recipe
//! (`org.openbuildservice.disturl`), as a typed
//! `--label` overriding any recipe label of the same
//! key, beside the sidecar field. The stock package
//! sidecars ride beside the archive: `<stem>.packages`
//! always, `<stem>.basepackages` with a base container,
//! and `<stem>.pkgsummaries` when the staged sources
//! carry the stock `repos/.pkgsummaries` marker, each
//! introspected from the image rootfs in stock
//! `create_container_package_list` shape. Stock's
//! `SOURCES/repos/UPLOAD` copy branch is the common
//! path, not an unreachable one: `patchdockerfile`
//! inserts `obs-docker-support --upload-packages` for
//! every non-scratch last section (the
//! `#!DisableOBSContainerSupport` opt-out refuses as an
//! unmodelled directive), uploading basepackages at
//! install and packages/pkgsummaries at uninstall
//! whenever the image carries rpm, with or without
//! `#!UseOBSRepositories:`. Introspecting the finished
//! image and the pristine base instead is
//! outcome-equivalent for plausible shapes: identical
//! query formats over the same pristine-base and final
//! rpmdb. The bounds are exotic: a `COPY` modifying
//! the rpmdb after a trailing `USER` nonroot (stock's
//! uninstall upload already ran), `USER root` after an
//! rpmdb-modifying `RUN` (stock uploads basepackages
//! after the modification), and a base without rpm
//! gaining one by `COPY` (stock's UPLOAD branch then
//! has no basepackages file to copy; this model always
//! generates one). `Dockerfile.<flavor>` recipes
//! detect as docker, with the flavour judged against the
//! request variant at init. No entry is claimed: a claim
//! requires a clean dual-run corpus leg against stock
//! obs-build, and until then every docker target
//! refuses at the claimed-entry check.
//!
//! The recipe scan is bounded to instruction keywords at
//! line start: parser directives, line continuations,
//! and heredocs refuse instead of being approximated.
//! Recipe semantics stay podman's.

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, ConfigFile, Declaration, Dependency, Input, InputSource,
    Output, PlanContext, RecipeBackend, inside_sources, recipe_inside_sources, staged_dependencies,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;
use buildcrab_core::runner::StepText;

use super::docker_containerinfo::{
    ContainerInfo, normalize_tag, stock_file_stem, version_from_tags,
};
use super::{
    IMAGE_DEPENDENCY_FLAGS, IMAGE_REQUEST_FIELDS, other_artifact_spec, read_recipe,
    staged_recipe_dir, validate_image_init, validate_image_plan, workdir,
};

/// The docker backend.
#[derive(Debug, Default)]
pub struct DockerBackend;

impl DockerBackend {
    pub fn new() -> Self {
        Self
    }
}

struct DockerRecipe {
    tags: Vec<String>,
    base: Option<BaseImage>,
    name: Option<String>,
    version: Option<String>,
    milestone: Option<String>,
}

/// One modelled base image: the `FROM` reference split
/// into the declared dependency name (reference without
/// tag) and tag (the constraint; `latest` when the
/// recipe leaves it untagged, as podman resolves it).
struct BaseImage {
    name: String,
    tag: String,
}

fn unsupported(message: String) -> BackendError {
    BackendError::Unsupported(message)
}

/// A build tag as OBS names it: a bare image reference
/// token, no whitespace, no leading dash, no glob.
fn validate_tag(tag: &str) -> Result<(), BackendError> {
    if tag.is_empty()
        || tag.starts_with('-')
        || tag.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '*' | '?'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '\\'
                        | '%'
                        | '$'
                        | '@'
                        | '"'
                        | '\''
                        | '<'
                        | '>'
                        | '|'
                        | '&'
                        | ';'
                        | '('
                        | ')'
                )
        })
    {
        Err(BackendError::InvalidRecipe(
            "docker #!BuildTag: value is not a bare image reference".into(),
        ))
    } else {
        Ok(())
    }
}

/// A modelled image reference: lowercase repository
/// components separated by `/`, an optional `:tag`
/// (defaulting to `latest`). A digest, a
/// registry-with-port host, an uppercase repository, or
/// a placeholder refuses naming the base image: the
/// declared dependency name cannot carry a port colon,
/// and a loaded archive is judged by its manifest tag,
/// which a digest reference would not match.
fn parse_base_image(reference: &str) -> Result<BaseImage, BackendError> {
    let refuse = || {
        unsupported(format!(
            "docker base image {reference:?} is not a modelled image reference \
             (lowercase repository, optional tag, no digest or registry port); refusing"
        ))
    };
    if reference.contains('@') {
        return Err(unsupported(
            "docker base image digest reference is not modelled; refusing".into(),
        ));
    }
    if reference.contains(['$', '%']) {
        return Err(unsupported(
            "docker FROM build-arg or placeholder expansion is not modelled; refusing".into(),
        ));
    }
    let (name, tag) = match reference.rsplit_once(':') {
        Some((name, tag)) if !name.contains(':') && !tag.contains('/') => (name, tag),
        _ if !reference.contains(':') => (reference, "latest"),
        _ => return Err(refuse()),
    };
    let component = |part: &str| {
        !part.is_empty()
            && part.split(['.', '_', '-']).all(|segment| {
                !segment.is_empty()
                    && segment
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            })
    };
    if name.is_empty() || name.len() > 255 || !name.split('/').all(component) {
        return Err(refuse());
    }
    if tag.is_empty()
        || tag.len() > 128
        || !tag
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(refuse());
    }
    Ok(BaseImage {
        name: name.to_owned(),
        tag: tag.to_owned(),
    })
}

/// A `#!BuildName:`/`#!BuildVersion:`/`#!BuildRelease:`
/// value: one bare token the containerinfo carries
/// verbatim, no placeholder the scheduler would expand.
fn validate_directive_value(directive: &str, value: &str) -> Result<String, BackendError> {
    if value.is_empty()
        || value.starts_with('-')
        || value.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '%' | '$' | '<' | '>' | '/' | '\\' | '*' | '?' | '"' | '\''
                )
        })
    {
        Err(unsupported(format!(
            "docker #!{directive}: value is not a modelled bare token; refusing"
        )))
    } else {
        Ok(value.to_owned())
    }
}

fn parse_docker(text: &str, scheduler_release: Option<&str>) -> Result<DockerRecipe, BackendError> {
    let mut tags = Vec::new();
    let mut base: Option<Option<BaseImage>> = None;
    let mut name = None;
    let mut version = None;
    let mut release = None;
    let mut milestone = None;
    for line in text.lines() {
        let line = line.trim();
        if line.ends_with('\\') {
            return Err(unsupported(
                "docker line continuation is not modelled; refusing".into(),
            ));
        }
        if let Some(directive) = line.strip_prefix("#!") {
            let (key, value) = match directive.split_once(':') {
                Some((key, value)) => (key.trim(), value.trim()),
                None => (directive.trim(), ""),
            };
            match key {
                "BuildTag" => {
                    // Placeholders expand after the scan:
                    // directives may follow the tag line.
                    if !tags.iter().any(|seen: &String| seen == value) {
                        tags.push(value.to_owned());
                    }
                }
                "BuildName" | "BuildVersion" | "BuildRelease" | "Milestone" => {
                    let slot = match key {
                        "BuildName" => &mut name,
                        "BuildVersion" => &mut version,
                        "BuildRelease" => &mut release,
                        _ => &mut milestone,
                    };
                    if slot
                        .replace(validate_directive_value(key, value)?)
                        .is_some()
                    {
                        return Err(unsupported(format!(
                            "docker recipe repeats #!{key}:; refusing"
                        )));
                    }
                }
                "UseOBSRepositories" => {
                    return Err(unsupported(
                        "docker #!UseOBSRepositories OBS repositories are not modelled; \
                         refusing"
                            .into(),
                    ));
                }
                "RemoteAssetUrl" => {
                    return Err(unsupported(
                        "docker #!RemoteAssetUrl remote asset is not modelled: the engine \
                         never fetches; refusing"
                            .into(),
                    ));
                }
                other
                    if !other.is_empty()
                        && other.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
                {
                    return Err(unsupported(format!(
                        "docker #!{other} directive is not modelled; refusing"
                    )));
                }
                _ => {
                    return Err(unsupported(
                        "docker #! directive is not modelled; refusing".into(),
                    ));
                }
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            if line.starts_with("# syntax=") || line.starts_with("# escape=") {
                return Err(unsupported(
                    "docker parser directive is not modelled; refusing".into(),
                ));
            }
            continue;
        }
        let (instruction, rest) = match line.split_once(char::is_whitespace) {
            Some((head, tail)) => (head, tail.trim()),
            None => (line, ""),
        };
        match instruction.to_ascii_uppercase().as_str() {
            "FROM" => {
                if base.is_some() {
                    return Err(unsupported(
                        "docker multi-stage recipe is not modelled; refusing".into(),
                    ));
                }
                let mut tokens = rest.split_whitespace();
                let reference = tokens.next().unwrap_or_default();
                if reference.starts_with("--") {
                    return Err(unsupported(
                        "docker FROM flag is not modelled; refusing".into(),
                    ));
                }
                if tokens.next().is_some() {
                    return Err(unsupported(
                        "docker FROM stage alias or extra tokens are not modelled; \
                         single-stage recipes only, refusing"
                            .into(),
                    ));
                }
                if reference.is_empty() {
                    return Err(BackendError::InvalidRecipe(
                        "docker FROM carries no base image".into(),
                    ));
                }
                base = Some(if reference == "scratch" {
                    None
                } else {
                    Some(parse_base_image(reference)?)
                });
            }
            "ADD" => {
                if rest.contains("://") {
                    return Err(unsupported(
                        "docker remote ADD asset is not modelled: the engine never \
                         fetches; refusing"
                            .into(),
                    ));
                }
                if rest.split_whitespace().any(|token| {
                    token.starts_with("--checksum") || token.starts_with("--keep-git-dir")
                }) {
                    return Err(unsupported(
                        "docker remote ADD asset flag is not modelled; refusing".into(),
                    ));
                }
                if rest.contains("<<") {
                    return Err(unsupported(
                        "docker heredoc is not modelled; refusing".into(),
                    ));
                }
            }
            "COPY" => {
                if rest
                    .split_whitespace()
                    .any(|token| token == "--from" || token.starts_with("--from="))
                {
                    return Err(unsupported(
                        "docker COPY --from stage reference is not modelled; refusing".into(),
                    ));
                }
                if rest.contains("<<") {
                    return Err(unsupported(
                        "docker heredoc is not modelled; refusing".into(),
                    ));
                }
            }
            "RUN" => {
                if rest
                    .split_whitespace()
                    .any(|token| token.starts_with("--mount") || token.starts_with("--network"))
                {
                    return Err(unsupported(
                        "docker RUN --mount/--network flag is not modelled; refusing".into(),
                    ));
                }
                let lower = rest.to_ascii_lowercase();
                for manager in [
                    "zypper",
                    "apt-get",
                    "apt ",
                    "dnf",
                    "microdnf",
                    "tdnf",
                    "yum",
                    "apk add",
                    "obs_pkg_mgr",
                ] {
                    if lower.contains(manager) {
                        return Err(unsupported(
                            "docker package-manager RUN reaching OBS repositories is \
                             not modelled; refusing"
                                .into(),
                        ));
                    }
                }
                if rest.contains("<<") {
                    return Err(unsupported(
                        "docker heredoc is not modelled; refusing".into(),
                    ));
                }
            }
            _ => {}
        }
    }
    let Some(base) = base else {
        return Err(BackendError::InvalidRecipe(
            "docker recipe carries no FROM".into(),
        ));
    };
    if tags.is_empty() {
        return Err(unsupported(
            "docker recipe carries no #!BuildTag: build tag; refusing".into(),
        ));
    }
    // Stock placeholder expansion in build tags:
    // <VERSION> from #!BuildVersion:, <RELEASE> from the
    // scheduler release, else #!BuildRelease:. A
    // placeholder with nothing to expand from refuses
    // instead of reaching podman literal.
    let mut expanded: Vec<String> = Vec::new();
    for tag in tags {
        let mut tag = tag;
        if tag.contains("<VERSION>") {
            let Some(version) = &version else {
                return Err(unsupported(
                    "docker #!BuildTag: <VERSION> placeholder has no \
                     #!BuildVersion: to expand from; refusing"
                        .into(),
                ));
            };
            tag = tag.replace("<VERSION>", version);
        }
        if tag.contains("<RELEASE>") {
            let Some(release) = scheduler_release.or(release.as_deref()) else {
                return Err(unsupported(
                    "docker #!BuildTag: <RELEASE> placeholder has no scheduler \
                     release or #!BuildRelease: to expand from; refusing"
                        .into(),
                ));
            };
            tag = tag.replace("<RELEASE>", release);
        }
        validate_tag(&tag)?;
        if !expanded.contains(&tag) {
            expanded.push(tag);
        }
    }
    Ok(DockerRecipe {
        tags: expanded,
        base,
        name,
        version,
        milestone,
    })
}

fn recipe_name(request: &BuildRequest) -> Result<String, BackendError> {
    let name = request
        .recipe()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if name == "Dockerfile" || name.starts_with("Dockerfile.") && name.len() > "Dockerfile.".len() {
        Ok(name.to_owned())
    } else {
        Err(unsupported(format!(
            "docker recipe {name:?} is not Dockerfile or Dockerfile.<flavor>; refusing"
        )))
    }
}

/// OCI platform for a modelled target arch. The plan pins
/// it always: without `--platform` podman builds the host
/// architecture, so a modelled cross target would silently
/// produce a host-arch image. An arch with no modelled
/// platform refuses instead of building native.
fn platform(arch: &str) -> Result<&'static str, BackendError> {
    match arch {
        "x86_64" => Ok("linux/amd64"),
        "aarch64" => Ok("linux/arm64"),
        "ppc64le" => Ok("linux/ppc64le"),
        "s390x" => Ok("linux/s390x"),
        "riscv64" => Ok("linux/riscv64"),
        "i586" | "i686" => Ok("linux/386"),
        other => Err(unsupported(format!(
            "docker target arch {other} has no modelled platform; refusing"
        ))),
    }
}

/// The sidecar/stem version: `#!BuildVersion:`, else
/// the first numeric-leading build tag, as stock
/// derives it.
fn effective_version(recipe: &DockerRecipe) -> Option<String> {
    recipe
        .version
        .clone()
        .or_else(|| version_from_tags(&recipe.tags))
}

/// The stock artifact stem for this request: BuildName
/// and effective version, else the first tag (retagged
/// with version/flavour where stock does), then arch
/// and the scheduler release. The modelled platforms
/// are all linux, so no OS suffix rides.
fn artifact_stem(
    request: &BuildRequest,
    recipe: &DockerRecipe,
    flavor: Option<&str>,
) -> Result<String, BackendError> {
    stock_file_stem(
        recipe.name.as_deref(),
        effective_version(recipe).as_deref(),
        &recipe.tags[0],
        flavor,
        request.arch(),
        request.release(),
        Some("linux"),
    )
    .map_err(|error| unsupported(error.to_string()))
}

/// The package sidecars stock writes beside the archive
/// in the introspection branch, in stock order:
/// `.packages` always, `.pkgsummaries` when summaries
/// are enabled, `.basepackages` with a base container.
/// Summaries enablement is the stock marker file
/// `SOURCES/repos/.pkgsummaries` in the staged sources,
/// judged with follow-metadata as stock `test -e`
/// judges it: an absent or broken marker (dangling
/// symlink, symlink loop) disables summaries, while a
/// marker resolving outside the source tree refuses
/// instead of being followed.
fn package_sidecars(
    request: &BuildRequest,
    recipe: &DockerRecipe,
) -> Result<Vec<&'static str>, BackendError> {
    let marker = request.sources().join("repos/.pkgsummaries");
    let summaries = match std::fs::metadata(&marker) {
        Ok(_) => {
            inside_sources(request, &marker, "pkgsummaries marker")?;
            true
        }
        // NotFound covers the dangling symlink; ELOOP
        // (40 on unix, no stable ErrorKind for it) the
        // symlink loop. Other platforms fail closed on a
        // loop instead of disabling summaries.
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                || (cfg!(unix) && error.raw_os_error() == Some(40)) =>
        {
            false
        }
        Err(error) => {
            return Err(unsupported(format!(
                "docker pkgsummaries marker cannot be judged: {error}; refusing"
            )));
        }
    };
    let mut sidecars = vec!["packages"];
    if summaries {
        sidecars.push("pkgsummaries");
    }
    if recipe.base.is_some() {
        sidecars.push("basepackages");
    }
    Ok(sidecars)
}

fn declaration(
    request: &BuildRequest,
    recipe: &DockerRecipe,
    flavor: Option<&str>,
    sidecars: &[&str],
) -> Result<Declaration, BackendError> {
    let stem = artifact_stem(request, recipe, flavor)?;
    let mut outputs = vec![
        Output {
            name: recipe.tags[0].clone(),
            kind: "container-image".into(),
            name_is_placeholder: false,
        },
        Output {
            name: format!("{stem}.containerinfo"),
            kind: "containerinfo".into(),
            name_is_placeholder: false,
        },
    ];
    for sidecar in sidecars {
        outputs.push(Output {
            name: format!("{stem}.{sidecar}"),
            kind: (*sidecar).into(),
            name_is_placeholder: false,
        });
    }
    Ok(Declaration {
        inputs: vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }],
        dependencies: recipe
            .base
            .iter()
            .map(|base| Dependency {
                name: base.name.clone(),
                constraint: Some(base.tag.clone()),
            })
            .collect(),
        outputs,
    })
}

/// The `<stem>.containerinfo` sidecar in stock shape,
/// rendered by the shared containerinfo model: name
/// only from `#!BuildName:` (no tag fallback), version
/// BuildVersion or first numeric tag, release the
/// scheduler counter (never `#!BuildRelease:`),
/// milestone from `#!Milestone:`, tags normalised with
/// `:latest`, buildtime from request metadata else the
/// current time as stock stamps it, disturl from
/// request metadata. Repos and base-registry fields
/// stay empty: the recipe shapes filling them refuse
/// at parse.
fn containerinfo(
    request: &BuildRequest,
    recipe: &DockerRecipe,
    stem: &str,
) -> Result<String, BackendError> {
    let buildtime = match request.metadata().buildtime() {
        Some(buildtime) => buildtime,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|_| {
                unsupported("docker buildtime clock is before the epoch; refusing".into())
            })?,
    };
    ContainerInfo {
        name: recipe.name.clone(),
        version: effective_version(recipe),
        release: request.release().map(str::to_owned),
        milestone: recipe.milestone.clone(),
        tags: recipe.tags.iter().map(|tag| normalize_tag(tag)).collect(),
        repos: Vec::new(),
        file: Some(format!("{stem}.tar")),
        disturl: request.metadata().disturl().map(str::to_owned),
        buildtime,
        base_registry_refname: None,
        base_registry_digest: None,
        base_registry_fatdigest: None,
    }
    .render()
    .map_err(|error| unsupported(error.to_string()))
}

/// The staged base-image archive, judged whole: a
/// `FROM <image>` recipe resolves exactly the declared
/// base dependency, staged-only (`noinstall`, no install
/// phase flag), as a caller-side image archive the load
/// step consumes. A missing, duplicated, mismatched, or
/// non-archive dependency refuses naming the base image
/// instead of pulling it or building on whatever image
/// the root already holds. A `FROM scratch` recipe
/// resolves no dependency at all.
fn staged_base_image(
    request: &BuildRequest,
    recipe: &DockerRecipe,
) -> Result<Option<std::path::PathBuf>, BackendError> {
    let Some(base) = &recipe.base else {
        if !request.dependencies().is_empty() {
            return Err(unsupported(
                "docker resolved dependencies are not modelled for a FROM scratch \
                 recipe; refusing instead of dropping them"
                    .into(),
            ));
        }
        return Ok(None);
    };
    let refuse = |why: &str| {
        unsupported(format!(
            "docker base image {}:{} {why}; refusing instead of pulling it",
            base.name, base.tag
        ))
    };
    let resolved: Vec<_> = request.dependencies().iter().collect();
    let [dependency] = resolved.as_slice() else {
        return Err(refuse("dependency is not resolved exactly once"));
    };
    if dependency.name() != base.name || dependency.constraint() != Some(base.tag.as_str()) {
        return Err(refuse("dependency does not match the declared base"));
    }
    if !dependency.is_noinstall()
        || dependency.is_preinstall()
        || dependency.is_vminstall()
        || dependency.is_runscripts()
    {
        return Err(refuse(
            "dependency is not staged-only (noinstall with no install phase flag)",
        ));
    }
    let archive = dependency
        .location()
        .and_then(|location| location.file_name())
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.ends_with(".tar") || name.ends_with(".tar.gz") || name.ends_with(".tgz")
        });
    if !archive {
        return Err(refuse(
            "dependency is not staged as a .tar/.tar.gz/.tgz image archive",
        ));
    }
    let staged = staged_dependencies(request)?;
    Ok(staged.into_iter().next().map(|(_, _, path)| path))
}

/// Stock `create_container_package_list` query formats:
/// `.packages`/`.basepackages` carry disturl and license,
/// `.pkgsummaries` the summary instead.
const PACKAGES_QUERY: &str =
    "[%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{DISTURL}|%{LICENSE}\\n]";
const SUMMARIES_QUERY: &str = "[%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SUMMARY}\\n]";

/// One package-sidecar step: introspect an image rootfs
/// the way stock `create_container_package_list` judges
/// the saved archive (skopeo/umoci unpack there, podman
/// export of the same image here; the rootfs judged is
/// identical). The image's own rpm runs chrooted when
/// present, as stock runs it, so its rpmdb format is read
/// by its own tool; otherwise the root rpm queries the
/// unpacked rootfs, and an image with no rpmdb yields the
/// empty list stock writes. A rootfs that cannot unpack
/// or an rpm that cannot read its database fails the step
/// instead of shipping an empty or partial list. Paths
/// ride as argv so no shell quoting is approximated; the
/// export lands in a file first so no pipeline masks a
/// podman failure behind tar's status.
///
/// The step stays a build-user step like the podman
/// load/build/save steps around it: the image lives in
/// the build user's podman storage, which a root step
/// would not see, and root extraction would chown to
/// image uids and restore device/setuid nodes. A plain
/// build-user `chroot` is EPERM and `CAP_SYS_CHROOT` is
/// never granted to build-user steps, so the chroot
/// runs inside a nested user namespace
/// (`unshare --user --map-root-user`), declared via
/// `nested_userns` like the other podman steps; no
/// `sys_chroot` is declared. Extraction pins
/// `--no-same-owner` explicitly so an identity change
/// cannot silently reintroduce chown/device failures,
/// the trap removes the container with its anonymous
/// volumes (`rm -fv`) and restores write permission
/// before removing the unpacked rootfs (image directory
/// modes can be read-only), and a failed `mktemp` fails
/// the step instead of writing into the build root.
fn packages_step(sidecar: &str, image: &str, out: &std::path::Path) -> Result<Step, BackendError> {
    let query = if sidecar == "pkgsummaries" {
        SUMMARIES_QUERY
    } else {
        PACKAGES_QUERY
    };
    Ok(Step::build(
        format!("podman-{sidecar}"),
        BuildCommand::new_typed(
            "sh",
            vec![
                StepText::literal("-c"),
                StepText::literal(
                    "image=$1; out=$2; qf=$3; tmp=$(mktemp -d) || exit 1; cid=; \
                     trap 'test -z \"$cid\" || podman rm -fv \"$cid\" >/dev/null 2>&1; \
                     chmod -R u+w \"$tmp\" 2>/dev/null; rm -rf \"$tmp\"' EXIT; \
                     cid=$(podman create --network=none \"$image\") && \
                     podman export --output \"$tmp/rootfs.tar\" \"$cid\" && \
                     mkdir \"$tmp/rootfs\" && \
                     tar -xf \"$tmp/rootfs.tar\" -C \"$tmp/rootfs\" --no-same-owner \
                     --exclude=dev/'*' --exclude=proc/'*' --exclude=sys/'*' && \
                     if test -x \"$tmp/rootfs/usr/bin/rpm\"; then \
                     unshare --user --map-root-user \
                     chroot \"$tmp/rootfs\" /usr/bin/rpm -qa --qf \"$qf\" > \"$out\"; \
                     else rpm --root \"$tmp/rootfs\" -qa --qf \"$qf\" > \"$out\"; fi",
                ),
                StepText::literal("sh"),
                StepText::literal(image.to_owned()),
                StepText::root_path(workdir(out)?),
                StepText::literal(query),
            ],
        )?,
    )
    .with_nested_userns(true))
}

impl RecipeBackend for DockerBackend {
    fn id(&self) -> &'static str {
        "docker"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["Dockerfile", "Dockerfile.*"]
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["docker"]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot]
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        IMAGE_REQUEST_FIELDS
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        IMAGE_DEPENDENCY_FLAGS
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        validate_image_init(request, "docker")?;
        platform(request.arch())?;
        if !request.dependencies().is_empty() {
            // Judge the resolved base dependency whole
            // here, before an adapter adopts the root,
            // through the same helper plan uses. With no
            // dependency resolved the recipe is not read
            // at init; plan refuses a missing base.
            recipe_inside_sources(request)?;
            let recipe = parse_docker(&read_recipe(request)?, request.release())?;
            staged_base_image(request, &recipe)?;
        }
        let name = recipe_name(request)?;
        // A flavor variant names Dockerfile.<flavor>; a
        // variant beside a plain Dockerfile, or a flavor
        // file naming another variant, refuses instead of
        // building the wrong flavor.
        match (request.variant(), name.strip_prefix("Dockerfile.")) {
            (None, _) => Ok(()),
            (Some(variant), Some(flavor)) if variant == flavor => Ok(()),
            (Some(_), _) => Err(unsupported(
                "docker variant does not name the Dockerfile.<flavor> recipe; refusing".into(),
            )),
        }
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        recipe_inside_sources(request)?;
        let name = recipe_name(request)?;
        let recipe = parse_docker(&read_recipe(request)?, request.release())?;
        let sidecars = package_sidecars(request, &recipe)?;
        declaration(
            request,
            &recipe,
            name.strip_prefix("Dockerfile."),
            &sidecars,
        )
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "docker does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(request, "docker")?;
        self.validate_init(request)?;
        recipe_inside_sources(request)?;
        let name = recipe_name(request)?;
        let recipe = parse_docker(&read_recipe(request)?, request.release())?;
        let flavor = name.strip_prefix("Dockerfile.");
        let stem = artifact_stem(request, &recipe, flavor)?;
        let staged_base = staged_base_image(request, &recipe)?;
        let other = request.root_layout().other().to_owned();
        let recipe_dir = staged_recipe_dir(request);
        let mut build_args = vec![
            StepText::literal("build"),
            StepText::literal("--network=none"),
            StepText::literal("--pull=never"),
            StepText::literal("--platform"),
            StepText::literal(platform(request.arch())?),
        ];
        for tag in &recipe.tags {
            build_args.push(StepText::literal("-t"));
            build_args.push(StepText::literal(tag.clone()));
        }
        // Stock appends the disturl as an
        // `org.openbuildservice.disturl` LABEL when the
        // worker passes one, overriding a recipe label
        // of the same key; a typed --label carries the
        // same final label without mutating the staged
        // recipe.
        if let Some(disturl) = request.metadata().disturl() {
            build_args.push(StepText::literal("--label"));
            build_args.push(StepText::literal(format!(
                "org.openbuildservice.disturl={disturl}"
            )));
        }
        build_args.push(StepText::literal("-f"));
        build_args.push(StepText::root_path(workdir(&recipe_dir.join(&name))?));
        build_args.push(StepText::root_path(workdir(&recipe_dir)?));
        let build_step = Step::build(
            "podman-build",
            BuildCommand::new_typed("podman", build_args)?,
        )
        .with_workdir(workdir(&recipe_dir)?)
        .with_nested_userns(true);
        let archive = other.join(format!("{stem}.tar"));
        let save_step = Step::build(
            "podman-save",
            BuildCommand::new_typed(
                "podman",
                vec![
                    StepText::literal("save"),
                    StepText::literal("-o"),
                    StepText::root_path(workdir(&archive)?),
                    StepText::literal(recipe.tags[0].clone()),
                ],
            )?,
        )
        .with_nested_userns(true);
        let mut steps = Vec::new();
        if let Some(staged) = staged_base {
            // Load the caller-staged base archive offline.
            // No retagging: if the archive manifest tag is
            // not the FROM reference, the --pull=never
            // build fails instead of building on a
            // silently renamed base.
            steps.push(
                Step::build(
                    "podman-load",
                    BuildCommand::new_typed(
                        "podman",
                        vec![
                            StepText::literal("load"),
                            StepText::literal("-i"),
                            StepText::root_path(workdir(&staged)?),
                        ],
                    )?,
                )
                .with_nested_userns(true),
            );
        }
        steps.push(build_step);
        steps.push(save_step);
        let mut artifact_specs = vec![
            other_artifact_spec(request, "container-image", &format!("{stem}.tar"))?,
            other_artifact_spec(request, "containerinfo", &format!("{stem}.containerinfo"))?,
        ];
        // Judged once: outputs, steps, and specs all
        // carry this one list, so a marker appearing or
        // disappearing mid-plan cannot drift them apart.
        let sidecars = package_sidecars(request, &recipe)?;
        for sidecar in &sidecars {
            let image = match *sidecar {
                "basepackages" => {
                    let base = recipe.base.as_ref().expect("basepackages implies a base");
                    format!("{}:{}", base.name, base.tag)
                }
                _ => recipe.tags[0].clone(),
            };
            let out = other.join(format!("{stem}.{sidecar}"));
            steps.push(packages_step(sidecar, &image, &out)?);
            artifact_specs.push(other_artifact_spec(
                request,
                sidecar,
                &format!("{stem}.{sidecar}"),
            )?);
        }
        let plan = BuildPlan::new(
            declaration(request, &recipe, flavor, &sidecars)?,
            context.mode(),
        )
        .with_directories(vec![other.clone()])
        .with_config_files(vec![ConfigFile {
            path: other.join(format!("{stem}.containerinfo")),
            contents: containerinfo(request, &recipe, &stem)?,
            mode: 0o644,
        }])
        .with_build_steps(steps)
        .with_artifact_specs(artifact_specs);
        plan.validate()?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const RECIPE: &str = "#!BuildTag: example/app:latest\nFROM scratch\nCOPY app /app\n";

    fn request_with(name: &str, text: &str) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-docker-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), text).unwrap();
        let request = super::super::test_request(name, dir.clone(), "x86_64", "openSUSE:Factory");
        (dir, request)
    }

    #[test]
    fn declare_and_plan_model_from_scratch_with_build_tags() {
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let backend = DockerBackend::new();
        assert!(backend.claimed().is_empty());
        let declared = backend.declare(&request).unwrap();
        assert_eq!(declared.outputs[0].name, "example/app:latest");
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "podman");
        assert_eq!(plan.build_steps()[1].id, "podman-save");
    }

    #[test]
    fn flavor_recipe_is_detected_by_pattern() {
        assert_eq!(
            DockerBackend::new().recipe_patterns(),
            ["Dockerfile", "Dockerfile.*"]
        );
    }

    #[test]
    fn flavor_recipe_and_variant_agree_or_refuse() {
        let (_dir, request) = request_with("Dockerfile.extra", RECIPE);
        let backend = DockerBackend::new();
        assert!(backend.declare(&request).is_ok());
        let matched = request.clone().with_variant("extra").unwrap();
        assert!(backend.validate_init(&matched).is_ok());
        let mismatched = request.with_variant("other").unwrap();
        assert!(backend.validate_init(&mismatched).is_err());
    }

    #[test]
    fn unmodelled_shapes_refuse_by_name() {
        for (text, needle) in [
            (
                RECIPE.replace("scratch", "registry.example.invalid/base@sha256:abc"),
                "digest",
            ),
            (
                RECIPE.replace("scratch", "registry.example.invalid:5000/base:latest"),
                "base image",
            ),
            (
                RECIPE.replace("example/app:latest", "example/app:%VERSION%"),
                "BuildTag",
            ),
            (
                format!("#!UseOBSRepositories\n{RECIPE}"),
                "UseOBSRepositories",
            ),
            (
                format!("#!RemoteAssetUrl: https://example.invalid/app.tar\n{RECIPE}"),
                "RemoteAssetUrl",
            ),
            (
                format!("#!ExclusiveArch: x86_64\n{RECIPE}"),
                "ExclusiveArch",
            ),
            (
                RECIPE.replace("FROM scratch", "FROM --platform=linux/amd64 scratch"),
                "FROM flag",
            ),
            (
                RECIPE.replace("FROM scratch", "FROM scratch AS base"),
                "stage",
            ),
            (format!("{RECIPE}FROM scratch\n"), "multi-stage"),
            (
                format!("#!BuildName: app\n#!BuildName: other\n{RECIPE}"),
                "BuildName",
            ),
            (
                format!("{RECIPE}RUN --mount=type=secret,id=x true\n"),
                "--mount",
            ),
            (
                format!("{RECIPE}ADD https://example.invalid/app.tar /app.tar\n"),
                "remote ADD",
            ),
            (format!("{RECIPE}COPY --from=build /app /app\n"), "--from"),
            (
                format!("{RECIPE}RUN zypper install -y bash\n"),
                "package-manager",
            ),
            (
                RECIPE.replace("#!BuildTag: example/app:latest\n", ""),
                "BuildTag",
            ),
        ] {
            let (_dir, request) = request_with("Dockerfile", &text);
            let error = DockerBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn plan_pins_target_platform_and_refuses_dropped_dependencies() {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-docker-cross-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Dockerfile"), RECIPE).unwrap();
        let request =
            super::super::test_request("Dockerfile", dir.clone(), "aarch64", "openSUSE:Factory");
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg.contains("linux/arm64")),
            "cross plan must pin the target platform, not build host-arch"
        );
        let dependency = buildcrab_core::contract::DependencyRef::new("bash").unwrap();
        let with_deps = request.with_dependencies([dependency].into_iter().collect());
        let error = DockerBackend::new()
            .plan(&PlanContext::new(&with_deps, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("dependencies"), "{error}");
    }

    const BASE_RECIPE: &str =
        "#!BuildTag: example/app:latest\nFROM registry.example.invalid/base:1.2\nCOPY app /app\n";

    fn base_dependency() -> buildcrab_core::contract::DependencyRef {
        buildcrab_core::contract::DependencyRef::new("registry.example.invalid/base")
            .unwrap()
            .with_constraint("1.2")
            .unwrap()
            .with_noinstall(true)
            .with_location("base.tar")
            .unwrap()
    }

    #[test]
    fn base_image_declares_dependency_and_plan_loads_staged_tar() {
        let (_dir, request) = request_with("Dockerfile", BASE_RECIPE);
        let backend = DockerBackend::new();
        assert!(backend.claimed().is_empty());
        let declared = backend.declare(&request).unwrap();
        assert_eq!(declared.dependencies.len(), 1);
        assert_eq!(
            declared.dependencies[0].name,
            "registry.example.invalid/base"
        );
        assert_eq!(declared.dependencies[0].constraint.as_deref(), Some("1.2"));
        // No resolved base dependency: plan refuses instead
        // of pulling the registry base.
        let error = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("base image"), "{error}");
        let resolved = request.with_dependencies([base_dependency()].into_iter().collect());
        assert!(backend.validate_init(&resolved).is_ok());
        let plan = backend
            .plan(&PlanContext::new(&resolved, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].id, "podman-load");
        assert_eq!(plan.build_steps()[1].id, "podman-build");
        assert_eq!(plan.build_steps()[2].id, "podman-save");
        assert!(
            plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg.contains("deps/0-base.tar")),
            "load step must consume the staged base tar"
        );
        assert!(
            plan.build_steps()[1]
                .command
                .args()
                .iter()
                .any(|arg| arg.contains("--pull=never")),
            "build must never pull the base"
        );
    }

    #[test]
    fn base_image_dependency_mismatch_refuses() {
        let (_dir, request) = request_with("Dockerfile", BASE_RECIPE);
        let backend = DockerBackend::new();
        for dependency in [
            // Wrong tag resolved.
            base_dependency().with_constraint("9.9").unwrap(),
            // Not staged-only: an installed base tar is not
            // a loaded image.
            buildcrab_core::contract::DependencyRef::new("registry.example.invalid/base")
                .unwrap()
                .with_constraint("1.2")
                .unwrap()
                .with_location("base.tar")
                .unwrap(),
            // Not an image archive shape.
            base_dependency().with_location("base.rpm").unwrap(),
            // No caller-side location: the engine never fetches.
            buildcrab_core::contract::DependencyRef::new("registry.example.invalid/base")
                .unwrap()
                .with_constraint("1.2")
                .unwrap()
                .with_noinstall(true),
        ] {
            let resolved = request
                .clone()
                .with_dependencies([dependency].into_iter().collect());
            assert!(backend.validate_init(&resolved).is_err());
            let error = backend
                .plan(&PlanContext::new(&resolved, ExecutionMode::EngineRoot))
                .unwrap_err();
            assert!(error.to_string().contains("base image"), "{error}");
        }
    }

    #[test]
    fn untagged_base_declares_latest_and_duplicate_base_refuses() {
        let text = BASE_RECIPE.replace("base:1.2", "base");
        let (_dir, request) = request_with("Dockerfile", &text);
        let declared = DockerBackend::new().declare(&request).unwrap();
        assert_eq!(
            declared.dependencies[0].constraint.as_deref(),
            Some("latest")
        );
        let (_dir, request) = request_with("Dockerfile", BASE_RECIPE);
        let duplicated = request.with_dependencies(
            [
                base_dependency(),
                base_dependency().with_location("other.tar.gz").unwrap(),
            ]
            .into_iter()
            .collect(),
        );
        let error = DockerBackend::new()
            .plan(&PlanContext::new(&duplicated, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("exactly once"), "{error}");
    }

    #[test]
    fn containerinfo_sidecar_carries_stock_stem_milestone_and_tags() {
        let text = "#!BuildName: example-app\n#!BuildVersion: 1.2.3\n\
                    #!BuildRelease: 4\n#!Milestone: 1\n\
                    #!BuildTag: example/app:1.2.3-4\n\
                    #!BuildTag: example/app\nFROM scratch\nCOPY app /app\n";
        let (_dir, request) = request_with("Dockerfile", text);
        let backend = DockerBackend::new();
        // Scheduler release 7 wins over #!BuildRelease: 4
        // in the sidecar, the stem, and <RELEASE>
        // expansion, as stock judges it.
        let request = request.with_release("7").unwrap().with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_buildtime(1_700_000_000)
                .with_disturl("obs://example.invalid/demo/example-app")
                .unwrap(),
        );
        let declared = backend.declare(&request).unwrap();
        assert!(
            declared
                .outputs
                .iter()
                .any(|output| output.name == "example-app-1.2.3.x86_64-7.containerinfo"),
            "stem containerinfo output declared: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.artifact_specs().len(), 3);
        let info = plan
            .config_files()
            .iter()
            .find(|file| {
                file.path
                    .ends_with("example-app-1.2.3.x86_64-7.containerinfo")
            })
            .expect("containerinfo config file");
        // Byte-identical to the stock probe golden for
        // the same recipe shape.
        let golden =
            include_str!("../../../tests/obs-harness/corpus/docker/probe/full.containerinfo");
        assert_eq!(info.contents, golden);
        // Placeholder expansion judges the same way:
        // <VERSION> from BuildVersion, <RELEASE> from
        // the scheduler release over #!BuildRelease:.
        let text = "#!BuildVersion: 1.2.3\n#!BuildRelease: 4\n\
                    #!BuildTag: example/app:<VERSION>-<RELEASE>\n\
                    FROM scratch\nCOPY app /app\n";
        let (_dir, request) = request_with("Dockerfile", text);
        let request = request.with_release("7").unwrap();
        let declared = DockerBackend::new().declare(&request).unwrap();
        assert_eq!(declared.outputs[0].name, "example/app:1.2.3-7");
    }

    #[test]
    fn plan_stamps_disturl_image_label_as_stock() {
        // Stock build-recipe-docker appends
        // `LABEL org.openbuildservice.disturl=$DISTURL`
        // to the recipe when the worker passes a disturl,
        // overriding any recipe label of the same key;
        // the plan carries the same final label as a
        // typed --label, and no label without a disturl.
        let text =
            format!("{RECIPE}LABEL org.openbuildservice.disturl=obs://recipe.example/demo/app\n");
        let (_dir, request) = request_with("Dockerfile", &text);
        let backend = DockerBackend::new();
        let build_args = |request: &BuildRequest| -> Vec<String> {
            backend
                .plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
                .unwrap()
                .build_steps()[0]
                .command
                .args()
                .iter()
                .map(|arg| arg.resolve(""))
                .collect()
        };
        let args = build_args(&request);
        assert!(
            !args.iter().any(|arg| arg == "--label"),
            "no disturl, no label stamp: {args:?}"
        );
        let request = request.with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_disturl("obs://example.invalid/demo/example-app")
                .unwrap(),
        );
        let args = build_args(&request);
        let labels: Vec<&String> = args
            .iter()
            .filter(|arg| arg.starts_with("org.openbuildservice.disturl="))
            .collect();
        assert_eq!(
            labels,
            ["org.openbuildservice.disturl=obs://example.invalid/demo/example-app"],
            "stock disturl label stamped once: {args:?}"
        );
        let position = args
            .iter()
            .position(|arg| arg.starts_with("org.openbuildservice.disturl="))
            .unwrap();
        assert_eq!(args[position - 1], "--label", "{args:?}");
    }

    #[test]
    fn corpus_fixtures_declare_modelled_shapes() {
        // The dual-run corpus fixtures stay modelled
        // shapes the backend declares, Milestone
        // included; the harness leg and any claim wait
        // for a clean dual-run report. Reading the
        // fixtures here also pins the containerinfo
        // module wiring: an orphaned module or a refused
        // fixture directive fails this test.
        for (fixture, text, base) in [
            (
                "buildcrab-hello",
                include_str!("../../../tests/obs-harness/corpus/docker/buildcrab-hello/Dockerfile"),
                None,
            ),
            (
                "buildcrab-extra",
                include_str!("../../../tests/obs-harness/corpus/docker/buildcrab-extra/Dockerfile"),
                Some(("example/buildcrab-hello", "1.0")),
            ),
            (
                "buildcrab-failing",
                include_str!(
                    "../../../tests/obs-harness/corpus/docker/buildcrab-failing/Dockerfile"
                ),
                None,
            ),
            (
                "buildcrab-unresolvable",
                include_str!(
                    "../../../tests/obs-harness/corpus/docker/\
                     buildcrab-unresolvable/Dockerfile"
                ),
                Some(("example/buildcrab-nonexistent", "1.0")),
            ),
        ] {
            let (_dir, request) = request_with("Dockerfile", text);
            let declared = DockerBackend::new().declare(&request).unwrap();
            assert!(
                declared
                    .outputs
                    .iter()
                    .any(|output| output.name == format!("{fixture}-1.0.x86_64.containerinfo")),
                "{fixture} stem output: {:?}",
                declared.outputs
            );
            match base {
                Some((name, tag)) => {
                    assert_eq!(declared.dependencies.len(), 1, "{fixture}");
                    assert_eq!(declared.dependencies[0].name, name, "{fixture}");
                    assert_eq!(
                        declared.dependencies[0].constraint.as_deref(),
                        Some(tag),
                        "{fixture}"
                    );
                }
                None => assert!(declared.dependencies.is_empty(), "{fixture}"),
            }
            assert!(DockerBackend::new().claimed().is_empty());
        }
        // The extra fixture's Milestone reaches the
        // sidecar through a full plan.
        let text =
            include_str!("../../../tests/obs-harness/corpus/docker/buildcrab-extra/Dockerfile");
        let (_dir, request) = request_with("Dockerfile", text);
        let dependency = buildcrab_core::contract::DependencyRef::new("example/buildcrab-hello")
            .unwrap()
            .with_constraint("1.0")
            .unwrap()
            .with_noinstall(true)
            .with_location("hello.tar")
            .unwrap();
        let resolved = request.with_dependencies([dependency].into_iter().collect());
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&resolved, ExecutionMode::EngineRoot))
            .unwrap();
        let info = plan
            .config_files()
            .iter()
            .find(|file| {
                file.path
                    .ends_with("buildcrab-extra-1.0.x86_64.containerinfo")
            })
            .expect("extra containerinfo config file");
        let parsed: serde_json::Value = serde_json::from_str(&info.contents).unwrap();
        assert_eq!(parsed["milestone"], "1");
        assert_eq!(parsed["file"], "buildcrab-extra-1.0.x86_64.tar");
        assert_eq!(parsed["name"], "buildcrab-extra");
    }

    #[test]
    fn unexpandable_tag_placeholders_and_obs_pkg_mgr_refuse() {
        for (text, needle) in [
            (
                "#!BuildTag: example/app:<VERSION>\nFROM scratch\n".to_owned(),
                "<VERSION>",
            ),
            (
                "#!BuildTag: example/app:<RELEASE>\nFROM scratch\n".to_owned(),
                "<RELEASE>",
            ),
            (
                format!("{RECIPE}RUN obs_pkg_mgr add_repo https://example.invalid/\n"),
                "package-manager",
            ),
            (
                format!("#!Milestone: 1\n#!Milestone: 2\n{RECIPE}"),
                "Milestone",
            ),
        ] {
            let (_dir, request) = request_with("Dockerfile", &text);
            let error = DockerBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn copy_from_tab_separated_refuses() {
        let text = format!("{RECIPE}COPY --chown=root:root\t--from=build /app /app\n");
        let (_dir, request) = request_with("Dockerfile", &text);
        let error = DockerBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("--from"), "{error}");
    }
    #[test]
    fn packages_sidecar_declared_and_introspected_from_scratch() {
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let backend = DockerBackend::new();
        let declared = backend.declare(&request).unwrap();
        assert!(
            declared
                .outputs
                .iter()
                .any(|output| output.name == "example-app-latest.x86_64.packages"
                    && output.kind == "packages"),
            "stem .packages output declared: {:?}",
            declared.outputs
        );
        assert!(
            !declared
                .outputs
                .iter()
                .any(|output| output.kind == "basepackages" || output.kind == "pkgsummaries"),
            "scratch without summaries marker declares no base/summaries sidecar: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<&str> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(ids, ["podman-build", "podman-save", "podman-packages"]);
        assert!(
            plan.artifact_specs()
                .iter()
                .any(|spec| spec.kind() == "packages"),
            "packages artifact spec collected"
        );
        let args = plan.build_steps()[2]
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect::<Vec<_>>()
            .join(" ");
        // Stock create_container_package_list query format,
        // byte for byte.
        assert!(
            args.contains(
                "[%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{DISTURL}|%{LICENSE}\\n]"
            ),
            "stock packages query format: {args}"
        );
        assert!(
            args.contains("example/app:latest"),
            "introspected image: {args}"
        );
        assert!(
            args.contains("example-app-latest.x86_64.packages"),
            "sidecar path: {args}"
        );
    }

    #[test]
    fn basepackages_sidecar_introspects_base_image() {
        let (_dir, request) = request_with("Dockerfile", BASE_RECIPE);
        let resolved = request.with_dependencies([base_dependency()].into_iter().collect());
        let backend = DockerBackend::new();
        let declared = backend.declare(&resolved).unwrap();
        assert!(
            declared
                .outputs
                .iter()
                .any(|output| output.kind == "basepackages"
                    && output.name.ends_with(".basepackages")),
            "basepackages output declared: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&resolved, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<&str> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(
            ids,
            [
                "podman-load",
                "podman-build",
                "podman-save",
                "podman-packages",
                "podman-basepackages"
            ]
        );
        let args = plan.build_steps()[4]
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            args.contains("registry.example.invalid/base:1.2"),
            "base image introspected: {args}"
        );
        assert!(
            plan.artifact_specs()
                .iter()
                .any(|spec| spec.kind() == "basepackages"),
            "basepackages artifact spec collected"
        );
    }

    #[test]
    fn pkgsummaries_sidecar_only_with_stock_marker() {
        let (dir, request) = request_with("Dockerfile", RECIPE);
        std::fs::create_dir_all(dir.join("repos")).unwrap();
        std::fs::write(dir.join("repos/.pkgsummaries"), "").unwrap();
        let backend = DockerBackend::new();
        let declared = backend.declare(&request).unwrap();
        assert!(
            declared
                .outputs
                .iter()
                .any(|output| output.kind == "pkgsummaries"
                    && output.name.ends_with(".pkgsummaries")),
            "pkgsummaries output declared: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "podman-pkgsummaries")
            .expect("pkgsummaries step");
        let args = step
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            args.contains("[%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SUMMARY}\\n]"),
            "stock summaries query format: {args}"
        );
        assert!(
            plan.artifact_specs()
                .iter()
                .any(|spec| spec.kind() == "pkgsummaries"),
            "pkgsummaries artifact spec collected"
        );
    }
    #[test]
    fn combined_base_and_summaries_sidecars_pin_stock_order_and_executor_shape() {
        use buildcrab_core::runner::RunAs;
        let (dir, request) = request_with("Dockerfile", BASE_RECIPE);
        std::fs::create_dir_all(dir.join("repos")).unwrap();
        std::fs::write(dir.join("repos/.pkgsummaries"), "").unwrap();
        let resolved = request.with_dependencies([base_dependency()].into_iter().collect());
        let backend = DockerBackend::new();
        // Stock order packages, pkgsummaries, basepackages
        // across outputs, steps, and specs together.
        let declared = backend.declare(&resolved).unwrap();
        let output_kinds: Vec<&str> = declared
            .outputs
            .iter()
            .map(|output| output.kind.as_str())
            .collect();
        assert_eq!(
            output_kinds,
            [
                "container-image",
                "containerinfo",
                "packages",
                "pkgsummaries",
                "basepackages"
            ]
        );
        let plan = backend
            .plan(&PlanContext::new(&resolved, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<&str> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(
            ids,
            [
                "podman-load",
                "podman-build",
                "podman-save",
                "podman-packages",
                "podman-pkgsummaries",
                "podman-basepackages"
            ]
        );
        let spec_kinds: Vec<&str> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.kind())
            .collect();
        assert_eq!(
            spec_kinds,
            [
                "container-image",
                "containerinfo",
                "packages",
                "pkgsummaries",
                "basepackages"
            ]
        );
        // Executor shape: build-user steps (the image lives
        // in the build user's podman storage) with a nested
        // user namespace for the chroot, never sys_chroot
        // (refused for build-user steps by the container
        // executor; a plain build-user chroot is EPERM).
        for step in &plan.build_steps()[3..] {
            assert_eq!(step.run_as, RunAs::BuildUser, "{}", step.id);
            assert!(step.nested_userns, "{}", step.id);
            assert!(!step.sys_chroot, "{}", step.id);
            let args = step
                .command
                .args()
                .iter()
                .map(|arg| arg.resolve(""))
                .collect::<Vec<_>>()
                .join(" ");
            for shape in [
                "tmp=$(mktemp -d) || exit 1",
                "podman rm -fv",
                "--no-same-owner",
                "unshare --user --map-root-user",
            ] {
                assert!(args.contains(shape), "{}: {shape} in {args}", step.id);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn pkgsummaries_broken_or_looping_marker_disables_summaries() {
        // Stock `test -e` follows the link: a dangling
        // marker symlink and a symlink loop both read as
        // summaries disabled, never as an escape refusal.
        for target in ["absent-target", ".pkgsummaries"] {
            let (dir, request) = request_with("Dockerfile", RECIPE);
            std::fs::create_dir_all(dir.join("repos")).unwrap();
            std::os::unix::fs::symlink(target, dir.join("repos/.pkgsummaries")).unwrap();
            let declared = DockerBackend::new().declare(&request).unwrap();
            assert!(
                !declared
                    .outputs
                    .iter()
                    .any(|output| output.kind == "pkgsummaries"),
                "marker -> {target} disables summaries: {:?}",
                declared.outputs
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn pkgsummaries_marker_escaping_sources_refuses() {
        let (dir, request) = request_with("Dockerfile", RECIPE);
        std::fs::create_dir_all(dir.join("repos")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", dir.join("repos/.pkgsummaries")).unwrap();
        let error = DockerBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("pkgsummaries"), "{error}");
    }
}
