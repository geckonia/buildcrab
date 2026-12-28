//! Docker backend: container recipe delegated to
//! `podman build` and `podman save`/`podman push`
//! (OCI archive) in the prepared root,
//! offline.
//!
//! Narrow core: single-stage recipes with `#!BuildTag:`
//! build tags, from `scratch` or from one base image
//! (`FROM <image>`). The base image is declared as the
//! one resolved dependency (name without tag, tag as the
//! constraint) and loaded with `podman load` from the
//! staged noinstall archive before the build; the build
//! itself runs `--pull=never --network=none` with the
//! stock format/squash defaults pinned (`--format
//! docker`, `--layers=false`; `container-build-format:oci`
//! and `#!NoSquash` judged whole instead of dropped, and
//! a non-gzip `container-compression-format` saves the
//! stock OCI archive), so a base
//! archive whose manifest tag is not the `FROM` reference
//! fails the build instead of pulling or silently
//! building on another base; the archive architecture
//! is judged the same way by the pinned `--platform`.
//! Artifacts carry the stock stem (`docker_containerinfo::
//! stock_file_stem`): `<stem>.tar` beside a
//! `<stem>.containerinfo` sidecar rendered in stock
//! shape from `#!BuildName:` / `#!BuildVersion:` /
//! `#!Milestone:` / `#!BuildTag:` plus the scheduler
//! release and metadata buildtime/disturl. Build
//! arguments stamp as stock stamps them: each
//! `dockerarg:NAME=value` buildflag as a `--build-arg`
//! in config order, judged whole, then
//! `BUILD_FLAVOR=<flavor>` for a `Dockerfile.<flavor>`
//! recipe. Tag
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
//! directives included. SBOM generation is not
//! modelled: the `sbom:<format>` buildflag the stock
//! recipe consumes refuses by name in the shared
//! buildflag policy instead of being consumed and
//! dropped. A judged `container-timestamp` buildflag
//! (numeric epoch, `source_date_epoch` through the
//! typed request field, or `scm` through the sources
//! `_scmsync.obsinfo` mtime) stamps podman
//! `--timestamp=<epoch>`; garbage and a missing named
//! input refuse instead of stock warn-and-continue.
//! Containerinfo `repos` carries the base-container
//! annotation repositories (typed caller metadata, the
//! stock `containers/annotation` input) with numeric
//! priorities, and `base_registry_*` rides from the
//! same annotation when the recipe has a base
//! container; registry fields staged beside
//! `FROM scratch` refuse instead of stock's silent
//! drop. Recipe repositories stay refused above: the
//! offline build cannot reach OBS repositories, so a
//! recipe adding one refuses by name rather than
//! rendering a `repos` entry for a repository the
//! build never used. A metadata disturl stamps the
//! image label stock appends to the recipe
//! (`org.openbuildservice.disturl`), as a typed
//! `--label` overriding any recipe label of the same
//! key, beside the sidecar field. The stock
//! `.packages`/`.basepackages` sidecars are not
//! generated, and package-summaries enablement (the
//! request field or the staged `repos/.pkgsummaries`
//! marker) refuses by name instead of shipping without
//! the `.pkgsummaries` sidecar stock writes. `Dockerfile.<flavor>` recipes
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
    Output, PlanContext, RecipeBackend, recipe_inside_sources, staged_dependencies,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;
use buildcrab_core::runner::StepText;

use super::docker_containerinfo::{
    ContainerInfo, Repo, RepoPriority, normalize_tag, stock_file_stem, version_from_tags,
};
use super::{
    BuildflagContext, BuildflagPolicy, CONTAINER_REQUEST_FIELDS, IMAGE_DEPENDENCY_FLAGS,
    docker_build_args, judge_package_summaries, other_artifact_spec, package_identity, read_recipe,
    resolve_container_timestamp, staged_recipe_dir, validate_buildflags, validate_image_init,
    validate_image_plan, workdir,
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
    nosquash: bool,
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

/// One repository component in docker reference grammar:
/// lowercase alphanumeric segments joined by `.`, `_`,
/// `__`, or one or more `-` (the same grammar the
/// annotation registry reference is judged by in the
/// contract). Every other separator shape refuses.
fn valid_repository_component(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let bytes = name.as_bytes();
    let mut index = 0;
    loop {
        let start = index;
        while index < bytes.len()
            && (bytes[index].is_ascii_lowercase() || bytes[index].is_ascii_digit())
        {
            index += 1;
        }
        if index == start {
            return false;
        }
        if index == bytes.len() {
            return true;
        }
        match bytes[index] {
            b'.' => index += 1,
            b'_' => {
                index += 1;
                if index < bytes.len() && bytes[index] == b'_' {
                    index += 1;
                }
            }
            b'-' => {
                while index < bytes.len() && bytes[index] == b'-' {
                    index += 1;
                }
            }
            _ => return false,
        }
        if index >= bytes.len() {
            return false;
        }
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
    if name.is_empty() || name.len() > 255 || !name.split('/').all(valid_repository_component) {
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
    let mut nosquash = false;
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
                // Stock squashes by default and only the
                // exact bare `#!NoSquash` directive disables
                // it; a value-carrying or differently cased
                // spelling stock silently ignores (building
                // squashed) refuses by name instead.
                "NoSquash" if directive == "NoSquash" => {
                    nosquash = true;
                }
                "NoSquash" => {
                    return Err(unsupported(
                        "docker #!NoSquash directive is not the exact bare form; \
                         refusing instead of building unsquashed where stock squashes"
                            .into(),
                    ));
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
        nosquash,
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

fn declaration(
    request: &BuildRequest,
    recipe: &DockerRecipe,
    flavor: Option<&str>,
) -> Result<Declaration, BackendError> {
    let stem = artifact_stem(request, recipe, flavor)?;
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
        outputs: vec![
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
        ],
    })
}

/// Whether an annotation `registry_refname` names the
/// recipe's `FROM` base: exactly `name:tag`, the same
/// under a registry prefix (`registry/name:tag`, as a
/// pulled base is recorded), or the bare repository
/// (registry-prefixed or not) when a digest pins it or
/// the tag is the default `latest` a bare name implies.
fn refname_matches_base(refname: &str, base: &BaseImage) -> bool {
    let (name, digest_pinned) = match refname.split_once('@') {
        Some((name, _digest)) => (name, true),
        None => (refname, false),
    };
    let tagged = format!("{}:{}", base.name, base.tag);
    let prefixed = |candidate: &str| {
        name.strip_suffix(candidate)
            .is_some_and(|prefix| prefix.ends_with('/'))
    };
    name == tagged
        || prefixed(&tagged)
        || ((digest_pinned || base.tag == "latest") && (name == base.name || prefixed(&base.name)))
}

/// The staged base-container annotation judged against
/// the recipe, at init and again where the sidecar
/// renders. Registry fields beside `FROM scratch`
/// refuse instead of stock's silent drop, and a
/// `registry_refname` naming a different image than
/// the `FROM` base refuses instead of stock rendering
/// caller metadata verbatim: the sidecar would publish
/// false base provenance.
fn validate_annotation(request: &BuildRequest, recipe: &DockerRecipe) -> Result<(), BackendError> {
    let Some(annotation) = request.metadata().container_annotation() else {
        return Ok(());
    };
    if annotation.has_registry_fields() && recipe.base.is_none() {
        return Err(unsupported(
            "docker base-container annotation registry fields are staged beside a \
             FROM scratch recipe; refusing instead of dropping them"
                .into(),
        ));
    }
    if let (Some(refname), Some(base)) = (annotation.registry_refname(), &recipe.base)
        && !refname_matches_base(refname, base)
    {
        return Err(unsupported(format!(
            "docker base-container annotation registry_refname {refname} does not match \
             the FROM base image {}:{}; refusing instead of publishing a mismatched \
             base_registry_refname",
            base.name, base.tag
        )));
    }
    Ok(())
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
/// ride from the typed base-container annotation in
/// request metadata (stock `containers/annotation`):
/// annotation repositories in annotation order with
/// numeric priorities, registry fields only with a
/// base container. Recipe repositories refuse at
/// parse, so no recipe shape reaches the sidecar.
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
    let annotation = request.metadata().container_annotation();
    validate_annotation(request, recipe)?;
    ContainerInfo {
        name: recipe.name.clone(),
        version: effective_version(recipe),
        release: request.release().map(str::to_owned),
        milestone: recipe.milestone.clone(),
        tags: recipe.tags.iter().map(|tag| normalize_tag(tag)).collect(),
        repos: annotation
            .map(|annotation| {
                annotation
                    .repos()
                    .iter()
                    .map(|repo| Repo {
                        url: repo.url().to_owned(),
                        priority: repo.priority().map(RepoPriority::Number),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        file: Some(format!("{stem}.tar")),
        disturl: request.metadata().disturl().map(str::to_owned),
        buildtime,
        base_registry_refname: annotation
            .and_then(|annotation| annotation.registry_refname())
            .map(str::to_owned),
        base_registry_digest: annotation
            .and_then(|annotation| annotation.registry_digest())
            .map(str::to_owned),
        base_registry_fatdigest: annotation
            .and_then(|annotation| annotation.registry_fatdigest())
            .map(str::to_owned),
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

/// The `--build-arg` stamps the request's `buildflags`
/// distro setting carries, judged whole at every
/// boundary (init, declare, plan) so a malformed
/// dockerarg or an unmodelled flag (`sbom:<format>`)
/// refuses before the build instead of dropping. The
/// whole flag list judges through the shared validator
/// under the docker policy with the request's package
/// identity; only the dockerarg stamps travel into the
/// plan argv. No setting, no stamps.
fn build_arguments(request: &BuildRequest) -> Result<Vec<String>, BackendError> {
    let Some(values) = request.distro().settings().get("buildflags") else {
        return Ok(Vec::new());
    };
    validate_buildflags(
        values,
        BuildflagPolicy::docker(),
        BuildflagContext {
            package: package_identity(request.metadata().package(), request.metadata().disturl()),
            ..Default::default()
        },
    )?;
    docker_build_args(values)
}

/// The stock build/archive formats the request's
/// `buildflags` distro setting carries, judged whole at
/// every boundary (init, declare, plan) through the
/// shared validator under the docker policy, so a
/// malformed or conflicting container format flag refuses
/// before the build instead of stock silently ignoring
/// it. Defaults are stock's: `--format docker` and a
/// gzip docker archive; `container-build-format:oci`
/// and a non-gzip `container-compression-format` select
/// the OCI forms. No setting, stock defaults.
fn container_formats(request: &BuildRequest) -> Result<(&'static str, &'static str), BackendError> {
    let mut build_format = "docker";
    let mut compression = "gzip";
    let Some(values) = request.distro().settings().get("buildflags") else {
        return Ok((build_format, compression));
    };
    validate_buildflags(
        values,
        BuildflagPolicy::docker(),
        BuildflagContext {
            package: package_identity(request.metadata().package(), request.metadata().disturl()),
            ..Default::default()
        },
    )?;
    for flag in values {
        match flag.as_str() {
            "container-build-format:docker" => build_format = "docker",
            "container-build-format:oci" => build_format = "oci",
            "container-compression-format:gzip" => compression = "gzip",
            "container-compression-format:zstd" => compression = "zstd",
            "container-compression-format:zstd:chunked" => compression = "zstd:chunked",
            _ => {}
        }
    }
    Ok((build_format, compression))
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
        CONTAINER_REQUEST_FIELDS
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        IMAGE_DEPENDENCY_FLAGS
    }

    fn distro_setting_keys(&self) -> &'static [&'static str] {
        // The buildflags the plan judges whole (the
        // container timestamp among them).
        &["buildflags"]
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        validate_image_init(request, "docker")?;
        judge_package_summaries(request, "docker")?;
        platform(request.arch())?;
        build_arguments(request)?;
        // Judge the container timestamp whole at init:
        // a garbage flag or a missing named input refuses
        // before the root is adopted, not at plan.
        resolve_container_timestamp(request, BuildflagPolicy::docker(), true)?;
        container_formats(request)?;
        if request
            .metadata()
            .container_annotation()
            .is_some_and(|annotation| annotation.has_registry_fields())
        {
            // Registry fields beside FROM scratch, and a
            // registry_refname naming another image than
            // the FROM base, refuse at init, not only at
            // plan: stock drops or renders them silently,
            // and init is where a staged annotation the
            // recipe cannot carry is named.
            recipe_inside_sources(request)?;
            let recipe = parse_docker(&read_recipe(request)?, request.release())?;
            validate_annotation(request, &recipe)?;
        }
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
        judge_package_summaries(request, "docker")?;
        build_arguments(request)?;
        resolve_container_timestamp(request, BuildflagPolicy::docker(), true)?;
        container_formats(request)?;
        recipe_inside_sources(request)?;
        let name = recipe_name(request)?;
        let recipe = parse_docker(&read_recipe(request)?, request.release())?;
        declaration(request, &recipe, name.strip_prefix("Dockerfile."))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "docker does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(request, "docker", &["buildflags"], CONTAINER_REQUEST_FIELDS)?;
        self.validate_init(request)?;
        recipe_inside_sources(request)?;
        let name = recipe_name(request)?;
        let recipe = parse_docker(&read_recipe(request)?, request.release())?;
        let flavor = name.strip_prefix("Dockerfile.");
        let stem = artifact_stem(request, &recipe, flavor)?;
        let staged_base = staged_base_image(request, &recipe)?;
        let other = request.root_layout().other().to_owned();
        let recipe_dir = staged_recipe_dir(request);
        let (build_format, compression) = container_formats(request)?;
        let mut build_args = vec![
            StepText::literal("build"),
            StepText::literal("--network=none"),
            StepText::literal("--pull=never"),
            StepText::literal("--platform"),
            StepText::literal(platform(request.arch())?),
            // Stock defaults pinned: podman alone defaults
            // to the OCI format with intermediate layers,
            // stock to the docker format squashed into one
            // layer unless `#!NoSquash` says otherwise.
            StepText::literal("--format"),
            StepText::literal(build_format),
        ];
        if !recipe.nosquash {
            build_args.push(StepText::literal("--layers=false"));
        }
        // Build arguments as stock stamps them: each
        // dockerarg in config order, then the flavour
        // stamp, so BUILD_FLAVOR carries the recipe
        // flavour even beside a dockerarg naming it.
        for stamp in build_arguments(request)? {
            build_args.push(StepText::literal("--build-arg"));
            build_args.push(StepText::literal(stamp));
        }
        if let Some(flavor) = flavor {
            build_args.push(StepText::literal("--build-arg"));
            build_args.push(StepText::literal(format!("BUILD_FLAVOR={flavor}")));
        }
        // The judged container timestamp, stamped as
        // stock stamps it for podman; no flag, no option.
        if let Some(epoch) = resolve_container_timestamp(request, BuildflagPolicy::docker(), true)?
        {
            build_args.push(StepText::literal(format!("--timestamp={epoch}")));
        }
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
        // Stock archive shape: a docker archive through
        // `podman save`, or an OCI archive carrying the
        // judged non-gzip compression through `podman
        // push` to the oci-archive transport.
        let save_args = if compression == "gzip" {
            vec![
                StepText::literal("save"),
                StepText::literal("-o"),
                StepText::root_path(workdir(&archive)?),
                StepText::literal(recipe.tags[0].clone()),
            ]
        } else {
            vec![
                StepText::literal("push"),
                StepText::literal(format!("--compression-format={compression}")),
                StepText::literal(recipe.tags[0].clone()),
                StepText::literal_then_root_path("oci-archive:", workdir(&archive)?),
            ]
        };
        let save_step = Step::build("podman-save", BuildCommand::new_typed("podman", save_args)?)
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
        let plan = BuildPlan::new(declaration(request, &recipe, flavor)?, context.mode())
            .with_directories(vec![other.clone()])
            .with_config_files(vec![ConfigFile {
                path: other.join(format!("{stem}.containerinfo")),
                contents: containerinfo(request, &recipe, &stem)?,
                mode: 0o644,
            }])
            .with_build_steps(steps)
            .with_artifact_specs(vec![
                other_artifact_spec(request, "container-image", &format!("{stem}.tar"))?,
                other_artifact_spec(request, "containerinfo", &format!("{stem}.containerinfo"))?,
            ]);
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
    fn package_summaries_enablement_is_judged_not_dropped() {
        // Stock writes <stem>.pkgsummaries when summaries
        // are enabled; generation is not modelled on this
        // tree, so enablement (field or staged marker)
        // refuses by name instead of shipping without it.
        let (dir, request) = request_with("Dockerfile", RECIPE);
        let backend = DockerBackend::new();
        let enabled = request.clone().with_package_summaries(true);
        for error in [
            backend.validate_init(&enabled).unwrap_err(),
            backend.declare(&enabled).unwrap_err(),
            backend
                .plan(&PlanContext::new(&enabled, ExecutionMode::EngineRoot))
                .unwrap_err(),
        ] {
            assert!(error.to_string().contains("pkgsummaries"), "{error}");
        }
        std::fs::create_dir_all(dir.join("repos")).unwrap();
        std::fs::write(dir.join("repos/.pkgsummaries"), "").unwrap();
        let error = backend.declare(&request).unwrap_err();
        assert!(error.to_string().contains("pkgsummaries"), "{error}");
        #[cfg(unix)]
        {
            // A dangling marker is stock test -e false:
            // summaries stay off and the build declares.
            std::fs::remove_file(dir.join("repos/.pkgsummaries")).unwrap();
            std::os::unix::fs::symlink("missing", dir.join("repos/.pkgsummaries")).unwrap();
            assert!(backend.declare(&request).is_ok());
            // A marker escaping the staged sources refuses.
            std::fs::remove_file(dir.join("repos/.pkgsummaries")).unwrap();
            std::os::unix::fs::symlink("/etc/hostname", dir.join("repos/.pkgsummaries")).unwrap();
            let error = backend.declare(&request).unwrap_err();
            assert!(error.to_string().contains("pkgsummaries"), "{error}");
        }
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

    fn plan_args(request: &BuildRequest) -> (Vec<String>, Vec<String>) {
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
            .unwrap();
        let args = |step: usize| {
            plan.build_steps()[step]
                .command
                .args()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        (args(0), args(1))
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

    fn build_args(request: &BuildRequest) -> Vec<String> {
        DockerBackend::new()
            .plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
            .unwrap()
            .build_steps()[0]
            .command
            .args()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn plan_stamps_judged_container_timestamp() {
        // Numeric epoch, canonicalised.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(request, &["container-timestamp:01767225600"]);
        assert!(
            build_args(&request)
                .iter()
                .any(|arg| arg == "--timestamp=1767225600"),
            "{:?}",
            build_args(&request)
        );
        // source_date_epoch through the typed request field.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(request, &["container-timestamp:source_date_epoch"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        assert!(
            build_args(&request)
                .iter()
                .any(|arg| arg == "--timestamp=1767225600")
        );
        // scm through the sources obsinfo mtime.
        let (dir, request) = request_with("Dockerfile", RECIPE);
        std::fs::write(
            dir.join("_scmsync.obsinfo"),
            "commit: abc\nmtime: 1767225600\n",
        )
        .unwrap();
        let request = with_buildflags(request, &["container-timestamp:scm"]);
        assert!(
            build_args(&request)
                .iter()
                .any(|arg| arg == "--timestamp=1767225600")
        );
        let _ = std::fs::remove_dir_all(dir);
        // Engine init accepts the retained buildflags
        // setting the adapter carries.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(request, &["genmetaalgo:1"]);
        let mut registry = buildcrab_core::backend::Registry::new();
        registry.register(Box::new(DockerBackend::new())).unwrap();
        let selected = registry.select("docker").unwrap();
        assert!(buildcrab_core::backend::validate_backend_init(&request, &selected).is_ok());
        // No flag, no stamp.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        assert!(
            !build_args(&request)
                .iter()
                .any(|arg| arg.starts_with("--timestamp"))
        );
    }

    #[test]
    fn container_timestamp_garbage_and_missing_inputs_refuse_at_every_boundary() {
        for flags in [
            &["container-timestamp:banana"][..],
            &["container-timestamp:source_date_epoch"][..],
            &["container-timestamp:scm"][..],
            &["container-timestamp:123", "container-timestamp:456"][..],
        ] {
            let (_dir, request) = request_with("Dockerfile", RECIPE);
            let request = with_buildflags(request, flags);
            let backend = DockerBackend::new();
            assert!(backend.validate_init(&request).is_err(), "{flags:?}");
            assert!(backend.declare(&request).is_err(), "{flags:?}");
            assert!(
                backend
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{flags:?}"
            );
        }
        // A malformed or repeated obsinfo mtime refuses.
        for obsinfo in [
            "commit: abc\n",
            "mtime: banana\n",
            "mtime: 0\n",
            "mtime: 1767225600\nmtime: 1767225600\n",
        ] {
            let (dir, request) = request_with("Dockerfile", RECIPE);
            std::fs::write(dir.join("_scmsync.obsinfo"), obsinfo).unwrap();
            let request = with_buildflags(request, &["container-timestamp:scm"]);
            assert!(
                DockerBackend::new().declare(&request).is_err(),
                "{obsinfo:?}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // A typed epoch no flag consumes refuses instead
        // of dropping.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        assert!(DockerBackend::new().declare(&request).is_err());
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(request, &["container-timestamp:123"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        assert!(DockerBackend::new().declare(&request).is_err());
    }

    #[test]
    fn plan_pins_stock_format_and_squash_defaults() {
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let (build, save) = plan_args(&request);
        assert!(
            build.windows(2).any(|pair| pair == ["--format", "docker"]),
            "{build:?}"
        );
        assert!(build.iter().any(|arg| arg == "--layers=false"), "{build:?}");
        assert_eq!(save[0], "save", "{save:?}");
        let (_dir, request) = request_with("Dockerfile", &format!("#!NoSquash\n{RECIPE}"));
        let (build, _) = plan_args(&request);
        assert!(
            !build.iter().any(|arg| arg == "--layers=false"),
            "{build:?}"
        );
        assert!(
            build.windows(2).any(|pair| pair == ["--format", "docker"]),
            "{build:?}"
        );
    }

    #[test]
    fn plan_stamps_judged_container_format_flags() {
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(
            request,
            &[
                "container-build-format:oci",
                "container-compression-format:zstd",
            ],
        );
        let (build, save) = plan_args(&request);
        assert!(
            build.windows(2).any(|pair| pair == ["--format", "oci"]),
            "{build:?}"
        );
        assert_eq!(save[0], "push", "{save:?}");
        assert!(
            save.iter().any(|arg| arg == "--compression-format=zstd"),
            "{save:?}"
        );
        assert!(
            save.iter().any(|arg| arg.starts_with("oci-archive:")),
            "{save:?}"
        );
        // Combined pin: format and squash precede the
        // build-arg stamps, BUILD_FLAVOR last among them,
        // and zstd:chunked reaches the push argv.
        let (_dir, request) = request_with("Dockerfile.extra", RECIPE);
        let request = with_buildflags(
            request.with_variant("extra").unwrap(),
            &[
                "container-build-format:oci",
                "container-compression-format:zstd:chunked",
                "dockerarg:TARGETARCH=amd64",
            ],
        );
        let (build, save) = plan_args(&request);
        let position = |needle: &str| {
            build
                .iter()
                .position(|arg| arg == needle)
                .unwrap_or_else(|| panic!("{needle} in {build:?}"))
        };
        assert!(
            position("--format") < position("--layers=false"),
            "{build:?}"
        );
        assert!(
            position("--layers=false") < position("--build-arg"),
            "{build:?}"
        );
        assert!(
            position("TARGETARCH=amd64") < position("BUILD_FLAVOR=extra"),
            "{build:?}"
        );
        assert_eq!(save[0], "push", "{save:?}");
        assert!(
            save.iter()
                .any(|arg| arg == "--compression-format=zstd:chunked"),
            "{save:?}"
        );
        // Format and timestamp flags judged together:
        // both stamps reach the one build argv.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(
            request,
            &[
                "container-build-format:oci",
                "container-timestamp:1767225600",
            ],
        );
        let (build, _) = plan_args(&request);
        assert!(
            build.windows(2).any(|pair| pair == ["--format", "oci"]),
            "{build:?}"
        );
        assert!(
            build.iter().any(|arg| arg == "--timestamp=1767225600"),
            "{build:?}"
        );
    }

    #[test]
    fn malformed_container_format_and_nosquash_refuse_at_every_boundary() {
        for flag in [
            "container-build-format:banana",
            "container-compression-format:banana",
            "container-build-format:oci",
        ] {
            let (_dir, request) = request_with("Dockerfile", RECIPE);
            let flags: &[&str] = if flag.ends_with(":oci") {
                &[flag, "container-build-format:docker"]
            } else {
                &[flag]
            };
            let request = with_buildflags(request, flags);
            let backend = DockerBackend::new();
            assert!(backend.validate_init(&request).is_err(), "{flag}");
            assert!(backend.declare(&request).is_err(), "{flag}");
            assert!(
                backend
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{flag}"
            );
        }
        for text in [
            format!("#!NoSquash: yes\n{RECIPE}"),
            format!("#!NoSquash:\n{RECIPE}"),
            format!("#! NoSquash\n{RECIPE}"),
            format!("#!NoSquash :\n{RECIPE}"),
            format!("#!nosquash\n{RECIPE}"),
        ] {
            let (_dir, request) = request_with("Dockerfile", &text);
            assert!(DockerBackend::new().declare(&request).is_err(), "{text}");
        }
    }

    #[test]
    fn plan_stamps_dockerarg_and_build_flavor_as_stock() {
        // Stock build-recipe-docker passes each
        // dockerarg:NAME=value buildflag as --build-arg in
        // config order, then stamps BUILD_FLAVOR=<flavor>
        // for a flavor build, so the stamp wins over a
        // dockerarg naming BUILD_FLAVOR itself.
        let (_dir, request) = request_with("Dockerfile.extra", RECIPE);
        let request = request.with_variant("extra").unwrap().with_distro(
            buildcrab_core::contract::DistroConfig::new("openSUSE:Factory")
                .unwrap()
                .with_setting(
                    "buildflags",
                    vec![
                        "dockerarg:TARGETARCH=amd64".into(),
                        "dockerarg:BUILD_FLAVOR=wrong".into(),
                        "dockerarg:EMPTY=".into(),
                    ],
                )
                .unwrap(),
        );
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let args: Vec<String> = plan.build_steps()[0]
            .command
            .args()
            .iter()
            .map(ToString::to_string)
            .collect();
        let stamped: Vec<&str> = args
            .windows(2)
            .filter(|pair| pair[0] == "--build-arg")
            .map(|pair| pair[1].as_str())
            .collect();
        assert_eq!(
            stamped,
            [
                "TARGETARCH=amd64",
                "BUILD_FLAVOR=wrong",
                "EMPTY=",
                "BUILD_FLAVOR=extra"
            ]
        );
        // A plain recipe with no dockerarg stamps nothing.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            !plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg == "--build-arg"),
            "plain plan must not stamp build arguments"
        );
        // A plain recipe with a dockerarg stamps it
        // without a flavour stamp, and a flavour recipe
        // with no variant stamps BUILD_FLAVOR from the
        // filename, as stock does.
        let stamps = |request: &BuildRequest| -> Vec<String> {
            let plan = DockerBackend::new()
                .plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
                .unwrap();
            let args: Vec<String> = plan.build_steps()[0]
                .command
                .args()
                .iter()
                .map(ToString::to_string)
                .collect();
            args.windows(2)
                .filter(|pair| pair[0] == "--build-arg")
                .map(|pair| pair[1].clone())
                .collect()
        };
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = request.with_distro(
            buildcrab_core::contract::DistroConfig::new("openSUSE:Factory")
                .unwrap()
                .with_setting("buildflags", vec!["dockerarg:TARGETARCH=amd64".into()])
                .unwrap(),
        );
        assert_eq!(stamps(&request), ["TARGETARCH=amd64"]);
        let (_dir, request) = request_with("Dockerfile.extra", RECIPE);
        assert_eq!(stamps(&request), ["BUILD_FLAVOR=extra"]);
    }

    #[test]
    fn engine_init_accepts_the_buildflags_setting_plan_applies() {
        // The plan honours the `buildflags` distro setting
        // as `--build-arg` stamps, so the backend must
        // declare the key: engine init refuses every
        // undeclared setting by name before plan runs.
        use buildcrab_core::backend::{Registry, validate_backend_init};
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = request.with_distro(
            buildcrab_core::contract::DistroConfig::new("openSUSE:Factory")
                .unwrap()
                .with_setting("buildflags", vec!["dockerarg:TARGETARCH=amd64".into()])
                .unwrap(),
        );
        let mut registry = Registry::new();
        registry.register(Box::new(DockerBackend::new())).unwrap();
        let selected = registry.select("docker").unwrap();
        assert_eq!(
            validate_backend_init(&request, &selected).unwrap(),
            ExecutionMode::EngineRoot
        );
    }

    #[test]
    fn malformed_dockerarg_and_sbom_setting_refuse_at_every_boundary() {
        // Judged whole: a malformed dockerarg refuses at
        // init, declare, and plan instead of stock
        // silently ignoring it, and an sbom buildflag in
        // the setting still refuses (SBOM generation is
        // not modelled). The refused value is not echoed.
        for flag in [
            "dockerarg:banana",
            "dockerarg",
            "dockerarg:=secret",
            "sbom:spdx",
        ] {
            let (_dir, request) = request_with("Dockerfile", RECIPE);
            let request = request.with_distro(
                buildcrab_core::contract::DistroConfig::new("openSUSE:Factory")
                    .unwrap()
                    .with_setting("buildflags", vec![flag.into()])
                    .unwrap(),
            );
            let backend = DockerBackend::new();
            for error in [
                backend.validate_init(&request).unwrap_err(),
                backend.declare(&request).unwrap_err(),
                backend
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .unwrap_err(),
            ] {
                assert!(!error.to_string().contains("secret"), "{flag}: {error}");
            }
        }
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
        assert_eq!(plan.artifact_specs().len(), 2);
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

    fn annotation() -> buildcrab_core::contract::ContainerAnnotation {
        use buildcrab_core::contract::{AnnotationRepo, ContainerAnnotation};
        ContainerAnnotation::new(
            vec![
                AnnotationRepo::new("https://example.invalid/anno/", Some(42)).unwrap(),
                AnnotationRepo::new("https://example.invalid/plain/", None).unwrap(),
            ],
            Some("registry.example.invalid/base:1.2".into()),
            Some(format!("sha256:{}", "a".repeat(64))),
            Some(format!("sha256:{}", "b".repeat(64))),
        )
        .unwrap()
    }

    #[test]
    fn annotation_repos_and_base_registry_reach_sidecar() {
        let (_dir, request) = request_with("Dockerfile", BASE_RECIPE);
        let request = request
            .with_dependencies([base_dependency()].into_iter().collect())
            .with_metadata(
                buildcrab_core::contract::BuildMetadata::default()
                    .with_buildtime(1_700_000_000)
                    .with_container_annotation(annotation()),
            );
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let info = plan
            .config_files()
            .iter()
            .find(|file| file.path.to_string_lossy().ends_with(".containerinfo"))
            .expect("containerinfo config file");
        let parsed: serde_json::Value = serde_json::from_str(&info.contents).unwrap();
        // Stock annotation shape: repositories in
        // annotation order, priority a number, and the
        // base_registry_* trio from the annotation.
        assert_eq!(
            parsed["repos"],
            serde_json::json!([
                {"priority": 42, "url": "https://example.invalid/anno/"},
                {"url": "https://example.invalid/plain/"},
            ])
        );
        assert_eq!(
            parsed["base_registry_refname"],
            "registry.example.invalid/base:1.2"
        );
        assert_eq!(
            parsed["base_registry_digest"],
            format!("sha256:{}", "a".repeat(64))
        );
        assert_eq!(
            parsed["base_registry_fatdigest"],
            format!("sha256:{}", "b".repeat(64))
        );
    }

    #[test]
    fn annotation_registry_fields_beside_scratch_refuse() {
        // Stock silently drops base_registry_* without a
        // base container; the staged fields refuse by
        // name instead. Annotation repositories alone
        // still render beside scratch, as stock does.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = request.with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_container_annotation(annotation()),
        );
        assert!(
            DockerBackend::new()
                .validate_init(&request)
                .unwrap_err()
                .to_string()
                .contains("annotation")
        );
        let error = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("annotation"), "{error}");
        use buildcrab_core::contract::{AnnotationRepo, ContainerAnnotation};
        let repos_only = ContainerAnnotation::new(
            vec![AnnotationRepo::new("https://example.invalid/anno/", Some(42)).unwrap()],
            None,
            None,
            None,
        )
        .unwrap();
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = request.with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_container_annotation(repos_only),
        );
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let info = plan
            .config_files()
            .iter()
            .find(|file| file.path.to_string_lossy().ends_with(".containerinfo"))
            .expect("containerinfo config file");
        let parsed: serde_json::Value = serde_json::from_str(&info.contents).unwrap();
        assert_eq!(parsed["repos"][0]["priority"], 42);
        assert!(parsed.get("base_registry_refname").is_none());
    }

    #[test]
    fn annotation_refname_mismatched_against_from_refuses() {
        use buildcrab_core::contract::{AnnotationRepo, ContainerAnnotation};
        let annotation_with = |refname: &str| {
            ContainerAnnotation::new(
                vec![AnnotationRepo::new("https://example.invalid/anno/", Some(42)).unwrap()],
                Some(refname.to_owned()),
                None,
                None,
            )
            .unwrap()
        };
        // A refname naming another image (or another tag)
        // than the FROM base refuses at init and plan
        // instead of publishing false base provenance.
        for refname in [
            "registry.example.invalid/other:1.2",
            "registry.example.invalid/base:9.9",
            "registry.example.invalid/base",
        ] {
            let (_dir, request) = request_with("Dockerfile", BASE_RECIPE);
            let request = request
                .with_dependencies([base_dependency()].into_iter().collect())
                .with_metadata(
                    buildcrab_core::contract::BuildMetadata::default()
                        .with_container_annotation(annotation_with(refname)),
                );
            let error = DockerBackend::new().validate_init(&request).unwrap_err();
            assert!(
                error.to_string().contains("does not match"),
                "{refname}: {error}"
            );
            assert!(
                DockerBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{refname}"
            );
        }
        // The same base under a registry prefix, and
        // digest-pinned without a tag, still render.
        for refname in [
            "registry.example.invalid/base:1.2",
            "mirror.example.invalid/registry.example.invalid/base:1.2",
            "registry.example.invalid/base@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            let (_dir, request) = request_with("Dockerfile", BASE_RECIPE);
            let request = request
                .with_dependencies([base_dependency()].into_iter().collect())
                .with_metadata(
                    buildcrab_core::contract::BuildMetadata::default()
                        .with_buildtime(1_700_000_000)
                        .with_container_annotation(annotation_with(refname)),
                );
            let plan = DockerBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            let info = plan
                .config_files()
                .iter()
                .find(|file| file.path.to_string_lossy().ends_with(".containerinfo"))
                .expect("containerinfo config file");
            let parsed: serde_json::Value = serde_json::from_str(&info.contents).unwrap();
            assert_eq!(parsed["base_registry_refname"], refname);
        }
    }

    #[test]
    fn copy_from_tab_separated_refuses() {
        let text = format!("{RECIPE}COPY --chown=root:root\t--from=build /app /app\n");
        let (_dir, request) = request_with("Dockerfile", &text);
        let error = DockerBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("--from"), "{error}");
    }
}
