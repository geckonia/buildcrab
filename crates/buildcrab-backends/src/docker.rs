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
//! registry-with-port base, `%...%` placeholder
//! expansion in `FROM`/tags, remote assets
//! (`ADD https://...`, `#!RemoteAssetUrl:`), OBS
//! repositories (`#!UseOBSRepositories:` and
//! package-manager `RUN` reaching them, `obs_pkg_mgr`
//! included), and every other `#!` directive except
//! `#!NoSquash` and `#!SbomNoFilesGeneration`.
//! SBOM generation is
//! modelled: each `sbom:<format>` buildflag
//! (spdx/cyclonedx/spdx3, deduplicated and sorted as
//! stock `sort -u`) generates `<stem>.spdx.json` /
//! `<stem>.cdx.json` / `<stem>.spdx3.json` beside the
//! archive through the stock `generate_sbom` tool,
//! with the request's SBOM dist/configdir passed as
//! stock `--dist`/`--configdir` beside `--arch`, the
//! metadata vcs/disturl/buildtime stamps,
//! `--container-docker-archive` or, beside a non-gzip
//! compression's OCI archive as stock switches it,
//! `--container-oci-archive`, and
//! `--no-files-generation` from the directive; a
//! requested format with no dist/configdir in the
//! request refuses by name instead of generating
//! against a guessed config, and a config with no
//! requested format refuses instead of dropping. As
//! stock, a generation failure fails the build. Stock
//! removes an empty result and succeeds, shipping no
//! SBOM for a requested format; that fail-open shape
//! diverges fail-closed here: an empty result fails
//! the step naming the format and the artifact is
//! required, so a requested SBOM never drops
//! silently. The sidecar carries the stock redirect
//! mode (`0666 & ~umask`), not the temporary file's
//! `0600`. Generation runs host-side, as stock
//! runs it: the step declares host execution, so the
//! tool and the named dist config are host inputs and
//! a host-only buildconfig path resolves as given,
//! while the archive and sidecars are root files.
//! Config-driven
//! defaults are the tool's, read from the named dist
//! config; the `spdx-files-generation` buildflag
//! itself still refuses in the shared policy. A judged
//! `container-timestamp` buildflag (numeric epoch,
//! `source_date_epoch` through the typed request field,
//! or `scm` through the sources `_scmsync.obsinfo`
//! mtime) stamps podman `--timestamp=<epoch>`; garbage
//! and a missing named input refuse instead of stock
//! warn-and-continue. A declared `source_date_epoch`
//! arms the reproducible profile whether or not the
//! flag travels: the timestamp stamps the declared
//! epoch, every plan step (load, save/push, archive
//! pin, packages, SBOM) carries the canonical build
//! environment with the Go compression scheduler pinned
//! to one processor (`GOMAXPROCS=1`; podman spells no
//! compression thread option), and the containerinfo
//! and SBOM buildtime stamps are the judged epoch
//! instead of wall time or a differing metadata stamp.
//! The build step environment drops
//! `SOURCE_DATE_EPOCH`: podman refuses `--timestamp`
//! beside an environment or build-arg epoch as
//! ambiguous (probed), so the timestamp is that step's
//! epoch carrier. The canonical profile also reaches
//! the recipe `RUN` environment through podman
//! `--env` stamps, the one carrier that reaches `RUN`
//! and instruction expansion over base-image `ENV` and
//! `ARG` defaults (probed; a `--build-arg` reaches only
//! a declared `ARG`, and `SOURCE_DATE_EPOCH` beside
//! `--timestamp` refuses); the final image config
//! therefore carries the canonical profile in its
//! `Env`, a deliberate divergence from the stock
//! recipe/base-only shape, stated because the stock
//! shape leaves `RUN` ambient-shaped. A declared
//! carrier naming a canonical key with a non-profile
//! value — recipe `ENV`, `ARG` default, or
//! `dockerarg:` — refuses instead of being silently
//! overridden by the stamp, an expansion-valued
//! canonical carrier fails closed unjudged, and a
//! `dockerarg:` naming `SOURCE_DATE_EPOCH` beside a
//! stamped timestamp refuses as the podman ambiguity
//! it is. After the save/push step the archive is
//! pinned before the sidecars introspect it: a
//! non-gzip OCI archive is writer-retarred with member
//! order sorted, owners zeroed, modes pinned, and
//! member mtimes stamped at the epoch, its member
//! shape judged whole and GNU tar required, because
//! the podman push stamps wrapper mtimes with wall
//! time and ignores `SOURCE_DATE_EPOCH` (probed) — a
//! writer-owned wrapper shape diverging from stock
//! wrapper bytes, whose compressed blobs are already
//! deterministic under the stamp; a gzip docker
//! archive, whose save zeroes member mtimes, pins only
//! the archive file mode and mtime, as the OCI archive
//! file does beside its retar. A flag naming a
//! different epoch than the declared one refuses
//! instead of picking a winner. The bound is the
//! recipe's own command shape (a valueless predefined
//! proxy `ARG`, which takes the host value into `RUN`,
//! refuses as an unjudged host transfer): a `RUN` line assigning
//! its own environment, and identity/path defaults
//! (`HOME`, `PATH`, the UTS hostname) the base image
//! and executor declare, stay declared-input-shaped,
//! detected by the perturbed-rerun gate only when the
//! chosen perturbations trigger it in the compared
//! outputs. An
//! epoch-less build is stock exact and
//! carries no profile. Build
//! arguments are modelled: each
//! `dockerarg:NAME=value` buildflag passes as a typed
//! `--build-arg` in config order, then a flavour
//! recipe stamps `--build-arg BUILD_FLAVOR=<flavor>`
//! as stock appends it after the dockerargs (podman
//! duplicate build-args resolve last-wins, probed, so
//! the stamp overrides a dockerarg naming
//! BUILD_FLAVOR), judged whole at the stock-passed
//! shape: digit-start and dash/dot/colon names stamp
//! as stock stamps them, and a shape stock silently
//! ignores refuses by name instead — a deliberate
//! fail-closed divergence from the stock silent drop.
//! Recipe expansion in `FROM` judges
//! as stock `Build::Docker::parse` does: a pre-`FROM`
//! `ARG` takes the dockerarg value over its default
//! (a flavour stamp overrides a dockerarg naming
//! `BUILD_FLAVOR`, as the plan stamps it last), and
//! `$NAME`/`${NAME}`/`${NAME:-word}`/`${NAME:+word}`
//! expand from it. An undeclared, valueless, or
//! empty-valued variable in a plain reference stock
//! expands to empty, declaring a `:latest` base;
//! that fail-open shape refuses naming the variable
//! instead. A same-line `ARG` cross-reference
//! (`ARG A=x B=$A`) stock pre-expands against prior
//! variables only, declaring a different base than
//! the sequential build; that shape refuses. Stock never expands
//! `$` in `#!BuildTag:` (the tag stays literal), so
//! a `$` tag refuses instead of shipping literal.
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
//! build never used.
//! A metadata disturl stamps the image label stock
//! appends to the recipe
//! (`org.openbuildservice.disturl`), as a typed
//! `--label` overriding any recipe label of the same
//! key, beside the sidecar field. The stock
//! `.packages` sidecar always generates beside the
//! archive by introspecting the saved archive
//! (skopeo through its transport -- `docker-archive`,
//! or `oci-archive` beside a non-gzip compression as
//! stock passes `--$archive_format` -- then umoci
//! unpack, `rpm -qa` with the stock
//! query format), `.basepackages` from the staged
//! base archive with a base image, and
//! `.pkgsummaries` when package-summaries enablement
//! (the request field or the staged
//! `repos/.pkgsummaries` marker) is on; the stock
//! introspection script
//! exits 0 with an empty sidecar when skopeo/umoci
//! are missing (probed), so the modelled step fails
//! closed on a missing tool or unreadable archive
//! instead — a deliberate divergence, with an empty
//! sidecar legitimate only when introspection ran
//! over an image with no rpm packages. Stock
//! introspects as root; the modelled step is a typed
//! image operation the executor runs in the engine
//! process, with its external tools spawned as the
//! build user (`RunAs::BuildUser`) and its sidecars
//! handed to that identity, and the operation unpacks
//! rootless and chroots the image rpm inside a nested
//! user namespace (both declared on the job), the
//! output shape unchanged. A chroot that cannot execute the
//! image rpm (a foreign-arch image) falls back to the
//! host rpm over the unpacked rootfs, as the kiwi
//! summaries introspection does, so a cross-platform
//! build does not fail at the sidecar. The stock
//! `repos/UPLOAD/packages` copy shape refuses by
//! name: the `obs_pkg_mgr` shapes creating it refuse
//! above. `Dockerfile.<flavor>` recipes
//! detect as docker, with the flavour judged against the
//! request variant at init.
//!
//! The recipe scan is bounded to instruction keywords at
//! line start, judged on logical lines joined at the
//! escape character as the builder joins them
//! (comment and blank lines inside a continuation
//! drop out; an `escape` parser directive at the top
//! of the file selects the backtick). The `syntax`
//! and `check` frontend directives and heredocs
//! refuse instead of being approximated. Recipe
//! semantics stay podman's.

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, ConfigFile, Declaration, Dependency, Input, InputSource,
    Output, PlanContext, RecipeBackend, recipe_inside_sources, staged_dependencies,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::image_operation::{
    ImageOperation, PackageListJob, PackageQuery, PackageSource, SbomSpec, SbomTarget,
};
use buildcrab_core::install::Step;
use buildcrab_core::runner::{RunAs, StepText};

use super::docker_containerinfo::{
    ContainerInfo, Repo, RepoPriority, normalize_tag, sbom_file_name, stock_file_stem,
    version_from_tags,
};
use super::{
    BuildflagContext, BuildflagPolicy, CONTAINER_REQUEST_FIELDS, ContainerTimestamp,
    IMAGE_DEPENDENCY_FLAGS, container_timestamp_flag, docker_build_args, operation_step,
    operation_step_as, other_artifact_spec, package_identity, package_summaries_enabled,
    parse_dockerarg, read_recipe, scm_timestamp, staged_recipe_dir, validate_buildflags,
    validate_distro_settings, validate_image_init, validate_image_plan, workdir,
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
    sbom_no_files_generation: bool,
    /// Declared environment carriers (`ENV` entries and
    /// `ARG` declarations, effective value judged) the
    /// reproducible profile judges; collected always,
    /// judged only under a declared epoch, so an
    /// epoch-less recipe stays stock exact.
    env_carriers: Vec<EnvCarrier>,
}

/// One declared environment carrier in the recipe: an
/// `ENV` entry or an `ARG` declaration with its
/// effective value (`None` for a valueless `ARG`, which
/// the profile `--env` stamp fills), or an unparsable
/// carrier line whose shape cannot be judged.
struct EnvCarrier {
    name: String,
    value: Option<String>,
    kind: &'static str,
    unparsable: bool,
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
            "docker FROM placeholder expansion is not modelled; refusing".into(),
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

/// One pre-`FROM` `ARG` variable as stock
/// `Build::Docker::parse` carries it in its meta
/// variables: the dockerarg value when config carries
/// one, else the `ARG` default, else a prior
/// declaration's value, else no value. `None` is a
/// declared-but-valueless variable, which stock
/// expands to empty in `FROM`.
type ArgVars = Vec<(String, Option<String>)>;

fn arg_value<'a>(vars: &'a ArgVars, name: &str) -> Option<&'a Option<String>> {
    vars.iter()
        .rev()
        .find(|(seen, _)| seen == name)
        .map(|(_, value)| value)
}

fn valid_arg_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Expand `$NAME`, `${NAME}`, `${NAME:-word}`, and
/// `${NAME:+word}` in a `FROM` reference (or an `ARG`
/// default) from the pre-`FROM` variables, as stock
/// `expandvars` does for those shapes. Every other
/// shape refuses: indirect `${!NAME}` and the
/// colon-less `${NAME-word}` stock and podman judge
/// differently, nested braces, quotes, and escapes.
/// A plain reference to an undeclared or valueless
/// variable refuses naming it instead of stock
/// expanding it to empty and declaring a `:latest`
/// base.
fn expand_from(reference: &str, vars: &ArgVars) -> Result<String, BackendError> {
    let exotic = || unsupported("docker FROM expansion shape is not modelled; refusing".into());
    if reference.contains(['%', '"', '\'', '\\']) {
        return Err(exotic());
    }
    let mut expanded = String::new();
    let mut rest = reference;
    while let Some(at) = rest.find('$') {
        expanded.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let (name, fallback, alternate) = if let Some(braced) = rest.strip_prefix('{') {
            let Some(close) = braced.find('}') else {
                return Err(exotic());
            };
            let inner = &braced[..close];
            rest = &braced[close + 1..];
            if inner.contains('{') {
                return Err(exotic());
            }
            match inner.split_once(':') {
                Some((name, word)) if word.starts_with('-') => (name, Some(&word[1..]), None),
                Some((name, word)) if word.starts_with('+') => (name, None, Some(&word[1..])),
                Some(_) => return Err(exotic()),
                None => (inner, None, None),
            }
        } else {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            let (name, tail) = rest.split_at(end);
            rest = tail;
            (name, None, None)
        };
        if !valid_arg_name(name) {
            return Err(exotic());
        }
        let value = arg_value(vars, name).and_then(Option::as_deref);
        match (value, fallback, alternate) {
            (Some(value), _, Some(word)) if !value.is_empty() => {
                expanded.push_str(&expand_from(word, vars)?);
            }
            (Some(value), _, None) if !value.is_empty() => {
                expanded.push_str(value);
            }
            (_, Some(word), _) => {
                expanded.push_str(&expand_from(word, vars)?);
            }
            (_, None, Some(_)) => {}
            _ => {
                return Err(unsupported(format!(
                    "docker FROM variable {name} has no dockerarg or ARG \
                     default value; refusing instead of expanding it to empty"
                )));
            }
        }
    }
    expanded.push_str(rest);
    Ok(expanded)
}

/// Split an `ENV`/`ARG` instruction tail into tokens,
/// honouring single- and double-quoted spans and
/// backslash escapes inside double quotes and outside
/// quotes, as podman reads the plausible shapes
/// (`ENV TZ=UTC LANG="C.UTF-8"`, `ARG TZ="Quoted
/// Arg"`). Expansion `$` stays literal in the token:
/// the profile judge refuses an expansion-valued
/// canonical carrier unjudged rather than expanding
/// it. An unclosed quote or a trailing escape is the
/// unparsable shape, reported as `None` so the judge
/// can fail closed under a declared epoch while an
/// epoch-less recipe stays podman's to judge.
fn env_tokens(rest: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut chars = rest.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            return Some(tokens);
        }
        let mut token = String::new();
        while let Some(c) = chars.peek().copied() {
            match c {
                c if c.is_whitespace() => break,
                '\'' | '"' => {
                    chars.next();
                    loop {
                        match chars.next() {
                            None => return None,
                            Some(close) if close == c => break,
                            Some('\\') if c == '"' => {
                                let escaped = chars.next()?;
                                token.push(escaped);
                            }
                            Some(other) => token.push(other),
                        }
                    }
                }
                '\\' => {
                    chars.next();
                    token.push(chars.next()?);
                }
                other => {
                    chars.next();
                    token.push(other);
                }
            }
        }
        tokens.push(token);
    }
}

/// The declared carriers one `ENV` instruction carries:
/// the pair form (`ENV NAME=value ...`) tokenised
/// whole, or the legacy form (`ENV NAME value...`)
/// whose value is the rest of the line verbatim. An
/// unparsable or valueless shape records one unparsable
/// carrier so the profile judge fails closed; the
/// epoch-less build never judges it.
fn env_instruction_carriers(rest: &str) -> Vec<EnvCarrier> {
    let unparsable = || {
        vec![EnvCarrier {
            name: String::new(),
            value: None,
            kind: "ENV",
            unparsable: true,
        }]
    };
    let Some(tokens) = env_tokens(rest) else {
        return unparsable();
    };
    let Some(first) = tokens.first() else {
        return unparsable();
    };
    if !first.contains('=') {
        // Legacy form: the value is the raw remainder
        // after the name, not the tokenised form.
        let Some((name, value)) = rest.split_once(char::is_whitespace) else {
            return unparsable();
        };
        let value = value.trim();
        if value.is_empty() {
            return unparsable();
        }
        return vec![EnvCarrier {
            name: name.to_owned(),
            value: Some(value.to_owned()),
            kind: "ENV",
            unparsable: false,
        }];
    }
    let mut carriers = Vec::new();
    for token in tokens {
        let Some((name, value)) = token.split_once('=') else {
            return unparsable();
        };
        if name.is_empty() {
            return unparsable();
        }
        carriers.push(EnvCarrier {
            name: name.to_owned(),
            value: Some(value.to_owned()),
            kind: "ENV",
            unparsable: false,
        });
    }
    carriers
}

/// The recipe's logical lines, joined at the escape
/// character as the builder joins them before
/// judging: an instruction line ending in the escape
/// character (trailing whitespace after it trimmed,
/// as the builder's continuation shape allows)
/// continues on the next line with nothing inserted,
/// comment and blank lines inside a continuation drop
/// out, and a comment's own trailing escape does not
/// continue it. The escape character is the backslash
/// unless an `escape` parser directive at the very
/// top of the file selects the backtick; a
/// directive-shaped line after any comment, blank
/// line, or instruction (the `#!` directives
/// included) is a comment to the builder and changes
/// nothing. The `syntax` and `check` frontend
/// directives in directive position refuse by name:
/// the offline podman build has no frontend to
/// select. A `#!` directive inside a continuation
/// refuses instead of guessing whether stock
/// registers it there.
fn logical_lines(text: &str) -> Result<Vec<String>, BackendError> {
    let mut escape = '\\';
    let mut escape_seen = false;
    let mut platform_seen = false;
    let mut directive_phase = true;
    let mut lines = Vec::new();
    let mut pending: Option<String> = None;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if let Some(mut joined) = pending.take() {
            if trimmed.is_empty() {
                pending = Some(joined);
                continue;
            }
            if trimmed.starts_with('#') {
                if trimmed.starts_with("#!") {
                    return Err(unsupported(
                        "docker #! directive inside a line continuation is not \
                         modelled; refusing"
                            .into(),
                    ));
                }
                pending = Some(joined);
                continue;
            }
            joined.push_str(raw);
            pending = match continuation_prefix(&joined, escape) {
                Some(prefix) => Some(prefix),
                None => {
                    lines.push(joined);
                    None
                }
            };
            continue;
        }
        if directive_phase {
            match parser_directive(raw) {
                Some(("escape", value)) => {
                    if escape_seen {
                        return Err(unsupported(
                            "docker escape parser directive repeats; refusing".into(),
                        ));
                    }
                    escape_seen = true;
                    let mut chars = value.chars();
                    escape = match (chars.next(), chars.as_str()) {
                        (Some('\\'), rest)
                            if rest.is_empty() || rest.starts_with(char::is_whitespace) =>
                        {
                            '\\'
                        }
                        (Some('`'), rest)
                            if rest.is_empty() || rest.starts_with(char::is_whitespace) =>
                        {
                            '`'
                        }
                        _ => {
                            return Err(unsupported(
                                "docker escape parser directive is not a modelled \
                                 escape character; refusing"
                                    .into(),
                            ));
                        }
                    };
                    continue;
                }
                Some(("syntax" | "check", _)) => {
                    return Err(unsupported(
                        "docker parser directive is not modelled; refusing".into(),
                    ));
                }
                // The builder's platform directive stays
                // in directive position; the plan pins
                // `--platform` from the request arch, so
                // the value judges nothing here. A
                // repeat refuses, as the builder errors
                // on it.
                Some(("platform", _)) => {
                    if platform_seen {
                        return Err(unsupported(
                            "docker platform parser directive repeats; refusing".into(),
                        ));
                    }
                    platform_seen = true;
                    continue;
                }
                _ => directive_phase = false,
            }
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if !trimmed.is_empty() {
                lines.push(trimmed.to_owned());
            }
            continue;
        }
        match continuation_prefix(raw, escape) {
            Some(prefix) => pending = Some(prefix),
            None => lines.push(raw.to_owned()),
        }
    }
    if let Some(joined) = pending {
        lines.push(joined);
    }
    Ok(lines)
}

/// The line with its continuation escape removed,
/// when it ends in the escape character after
/// trailing whitespace.
fn continuation_prefix(line: &str, escape: char) -> Option<String> {
    line.trim_end().strip_suffix(escape).map(str::to_owned)
}

/// A parser directive at the top of the file:
/// `# name=value` anchored at the line start, name
/// case-insensitive, whitespace around the name and
/// `=` permitted, as the builder reads it. A known
/// name returns its static spelling; an unknown
/// directive-shaped line returns the empty name, and
/// any other shape is a comment.
fn parser_directive(line: &str) -> Option<(&'static str, &str)> {
    let rest = line.strip_prefix('#')?.trim_start_matches([' ', '\t']);
    let (name, value) = rest.split_once('=')?;
    let name = name.trim_end_matches([' ', '\t']);
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let value = value.trim();
    for known in ["escape", "syntax", "check", "platform"] {
        if name.eq_ignore_ascii_case(known) {
            return Some((known, value));
        }
    }
    Some(("", value))
}

fn parse_docker(
    text: &str,
    scheduler_release: Option<&str>,
    dockerargs: &[String],
    flavor: Option<&str>,
) -> Result<DockerRecipe, BackendError> {
    // Stock loads dockerarg values into its
    // recipe-expansion variables, last value winning;
    // a flavour stamp overrides a dockerarg naming
    // BUILD_FLAVOR, as the plan stamps it last and
    // podman builds with it.
    let mut build_vars: ArgVars = Vec::new();
    for dockerarg in dockerargs {
        if let Some((name, value)) = parse_dockerarg(dockerarg) {
            build_vars.push((name.to_owned(), Some(value.to_owned())));
        }
    }
    if let Some(flavor) = flavor {
        build_vars.push(("BUILD_FLAVOR".to_owned(), Some(flavor.to_owned())));
    }
    let mut arg_vars: ArgVars = Vec::new();
    let mut tags = Vec::new();
    let mut base: Option<Option<BaseImage>> = None;
    let mut name = None;
    let mut version = None;
    let mut release = None;
    let mut milestone = None;
    let mut nosquash = false;
    let mut sbom_no_files_generation = false;
    let mut env_carriers: Vec<EnvCarrier> = Vec::new();
    for line in logical_lines(text)? {
        let line = line.trim();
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
                "SbomNoFilesGeneration" => {
                    // Stock matches the bare directive
                    // only and silently ignores a value;
                    // refusing the valued shape naming the
                    // directive is the fail-closed
                    // divergence. Repeating the bare
                    // directive is idempotent, as stock.
                    if !value.is_empty() {
                        return Err(unsupported(
                            "docker #!SbomNoFilesGeneration directive carries a \
                             value; refusing instead of ignoring it"
                                .into(),
                        ));
                    }
                    sbom_no_files_generation = true;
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
            continue;
        }
        let (instruction, rest) = match line.split_once(char::is_whitespace) {
            Some((head, tail)) => (head, tail.trim()),
            None => (line, ""),
        };
        match instruction.to_ascii_uppercase().as_str() {
            "ARG" if base.is_none() => {
                // Pre-FROM ARG declarations are the
                // only variables FROM expands, as
                // stock carries them in its meta
                // variables; an ARG after FROM is
                // podman's business and stays ignored
                // here. The dockerarg value wins over
                // the default, as stock judges it.
                if rest.is_empty() {
                    return Err(unsupported(
                        "docker ARG carries no variable; refusing".into(),
                    ));
                }
                let mut line_names: Vec<&str> = Vec::new();
                for token in rest.split_whitespace() {
                    let (name, default) = match token.split_once('=') {
                        Some((name, default)) => (name, Some(default)),
                        None => (token, None),
                    };
                    // Stock pre-expands every token of
                    // the line against prior variables,
                    // so a same-line cross-reference
                    // declares a different base than
                    // the sequential build; refuse it
                    // instead of judging either way.
                    if let Some(default) = default
                        && default.split('$').skip(1).any(|tail| {
                            let tail = tail.strip_prefix('{').unwrap_or(tail);
                            let end = tail
                                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                                .unwrap_or(tail.len());
                            line_names.contains(&&tail[..end])
                        })
                    {
                        return Err(unsupported(
                            "docker ARG same-line cross-reference is not modelled; \
                             refusing"
                                .into(),
                        ));
                    }
                    line_names.push(name);
                    if !valid_arg_name(name) {
                        return Err(unsupported(
                            "docker ARG variable name is not modelled; refusing".into(),
                        ));
                    }
                    let value = match arg_value(&build_vars, name) {
                        Some(value) => value.clone(),
                        None => match default {
                            Some(default) => Some(expand_from(default, &arg_vars)?),
                            None => arg_value(&arg_vars, name).cloned().flatten(),
                        },
                    };
                    env_carriers.push(EnvCarrier {
                        name: name.to_owned(),
                        value: value.clone(),
                        kind: "ARG",
                        unparsable: false,
                    });
                    arg_vars.push((name.to_owned(), value));
                }
            }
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
                let reference = expand_from(reference, &arg_vars)?;
                if reference.is_empty() {
                    return Err(unsupported(
                        "docker FROM expands to no base image; refusing".into(),
                    ));
                }
                base = Some(if reference == "scratch" {
                    None
                } else {
                    Some(parse_base_image(&reference)?)
                });
            }
            "ARG" => {
                // An ARG after FROM is podman's for the
                // build; its declared carriers are
                // collected for the reproducible profile
                // judge, effective value judged: a
                // dockerarg value wins over the default,
                // as podman resolves it.
                match env_tokens(rest) {
                    Some(tokens) if !tokens.is_empty() => {
                        for token in tokens {
                            let (name, default) = match token.split_once('=') {
                                Some((name, default)) => (name, Some(default.to_owned())),
                                None => (token.as_str(), None),
                            };
                            let value = match arg_value(&build_vars, name) {
                                Some(value) => value.clone(),
                                None => default,
                            };
                            env_carriers.push(EnvCarrier {
                                name: name.to_owned(),
                                value,
                                kind: "ARG",
                                unparsable: false,
                            });
                        }
                    }
                    _ => env_carriers.push(EnvCarrier {
                        name: String::new(),
                        value: None,
                        kind: "ARG",
                        unparsable: true,
                    }),
                }
            }
            "ENV" => {
                env_carriers.extend(env_instruction_carriers(rest));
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
                // Leading flags reaching outside the
                // modelled offline build (mounts,
                // network, host secrets or ssh agents,
                // security entitlements, devices) refuse
                // by name instead of reaching podman
                // unjudged. Only flag position before the
                // command judges, exact flag or
                // flag=value: a command argument spelling
                // the same words is the command's own.
                if rest
                    .split_whitespace()
                    .take_while(|token| token.starts_with("--"))
                    .any(|token| {
                        [
                            "--mount",
                            "--network",
                            "--secret",
                            "--ssh",
                            "--security",
                            "--device",
                        ]
                        .iter()
                        .any(|flag| {
                            token == *flag
                                || token
                                    .strip_prefix(flag)
                                    .is_some_and(|rest| rest.starts_with('='))
                        })
                    })
                {
                    return Err(unsupported(
                        "docker RUN mount/network/secret/ssh/security/device flag is not modelled; refusing"
                            .into(),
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
        sbom_no_files_generation,
        env_carriers,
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

/// OCI platform for a target arch. The plan pins
/// it always: without `--platform` podman builds the host
/// architecture, so a cross target would silently
/// produce a host-arch image. An arch with no OCI
/// platform refuses instead of building native.
fn platform(arch: &str) -> Result<&'static str, BackendError> {
    match arch {
        "x86_64" => Ok("linux/amd64"),
        "aarch64" => Ok("linux/arm64"),
        "ppc64le" => Ok("linux/ppc64le"),
        "s390x" => Ok("linux/s390x"),
        "riscv64" => Ok("linux/riscv64"),
        "i586" | "i686" => Ok("linux/386"),
        "armv6l" | "armv6hl" => Ok("linux/arm/v6"),
        "armv7l" | "armv7hl" | "armhf" => Ok("linux/arm/v7"),
        "loongarch64" => Ok("linux/loong64"),
        other => Err(unsupported(format!(
            "docker target arch {other} has no OCI platform; refusing"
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

/// The docker-consumed buildflags judged whole from
/// the `buildflags` distro setting: every flag
/// validates under the docker policy (scheduler flags
/// pass, unknown or unmodelled flags refuse naming
/// the flag), then the modelled shapes extract in
/// config order. A setting other than `buildflags`
/// refuses naming the key. The OBS adapter retains
/// the whole buildflags list as the applied setting,
/// so the list judges whole here at init, declare,
/// and plan; a direct request judges the same way.
struct DockerBuildFlags {
    dockerargs: Vec<String>,
    sbom_formats: Vec<String>,
}

fn docker_buildflags(request: &BuildRequest) -> Result<DockerBuildFlags, BackendError> {
    validate_distro_settings(request, &["buildflags"])?;
    let values: &[String] = request
        .distro()
        .settings()
        .get("buildflags")
        .map_or(&[], Vec::as_slice);
    validate_buildflags(
        values,
        BuildflagPolicy::docker(),
        BuildflagContext {
            package: package_identity(request.metadata().package(), request.metadata().disturl()),
            ..Default::default()
        },
    )?;
    // Extraction judges the dockerarg shapes again so
    // it never trusts a caller-side validation.
    let dockerargs = docker_build_args(values)?;
    let mut sbom_formats: Vec<String> = Vec::new();
    for flag in values {
        if let Some(format) = flag.strip_prefix("sbom:")
            && !sbom_formats.iter().any(|seen| seen == format)
        {
            sbom_formats.push(format.to_owned());
        }
    }
    // Stock generates one SBOM per format, `sort -u`.
    sbom_formats.sort();
    // Generation reads the dist config the request
    // names; without it there is no config to generate
    // against, and with no requested format the config
    // would drop silently. Both refuse by name.
    match (sbom_formats.is_empty(), request.sbom()) {
        (false, None) => {
            return Err(unsupported(
                "docker sbom generation requires the sbom dist/configdir in the \
                 request; refusing instead of generating against a guessed config"
                    .into(),
            ));
        }
        (true, Some(_)) => {
            return Err(unsupported(
                "request sbom dist/configdir carries no sbom:<format> buildflag \
                 requesting generation; refusing instead of dropping it"
                    .into(),
            ));
        }
        _ => {}
    }
    Ok(DockerBuildFlags {
        dockerargs,
        sbom_formats,
    })
}

/// The package-list sidecar shapes the staged sources
/// carry: stock writes `.pkgsummaries` when package
/// summaries are enabled (the request field or the
/// staged `repos/.pkgsummaries` marker, judged by the
/// shared helper as stock `test -e` judges the
/// marker), and copies `repos/UPLOAD/packages` instead
/// of introspecting when the build uploaded one. Both
/// shapes judge at the stock sources root
/// (`SOURCES/repos/...`), never beside a subdir
/// recipe. The enablement shape is modelled; the
/// UPLOAD copy shape refuses by name instead of
/// silently introspecting over it (the `obs_pkg_mgr`
/// shapes creating it refuse at parse).
fn pkgsummaries_requested(request: &BuildRequest) -> Result<bool, BackendError> {
    if request.sources().join("repos/UPLOAD/packages").exists() {
        return Err(unsupported(
            "docker repos/UPLOAD/packages copy shape is not modelled; refusing \
             instead of introspecting over it"
                .into(),
        ));
    }
    package_summaries_enabled(request, "docker")
}

/// The `.packages`/`.basepackages`/`.pkgsummaries`
/// introspection as a typed operation run as the
/// build user (host tools and sidecars carry that
/// identity, as stock), modelled on the
/// stock `create_container_package_list` shape: skopeo
/// through the saved archive's transport to OCI, umoci
/// unpack rootless, `rpm -qa` with the stock query
/// formats, chrooting into the image rpm inside a
/// nested user namespace when it carries one and
/// falling back to the host rpm over the unpacked
/// rootfs. The query lines parse into machine JSON
/// package records and render back to the stock
/// sidecar shape.
fn packages_step(
    transport: &'static str,
    archive: &std::path::Path,
    packages: &std::path::Path,
    base: Option<(&std::path::Path, &std::path::Path)>,
    summaries: Option<&std::path::Path>,
) -> Result<Step, BackendError> {
    let job = |archive: &std::path::Path,
               transport: &str,
               query: PackageQuery,
               output: &std::path::Path|
     -> Result<PackageListJob, BackendError> {
        Ok(PackageListJob {
            source: PackageSource::Archive {
                archive: workdir(archive)?,
                transport: transport.to_owned(),
            },
            query,
            output: Some(workdir(output)?),
            rootless: true,
            nested_chroot: true,
        })
    };
    let mut jobs = vec![job(archive, transport, PackageQuery::Packages, packages)?];
    if let Some((base_archive, basepackages)) = base {
        jobs.push(job(
            base_archive,
            "docker-archive",
            PackageQuery::Packages,
            basepackages,
        )?);
    }
    if let Some(summaries) = summaries {
        jobs.push(job(archive, transport, PackageQuery::Summaries, summaries)?);
    }
    operation_step_as(
        "docker-packages",
        ImageOperation::PackageLists { jobs },
        RunAs::BuildUser,
    )
}

/// The SBOM generation as a typed operation run as
/// the build user, as the previous host step did: one
/// `generate_sbom` run per requested format over the
/// saved archive in stock argv shape, the document
/// parsed as a JSON record before it publishes to the
/// sidecar. Host execution, as stock runs generation
/// host-side. The caller judged the request carries
/// the SBOM config (`docker_buildflags`).
fn sbom_step(
    request: &BuildRequest,
    recipe: &DockerRecipe,
    archive_flag: &'static str,
    archive: &std::path::Path,
    outputs: &[(String, std::path::PathBuf)],
) -> Result<Step, BackendError> {
    let sbom = request
        .sbom()
        .expect("docker_buildflags judged the sbom config present");
    let mut typed_outputs = Vec::new();
    for (format, out) in outputs {
        typed_outputs.push((format.clone(), workdir(out)?));
    }
    Ok(operation_step_as(
        "docker-sbom",
        ImageOperation::SbomGenerate {
            target: SbomTarget::Archive {
                archive: workdir(archive)?,
                archive_flag: archive_flag.to_owned(),
                outputs: typed_outputs,
            },
            spec: SbomSpec {
                dist: Some(sbom.dist().to_owned()),
                configdir: Some(sbom.configdir().to_string_lossy().into_owned()),
                arch: Some(request.arch().to_owned()),
                vcs: request.metadata().vcs().map(str::to_owned),
                disturl: request.metadata().disturl().map(str::to_owned),
                buildtime: buildtime_stamp(request)?,
                no_files_generation: recipe.sbom_no_files_generation,
                formats: outputs.iter().map(|(format, _)| format.clone()).collect(),
                exclusive: false,
            },
        },
        RunAs::BuildUser,
    )?
    .with_host(true))
}

fn declaration(
    request: &BuildRequest,
    recipe: &DockerRecipe,
    flavor: Option<&str>,
    pkgsummaries: bool,
    sbom_formats: &[String],
) -> Result<Declaration, BackendError> {
    let stem = artifact_stem(request, recipe, flavor)?;
    let mut outputs = vec![
        Output {
            name: format!("{stem}.tar"),
            kind: "container-image".into(),
            name_is_placeholder: false,
        },
        Output {
            name: format!("{stem}.containerinfo"),
            kind: "containerinfo".into(),
            name_is_placeholder: false,
        },
        Output {
            name: format!("{stem}.packages"),
            kind: "packages".into(),
            name_is_placeholder: false,
        },
    ];
    if recipe.base.is_some() {
        outputs.push(Output {
            name: format!("{stem}.basepackages"),
            kind: "basepackages".into(),
            name_is_placeholder: false,
        });
    }
    if pkgsummaries {
        outputs.push(Output {
            name: format!("{stem}.pkgsummaries"),
            kind: "pkgsummaries".into(),
            name_is_placeholder: false,
        });
    }
    for format in sbom_formats {
        outputs.push(Output {
            name: sbom_file_name(&stem, format).map_err(|error| unsupported(error.to_string()))?,
            kind: "sbom".into(),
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
        ..Default::default()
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
/// `:latest`, buildtime the judged epoch under the
/// reproducible profile, else request metadata, else
/// the current time as stock stamps it, disturl from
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
    // Under the reproducible profile the generated
    // metadata timestamp is the judged epoch, never
    // wall time or a differing metadata stamp.
    let buildtime = match buildtime_stamp(request)? {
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

/// The buildtime stamp the containerinfo and SBOM
/// writers carry: the judged epoch (declared, or a
/// container-timestamp flag alone as stock stamps it),
/// else the scheduler metadata stamp, else empty for
/// the SBOM writer and wall time for the containerinfo
/// document stock stamps at build time.
fn buildtime_stamp(request: &BuildRequest) -> Result<Option<u64>, BackendError> {
    Ok(docker_timestamp(request)?.or_else(|| request.metadata().buildtime()))
}

/// The epoch the plan stamps as podman
/// `--timestamp=<epoch>`, judged whole at every
/// boundary. A declared `source_date_epoch` arms the
/// reproducible profile and stamps itself whether or
/// not the `container-timestamp` flag travels; a flag
/// naming the same epoch (numeric or `scm`) agrees, a
/// flag naming a different epoch refuses instead of
/// picking a winner between present inputs, and a
/// `source_date_epoch` flag with no declared epoch
/// refuses instead of stock warn-and-continue. Without
/// a declared epoch the flag alone stamps as stock,
/// and no flag stamps nothing.
fn docker_timestamp(request: &BuildRequest) -> Result<Option<u64>, BackendError> {
    let flag = container_timestamp_flag(request, BuildflagPolicy::docker())?;
    let declared = request.source_date_epoch();
    let flagged = match flag {
        None => None,
        Some(ContainerTimestamp::Epoch(epoch)) => Some(epoch),
        Some(ContainerTimestamp::Scm) => Some(scm_timestamp(request)?),
        Some(ContainerTimestamp::SourceDateEpoch) => Some(declared.ok_or_else(|| {
            unsupported(
                "buildflag container-timestamp:source_date_epoch has no \
                 source_date_epoch on the request; refusing instead of \
                 building unpinned"
                    .into(),
            )
        })?),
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

/// The docker reproducible profile environment for
/// every plan step, when an epoch is declared. Without
/// a declared epoch the map is empty and no profile is
/// invented.
fn reproducible_step_env(
    request: &BuildRequest,
) -> Result<std::collections::BTreeMap<String, StepText>, BackendError> {
    match request.source_date_epoch() {
        Some(epoch) => Ok(
            buildcrab_core::reproducible::docker_profile_environment(epoch)
                .map_err(|error| unsupported(error.to_string()))?
                .into_iter()
                .map(|(key, value)| (key, value.into()))
                .collect(),
        ),
        None => Ok(std::collections::BTreeMap::new()),
    }
}

/// Judge a `dockerarg:` naming `SOURCE_DATE_EPOCH`
/// beside a stamped `--timestamp`: podman refuses the
/// pair as ambiguous (probed, at any value), so the
/// shape refuses at the boundary naming the carrier
/// instead of failing the build step. Judged whenever
/// a timestamp stamps, declared epoch or flag alone.
fn judge_timestamp_dockerarg(
    request: &BuildRequest,
    dockerargs: &[String],
) -> Result<(), BackendError> {
    if docker_timestamp(request)?.is_none() {
        return Ok(());
    }
    for dockerarg in dockerargs {
        if let Some((name, _)) = parse_dockerarg(dockerarg)
            && name == "SOURCE_DATE_EPOCH"
        {
            return Err(unsupported(
                "docker dockerarg SOURCE_DATE_EPOCH beside the stamped \
                 container timestamp is ambiguous to podman; refusing \
                 instead of failing the build step"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// Judge the declared environment carriers against the
/// reproducible profile, flatpak-manifest style: a
/// recipe `ENV` entry, `ARG` declaration, or
/// `dockerarg:` naming a canonical profile key with a
/// value other than the profile value refuses naming
/// the key and carrier, instead of the `--env` stamp
/// silently overriding a declared value; a consistent
/// value and a valueless `ARG` (which the stamp fills)
/// pass, a non-canonical key is the recipe's own
/// environment and passes, and an expansion-valued or
/// unparsable carrier cannot be judged and fails
/// closed. Epoch-less, nothing judges and the recipe
/// shape stays stock.
fn judge_profile_carriers(
    request: &BuildRequest,
    recipe: &DockerRecipe,
    dockerargs: &[String],
) -> Result<(), BackendError> {
    let Some(epoch) = request.source_date_epoch() else {
        return Ok(());
    };
    let profile = buildcrab_core::reproducible::docker_profile_environment(epoch)
        .map_err(|error| unsupported(error.to_string()))?;
    let judge = |name: &str, value: Option<&str>, kind: &str| -> Result<(), BackendError> {
        let Some(expected) = profile.get(name) else {
            return Ok(());
        };
        match value {
            None => Ok(()),
            Some(value) if value.contains('$') => Err(unsupported(format!(
                "docker {kind} {name} carries an expansion value that \
                 cannot be judged against the reproducible profile; \
                 refusing instead of building stamped reproducible \
                 with an unjudged override"
            ))),
            Some(value) if value != expected => Err(unsupported(format!(
                "docker {kind} {name} is inconsistent with the \
                 reproducible profile value {expected:?}; refusing \
                 instead of building stamped reproducible with an \
                 override"
            ))),
            Some(_) => Ok(()),
        }
    };
    for dockerarg in dockerargs {
        if let Some((name, value)) = parse_dockerarg(dockerarg) {
            judge(name, Some(value), "dockerarg")?;
        }
    }
    for carrier in &recipe.env_carriers {
        // A valueless ARG naming a predefined proxy
        // variable takes the host environment value into
        // RUN (probed), an unjudged host transfer like
        // flatpak secret-env; a declared default or
        // dockerarg value is a declared input and
        // passes, as does a recipe ENV entry.
        if carrier.kind == "ARG"
            && carrier.value.is_none()
            && matches!(
                carrier.name.as_str(),
                "HTTP_PROXY"
                    | "HTTPS_PROXY"
                    | "FTP_PROXY"
                    | "NO_PROXY"
                    | "http_proxy"
                    | "https_proxy"
                    | "ftp_proxy"
                    | "no_proxy"
            )
        {
            return Err(unsupported(format!(
                "docker ARG {} transfers a predefined proxy variable \
                 from the host environment; refusing instead of \
                 building stamped reproducible with an unjudged \
                 host transfer",
                carrier.name
            )));
        }
        if carrier.unparsable {
            return Err(unsupported(format!(
                "docker {} carrier shape cannot be judged against the \
                 reproducible profile; refusing instead of building \
                 stamped reproducible with an unjudged override",
                carrier.kind
            )));
        }
        judge(&carrier.name, carrier.value.as_deref(), carrier.kind)?;
    }
    Ok(())
}

/// The archive pin as a typed operation under a
/// declared epoch, run after the save/push step and
/// before the sidecars introspect the archive. A
/// non-gzip OCI archive retars with member order
/// sorted, owners zeroed, modes pinned, and member
/// mtimes at the epoch; a gzip docker archive's save
/// already zeroes member mtimes, so only the archive
/// file pins mode 0644 and the epoch mtime. An archive
/// shape that cannot retar (a symlink, a non-regular
/// or hardlinked file, an unmodelled wrapper) pins as
/// found instead, recorded as a skipped-as-found
/// archive-pin record, so the wrapper bytes can remain
/// unchanged.
fn archive_pin_step(
    archive: &std::path::Path,
    epoch: u64,
    oci_archive: bool,
) -> Result<Step, BackendError> {
    operation_step(
        "docker-archive-pin",
        ImageOperation::ArchivePin {
            archive: workdir(archive)?,
            epoch,
            oci: oci_archive,
        },
    )
}

/// A flavor variant names `Dockerfile.<flavor>`; a
/// variant beside a plain Dockerfile, a flavor file
/// naming another variant, or a flavor file with no
/// variant at all refuses instead of building the wrong
/// flavor. The variant-less flavor file is a dispatch
/// that lost the variant: the flavour is judged from
/// the request, never silently taken from the filename.
fn judge_flavor_variant(request: &BuildRequest, name: &str) -> Result<(), BackendError> {
    match (request.variant(), name.strip_prefix("Dockerfile.")) {
        (None, None) => Ok(()),
        (Some(variant), Some(flavor)) if variant == flavor => Ok(()),
        (None, Some(flavor)) => Err(unsupported(format!(
            "docker recipe Dockerfile.{flavor} names flavor {flavor:?} but the \
             request carries no variant; refusing"
        ))),
        (Some(_), _) => Err(unsupported(
            "docker variant does not name the Dockerfile.<flavor> recipe; refusing".into(),
        )),
    }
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
        super::refuse_modulemd_sidecar(request, "docker")?;
        validate_image_init(request, "docker")?;
        let flags = docker_buildflags(request)?;
        platform(request.arch())?;
        // Judge the container timestamp whole at init:
        // a garbage flag or a missing named input refuses
        // before the root is adopted, not at plan.
        docker_timestamp(request)?;
        judge_timestamp_dockerarg(request, &flags.dockerargs)?;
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
            let name = recipe_name(request)?;
            let recipe = parse_docker(
                &read_recipe(request)?,
                request.release(),
                &flags.dockerargs,
                name.strip_prefix("Dockerfile."),
            )?;
            validate_annotation(request, &recipe)?;
        }
        if !request.dependencies().is_empty() {
            // Judge the resolved base dependency whole
            // here, before an adapter adopts the root,
            // through the same helper plan uses. With no
            // dependency resolved the recipe is not read
            // at init; plan refuses a missing base.
            recipe_inside_sources(request)?;
            let name = recipe_name(request)?;
            let recipe = parse_docker(
                &read_recipe(request)?,
                request.release(),
                &flags.dockerargs,
                name.strip_prefix("Dockerfile."),
            )?;
            staged_base_image(request, &recipe)?;
        }
        let name = recipe_name(request)?;
        judge_flavor_variant(request, &name)
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        super::refuse_modulemd_sidecar(request, "docker")?;
        let flags = docker_buildflags(request)?;
        docker_timestamp(request)?;
        judge_timestamp_dockerarg(request, &flags.dockerargs)?;
        container_formats(request)?;
        recipe_inside_sources(request)?;
        let name = recipe_name(request)?;
        judge_flavor_variant(request, &name)?;
        let recipe = parse_docker(
            &read_recipe(request)?,
            request.release(),
            &flags.dockerargs,
            name.strip_prefix("Dockerfile."),
        )?;
        judge_profile_carriers(request, &recipe, &flags.dockerargs)?;
        declaration(
            request,
            &recipe,
            name.strip_prefix("Dockerfile."),
            pkgsummaries_requested(request)?,
            &flags.sbom_formats,
        )
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        super::refuse_modulemd_sidecar(context.request(), "docker")?;
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "docker does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(request, "docker", &["buildflags"], CONTAINER_REQUEST_FIELDS)?;
        let flags = docker_buildflags(request)?;
        self.validate_init(request)?;
        recipe_inside_sources(request)?;
        let name = recipe_name(request)?;
        let flavor = name.strip_prefix("Dockerfile.");
        let recipe = parse_docker(
            &read_recipe(request)?,
            request.release(),
            &flags.dockerargs,
            flavor,
        )?;
        judge_profile_carriers(request, &recipe, &flags.dockerargs)?;
        let stem = artifact_stem(request, &recipe, flavor)?;
        let pkgsummaries = pkgsummaries_requested(request)?;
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
        for tag in &recipe.tags {
            build_args.push(StepText::literal("-t"));
            build_args.push(StepText::literal(tag.clone()));
        }
        // Stock passes each dockerarg as --build-arg in
        // config order, then stamps BUILD_FLAVOR for a
        // flavour build; duplicate build-args resolve
        // last-wins in podman (probed), so the stamp
        // overrides a dockerarg naming BUILD_FLAVOR and
        // a repeated dockerarg name keeps its last
        // value, as stock.
        for dockerarg in &flags.dockerargs {
            build_args.push(StepText::literal("--build-arg"));
            build_args.push(StepText::literal(dockerarg.clone()));
        }
        if let Some(flavor) = flavor {
            build_args.push(StepText::literal("--build-arg"));
            build_args.push(StepText::literal(format!("BUILD_FLAVOR={flavor}")));
        }
        // The judged container timestamp, stamped as
        // stock stamps it for podman; a declared epoch
        // stamps itself even with no flag, arming the
        // reproducible profile.
        if let Some(epoch) = docker_timestamp(request)? {
            build_args.push(StepText::literal(format!("--timestamp={epoch}")));
        }
        // Under a declared epoch the canonical profile
        // reaches the recipe RUN environment through
        // `--env` stamps: the one carrier that reaches
        // RUN and instruction expansion over base ENV
        // and ARG defaults (probed), where a build-arg
        // reaches only a declared ARG and an epoch
        // build-arg beside `--timestamp` refuses. The
        // final image config carries the profile in
        // its Env, the stated divergence from stock.
        if let Some(epoch) = request.source_date_epoch() {
            let profile = buildcrab_core::reproducible::docker_profile_environment(epoch)
                .map_err(|error| unsupported(error.to_string()))?;
            for (key, value) in profile {
                build_args.push(StepText::literal("--env"));
                build_args.push(StepText::literal(format!("{key}={value}")));
            }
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
        // Stock archive_format: docker beside gzip, oci
        // beside a non-gzip compression. The sidecars
        // over the saved archive follow it (packages
        // transport, SBOM archive flag); the staged base
        // archive stays docker-archive, as stock saves
        // the base container plain and passes no format.
        let (archive_transport, sbom_archive_flag) = if compression == "gzip" {
            ("docker-archive", "--container-docker-archive")
        } else {
            ("oci-archive", "--container-oci-archive")
        };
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
        if let Some(staged) = &staged_base {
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
                            StepText::root_path(workdir(staged)?),
                        ],
                    )?,
                )
                .with_nested_userns(true),
            );
        }
        steps.push(build_step);
        steps.push(save_step);
        // Under a declared epoch the saved archive pins
        // before the sidecars introspect it: the OCI
        // wrapper retars deterministic, the gzip
        // archive file pins mode and mtime.
        if let Some(epoch) = request.source_date_epoch() {
            steps.push(archive_pin_step(&archive, epoch, compression != "gzip")?);
        }
        let packages = other.join(format!("{stem}.packages"));
        let basepackages = other.join(format!("{stem}.basepackages"));
        let summaries = other.join(format!("{stem}.pkgsummaries"));
        steps.push(packages_step(
            archive_transport,
            &archive,
            &packages,
            staged_base
                .as_deref()
                .map(|staged| (staged, basepackages.as_path())),
            pkgsummaries.then_some(summaries.as_path()),
        )?);
        let mut artifact_specs = vec![
            other_artifact_spec(request, "container-image", &format!("{stem}.tar"))?,
            other_artifact_spec(request, "containerinfo", &format!("{stem}.containerinfo"))?,
            other_artifact_spec(request, "packages", &format!("{stem}.packages"))?,
        ];
        if staged_base.is_some() {
            artifact_specs.push(other_artifact_spec(
                request,
                "basepackages",
                &format!("{stem}.basepackages"),
            )?);
        }
        if pkgsummaries {
            artifact_specs.push(other_artifact_spec(
                request,
                "pkgsummaries",
                &format!("{stem}.pkgsummaries"),
            )?);
        }
        if !flags.sbom_formats.is_empty() {
            let mut sbom_outputs = Vec::new();
            for format in &flags.sbom_formats {
                let name = sbom_file_name(&stem, format)
                    .map_err(|error| unsupported(error.to_string()))?;
                // Required: the step fails closed on an
                // empty result where stock removes the
                // sidecar and succeeds, so a requested
                // SBOM is never silently absent.
                artifact_specs.push(other_artifact_spec(request, "sbom", &name)?);
                sbom_outputs.push((format.clone(), other.join(name)));
            }
            steps.push(sbom_step(
                request,
                &recipe,
                sbom_archive_flag,
                &archive,
                &sbom_outputs,
            )?);
        }
        // The reproducible profile environment travels
        // on every step, so the podman, save/push,
        // archive-pin, packages, and SBOM processes see
        // canonical values instead of ambient ones;
        // epoch-less, the map is empty and steps stay
        // stock. The build step drops SOURCE_DATE_EPOCH:
        // podman refuses `--timestamp` beside an
        // environment epoch as ambiguous (probed), so
        // the timestamp carries the epoch there and the
        // `--env` stamps carry it into RUN.
        let profile_env = reproducible_step_env(request)?;
        let steps = steps
            .into_iter()
            .map(|step| {
                let mut env = profile_env.clone();
                if step.id == "podman-build" {
                    env.remove("SOURCE_DATE_EPOCH");
                }
                step.with_env(env)
            })
            .collect();
        let plan = BuildPlan::new(
            declaration(request, &recipe, flavor, pkgsummaries, &flags.sbom_formats)?,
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
        let recipe = dir.join(name);
        std::fs::create_dir_all(recipe.parent().unwrap()).unwrap();
        std::fs::write(&recipe, text).unwrap();
        let request = super::super::test_request(name, dir.clone(), "x86_64", "openSUSE:Factory");
        (dir, request)
    }

    fn step_record(step: &Step) -> String {
        format!("{:?}", step.image_operation)
    }

    fn run_op(
        operation: &ImageOperation,
        root: &std::path::Path,
        env: std::collections::BTreeMap<String, String>,
    ) -> Result<String, String> {
        buildcrab_core::image_operation::run_image_operation(operation, root, &env)
    }

    fn posix(path: &str) -> buildcrab_core::runner::PosixPath {
        buildcrab_core::runner::PosixPath::new(path).unwrap()
    }

    #[test]
    fn declare_and_plan_model_from_scratch_with_build_tags() {
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let backend = DockerBackend::new();
        assert!(backend.claimed().is_empty());
        let declared = backend.declare(&request).unwrap();
        assert_eq!(declared.outputs[0].name, "example-app-latest.x86_64.tar");
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "podman");
        assert_eq!(plan.build_steps()[1].id, "podman-save");
    }

    #[test]
    fn line_continuations_join_before_judging() {
        // Ordinary RUN/COPY continuations are the most
        // common Dockerfile shape: logical lines join
        // before judging, comment and blank lines inside
        // a continuation drop out, a comment's trailing
        // escape does not continue it, and the escape
        // directive at the top of the file selects the
        // continuation character.
        let backend = DockerBackend::new();
        for text in [
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             COPY app \\\n    /app\nRUN echo hello \\\n    world\n",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             RUN echo hello \\\n# a comment\n\n    world\nCOPY app /app\n",
            "# comment \\\n#!BuildTag: example/app:latest\n\
             FROM scratch\nCOPY app /app\n",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             RUN echo hello \\   \n    world\nCOPY app /app\n",
            "ARG BASE=example/app:\\\nlatest\n\
             #!BuildTag: example/app:latest\nFROM $BASE\nCOPY app /app\n",
            "# escape=`\n#!BuildTag: example/app:latest\n\
             FROM scratch\nCOPY app C:\\\nRUN echo hello `\n    world\n",
            "# escape=\\\n#!BuildTag: example/app:latest\n\
             FROM scratch\nRUN echo hello \\\n    world\nCOPY app /app\n",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             # syntax=docker/dockerfile:1\nCOPY app /app\n",
            // Command arguments spelling RUN flag words
            // are the command's own, not builder flags.
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             RUN smartctl --device=ata /dev/sda\nCOPY app /app\n",
            "# platform=linux\n# escape=`\n\
             #!BuildTag: example/app:latest\nFROM scratch\n\
             RUN echo hello `\n    world\nCOPY app /app\n",
        ] {
            let (_dir, request) = request_with("Dockerfile", text);
            assert!(backend.declare(&request).is_ok(), "{text}");
        }
        let (_dir, request) = request_with(
            "Dockerfile",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             COPY app \\\n    /app\nRUN echo hello \\\n    world\n",
        );
        assert!(
            backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_ok()
        );
        // Joined lines judge whole: a refused shape split
        // across a continuation still refuses.
        for text in [
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             RUN zypper \\\n    install foo\nCOPY app /app\n",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             RUN echo \\\n    zypper install foo\nCOPY app /app\n",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             RUN zypper \\  \n    install foo\nCOPY app /app\n",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             COPY \\\n    --from=builder /x /y\n",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             RUN \\\n    --mount=type=cache echo hi\nCOPY app /app\n",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             RUN \\\n    --ssh=default echo hi\nCOPY app /app\n",
            // The syntax/check frontend directives and a
            // malformed or repeated escape directive
            // refuse by name instead of being approximated.
            "# syntax=docker/dockerfile:1\n\
             #!BuildTag: example/app:latest\nFROM scratch\nCOPY app /app\n",
            "# check=skip=JSONArgsRecommended\n\
             #!BuildTag: example/app:latest\nFROM scratch\nCOPY app /app\n",
            "# escape=x\n#!BuildTag: example/app:latest\n\
             FROM scratch\nCOPY app /app\n",
            "# escape=`\n# escape=\\\n\
             #!BuildTag: example/app:latest\nFROM scratch\nCOPY app /app\n",
            "# platform=linux\n# platform=linux\n\
             #!BuildTag: example/app:latest\nFROM scratch\nCOPY app /app\n",
            // An escape directive after the #! directives
            // is a comment to the builder, so the backtick
            // does not join the FROM line.
            "#!BuildTag: example/app:latest\n# escape=`\n\
             FROM example/app:`\nlatest\nCOPY app /app\n",
            // A #! directive inside a continuation is not
            // a modelled shape.
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             RUN echo hello \\\n#!BuildName: app\n    world\nCOPY app /app\n",
        ] {
            let (_dir, request) = request_with("Dockerfile", text);
            assert!(backend.declare(&request).is_err(), "{text}");
        }
        // An ENV carrier split across a continuation
        // judges at its joined value under a declared
        // epoch.
        let (_dir, request) = request_with(
            "Dockerfile",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             ENV TZ=\\\nUTC\nCOPY app /app\n",
        );
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        assert!(backend.declare(&request).is_ok());
        let (_dir, request) = request_with(
            "Dockerfile",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             ENV TZ=\\\nEurope/Prague\nCOPY app /app\n",
        );
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        assert!(backend.declare(&request).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn packages_falls_back_to_host_rpm() {
        // A foreign-arch image rpm cannot execute in the
        // chroot; the sidecar introspection falls back
        // to the host rpm over the unpacked rootfs, as
        // the kiwi summaries script does, instead of
        // failing the cross-platform build at the
        // sidecar. Both queries failing still fails the
        // step and leaves no sidecar.
        use std::os::unix::fs::PermissionsExt;
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.build_steps()
                .iter()
                .any(|step| step.id == "docker-packages"),
            "docker-packages step"
        );
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-docker-packages-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let stub = |name: &str, body: &str| {
            let path = bin.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        stub("skopeo", "exit 0");
        stub(
            "umoci",
            "mkdir -p \"$5/rootfs/usr/bin\"; \
             printf '%s\\n' '#!/bin/sh' \
             'case \"$*\" in *SUMMARY*) echo \"bash|(none)|5.2|1|x86_64|Shell\";; *) echo \"bash|(none)|5.2|1|x86_64|dist|GPL\";; esac' \
             > \"$5/rootfs/usr/bin/rpm\"; chmod +x \"$5/rootfs/usr/bin/rpm\"",
        );
        stub("unshare", "shift 2; exec \"$@\"");
        stub(
            "chroot",
            "root=$1; shift 2; exec \"$root/usr/bin/rpm\" \"$@\"",
        );
        stub(
            "rpm",
            "case \"$*\" in *SUMMARY*) echo 'fallback|(none)|1|1|x86_64|Host shell';; *) echo 'fallback|(none)|1|1|x86_64|dist|GPL';; esac",
        );
        let archive = dir.join("image.tar");
        std::fs::write(&archive, "archive").unwrap();
        let packages = dir.join("image.packages");
        let summaries = dir.join("image.pkgsummaries");
        let job = |query: PackageQuery, output: &str| PackageListJob {
            source: PackageSource::Archive {
                archive: posix("/image.tar"),
                transport: "docker-archive".into(),
            },
            query,
            output: Some(posix(output)),
            rootless: true,
            nested_chroot: true,
        };
        let operation = ImageOperation::PackageLists {
            jobs: vec![
                job(PackageQuery::Packages, "/image.packages"),
                job(PackageQuery::Summaries, "/image.pkgsummaries"),
            ],
        };
        let run = || {
            let mut env = std::collections::BTreeMap::new();
            env.insert(
                "PATH".to_owned(),
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            );
            run_op(&operation, &dir, env)
        };
        // The image rpm answers when it can execute.
        let out = run();
        assert!(out.is_ok(), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(&packages).unwrap(),
            "bash|(none)|5.2|1|x86_64|dist|GPL\n"
        );
        assert_eq!(
            std::fs::read_to_string(&summaries).unwrap(),
            "bash|(none)|5.2|1|x86_64|Shell\n"
        );
        // A chroot that cannot execute the image rpm
        // (foreign arch) falls back to the host rpm for
        // every sidecar the step introspects.
        stub("chroot", "exit 127");
        let out = run();
        assert!(out.is_ok(), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(&packages).unwrap(),
            "fallback|(none)|1|1|x86_64|dist|GPL\n"
        );
        assert_eq!(
            std::fs::read_to_string(&summaries).unwrap(),
            "fallback|(none)|1|1|x86_64|Host shell\n"
        );
        // Both queries failing fails the step and leaves
        // no sidecar behind.
        stub("rpm", "exit 1");
        std::fs::remove_file(&packages).unwrap();
        let out = run();
        assert!(out.is_err(), "both rpm queries failing must fail");
        assert!(!packages.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn package_summaries_enablement_generates_sidecar() {
        // Stock writes <stem>.pkgsummaries when summaries
        // are enabled; generation is modelled, so
        // enablement (field or staged marker) declares
        // the sidecar instead of refusing or dropping it.
        let (dir, request) = request_with("Dockerfile", RECIPE);
        let backend = DockerBackend::new();
        let enabled = request.clone().with_package_summaries(true);
        assert!(backend.validate_init(&enabled).is_ok());
        for declared in [
            backend.declare(&enabled).unwrap(),
            backend
                .plan(&PlanContext::new(&enabled, ExecutionMode::EngineRoot))
                .unwrap()
                .declaration()
                .clone(),
        ] {
            assert!(
                declared
                    .outputs
                    .iter()
                    .any(|output| output.name.ends_with(".pkgsummaries")),
                "field enablement declares pkgsummaries: {:?}",
                declared.outputs
            );
        }
        std::fs::create_dir_all(dir.join("repos")).unwrap();
        std::fs::write(dir.join("repos/.pkgsummaries"), "").unwrap();
        assert!(
            backend
                .declare(&request)
                .unwrap()
                .outputs
                .iter()
                .any(|output| output.name.ends_with(".pkgsummaries")),
            "marker enablement declares pkgsummaries"
        );
        #[cfg(unix)]
        {
            // A dangling marker is stock test -e false:
            // summaries stay off and the build declares.
            std::fs::remove_file(dir.join("repos/.pkgsummaries")).unwrap();
            std::os::unix::fs::symlink("missing", dir.join("repos/.pkgsummaries")).unwrap();
            assert!(backend.declare(&request).is_ok());
            // A marker escaping the staged sources refuses.
            std::fs::remove_file(dir.join("repos/.pkgsummaries")).unwrap();
            let outside = dir.with_extension("outside");
            std::fs::write(&outside, "").unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("repos/.pkgsummaries")).unwrap();
            let error = backend.declare(&request).unwrap_err();
            assert!(error.to_string().contains("pkgsummaries"), "{error}");
            let _ = std::fs::remove_file(&outside);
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
        // A flavour recipe with no variant is a dispatch
        // that lost the variant: refuse naming the flavour
        // at init and in declare, never build it silently.
        let error = backend.validate_init(&request).unwrap_err();
        assert!(error.to_string().contains("extra"), "{error}");
        let error = backend.declare(&request).unwrap_err();
        assert!(error.to_string().contains("extra"), "{error}");
        let matched = request.clone().with_variant("extra").unwrap();
        assert!(backend.declare(&matched).is_ok());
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
        // A typed epoch beside a flag naming a different
        // epoch refuses: present inputs that disagree
        // never pick a winner.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(request, &["container-timestamp:123"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        assert!(DockerBackend::new().validate_init(&request).is_err());
        assert!(DockerBackend::new().declare(&request).is_err());
        assert!(
            DockerBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_err()
        );
    }

    #[test]
    fn declared_epoch_arms_reproducible_profile_without_flag() {
        // A typed epoch alone arms the profile: the
        // timestamp stamps without the buildflag, every
        // step (load and SBOM included) carries the
        // canonical environment with the compression
        // thread count pinned, and the containerinfo and
        // SBOM buildtime stamps are the epoch, not wall
        // time or a differing metadata stamp.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let backend = DockerBackend::new();
        assert!(backend.validate_init(&request).is_ok());
        assert!(backend.declare(&request).is_ok());
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            build_args(&request)
                .iter()
                .any(|arg| arg == "--timestamp=1767225600"),
            "{:?}",
            build_args(&request)
        );
        let profile: std::collections::BTreeMap<String, StepText> =
            buildcrab_core::reproducible::docker_profile_environment(1_767_225_600)
                .unwrap()
                .into_iter()
                .map(|(key, value)| (key, value.into()))
                .collect();
        assert_eq!(profile["GOMAXPROCS"].to_string(), "1");
        assert_eq!(profile["SOURCE_DATE_EPOCH"].to_string(), "1767225600");
        assert_eq!(profile["TZ"].to_string(), "UTC");
        for step in plan.build_steps() {
            if step.id == "podman-build" {
                // The build step environment drops the
                // epoch podman refuses beside
                // `--timestamp`; the timestamp and the
                // `--env` stamps carry it.
                let mut expected = profile.clone();
                expected.remove("SOURCE_DATE_EPOCH");
                assert_eq!(step.env, expected, "step {}", step.id);
            } else {
                assert_eq!(step.env, profile, "step {}", step.id);
            }
        }
        let containerinfo = &plan.config_files()[0].contents;
        assert!(
            containerinfo.contains("\"buildtime\" : 1767225600"),
            "{containerinfo}"
        );
        // The load and SBOM steps carry the profile
        // directly under a declared epoch, and the SBOM
        // buildtime stamp is the declared epoch over a
        // differing metadata stamp.
        let (_dir, request) = request_with("Dockerfile", BASE_RECIPE);
        let request = with_buildflags(
            request
                .with_dependencies([base_dependency()].into_iter().collect())
                .unwrap(),
            &["sbom:spdx"],
        )
        .with_sbom(
            buildcrab_core::contract::SbomConfig::new("tumbleweed", "/usr/lib/build/configs")
                .unwrap(),
        )
        .with_metadata(
            buildcrab_core::contract::BuildMetadata::default().with_buildtime(1_700_000_000),
        )
        .with_source_date_epoch(1_767_225_600)
        .unwrap();
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        for id in ["podman-load", "docker-sbom"] {
            let step = plan
                .build_steps()
                .iter()
                .find(|step| step.id == id)
                .expect(id);
            assert_eq!(step.env, profile, "step {id}");
        }
        let sbom_record = step_record(
            plan.build_steps()
                .iter()
                .find(|step| step.id == "docker-sbom")
                .expect("docker-sbom step"),
        );
        assert!(
            sbom_record.contains("buildtime: Some(1767225600)"),
            "sbom buildtime is the declared epoch: {sbom_record}"
        );
        assert!(
            !sbom_record.contains("1700000000"),
            "sbom buildtime is not the metadata stamp: {sbom_record}"
        );
        let containerinfo = &plan.config_files()[0].contents;
        assert!(
            containerinfo.contains("\"buildtime\" : 1767225600"),
            "{containerinfo}"
        );
        // A flag naming the same epoch, numeric or scm,
        // agrees with the profile and stamps as stock.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(request, &["container-timestamp:1767225600"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        assert!(DockerBackend::new().declare(&request).is_ok());
        let (dir, request) = request_with("Dockerfile", RECIPE);
        std::fs::write(
            dir.join("_scmsync.obsinfo"),
            "commit: abc\nmtime: 1767225600\n",
        )
        .unwrap();
        let request = with_buildflags(request, &["container-timestamp:scm"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        assert!(DockerBackend::new().declare(&request).is_ok());
        // An scm mtime disagreeing with the declared
        // epoch refuses.
        std::fs::write(dir.join("_scmsync.obsinfo"), "mtime: 123\n").unwrap();
        assert!(DockerBackend::new().declare(&request).is_err());
        let _ = std::fs::remove_dir_all(dir);
        // Flag epoch alone: the containerinfo and SBOM
        // buildtime stamps are the flagged epoch, not
        // wall time or a differing metadata stamp.
        let (_dir, request) = request_with("Dockerfile", BASE_RECIPE);
        let request = with_buildflags(
            request
                .with_dependencies([base_dependency()].into_iter().collect())
                .unwrap(),
            &["sbom:spdx", "container-timestamp:1767225600"],
        )
        .with_sbom(
            buildcrab_core::contract::SbomConfig::new("tumbleweed", "/usr/lib/build/configs")
                .unwrap(),
        )
        .with_metadata(
            buildcrab_core::contract::BuildMetadata::default().with_buildtime(1_700_000_000),
        );
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let containerinfo = &plan.config_files()[0].contents;
        assert!(
            containerinfo.contains("\"buildtime\" : 1767225600"),
            "containerinfo buildtime stamps the flagged epoch: {containerinfo}"
        );
        let sbom_record = step_record(
            plan.build_steps()
                .iter()
                .find(|step| step.id == "docker-sbom")
                .expect("docker-sbom step"),
        );
        assert!(
            sbom_record.contains("buildtime: Some(1767225600)"),
            "sbom buildtime is the flagged epoch: {sbom_record}"
        );
        assert!(
            !sbom_record.contains("1700000000"),
            "sbom buildtime is not the metadata stamp: {sbom_record}"
        );
        // Epoch-less stays stock: no stamp, no profile
        // environment on any step.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        for step in plan.build_steps() {
            assert!(step.env.is_empty(), "step {}", step.id);
        }
    }

    #[test]
    fn profile_stamps_canonical_run_environment_and_judges_carriers() {
        // The canonical profile reaches the recipe RUN
        // environment through podman `--env` stamps (the
        // one carrier that reaches RUN and instruction
        // expansion over base ENV and ARG defaults,
        // probed), while the build step environment
        // itself drops SOURCE_DATE_EPOCH: podman refuses
        // `--timestamp` beside an environment or
        // build-arg epoch as ambiguous (probed), so the
        // timestamp is that step's epoch carrier and
        // every other step keeps the full profile.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let build = build_args(&request);
        for stamp in [
            "SOURCE_DATE_EPOCH=1767225600",
            "TZ=UTC",
            "LC_ALL=C.UTF-8",
            "LANG=C.UTF-8",
            "HOSTNAME=reproducible",
            "PYTHONHASHSEED=0",
            "PERL_HASH_SEED=0",
            "PERL_PERTURB_KEYS=0",
            "ZERO_AR_DATE=1",
            "GOMAXPROCS=1",
        ] {
            assert!(
                build.windows(2).any(|pair| pair == ["--env", stamp]),
                "--env {stamp} in {build:?}"
            );
        }
        let profile: std::collections::BTreeMap<String, StepText> =
            buildcrab_core::reproducible::docker_profile_environment(1_767_225_600)
                .unwrap()
                .into_iter()
                .map(|(key, value)| (key, value.into()))
                .collect();
        for step in plan.build_steps() {
            if step.id == "podman-build" {
                let mut expected = profile.clone();
                expected.remove("SOURCE_DATE_EPOCH");
                assert_eq!(step.env, expected, "step {}", step.id);
            } else {
                assert_eq!(step.env, profile, "step {}", step.id);
            }
        }
        // Consistent declared carriers pass: recipe ENV,
        // ARG default, and dockerarg naming canonical
        // keys with the profile values.
        let (_dir, request) = request_with(
            "Dockerfile",
            "#!BuildTag: example/app:latest\nFROM scratch\n\
             ARG LC_ALL=C.UTF-8\nENV TZ=UTC LANG=\"C.UTF-8\"\nCOPY app /app\n",
        );
        let request = with_buildflags(request, &["dockerarg:PYTHONHASHSEED=0"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        assert!(DockerBackend::new().declare(&request).is_ok());
        assert!(
            DockerBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_ok()
        );
        // A declared carrier naming a canonical key with
        // a non-profile value refuses at declare and
        // plan instead of being silently overridden by
        // the stamp, in every carrier shape: recipe ENV
        // (pair and legacy forms), ARG default after and
        // before FROM, and dockerarg. An expansion-valued
        // canonical ENV cannot be judged and fails
        // closed. A dockerarg naming SOURCE_DATE_EPOCH
        // refuses even at the declared epoch: podman
        // refuses it beside `--timestamp` as ambiguous.
        for (text, flags) in [
            (
                "#!BuildTag: example/app:latest\nFROM scratch\nENV TZ=Europe/Prague\nCOPY app /app\n",
                &[][..],
            ),
            (
                "#!BuildTag: example/app:latest\nFROM scratch\nENV TZ Europe/Prague\nCOPY app /app\n",
                &[][..],
            ),
            (
                "#!BuildTag: example/app:latest\nFROM scratch\nARG TZ=Europe/Prague\nCOPY app /app\n",
                &[][..],
            ),
            (
                "ARG TZ=Europe/Prague\n#!BuildTag: example/app:latest\nFROM scratch\nCOPY app /app\n",
                &[][..],
            ),
            (
                "#!BuildTag: example/app:latest\nFROM scratch\nENV TZ=$ZONE\nCOPY app /app\n",
                &[][..],
            ),
            (RECIPE, &["dockerarg:TZ=Europe/Prague"][..]),
            (RECIPE, &["dockerarg:SOURCE_DATE_EPOCH=1767225600"][..]),
            (
                "#!BuildTag: example/app:latest\nFROM scratch\nARG HTTP_PROXY\nCOPY app /app\n",
                &[][..],
            ),
        ] {
            let (_dir, request) = request_with("Dockerfile", text);
            let request = with_buildflags(request, flags)
                .with_source_date_epoch(1_767_225_600)
                .unwrap();
            assert!(
                DockerBackend::new().declare(&request).is_err(),
                "{text} {flags:?}"
            );
            assert!(
                DockerBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{text} {flags:?}"
            );
        }
        // Epoch-less carriers stay stock: no stamp, no
        // judging, the recipe shape builds as declared.
        let (_dir, request) = request_with(
            "Dockerfile",
            "#!BuildTag: example/app:latest\nFROM scratch\nENV TZ=Europe/Prague\nCOPY app /app\n",
        );
        assert!(DockerBackend::new().declare(&request).is_ok());
        assert!(
            !build_args(&request).iter().any(|arg| arg == "--env"),
            "{:?}",
            build_args(&request)
        );
        // A timestamp flag alone beside a dockerarg epoch
        // is the same podman ambiguity, judged at every
        // boundary instead of failing the build step.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(
            request,
            &[
                "container-timestamp:1767225600",
                "dockerarg:SOURCE_DATE_EPOCH=1767225600",
            ],
        );
        assert!(DockerBackend::new().validate_init(&request).is_err());
        assert!(DockerBackend::new().declare(&request).is_err());
        assert!(
            DockerBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_err()
        );
    }

    #[test]
    fn profile_pins_archive_wrapper_and_file() {
        // Under the profile the saved archive is pinned
        // after the save/push step, before the sidecars
        // introspect it: a non-gzip OCI archive is
        // writer-retarred (member order sorted, owners
        // zeroed, member mtimes stamped at the epoch,
        // shape judged whole, GNU tar required) because
        // the podman push stamps wrapper mtimes with
        // wall time and ignores SOURCE_DATE_EPOCH
        // (probed); a gzip docker archive needs only the
        // file mode and mtime pinned, its members
        // already zeroed by the save.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(request, &["container-compression-format:zstd"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<&str> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(
            ids,
            [
                "podman-build",
                "podman-save",
                "docker-archive-pin",
                "docker-packages"
            ],
            "{ids:?}"
        );
        let pin = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "docker-archive-pin")
            .expect("docker-archive-pin step");
        let record = step_record(pin);
        assert!(
            record.contains("ArchivePin") && record.contains("oci: true"),
            "{record}"
        );
        // Gzip under the profile pins the file only.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let pin = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "docker-archive-pin")
            .expect("docker-archive-pin step");
        // Gzip pins the file only: no OCI retar.
        assert!(
            step_record(pin).contains("oci: false"),
            "{}",
            step_record(pin)
        );
        // Epoch-less stays stock: no pin step either way.
        for flags in [&[][..], &["container-compression-format:zstd"][..]] {
            let (_dir, request) = request_with("Dockerfile", RECIPE);
            let request = with_buildflags(request, flags);
            let plan = DockerBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            assert!(
                !plan
                    .build_steps()
                    .iter()
                    .any(|step| step.id == "docker-archive-pin"),
                "{flags:?}"
            );
        }
    }

    #[test]
    fn archive_pin_retars_perturbed_oci_archives_identical() {
        // Writer-level perturbed rerun: two OCI archives
        // with the same blobs but differing member order,
        // modes, and wall mtimes retar to identical bytes
        // under the pin operation, member mtimes stamped
        // at the epoch; other members retar as-is.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let request = with_buildflags(request, &["container-compression-format:zstd"])
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.build_steps()
                .iter()
                .any(|step| step.id == "docker-archive-pin"),
            "docker-archive-pin step"
        );
        let base = std::env::temp_dir().join(format!(
            "buildcrab-docker-pin-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let blob = "a".repeat(64);
        let mut pinned = Vec::new();
        for (index, members) in [
            vec!["blobs", "index.json", "oci-layout"],
            vec!["oci-layout", "index.json", "blobs"],
        ]
        .iter()
        .enumerate()
        {
            let tree = base.join(format!("tree{index}"));
            std::fs::create_dir_all(tree.join("blobs/sha256")).unwrap();
            std::fs::write(tree.join(format!("blobs/sha256/{blob}")), "blob-bytes").unwrap();
            std::fs::write(tree.join("index.json"), "{}").unwrap();
            std::fs::write(tree.join("oci-layout"), "{}").unwrap();
            let archive = base.join(format!("image{index}.tar"));
            let status = std::process::Command::new("tar")
                .arg("-cf")
                .arg(&archive)
                .arg("-C")
                .arg(&tree)
                .args(members)
                .status()
                .unwrap();
            assert!(status.success());
            // Perturb the file shape the pin must erase.
            let status = std::process::Command::new("touch")
                .arg("-t")
                .arg(if index == 0 {
                    "202311142213"
                } else {
                    "202311142214"
                })
                .arg(&archive)
                .status()
                .unwrap();
            assert!(status.success());
            let out = run_op(
                &ImageOperation::ArchivePin {
                    archive: posix(&format!("/image{index}.tar")),
                    epoch: 1_767_225_600,
                    oci: true,
                },
                &base,
                std::collections::BTreeMap::new(),
            );
            assert!(out.is_ok(), "pin run {index}: {out:?}");
            pinned.push(std::fs::read(&archive).unwrap());
        }
        assert_eq!(
            pinned[0], pinned[1],
            "perturbed OCI archives retar identical"
        );
        let listing = std::process::Command::new("tar")
            .arg("-tvf")
            .arg(base.join("image0.tar"))
            .output()
            .unwrap();
        let listing = String::from_utf8_lossy(&listing.stdout);
        assert!(listing.contains("2026"), "{listing}");
        assert!(!listing.contains("2023"), "{listing}");
        // An extra member retars as-is beside the OCI
        // layout.
        let tree = base.join("tree-extra");
        std::fs::create_dir_all(tree.join("blobs/sha256")).unwrap();
        std::fs::write(tree.join(format!("blobs/sha256/{blob}")), "blob-bytes").unwrap();
        std::fs::write(tree.join("index.json"), "{}").unwrap();
        std::fs::write(tree.join("oci-layout"), "{}").unwrap();
        std::fs::write(tree.join("extra.txt"), "extra").unwrap();
        let archive = base.join("extra.tar");
        let status = std::process::Command::new("tar")
            .arg("-cf")
            .arg(&archive)
            .arg("-C")
            .arg(&tree)
            .args(["blobs", "index.json", "oci-layout", "extra.txt"])
            .status()
            .unwrap();
        assert!(status.success());
        let out = run_op(
            &ImageOperation::ArchivePin {
                archive: posix("/extra.tar"),
                epoch: 1_767_225_600,
                oci: true,
            },
            &base,
            std::collections::BTreeMap::new(),
        );
        assert!(out.is_ok(), "extra member retars as-is: {out:?}");
        let _ = std::fs::remove_dir_all(&base);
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
        // stamps BUILD_FLAVOR from its variant.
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
        let request = request.with_variant("extra").unwrap();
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
    fn malformed_dockerarg_and_unconfigured_sbom_refuse_at_every_boundary() {
        // Judged whole: a malformed dockerarg refuses at
        // init, declare, and plan instead of stock
        // silently ignoring it, and an sbom buildflag
        // with no dist/configdir in the request refuses
        // instead of generating against a guessed
        // config. The refused value is not echoed.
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
                "mount/network/secret",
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
        let with_deps = request
            .with_dependencies([dependency].into_iter().collect())
            .unwrap();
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
        let resolved = request
            .with_dependencies([base_dependency()].into_iter().collect())
            .unwrap();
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
                .with_dependencies([dependency].into_iter().collect())
                .unwrap();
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
        let duplicated = request
            .with_dependencies(
                [
                    base_dependency(),
                    base_dependency().with_location("other.tar.gz").unwrap(),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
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
        // Archive, containerinfo, and the always-written
        // .packages sidecar.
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
        assert_eq!(declared.outputs[0].name, "example-app-1.2.3.x86_64-7.tar");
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

    fn build_arg_pairs(request: &BuildRequest) -> Vec<String> {
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
            .unwrap();
        let step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "podman-build")
            .unwrap();
        step.command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect()
    }

    #[test]
    fn plan_stamps_build_flavor_and_dockerargs_as_stock() {
        // Stock passes each dockerarg:NAME=value as
        // --build-arg in config order, then stamps
        // BUILD_FLAVOR=<flavor> for a flavor build;
        // podman duplicate build-args resolve last-wins
        // (probed), so the flavour stamp overrides a
        // dockerarg naming BUILD_FLAVOR. A plain
        // Dockerfile stamps no BUILD_FLAVOR.
        let (_dir, request) = request_with("Dockerfile.extra", RECIPE);
        let request = flagged(
            &request,
            &[
                "dockerarg:TARGETARCH=amd64",
                "dockerarg:BUILD_FLAVOR=dockerargval",
                "dockerarg:EMPTY=",
            ],
        )
        .with_variant("extra")
        .unwrap();
        let args = build_arg_pairs(&request);
        let pairs: Vec<&String> = args
            .windows(2)
            .filter(|pair| pair[0] == "--build-arg")
            .map(|pair| &pair[1])
            .collect();
        assert_eq!(
            pairs,
            [
                "TARGETARCH=amd64",
                "BUILD_FLAVOR=dockerargval",
                "EMPTY=",
                "BUILD_FLAVOR=extra"
            ],
            "dockerargs in order, flavour stamp last: {args:?}"
        );
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let args = build_arg_pairs(&request);
        assert!(
            !args.iter().any(|arg| arg.starts_with("BUILD_FLAVOR")),
            "no flavour, no stamp: {args:?}"
        );
    }

    #[test]
    fn malformed_dockerarg_refuses_instead_of_dropping_as_stock() {
        // Stock silently ignores a dockerarg value not
        // matching [a-zA-Z0-9_]*=*; buildcrab refuses
        // that shape naming the flag, never echoing the
        // value. Digit-start names stamp as stock
        // stamps them (pinned in the shared policy
        // test), so they are not refused here.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        for flag in [
            "dockerarg:banana",
            "dockerarg:=secret",
            "dockerarg:",
            "dockerarg",
        ] {
            let flagged = flagged(&request, &[flag]);
            let error = DockerBackend::new().validate_init(&flagged).unwrap_err();
            assert!(error.to_string().contains("dockerarg"), "{flag}: {error}");
            assert!(!error.to_string().contains("secret"), "{flag}: {error}");
            assert!(
                DockerBackend::new()
                    .plan(&PlanContext::new(&flagged, ExecutionMode::EngineRoot))
                    .is_err(),
                "{flag} must refuse at plan"
            );
        }
    }

    #[test]
    fn from_expands_dockerarg_and_arg_default_as_stock() {
        // Stock Build::Docker::parse loads dockerarg
        // values into recipe-expansion variables: a
        // pre-FROM ARG takes the dockerarg value over
        // its default, and FROM expands $NAME/${NAME}
        // (probed against installed obs-build:
        // KUBEVIRTFROM dockerarg, ARG default, and
        // dockerarg-wins all declare the expanded
        // base). A repeated dockerarg keeps its last
        // value, as stock and podman judge it.
        let declare_base = |text: &str, flags: &[&str]| {
            let (_dir, request) = request_with("Dockerfile", text);
            let request = flagged(&request, flags);
            DockerBackend::new().declare(&request).unwrap().dependencies[0].clone()
        };
        let dep = declare_base(
            "#!BuildTag: example/app:latest\nARG KUBEVIRTFROM\nFROM $KUBEVIRTFROM\n",
            &["dockerarg:KUBEVIRTFROM=opensuse/tumbleweed:latest"],
        );
        assert_eq!(dep.name, "opensuse/tumbleweed");
        assert_eq!(dep.constraint.as_deref(), Some("latest"));
        let dep = declare_base(
            "#!BuildTag: example/app:latest\nARG BASE=opensuse/leap:16.0\nFROM ${BASE}\n",
            &[],
        );
        assert_eq!(dep.name, "opensuse/leap");
        assert_eq!(dep.constraint.as_deref(), Some("16.0"));
        let dep = declare_base(
            "#!BuildTag: example/app:latest\nARG BASE=opensuse/leap:16.0\nFROM $BASE\n",
            &[
                "dockerarg:BASE=opensuse/tumbleweed:1",
                "dockerarg:BASE=opensuse/tumbleweed:2",
            ],
        );
        assert_eq!(dep.constraint.as_deref(), Some("2"));
        // ${NAME:-word} falls back when the ARG carries
        // no value, as stock expands it.
        let dep = declare_base(
            "#!BuildTag: example/app:latest\nARG TAG\nFROM opensuse/leap:${TAG:-16.0}\n",
            &[],
        );
        assert_eq!(dep.constraint.as_deref(), Some("16.0"));
        // ${NAME:+word} expands only beside a
        // non-empty value, as stock expands it.
        let dep = declare_base(
            "#!BuildTag: example/app:latest\nARG TAG=16.0\nFROM opensuse/leap${TAG:+:$TAG}\n",
            &[],
        );
        assert_eq!(dep.constraint.as_deref(), Some("16.0"));
        // A flavour recipe stamps BUILD_FLAVOR after
        // the dockerargs, so the declared base expands
        // the flavour value podman builds with, not a
        // dockerarg naming BUILD_FLAVOR.
        let (_dir, request) = request_with(
            "Dockerfile.extra",
            "#!BuildTag: example/app:latest\nARG BUILD_FLAVOR\nFROM opensuse/leap:$BUILD_FLAVOR\n",
        );
        let request = flagged(&request, &["dockerarg:BUILD_FLAVOR=wrong"])
            .with_variant("extra")
            .unwrap();
        let declared = DockerBackend::new().declare(&request).unwrap();
        assert_eq!(
            declared.dependencies[0].constraint.as_deref(),
            Some("extra")
        );
    }

    #[test]
    fn unexpandable_from_and_tag_dollar_refuse() {
        // Stock expands an undeclared or valueless
        // FROM variable to empty and declares a
        // `:latest` base (probed); that fail-open
        // shape refuses here naming the variable.
        // Stock never expands $ in #!BuildTag: (the
        // tag stays literal, probed), so a $ tag
        // refuses instead of shipping literal.
        for (text, flags, needle) in [
            (
                "#!BuildTag: example/app:latest\nFROM $NOPE\n",
                &[][..],
                "NOPE",
            ),
            (
                "#!BuildTag: example/app:latest\nFROM $BASE\n",
                &["dockerarg:BASE=opensuse/tumbleweed"][..],
                "BASE",
            ),
            (
                "#!BuildTag: example/app:latest\nFROM $BASE\nARG BASE=opensuse/leap\n",
                &[][..],
                "BASE",
            ),
            (
                "#!BuildTag: example/app:$TAG\nARG TAG=1.2\nFROM scratch\n",
                &[][..],
                "BuildTag",
            ),
            (
                "#!BuildTag: example/app:latest\nARG BASE=opensuse/leap\nFROM ${!BASE}\n",
                &[][..],
                "expansion",
            ),
            (
                "#!BuildTag: example/app:latest\nARG TAG=\nFROM opensuse/leap:$TAG\n",
                &[][..],
                "TAG",
            ),
            (
                "#!BuildTag: example/app:latest\nARG A=opensuse/leap B=$A:16.0\nFROM $B\n",
                &[][..],
                "cross-reference",
            ),
        ] {
            let (_dir, request) = request_with("Dockerfile", text);
            let request = flagged(&request, flags);
            let error = DockerBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{text}: {error}");
        }
    }

    #[test]
    fn plan_generates_packages_sidecars_by_introspection() {
        // Stock always writes <stem>.packages beside the
        // archive by introspecting the saved archive
        // (skopeo/umoci unpack, rpm -qa with the stock
        // query format), plus <stem>.basepackages from
        // the base container. The stock introspection
        // script exits 0 with an empty sidecar when
        // skopeo/umoci are missing (probed); the modelled
        // step fails closed instead.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let backend = DockerBackend::new();
        let declared = backend.declare(&request).unwrap();
        assert!(
            declared
                .outputs
                .iter()
                .any(|output| output.name.ends_with(".packages")),
            "packages output declared: {:?}",
            declared.outputs
        );
        assert!(
            !declared
                .outputs
                .iter()
                .any(|output| output.name.ends_with(".basepackages")),
            "scratch recipe declares no basepackages: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.artifact_specs()
                .iter()
                .any(|spec| spec.pattern().ends_with(".packages")),
            "packages artifact spec: {:?}",
            plan.artifact_specs()
        );
        let step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "docker-packages")
            .expect("packages introspection step");
        let record = step_record(step);
        // Typed operation shape: rootless unpack and the
        // nested-userns image-rpm chroot ride the job,
        // never a shell script on the step.
        // The operation runs in the engine process as
        // the build user for its tools and sidecars;
        // the rootless shape rides the job.
        assert_eq!(step.run_as, buildcrab_core::runner::RunAs::BuildUser);
        assert!(record.contains("PackageLists"), "{record}");
        assert!(record.contains("rootless: true"), "{record}");
        assert!(record.contains("nested_chroot: true"), "{record}");
        assert!(record.contains("query: Packages"), "{record}");
        assert!(record.contains(".tar"), "saved archive: {record}");
        assert!(record.contains(".packages"), "sidecar: {record}");
        // With a base image the basepackages sidecar
        // introspects the staged base archive.
        let (_dir, request) = request_with("Dockerfile", BASE_RECIPE);
        let resolved = request
            .with_dependencies([base_dependency()].into_iter().collect())
            .unwrap();
        let declared = backend.declare(&resolved).unwrap();
        assert!(
            declared
                .outputs
                .iter()
                .any(|output| output.name.ends_with(".basepackages")),
            "basepackages output declared: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&resolved, ExecutionMode::EngineRoot))
            .unwrap();
        let step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "docker-packages")
            .expect("packages introspection step");
        let record = step_record(step);
        assert!(
            record.contains("deps/0-base.tar"),
            "staged base archive introspected: {record}"
        );
        assert!(
            record.contains(".basepackages"),
            "basepackages sidecar written: {record}"
        );
    }

    #[test]
    fn pkgsummaries_marker_and_upload_shape_judged() {
        // Stock writes <stem>.pkgsummaries when the
        // repos/.pkgsummaries marker is present, and
        // copies UPLOAD/packages instead of introspecting
        // when the build uploaded one. The marker shape
        // is modelled; the UPLOAD copy shape refuses by
        // name (the obs_pkg_mgr shapes creating it
        // already refuse).
        let (dir, request) = request_with("Dockerfile", RECIPE);
        std::fs::create_dir_all(dir.join("repos")).unwrap();
        std::fs::write(dir.join("repos/.pkgsummaries"), "").unwrap();
        let backend = DockerBackend::new();
        let declared = backend.declare(&request).unwrap();
        assert!(
            declared
                .outputs
                .iter()
                .any(|output| output.name.ends_with(".pkgsummaries")),
            "pkgsummaries output declared: {:?}",
            declared.outputs
        );
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "docker-packages")
            .expect("packages introspection step");
        let record = step_record(step);
        assert!(
            record.contains("query: Summaries"),
            "stock summaries query: {record}"
        );
        assert!(
            record.contains(".pkgsummaries"),
            "pkgsummaries sidecar written: {record}"
        );
        // A marker symlink escaping the staged sources
        // refuses instead of being followed. Unix-only:
        // the symlink shape has no Windows spelling, and
        // the remaining assertions stay cross-platform.
        #[cfg(unix)]
        {
            std::fs::remove_file(dir.join("repos/.pkgsummaries")).unwrap();
            let outside = dir.with_extension("outside");
            std::fs::write(&outside, "").unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("repos/.pkgsummaries")).unwrap();
            let error = backend.declare(&request).unwrap_err();
            assert!(error.to_string().contains(".pkgsummaries"), "{error}");
            let _ = std::fs::remove_file(&outside);
            std::fs::remove_file(dir.join("repos/.pkgsummaries")).unwrap();
        }
        std::fs::write(dir.join("repos/.pkgsummaries"), "").unwrap();
        std::fs::create_dir_all(dir.join("repos/UPLOAD")).unwrap();
        std::fs::write(dir.join("repos/UPLOAD/packages"), "demo|1\n").unwrap();
        let error = backend.declare(&request).unwrap_err();
        assert!(error.to_string().contains("UPLOAD"), "{error}");
        assert!(
            backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_err(),
            "UPLOAD shape must refuse at plan"
        );
        // Stock judges the UPLOAD shape at the sources
        // root (SOURCES/repos/UPLOAD/packages), the same
        // root as the .pkgsummaries marker, not beside
        // the recipe: a subdir recipe with a non-stock
        // sub/repos/UPLOAD/packages declares, and the
        // stock-root shape refuses at declare and plan.
        let (dir, request) = request_with("sub/Dockerfile", RECIPE);
        std::fs::create_dir_all(dir.join("sub/repos/UPLOAD")).unwrap();
        std::fs::write(dir.join("sub/repos/UPLOAD/packages"), "demo|1\n").unwrap();
        assert!(
            backend.declare(&request).is_ok(),
            "non-stock subdir UPLOAD shape must not refuse"
        );
        std::fs::create_dir_all(dir.join("repos/UPLOAD")).unwrap();
        std::fs::write(dir.join("repos/UPLOAD/packages"), "demo|1\n").unwrap();
        let error = backend.declare(&request).unwrap_err();
        assert!(error.to_string().contains("UPLOAD"), "{error}");
        assert!(
            backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_err(),
            "stock-root UPLOAD shape must refuse at plan for a subdir recipe"
        );
    }

    #[test]
    fn plan_generates_sbom_sidecars_as_stock() {
        // Stock generates one SBOM per sbom:<format>
        // buildflag beside the archive via generate_sbom
        // (sort -u) with --dist/--configdir/--arch against
        // the dist config, #!SbomNoFilesGeneration passing
        // --no-files-generation, stdout to the sidecar, and
        // a generation failure failing the build. Stock
        // removes an empty result and succeeds; the step
        // fails closed instead and the artifact is
        // required, so a requested SBOM never drops
        // silently.
        let text = format!("#!SbomNoFilesGeneration\n{RECIPE}");
        let (_dir, request) = request_with("Dockerfile", &text);
        let request = flagged(
            &request,
            &["sbom:spdx", "sbom:cyclonedx", "sbom:spdx3", "sbom:spdx"],
        )
        .with_sbom(
            buildcrab_core::contract::SbomConfig::new("tumbleweed", "/usr/lib/build/configs")
                .unwrap(),
        )
        .with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_buildtime(1_700_000_000)
                .with_disturl("obs://example.invalid/demo/example-app")
                .unwrap()
                .with_vcs("https://example.invalid/demo.git")
                .unwrap(),
        );
        let backend = DockerBackend::new();
        let declared = backend.declare(&request).unwrap();
        for suffix in [".spdx.json", ".cdx.json", ".spdx3.json"] {
            assert!(
                declared
                    .outputs
                    .iter()
                    .any(|output| output.name.ends_with(suffix)),
                "sbom output {suffix} declared: {:?}",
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
                    .any(|spec| spec.pattern().ends_with(suffix) && spec.required()),
                "sbom artifact spec {suffix} required: {:?}",
                plan.artifact_specs()
            );
        }
        let step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "docker-sbom")
            .expect("sbom generation step");
        assert_eq!(step.run_as, RunAs::BuildUser);
        assert!(step.host, "stock generate_sbom runs host-side");
        let record = step_record(step);
        assert!(
            record.contains("--container-docker-archive"),
            "gzip archive flag travels: {record}"
        );
        assert!(record.contains("tumbleweed"), "dist travels: {record}");
        assert!(
            record.contains("/usr/lib/build/configs"),
            "configdir travels: {record}"
        );
        // Formats deduplicated and sorted as stock sort -u.
        assert!(
            record.contains("formats: [\"cyclonedx\", \"spdx\", \"spdx3\"]"),
            "{record}"
        );
        assert!(
            record.contains("no_files_generation: true"),
            "nofiles flag: {record}"
        );
        assert!(
            record.contains("obs://example.invalid/demo/example-app"),
            "{record}"
        );
        assert!(
            record.contains("https://example.invalid/demo.git"),
            "{record}"
        );
        assert!(record.contains("buildtime: Some(1700000000)"), "{record}");
        // No sbom flag: no step, no outputs, and the
        // bare directive alone generates nothing.
        let (_dir, request) = request_with("Dockerfile", &text);
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            !plan
                .build_steps()
                .iter()
                .any(|step| step.id == "docker-sbom"),
            "no sbom flag, no sbom step"
        );
    }

    #[test]
    fn plan_threads_archive_format_into_packages_and_sbom_sidecars() {
        // Stock build-recipe-docker sets archive_format=oci
        // exactly when container-compression-format is
        // non-gzip and passes it to both sidecars over the
        // saved archive: create_container_package_list
        // --$archive_format (skopeo oci-archive:) for
        // .packages/.pkgsummaries and generate_sbom
        // --container-${archive_format}-archive. The base
        // container is saved with plain save and passed no
        // format flag, so .basepackages stays
        // docker-archive even beside an OCI main archive.
        for (compression, transport, sbom_flag) in [
            ("gzip", "docker-archive", "--container-docker-archive"),
            ("zstd", "oci-archive", "--container-oci-archive"),
            ("zstd:chunked", "oci-archive", "--container-oci-archive"),
        ] {
            let (dir, request) = request_with("Dockerfile", BASE_RECIPE);
            std::fs::create_dir_all(dir.join("repos")).unwrap();
            std::fs::write(dir.join("repos/.pkgsummaries"), "").unwrap();
            let request = flagged(
                &request
                    .with_dependencies([base_dependency()].into_iter().collect())
                    .unwrap(),
                &[
                    &format!("container-compression-format:{compression}"),
                    "sbom:spdx",
                ],
            )
            .with_sbom(
                buildcrab_core::contract::SbomConfig::new("tumbleweed", "/usr/lib/build/configs")
                    .unwrap(),
            );
            let plan = DockerBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            let step_record_of = |id: &str| -> String {
                step_record(
                    plan.build_steps()
                        .iter()
                        .find(|step| step.id == id)
                        .unwrap_or_else(|| panic!("{id} step")),
                )
            };
            // Main and summaries introspect through the
            // travelled transport; the staged base archive
            // stays docker-archive as stock saves it. The
            // transport is asserted on the base job itself
            // (the one writing .basepackages), never on
            // the whole record: in the gzip case the main
            // job also carries docker-archive.
            let packages_step = plan
                .build_steps()
                .iter()
                .find(|step| step.id == "docker-packages")
                .expect("packages step");
            // Host introspection tools and their sidecars
            // carry the build-user identity, not the engine's.
            assert_eq!(packages_step.run_as, RunAs::BuildUser);
            let jobs = match &packages_step.image_operation {
                Some(ImageOperation::PackageLists { jobs }) => jobs,
                other => panic!("packages operation: {other:?}"),
            };
            let archive_job = |job: &PackageListJob| match &job.source {
                PackageSource::Archive { transport, .. } => Some(transport.clone()),
                PackageSource::KiwiSummaries { .. } => None,
            };
            let base_job = jobs
                .iter()
                .find(|job| {
                    job.output
                        .as_ref()
                        .is_some_and(|out| out.as_str().ends_with(".basepackages"))
                })
                .unwrap_or_else(|| panic!("{compression}: no base job in {jobs:?}"));
            assert_eq!(
                archive_job(base_job).as_deref(),
                Some("docker-archive"),
                "{compression}: base archive stays docker-archive: {base_job:?}"
            );
            assert!(
                jobs.iter()
                    .filter(|job| !std::ptr::eq(*job, base_job))
                    .all(|job| archive_job(job)
                        .is_some_and(|job_transport| job_transport == transport)),
                "{compression}: main archive transport {transport} travels: {jobs:?}"
            );
            let sbom = step_record_of("docker-sbom");
            assert!(
                sbom.contains(sbom_flag),
                "{compression}: {sbom_flag} travels: {sbom}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn malformed_sbom_shapes_refuse_by_name() {
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        for flag in ["sbom:banana", "sbom:", "sbom"] {
            let flagged = flagged(&request, &[flag]);
            let error = DockerBackend::new().validate_init(&flagged).unwrap_err();
            assert!(error.to_string().contains("sbom"), "{flag}: {error}");
            assert!(
                DockerBackend::new()
                    .plan(&PlanContext::new(&flagged, ExecutionMode::EngineRoot))
                    .is_err(),
                "{flag} must refuse at plan"
            );
        }
        // Stock silently ignores a SbomNoFilesGeneration
        // directive carrying a value; refusing it naming
        // the directive is the fail-closed divergence.
        let text = format!("#!SbomNoFilesGeneration: yes\n{RECIPE}");
        let (_dir, request) = request_with("Dockerfile", &text);
        let error = DockerBackend::new().declare(&request).unwrap_err();
        assert!(
            error.to_string().contains("SbomNoFilesGeneration"),
            "{error}"
        );
    }

    #[test]
    fn sbom_generation_without_dist_config_refuses() {
        // A requested format with no sbom dist/configdir
        // in the request refuses by name at init, declare,
        // and plan instead of generating against a guessed
        // config; a config with no requested format refuses
        // instead of dropping silently.
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let backend = DockerBackend::new();
        let flagged_request = flagged(&request, &["sbom:spdx"]);
        for error in [
            backend.validate_init(&flagged_request).unwrap_err(),
            backend.declare(&flagged_request).unwrap_err(),
            backend
                .plan(&PlanContext::new(
                    &flagged_request,
                    ExecutionMode::EngineRoot,
                ))
                .unwrap_err(),
        ] {
            assert!(error.to_string().contains("sbom"), "{error}");
            assert!(error.to_string().contains("configdir"), "{error}");
        }
        let configured = request.clone().with_sbom(
            buildcrab_core::contract::SbomConfig::new("tumbleweed", "/usr/lib/build/configs")
                .unwrap(),
        );
        let error = backend.validate_init(&configured).unwrap_err();
        assert!(error.to_string().contains("sbom"), "{error}");
        assert!(
            backend
                .plan(&PlanContext::new(&configured, ExecutionMode::EngineRoot))
                .is_err(),
            "config without a requested format must refuse at plan"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sbom_step_executes_stdout_to_artifact_and_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        // Execute the planned step script against a stub
        // generate_sbom (only the tool path is substituted):
        // stdout lands in each sidecar with the stock argv,
        // an empty result fails naming the format instead
        // of stock remove-and-succeed, and a tool failure
        // fails removing any stale sidecar.
        let text = format!("#!SbomNoFilesGeneration\n{RECIPE}");
        let (_dir, request) = request_with("Dockerfile", &text);
        let request = flagged(&request, &["sbom:spdx", "sbom:cyclonedx"]).with_sbom(
            buildcrab_core::contract::SbomConfig::new("tumbleweed", "/usr/lib/build/configs")
                .unwrap(),
        );
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let step = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "docker-sbom")
            .expect("sbom generation step");
        assert_eq!(step.run_as, RunAs::BuildUser);
        let (spec, outputs) = match step.image_operation.clone() {
            Some(ImageOperation::SbomGenerate {
                target:
                    SbomTarget::Archive {
                        archive_flag,
                        outputs,
                        ..
                    },
                spec,
            }) => {
                assert_eq!(archive_flag, "--container-docker-archive");
                (spec, outputs)
            }
            other => panic!("sbom operation: {other:?}"),
        };
        let dir =
            std::env::temp_dir().join(format!("buildcrab-docker-sbom-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let stub = dir.join("generate_sbom");
        std::fs::write(
            &stub,
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"$SBOM_STUB_LOG\"\n\
             case \"$SBOM_STUB_MODE\" in\n\
             empty) exit 0 ;;\n\
             fail) echo stub-boom >&2; exit 3 ;;\n\
             *) printf '{\"format\":\"%s\"}\\n' \"$8\" ;;\n\
             esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(spec.formats, ["cyclonedx", "spdx"]);
        let archive = dir.join("image.tar");
        std::fs::write(&archive, "archive").unwrap();
        let log = dir.join("argv.log");
        let typed_outputs: Vec<(String, buildcrab_core::runner::PosixPath)> = outputs
            .iter()
            .map(|(format, out)| {
                let name = std::path::Path::new(out.as_str())
                    .file_name()
                    .unwrap()
                    .to_string_lossy();
                (format.clone(), posix(&format!("/{name}")))
            })
            .collect();
        let run = |mode: &str| {
            let mut env = std::collections::BTreeMap::new();
            env.insert(
                "BUILDCRAB_GENERATE_SBOM".to_owned(),
                stub.to_string_lossy().into_owned(),
            );
            env.insert(
                "SBOM_STUB_LOG".to_owned(),
                log.to_string_lossy().into_owned(),
            );
            env.insert("SBOM_STUB_MODE".to_owned(), mode.to_owned());
            run_op(
                &ImageOperation::SbomGenerate {
                    target: SbomTarget::Archive {
                        archive: posix("/image.tar"),
                        archive_flag: "--container-docker-archive".into(),
                        outputs: typed_outputs.clone(),
                    },
                    spec: spec.clone(),
                },
                &dir,
                env,
            )
        };
        let sidecars: Vec<std::path::PathBuf> = typed_outputs
            .iter()
            .map(|(_, out)| dir.join(out.relative()))
            .collect();
        assert_eq!(sidecars.len(), 2);
        let out = run("ok");
        assert!(out.is_ok(), "{out:?}");
        for (sidecar, format) in sidecars.iter().zip(["cyclonedx", "spdx"]) {
            assert_eq!(
                std::fs::read_to_string(sidecar).unwrap(),
                format!("{{\"format\":\"{format}\"}}\n"),
                "{sidecar:?}"
            );
            // The sidecar carries the stock redirect
            // mode (0666 & ~umask).
            assert_eq!(
                std::fs::metadata(sidecar).unwrap().permissions().mode() & 0o777,
                0o666 & !buildcrab_core::image_operation::current_umask(),
                "{sidecar:?} mode"
            );
        }
        let argv = std::fs::read_to_string(&log).unwrap();
        for format in ["cyclonedx", "spdx"] {
            assert!(
                argv.contains(&format!(
                    "--dist tumbleweed --configdir /usr/lib/build/configs \
                     --arch x86_64 --format {format} --container-docker-archive \
                     --no-files-generation {}",
                    archive.display()
                )),
                "{format} stock argv: {argv}"
            );
        }
        // Empty stdout on exit 0 fails closed naming the
        // format; no sidecar is created.
        for sidecar in &sidecars {
            std::fs::remove_file(sidecar).unwrap();
        }
        let out = run("empty");
        assert!(out.is_err(), "empty SBOM must fail");
        assert!(
            out.as_ref().unwrap_err().contains("empty cyclonedx SBOM"),
            "{out:?}"
        );
        assert!(sidecars.iter().all(|sidecar| !sidecar.exists()));
        // Tool failure fails the step and preserves a
        // pre-existing sidecar exactly as found instead
        // of deleting the only copy.
        std::fs::write(&sidecars[0], "stale").unwrap();
        let out = run("fail");
        assert!(out.is_err(), "tool failure must fail");
        assert!(
            out.as_ref()
                .unwrap_err()
                .contains("generate_sbom failed for cyclonedx"),
            "{out:?}"
        );
        assert_eq!(std::fs::read_to_string(&sidecars[0]).unwrap(), "stale");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corpus_fixtures_declare_modelled_shapes() {
        // The corpus fixtures stay modelled shapes the
        // backend declares, Milestone included. Reading the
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
        let resolved = request
            .with_dependencies([dependency].into_iter().collect())
            .unwrap();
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
            .unwrap()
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
                .unwrap()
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
                .unwrap()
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
    fn annotation_validation_judges_expanded_from_at_init() {
        // The annotation check at init parses the recipe
        // with the same dockerargs and flavour stamp as
        // declare/plan: a FROM expanding from a dockerarg
        // (or the flavour stamp over a dockerarg naming
        // BUILD_FLAVOR) is the base the registry_refname
        // is judged against, not a valueless variable.
        let (_dir, request) = request_with(
            "Dockerfile",
            "#!BuildTag: example/app:latest\nARG BASE\nFROM $BASE\nCOPY app /app\n",
        );
        let request = flagged(
            &request,
            &["dockerarg:BASE=registry.example.invalid/base:1.2"],
        )
        .with_dependencies([base_dependency()].into_iter().collect())
        .unwrap()
        .with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_container_annotation(annotation()),
        );
        assert!(DockerBackend::new().validate_init(&request).is_ok());
        // The same expansion naming another base refuses
        // as a refname mismatch, not as an expansion
        // failure.
        let (_dir, request) = request_with(
            "Dockerfile",
            "#!BuildTag: example/app:latest\nARG BASE\nFROM $BASE\nCOPY app /app\n",
        );
        let request = flagged(
            &request,
            &["dockerarg:BASE=registry.example.invalid/other:1.2"],
        )
        .with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_container_annotation(annotation()),
        );
        let error = DockerBackend::new().validate_init(&request).unwrap_err();
        assert!(error.to_string().contains("does not match"), "{error}");
        // A flavour recipe expands BUILD_FLAVOR from the
        // stamp, overriding a dockerarg naming it.
        use buildcrab_core::contract::{AnnotationRepo, ContainerAnnotation};
        let flavour_annotation = ContainerAnnotation::new(
            vec![AnnotationRepo::new("https://example.invalid/anno/", Some(42)).unwrap()],
            Some("registry.example.invalid/base:extra".into()),
            None,
            None,
        )
        .unwrap();
        let (_dir, request) = request_with(
            "Dockerfile.extra",
            "#!BuildTag: example/app:latest\nARG BUILD_FLAVOR\nFROM registry.example.invalid/base:$BUILD_FLAVOR\nCOPY app /app\n",
        );
        let request = flagged(&request, &["dockerarg:BUILD_FLAVOR=wrong"])
            .with_variant("extra")
            .unwrap()
            .with_metadata(
                buildcrab_core::contract::BuildMetadata::default()
                    .with_container_annotation(flavour_annotation),
            );
        assert!(DockerBackend::new().validate_init(&request).is_ok());
    }

    #[test]
    fn copy_from_tab_separated_refuses() {
        let text = format!("{RECIPE}COPY --chown=root:root\t--from=build /app /app\n");
        let (_dir, request) = request_with("Dockerfile", &text);
        let error = DockerBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("--from"), "{error}");
    }
}
