//! Pure `container.containerinfo` model in stock
//! obs-build shape, plus the stock artifact file naming
//! beside it. The docker backend renders its sidecar
//! and derives its artifact stem through this module;
//! the request fields it needs (scheduler release,
//! metadata buildtime/disturl) ride the build request.
//!
//! Stock shape, probed from `Build::Docker::
//! showcontainerinfo` and `build-recipe-docker` (goldens
//! under `tests/obs-harness/corpus/docker/probe/`):
//! sorted keys, three-space indent, `"key" : value`,
//! trailing newline. `buildtime` is always present as a
//! number. `name` rides only from `#!BuildName:` (no tag
//! fallback in the sidecar), `version` from
//! `#!BuildVersion:` or the first numeric-leading tag,
//! `release` from the scheduler release argument (not
//! `#!BuildRelease:`), `milestone` from `#!Milestone:`,
//! `tags` normalised with `:latest`, `file` the saved
//! archive name, `disturl` when the worker passes one.
//! `repos` carries the image repositories the recipe
//! adds (`zypper ar` / `obs_pkg_mgr add_repo`, last added
//! first, priority as a string holding `99 - priority`)
//! followed by annotation repositories (priority as a
//! number); the two priority shapes are preserved
//! exactly instead of being unified. `base_registry_*`
//! rides only from the base container annotation.
//!
//! Anything outside that shape refuses: unknown keys,
//! wrong types, credential-bearing or non-http(s) repo
//! URLs, a `file` that is not a bare `.tar` name, a
//! digest that is not `sha256:` plus 64 hex digits.
//! Artifact stem components refuse slash, backslash,
//! and dot segments, so a stem joined to a result
//! directory cannot escape it.
//! SBOM formats, file naming, and the stock
//! `generate_sbom` invocation are modelled here;
//! generation execution is not: stock runs the
//! host-side `generate_sbom` against the obs-build
//! dist config and redirects stdout beside the
//! archive, and the engine contract carries neither
//! that tool/config nor a stdout-to-artifact step, so
//! a requested format still refuses by name in the
//! shared buildflag policy instead of dropping.

use std::fmt;

use serde::{Deserialize, Serialize};

/// One `container.containerinfo` document.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub milestone: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<Repo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disturl: Option<String>,
    pub buildtime: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_registry_refname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_registry_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_registry_fatdigest: Option<String>,
}

/// One image repository entry. Stock order is the
/// caller's: recipe repositories last-added first, then
/// annotation repositories in annotation order.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Repo {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<RepoPriority>,
}

/// A repo priority in the shape stock wrote it: a string
/// for recipe repositories, a number for annotation
/// repositories.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum RepoPriority {
    Text(String),
    Number(u64),
}

/// A containerinfo shape outside the modelled stock
/// surface. The message names the field, never echoes a
/// credential-bearing value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerInfoError(String);

impl fmt::Display for ContainerInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ContainerInfoError {}

fn refuse(message: impl Into<String>) -> ContainerInfoError {
    ContainerInfoError(message.into())
}

fn bare_token(field: &str, value: &str) -> Result<(), ContainerInfoError> {
    if value.is_empty()
        || value.starts_with('-')
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\\' | '%' | '$'))
    {
        Err(refuse(format!(
            "containerinfo {field} is not a modelled bare token; refusing"
        )))
    } else {
        Ok(())
    }
}

/// One artifact file-name component: a bare token that
/// also refuses slash, backslash, and dot segments, so
/// a stem built from it stays inside the directory it
/// is joined to. Tags and registry references keep
/// using `bare_token`; their slashes are stock shape
/// and are replaced, never joined as a path.
fn file_token(field: &str, value: &str) -> Result<(), ContainerInfoError> {
    bare_token(field, value)?;
    if value.contains('/') || value.contains('\\') || matches!(value, "." | "..") {
        Err(refuse(format!(
            "containerinfo {field} is not a modelled file name component; refusing"
        )))
    } else {
        Ok(())
    }
}

fn validate_url(field: &str, value: &str, schemes: &[&str]) -> Result<(), ContainerInfoError> {
    let authority = schemes
        .iter()
        .find_map(|scheme| value.strip_prefix(&format!("{scheme}://")));
    let Some(authority) = authority else {
        return Err(refuse(format!(
            "containerinfo {field} scheme is not modelled; refusing"
        )));
    };
    let host = authority.split('/').next().unwrap_or_default();
    if host.is_empty()
        || host.contains('@')
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\\'))
    {
        return Err(refuse(format!(
            "containerinfo {field} is not a modelled URL; refusing"
        )));
    }
    Ok(())
}

fn validate_digest(field: &str, value: &str) -> Result<(), ContainerInfoError> {
    let hex = value.strip_prefix("sha256:").unwrap_or_default();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(refuse(format!(
            "containerinfo {field} is not a sha256 digest; refusing"
        )));
    }
    Ok(())
}

impl ContainerInfo {
    fn validate(&self) -> Result<(), ContainerInfoError> {
        for (field, value) in [
            ("name", &self.name),
            ("version", &self.version),
            ("release", &self.release),
            ("milestone", &self.milestone),
            ("base_registry_refname", &self.base_registry_refname),
        ] {
            if let Some(value) = value {
                bare_token(field, value)?;
            }
        }
        for tag in &self.tags {
            bare_token("tags", tag)?;
            if tag.contains('@') {
                return Err(refuse(
                    "containerinfo tags carry a digest reference; refusing",
                ));
            }
        }
        for repo in &self.repos {
            validate_url("repos url", &repo.url, &["http", "https"])?;
            if let Some(RepoPriority::Text(priority)) = &repo.priority
                && (priority.is_empty() || !priority.chars().all(|c| c.is_ascii_digit()))
            {
                return Err(refuse(
                    "containerinfo repos priority is not a modelled string; refusing",
                ));
            }
        }
        if let Some(file) = &self.file
            && (!file.ends_with(".tar")
                || file.contains('/')
                || file.contains('\\')
                || file.len() <= ".tar".len())
        {
            return Err(refuse(
                "containerinfo file is not a bare .tar name; refusing",
            ));
        }
        if let Some(disturl) = &self.disturl {
            validate_url("disturl", disturl, &["obs", "http", "https"])?;
        }
        for (field, value) in [
            ("base_registry_digest", &self.base_registry_digest),
            ("base_registry_fatdigest", &self.base_registry_fatdigest),
        ] {
            if let Some(value) = value {
                validate_digest(field, value)?;
            }
        }
        Ok(())
    }

    /// Render in stock `Build::SimpleJSON` shape: sorted
    /// keys, three-space indent, `"key" : value`,
    /// trailing newline.
    pub fn render(&self) -> Result<String, ContainerInfoError> {
        self.validate()?;
        let value = serde_json::to_value(self)
            .map_err(|error| refuse(format!("containerinfo render failed: {error}")))?;
        let mut rendered = String::new();
        render_value(&value, 0, &mut rendered);
        rendered.push('\n');
        Ok(rendered)
    }

    /// Parse a stock containerinfo document. Unknown
    /// keys, wrong types, and unmodelled shapes refuse
    /// instead of being dropped.
    pub fn parse(text: &str) -> Result<Self, ContainerInfoError> {
        let info: Self = serde_json::from_str(text)
            .map_err(|error| refuse(format!("containerinfo does not parse: {error}")))?;
        info.validate()?;
        Ok(info)
    }
}

fn render_value(value: &serde_json::Value, depth: usize, out: &mut String) {
    let indent = "   ".repeat(depth);
    let inner = "   ".repeat(depth + 1);
    match value {
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let mut first = true;
            // serde_json without preserve_order keeps the
            // map sorted by key, as stock renders it.
            for (key, entry) in map {
                if !first {
                    out.push_str(",\n");
                }
                first = false;
                out.push_str(&inner);
                out.push_str(&serde_json::to_string(key).unwrap_or_default());
                out.push_str(" : ");
                render_value(entry, depth + 1, out);
            }
            out.push('\n');
            out.push_str(&indent);
            out.push('}');
        }
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let mut first = true;
            for item in items {
                if !first {
                    out.push_str(",\n");
                }
                first = false;
                out.push_str(&inner);
                render_value(item, depth + 1, out);
            }
            out.push('\n');
            out.push_str(&indent);
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// A build tag as stock normalises it for the sidecar:
/// an untagged reference gains `:latest`.
pub fn normalize_tag(tag: &str) -> String {
    let tail = tag.rsplit('/').next().unwrap_or(tag);
    if tail.contains(':') {
        tag.to_owned()
    } else {
        format!("{tag}:latest")
    }
}

/// The sidecar version stock derives when the recipe
/// carries no `#!BuildVersion:`: the first tag whose
/// tag part starts with a digit. Only the part after
/// the last slash is judged, as stock normalises an
/// untagged reference to `:latest` first, so a
/// registry port (`registry.example.invalid:5000/app`)
/// is never a version.
pub fn version_from_tags(tags: &[String]) -> Option<String> {
    tags.iter().find_map(|tag| {
        let tail = tag.rsplit('/').next().unwrap_or(tag);
        let (_, version) = tail.rsplit_once(':')?;
        version
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
            .then(|| version.to_owned())
    })
}

/// The priority string stock records for a
/// `zypper ar -p <priority>` repository: `99 - priority`
/// as text. A priority stock would render negative
/// refuses instead of being carried.
pub fn zypper_repo_priority(priority: u32) -> Result<RepoPriority, ContainerInfoError> {
    99u32
        .checked_sub(priority)
        .map(|value| RepoPriority::Text(value.to_string()))
        .ok_or_else(|| refuse("docker zypper repo priority above 99 is not modelled; refusing"))
}

/// The stock archive file stem `build-recipe-docker`
/// derives. `build_name` is the `#!BuildName:` value
/// only: stock `show filename` sets `__dockernoname`,
/// so there is no first-tag repository fallback here
/// and a caller must not pass one. With a build name
/// and a version the stem is `name-version` and the
/// flavour is not appended; without a build name, a
/// known version retags the first tag and carries the
/// flavour (`example-app-2.0-extra` for
/// `Dockerfile.extra` with `#!BuildVersion: 2.0`);
/// otherwise the first tag names the file. `/` and
/// `:` in that initial stem become `-`, a non-linux OS
/// appends `_<os>`, then `.<arch>` and `-<release>`.
/// Every other component refuses slash, backslash,
/// and dot segments.
pub fn stock_file_stem(
    build_name: Option<&str>,
    version: Option<&str>,
    first_tag: &str,
    flavor: Option<&str>,
    arch: &str,
    release: Option<&str>,
    goos: Option<&str>,
) -> Result<String, ContainerInfoError> {
    bare_token("file name", first_tag)?;
    let arch = arch.split(':').next().unwrap_or(arch);
    file_token("file arch", arch)?;
    let mut stem = match (build_name, version) {
        (Some(build_name), Some(version)) => {
            file_token("file name", build_name)?;
            file_token("file version", version)?;
            format!("{build_name}-{version}")
        }
        (_, Some(version)) => {
            file_token("file version", version)?;
            let repository = first_tag.split(':').next().unwrap_or(first_tag);
            match flavor {
                Some(flavor) => {
                    file_token("file flavor", flavor)?;
                    format!("{repository}:{version}-{flavor}")
                }
                None => format!("{repository}:{version}"),
            }
        }
        _ => first_tag.to_owned(),
    };
    stem = stem.replace(['/', ':'], "-");
    if let Some(goos) = goos
        && goos != "linux"
    {
        file_token("file os", goos)?;
        stem.push('_');
        stem.push_str(goos);
    }
    stem.push('.');
    stem.push_str(arch);
    if let Some(release) = release {
        file_token("file release", release)?;
        stem.push('-');
        stem.push_str(release);
    }
    Ok(stem)
}

/// One SBOM format the stock docker recipe generates
/// beside the archive. Stock `generate_sbom` also
/// accepts `spdx3`, but no modelled project config
/// requests it (`sbom:spdx` / `sbom:cyclonedx` are the
/// shapes the corpus configs carry), so `spdx3` refuses
/// by name like every other unmodelled format instead
/// of being generated under a guessed file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SbomFormat {
    Cyclonedx,
    Spdx,
}

impl SbomFormat {
    /// The `sbom:<format>` buildflag value / stock
    /// `--format` argument.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cyclonedx => "cyclonedx",
            Self::Spdx => "spdx",
        }
    }

    /// Parse one `sbom:<format>` value; anything else
    /// refuses naming it, so a requested SBOM is never
    /// silently dropped.
    pub fn parse(value: &str) -> Result<Self, ContainerInfoError> {
        match value {
            "cyclonedx" => Ok(Self::Cyclonedx),
            "spdx" => Ok(Self::Spdx),
            other => Err(refuse(format!(
                "docker sbom format {other} is not modelled; refusing"
            ))),
        }
    }

    /// The stock file suffix beside the archive:
    /// cyclonedx shortens to `cdx`, as the stock
    /// `${format/cyclonedx/cdx}.json` expansion does.
    fn file_suffix(self) -> &'static str {
        match self {
            Self::Cyclonedx => "cdx.json",
            Self::Spdx => "spdx.json",
        }
    }
}

/// The SBOM formats a buildflag set requests, judged
/// whole: stock reads `buildflags+ sbom` sorted unique,
/// so duplicates collapse and generation order is
/// sorted, never config order. A bare `sbom`, an empty
/// value, or an unmodelled format refuses naming it;
/// non-SBOM flags are not this judgement's to pass.
pub fn sbom_formats_from_buildflags(
    flags: &[String],
) -> Result<Vec<SbomFormat>, ContainerInfoError> {
    let mut formats = Vec::new();
    for flag in flags {
        if flag != "sbom" && !flag.starts_with("sbom:") {
            continue;
        }
        let Some(value) = flag.strip_prefix("sbom") else {
            continue;
        };
        let Some(value) = value.strip_prefix(':') else {
            return Err(refuse("docker sbom buildflag carries no format; refusing"));
        };
        let format = SbomFormat::parse(value)?;
        if !formats.contains(&format) {
            formats.push(format);
        }
    }
    formats.sort_unstable();
    Ok(formats)
}

/// The saved-archive shape stock hands `generate_sbom`:
/// `docker` for a `podman save` archive, `oci` only
/// when podman pushes an oci-archive under a non-gzip
/// `container-compression-format` buildflag. The
/// modelled plan saves docker format; the compression
/// buildflag refuses in the shared buildflag policy, so
/// an oci archive never reaches generation modelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomArchiveFormat {
    Docker,
    Oci,
}

impl SbomArchiveFormat {
    fn flag(self) -> &'static str {
        match self {
            Self::Docker => "--container-docker-archive",
            Self::Oci => "--container-oci-archive",
        }
    }
}

/// One stock `generate_sbom` invocation for one format,
/// modelled whole so the execution leaf wires it
/// without re-deriving stock: `--dist`/`--configdir`/
/// `--arch` name the host-side obs-build config, then
/// `--format`, the optional `--vcs=`/`--disturl=`/
/// `--buildtime=` stamps only when the worker carries
/// them, the archive-format flag, `--no-files-generation`
/// only under `#!SbomNoFilesGeneration`, and the saved
/// archive path last. Stock redirects stdout to
/// `<stem>.<suffix>` and removes the file when it is
/// empty, so the SBOM artifact is optional even when
/// requested; generation failure fails the build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomInvocation {
    pub format: SbomFormat,
    pub no_files_generation: bool,
    pub archive_format: SbomArchiveFormat,
    /// Host-side obs-build dist name and config dir.
    pub dist: String,
    pub configdir: String,
    pub arch: String,
    pub vcs: Option<String>,
    pub disturl: Option<String>,
    pub buildtime: Option<u64>,
    /// Saved archive path stock generates from.
    pub archive: String,
}

impl SbomInvocation {
    /// The stock argv after the program name. Empty
    /// dist/configdir/arch/archive refuse instead of
    /// generating against a guessed config.
    pub fn argv(&self) -> Result<Vec<String>, ContainerInfoError> {
        for (what, value) in [
            ("dist", &self.dist),
            ("configdir", &self.configdir),
            ("arch", &self.arch),
            ("archive", &self.archive),
        ] {
            if value.is_empty() || value.starts_with('-') || value.chars().any(|c| c.is_control()) {
                return Err(refuse(format!(
                    "docker sbom {what} is not a modelled value; refusing"
                )));
            }
        }
        let mut argv = vec![
            "--dist".into(),
            self.dist.clone(),
            "--configdir".into(),
            self.configdir.clone(),
            "--arch".into(),
            self.arch.clone(),
            "--format".into(),
            self.format.as_str().into(),
        ];
        // Stock omits empty stamps; an empty or
        // control-bearing stamp refuses instead of
        // emitting `--vcs=` stock never passes.
        for (what, stamp) in [("vcs", &self.vcs), ("disturl", &self.disturl)] {
            if let Some(stamp) = stamp {
                if stamp.is_empty() || stamp.chars().any(|c| c.is_control()) {
                    return Err(refuse(format!(
                        "docker sbom {what} is not a modelled value; refusing"
                    )));
                }
                argv.push(format!("--{what}={stamp}"));
            }
        }
        if let Some(buildtime) = self.buildtime {
            argv.push(format!("--buildtime={buildtime}"));
        }
        argv.push(self.archive_format.flag().into());
        if self.no_files_generation {
            argv.push("--no-files-generation".into());
        }
        argv.push(self.archive.clone());
        Ok(argv)
    }
}

/// The stock SBOM file name beside the archive for one
/// requested format. A format stock does not generate
/// refuses naming it, so a requested SBOM is never
/// silently dropped.
pub fn sbom_file_name(stem: &str, format: &str) -> Result<String, ContainerInfoError> {
    file_token("file stem", stem)?;
    Ok(format!(
        "{stem}.{}",
        SbomFormat::parse(format)?.file_suffix()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn golden(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/obs-harness/corpus/docker/probe")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("golden {}: {error}", path.display()))
    }

    #[test]
    fn stock_goldens_parse_and_render_byte_identical() {
        for name in [
            "full.containerinfo",
            "repos.containerinfo",
            "annotation.containerinfo",
        ] {
            let text = golden(name);
            let parsed = ContainerInfo::parse(&text).unwrap();
            assert_eq!(parsed.render().unwrap(), text, "{name}");
        }
    }

    #[test]
    fn full_shape_fields_match_stock_probe() {
        let parsed = ContainerInfo::parse(&golden("full.containerinfo")).unwrap();
        assert_eq!(parsed.name.as_deref(), Some("example-app"));
        assert_eq!(parsed.version.as_deref(), Some("1.2.3"));
        // The scheduler release, not #!BuildRelease: 4.
        assert_eq!(parsed.release.as_deref(), Some("7"));
        assert_eq!(parsed.milestone.as_deref(), Some("1"));
        assert_eq!(parsed.buildtime, 1_700_000_000);
        assert_eq!(
            parsed.disturl.as_deref(),
            Some("obs://example.invalid/demo/example-app")
        );
        assert_eq!(parsed.tags, ["example/app:1.2.3-4", "example/app:latest"]);
    }

    #[test]
    fn repos_keep_stock_order_and_priority_shapes() {
        let parsed = ContainerInfo::parse(&golden("annotation.containerinfo")).unwrap();
        assert_eq!(parsed.name, None, "no tag fallback for the sidecar name");
        assert_eq!(parsed.version.as_deref(), Some("2.0"));
        assert_eq!(
            parsed.repos,
            [
                Repo {
                    url: "https://example.invalid/other/".into(),
                    priority: None,
                },
                Repo {
                    url: "https://example.invalid/repo/".into(),
                    priority: Some(RepoPriority::Text("9".into())),
                },
                Repo {
                    url: "https://example.invalid/anno/".into(),
                    priority: Some(RepoPriority::Number(42)),
                },
            ]
        );
        assert_eq!(
            parsed.base_registry_refname.as_deref(),
            Some("registry.example.invalid/base:1.2")
        );
        assert_eq!(
            zypper_repo_priority(90).unwrap(),
            RepoPriority::Text("9".into())
        );
        assert!(zypper_repo_priority(100).is_err());
    }

    #[test]
    fn tag_normalisation_and_version_derivation_match_stock() {
        assert_eq!(normalize_tag("example/app"), "example/app:latest");
        assert_eq!(normalize_tag("example/app:1.0"), "example/app:1.0");
        assert_eq!(
            normalize_tag("registry.example.invalid:5000/app"),
            "registry.example.invalid:5000/app:latest"
        );
        let tags = vec![
            "example/app:latest".to_owned(),
            "example/app:2.0".to_owned(),
        ];
        assert_eq!(version_from_tags(&tags).as_deref(), Some("2.0"));
        assert_eq!(version_from_tags(&tags[..1]), None);
        // A registry port is not a version: the tag part
        // after the last slash carries no tag here.
        assert_eq!(
            version_from_tags(&["registry.example.invalid:5000/app".to_owned()]),
            None
        );
        assert_eq!(
            version_from_tags(&["registry.example.invalid:5000/app:2.0".to_owned()]).as_deref(),
            Some("2.0")
        );
    }

    #[test]
    fn stock_file_stem_and_sbom_names_match_recipe() {
        assert_eq!(
            stock_file_stem(
                Some("example-app"),
                Some("1.2.3"),
                "example/app:1.2.3-4",
                None,
                "x86_64",
                Some("7"),
                Some("linux"),
            )
            .unwrap(),
            "example-app-1.2.3.x86_64-7"
        );
        assert_eq!(
            stock_file_stem(
                None,
                Some("2.0"),
                "example/app:latest",
                Some("extra"),
                "aarch64:ilp32",
                None,
                None,
            )
            .unwrap(),
            "example-app-2.0-extra.aarch64"
        );
        assert_eq!(
            stock_file_stem(
                None,
                None,
                "example/app:latest",
                None,
                "x86_64",
                None,
                Some("windows")
            )
            .unwrap(),
            "example-app-latest_windows.x86_64"
        );
        assert_eq!(
            sbom_file_name("example-app-1.2.3.x86_64-7", "spdx").unwrap(),
            "example-app-1.2.3.x86_64-7.spdx.json"
        );
        assert_eq!(
            sbom_file_name("example-app-1.2.3.x86_64-7", "cyclonedx").unwrap(),
            "example-app-1.2.3.x86_64-7.cdx.json"
        );
        assert!(sbom_file_name("stem", "banana").is_err());
        // Stock filename name is BuildName-only: with a
        // BuildName and version the flavour is not
        // appended, and without a version the first tag
        // names the file even when a flavour is present.
        // The no-BuildName retagged branch above is the
        // only one carrying the flavour.
        assert_eq!(
            stock_file_stem(
                Some("example-app"),
                Some("2.0"),
                "example/app:latest",
                Some("extra"),
                "x86_64",
                None,
                None,
            )
            .unwrap(),
            "example-app-2.0.x86_64"
        );
        assert_eq!(
            stock_file_stem(
                None,
                None,
                "example/app:latest",
                Some("extra"),
                "x86_64",
                None,
                None,
            )
            .unwrap(),
            "example-app-latest.x86_64"
        );
    }

    #[test]
    fn artifact_stem_components_refuse_path_escape() {
        // Every component appended to or carried in the
        // stem refuses slash, backslash, and dot
        // segments, so joining the stem to a result
        // directory cannot escape it.
        for evil in ["../../evil", "..\\evil", "..", "."] {
            assert!(
                stock_file_stem(
                    Some("example-app"),
                    Some("2.0"),
                    "example/app:latest",
                    None,
                    evil,
                    None,
                    None,
                )
                .is_err(),
                "arch {evil}"
            );
            assert!(
                stock_file_stem(
                    Some("example-app"),
                    Some("2.0"),
                    "example/app:latest",
                    None,
                    "x86_64",
                    Some(evil),
                    None,
                )
                .is_err(),
                "release {evil}"
            );
            assert!(
                stock_file_stem(
                    Some("example-app"),
                    Some("2.0"),
                    "example/app:latest",
                    None,
                    "x86_64",
                    None,
                    Some(evil),
                )
                .is_err(),
                "goos {evil}"
            );
            assert!(sbom_file_name(evil, "spdx").is_err(), "stem {evil}");
        }
        for evil in ["../../evil", "..\\evil"] {
            assert!(
                stock_file_stem(
                    Some(evil),
                    Some("2.0"),
                    "example/app:latest",
                    None,
                    "x86_64",
                    None,
                    None,
                )
                .is_err(),
                "name {evil}"
            );
            assert!(
                stock_file_stem(
                    None,
                    Some(evil),
                    "example/app:latest",
                    None,
                    "x86_64",
                    None,
                    None,
                )
                .is_err(),
                "version {evil}"
            );
            assert!(
                stock_file_stem(
                    None,
                    Some("2.0"),
                    "example/app:latest",
                    Some(evil),
                    "x86_64",
                    None,
                    None,
                )
                .is_err(),
                "flavor {evil}"
            );
        }
    }

    #[test]
    fn exotic_shapes_refuse_instead_of_dropping() {
        for text in [
            // Unknown key.
            "{\"buildtime\":1,\"surprise\":true}",
            // buildtime as string, missing, or negative.
            "{\"buildtime\":\"1\"}",
            "{}",
            "{\"buildtime\":-1}",
            // Credential-bearing repo and disturl.
            "{\"buildtime\":1,\"repos\":[{\"url\":\"https://user:secret@example.invalid/\"}]}",
            "{\"buildtime\":1,\"disturl\":\"obs://user@example.invalid/pkg\"}",
            // Non-http(s) repo scheme.
            "{\"buildtime\":1,\"repos\":[{\"url\":\"ftp://example.invalid/\"}]}",
            // Repo entry with an unknown key.
            "{\"buildtime\":1,\"repos\":[{\"url\":\"https://example.invalid/\",\"x\":1}]}",
            // file escaping the archive directory.
            "{\"buildtime\":1,\"file\":\"../container.tar\"}",
            "{\"buildtime\":1,\"file\":\"container.tgz\"}",
            // Digest tag and short digest.
            "{\"buildtime\":1,\"tags\":[\"example/app@sha256:abc\"]}",
            "{\"buildtime\":1,\"base_registry_digest\":\"sha256:abc\"}",
            // Priority shapes stock never writes.
            "{\"buildtime\":1,\"repos\":[{\"url\":\"https://example.invalid/\",\"priority\":\"-9\"}]}",
            "{\"buildtime\":1,\"repos\":[{\"url\":\"https://example.invalid/\",\"priority\":1.5}]}",
        ] {
            assert!(ContainerInfo::parse(text).is_err(), "{text}");
        }
        let mut info = ContainerInfo::parse(&golden("full.containerinfo")).unwrap();
        info.file = Some("dir/container.tar".into());
        assert!(info.render().is_err());
    }

    #[test]
    fn sbom_formats_judge_buildflags_sorted_unique_fail_closed() {
        let flags = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        assert_eq!(
            sbom_formats_from_buildflags(&flags(&["sbom:spdx", "sbom:cyclonedx", "sbom:spdx"]))
                .unwrap(),
            [SbomFormat::Cyclonedx, SbomFormat::Spdx]
        );
        assert!(
            sbom_formats_from_buildflags(&flags(&["excludebuild:other"]))
                .unwrap()
                .is_empty()
        );
        for bad in ["sbom", "sbom:", "sbom:spdx3", "sbom:banana", "sbom:SPDX"] {
            assert!(
                sbom_formats_from_buildflags(&flags(&[bad])).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn sbom_invocation_argv_matches_stock_order() {
        let invocation = SbomInvocation {
            format: SbomFormat::Cyclonedx,
            no_files_generation: true,
            archive_format: SbomArchiveFormat::Docker,
            dist: "factory".into(),
            configdir: "/usr/lib/build/configs".into(),
            arch: "x86_64".into(),
            vcs: Some("https://example.invalid/repo".into()),
            disturl: Some("obs://example.invalid/demo/app".into()),
            buildtime: Some(1_700_000_000),
            archive: "/other/app-1.0.x86_64.tar".into(),
        };
        assert_eq!(
            invocation.argv().unwrap(),
            [
                "--dist",
                "factory",
                "--configdir",
                "/usr/lib/build/configs",
                "--arch",
                "x86_64",
                "--format",
                "cyclonedx",
                "--vcs=https://example.invalid/repo",
                "--disturl=obs://example.invalid/demo/app",
                "--buildtime=1700000000",
                "--container-docker-archive",
                "--no-files-generation",
                "/other/app-1.0.x86_64.tar",
            ]
        );
        let mut bare = SbomInvocation {
            format: SbomFormat::Spdx,
            no_files_generation: false,
            archive_format: SbomArchiveFormat::Oci,
            dist: "factory".into(),
            configdir: "configs".into(),
            arch: "aarch64".into(),
            vcs: None,
            disturl: None,
            buildtime: None,
            archive: "a.tar".into(),
        };
        let argv = bare.argv().unwrap();
        assert!(argv.iter().any(|arg| arg == "--container-oci-archive"));
        assert!(
            !argv
                .iter()
                .any(|arg| arg.starts_with("--vcs") || arg == "--no-files-generation")
        );
        bare.dist.clear();
        assert!(bare.argv().is_err());
        bare.dist = "factory".into();
        bare.vcs = Some(String::new());
        assert!(bare.argv().is_err());
    }
}
