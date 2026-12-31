//! Flatpak manifest parsing.
//!
//! Only the fields the backend declares on are modelled: identity,
//! runtime/SDK, branch, modules, and module sources. Every other
//! manifest property is flatpak-builder's to interpret at build time.
//! Properties that change the declared dependencies or the output
//! kind are rejected as unsupported instead of being ignored.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use buildcrab_core::backend::BackendError;
use serde::Deserialize;

/// Manifest file format, selected by file extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestFormat {
    Yaml,
    Json,
}

impl ManifestFormat {
    /// Format for a manifest path: `.yaml`/`.yml` or `.json`.
    /// Any other extension is unsupported.
    pub fn from_path(path: &Path) -> Result<Self, BackendError> {
        // A missing or non-UTF-8 extension is unsupported, like
        // any other extension; it is never defaulted to a format.
        let extension = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_ascii_lowercase);
        match extension.as_deref() {
            Some("yaml" | "yml") => Ok(Self::Yaml),
            Some("json") => Ok(Self::Json),
            _ => Err(BackendError::Unsupported(
                "flatpak manifest: extension must be .yaml, .yml, or .json".into(),
            )),
        }
    }
}

/// A parsed flatpak manifest, reduced to the declared surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub app_id: String,
    pub runtime: String,
    pub runtime_version: String,
    pub sdk: String,
    /// Export branch from the manifest `branch` key, when set.
    /// The manifest `default-branch` key is overridden by the
    /// `--default-branch` argument the backend passes, so it does
    /// not select the branch here.
    pub branch: Option<String>,
    /// Base metadata file from the `metadata` key, when set.
    pub metadata: Option<String>,
    /// The `appstream-compose` key as written; `None` is the
    /// flatpak-builder default (compose runs). Modelled so the
    /// reproducible profile can refuse composition it does not
    /// pin to the declared epoch.
    pub appstream_compose: Option<bool>,
    /// Version from the `#!BuildVersion:` comment. Stock
    /// defaults a missing comment to `0`; the absence is
    /// recorded in [`Self::build_version_declared`] so an
    /// explicit `0` and a missing comment stay distinct
    /// and a rewritten manifest carries the comment only
    /// when the recipe stated it.
    pub build_version: String,
    /// Whether the recipe stated `#!BuildVersion:`.
    pub build_version_declared: bool,
    /// Top-level `build-options` as written, reduced to
    /// the env carriers. Modelled so the reproducible
    /// profile can judge a canonical-key override; every
    /// other build option is flatpak-builder's to
    /// interpret.
    pub build_options: BuildOptions,
    pub modules: Vec<Module>,
}

impl Manifest {
    /// Branch the application is exported under: the manifest
    /// `branch` key, else the build version passed as
    /// `--default-branch`.
    pub fn effective_branch(&self) -> &str {
        self.branch.as_deref().unwrap_or(&self.build_version)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    pub name: String,
    /// Build subdirectory inside the module source, when set.
    pub subdir: Option<String>,
    /// License files relative to the module source directory.
    pub license_files: Vec<String>,
    pub disabled: bool,
    /// The module `no-python-timestamp-fix` key: the builder
    /// leaves `*.py[oc]` header timestamps unfixed. Modelled
    /// for the reproducible profile judgement.
    pub no_python_timestamp_fix: bool,
    pub only_arches: Vec<String>,
    pub skip_arches: Vec<String>,
    /// Module `build-options` as written, reduced to the
    /// env carriers, for the reproducible profile
    /// judgement on the manifest.
    pub build_options: BuildOptions,
    /// Module-level `secret-env` host variables transferred
    /// into the build-commands/post-install environment,
    /// as written, for the same judgement.
    pub secret_env: Vec<serde_json::Value>,
    pub sources: Vec<Source>,
    pub modules: Vec<Module>,
}

impl Module {
    /// Whether flatpak-builder builds this module for `arch`.
    pub fn is_active(&self, arch: &str) -> bool {
        !self.disabled
            && (self.only_arches.is_empty() || self.only_arches.iter().any(|a| a == arch))
            && !self.skip_arches.iter().any(|a| a == arch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Source `type` verbatim, e.g. `archive`, `patch`, `git`.
    pub kind: String,
    pub url: Option<String>,
    /// Alternative download URLs; declared unsupported.
    pub mirror_urls: Vec<String>,
    pub path: Option<String>,
    /// Patch source `paths`, in application order.
    pub paths: Vec<String>,
    /// Directory inside the module source the source lands in.
    pub dest: Option<String>,
    /// File name the source lands under, when set.
    pub dest_filename: Option<String>,
    pub only_arches: Vec<String>,
    pub skip_arches: Vec<String>,
}

impl Source {
    /// Whether flatpak-builder uses this source for `arch`.
    pub fn is_active(&self, arch: &str) -> bool {
        (self.only_arches.is_empty() || self.only_arches.iter().any(|a| a == arch))
            && !self.skip_arches.iter().any(|a| a == arch)
    }
}

/// Parse manifest `content` in `format`.
///
/// The `#!BuildVersion: <version>` comment is an OBS extension, not
/// flatpak manifest syntax. In YAML it is a comment and is read and
/// removed before parsing. In JSON it is unsupported:
/// flatpak-builder parses a JSON manifest as JSON and rejects the
/// line, so accepting it here would declare a bundle the builder
/// cannot build.
pub fn parse_manifest(format: ManifestFormat, content: &str) -> Result<Manifest, BackendError> {
    if content.len() > crate::MAX_RECIPE_TEXT_BYTES {
        return Err(BackendError::InvalidRecipe(format!(
            "flatpak manifest: {} bytes is over the {} byte recipe bound; refusing",
            content.len(),
            crate::MAX_RECIPE_TEXT_BYTES
        )));
    }
    let (build_version, build_version_declared, body) = extract_build_version(format, content)?;
    if format == ManifestFormat::Yaml {
        crate::judge_yaml_bounds(&body, "flatpak manifest YAML")?;
    }
    // Parser error text is never carried: serde errors embed
    // the offending value verbatim (an invalid type names the
    // string it saw), and a manifest value can carry
    // credentials. Format and position name the construct.
    let raw: RawManifest = match format {
        ManifestFormat::Yaml => yaml_serde::from_str(&body).map_err(|err| {
            let location = err
                .location()
                .map(|location| (location.line(), location.column()));
            manifest_parse_error("YAML", location)
        })?,
        ManifestFormat::Json => {
            // A duplicate key would silently collapse
            // in the typed parse and in any staged
            // rewrite; refuse it by name.
            buildcrab_core::reproducible::judge_duplicate_json_keys(
                body.as_bytes(),
                "flatpak manifest",
            )
            .map_err(BackendError::InvalidRecipe)?;
            serde_json::from_str(&body).map_err(|err| {
                let location = (err.line() > 0).then(|| (err.line(), err.column()));
                manifest_parse_error("JSON", location)
            })?
        }
    };
    raw.into_manifest(build_version, build_version_declared)
}

fn manifest_parse_error(format: &str, location: Option<(usize, usize)>) -> BackendError {
    match location {
        Some((line, column)) => BackendError::InvalidRecipe(format!(
            "flatpak manifest: invalid {format} at line {line}, column {column}"
        )),
        None => BackendError::InvalidRecipe(format!("flatpak manifest: invalid {format}")),
    }
}

/// Read the `#!BuildVersion:` comment from the leading comment
/// region (blank lines, comments, YAML directives, and the `---`
/// document marker) and remove it from the body. The same line
/// after manifest content starts is content, not a declaration;
/// root anchor/tag property lines are not scanned, so a version
/// comment after one is not recognised. Stock defaults a
/// missing comment to version `0` (a JSON manifest can carry
/// no comment at all); the declared flag records whether the
/// recipe stated it. The modelled shape is stock's: digit
/// components joined by single dots, any component count.
fn extract_build_version(
    format: ManifestFormat,
    content: &str,
) -> Result<(String, bool, String), BackendError> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut version: Option<String> = None;
    let mut body = String::with_capacity(content.len());
    let mut leading = true;
    for segment in content.split_inclusive('\n') {
        let line = segment.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim();
        if leading
            && !(trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with('%')
                || trimmed == "---"
                || trimmed.starts_with("--- ")
                || trimmed.starts_with("---\t"))
        {
            leading = false;
        }
        if leading && format == ManifestFormat::Json && trimmed.starts_with("#!BuildVersion:") {
            return Err(BackendError::Unsupported(
                "flatpak manifest: #!BuildVersion comment in a JSON manifest \
                 is not supported; flatpak-builder rejects it"
                    .into(),
            ));
        }
        if leading && let Some(rest) = line.strip_prefix("#!BuildVersion:") {
            let value = rest.trim();
            if value.is_empty()
                || value.split_whitespace().count() != 1
                || !value.chars().all(|c| c.is_ascii_digit() || c == '.')
                || value.starts_with('.')
                || value.ends_with('.')
                || value.contains("..")
            {
                return Err(BackendError::InvalidRecipe(
                    "flatpak manifest: invalid BuildVersion".into(),
                ));
            }
            if version.is_some() {
                return Err(BackendError::InvalidRecipe(
                    "flatpak manifest: duplicate BuildVersion".into(),
                ));
            }
            version = Some(value.to_owned());
            // A blank line stands in for the removed comment so
            // parser error line numbers still name manifest
            // lines.
            body.push('\n');
        } else {
            body.push_str(segment);
            if !segment.ends_with('\n') {
                body.push('\n');
            }
        }
    }
    let declared = version.is_some();
    Ok((version.unwrap_or_else(|| "0".into()), declared, body))
}

/// Raw manifest keys. Hyphenated keys carry underscore aliases:
/// flatpak-builder resolves manifest properties through GObject,
/// which treats `-` and `_` in property names as the same.
#[derive(Deserialize)]
struct RawManifest {
    #[serde(rename = "app-id", alias = "app_id")]
    app_id: Option<String>,
    id: Option<String>,
    runtime: Option<String>,
    #[serde(rename = "runtime-version", alias = "runtime_version")]
    runtime_version: Option<VersionScalar>,
    sdk: Option<String>,
    branch: Option<String>,
    metadata: Option<String>,
    #[serde(rename = "appstream-compose", alias = "appstream_compose", default)]
    appstream_compose: Option<bool>,
    #[serde(rename = "extension-tag", alias = "extension_tag")]
    extension_tag: Option<serde_json::Value>,
    #[serde(rename = "token-type", alias = "token_type", default)]
    token_type: i64,
    #[serde(rename = "id-platform", alias = "id_platform")]
    id_platform: Option<serde_json::Value>,
    #[serde(rename = "metadata-platform", alias = "metadata_platform")]
    metadata_platform: Option<serde_json::Value>,
    #[serde(rename = "build-runtime", alias = "build_runtime", default)]
    build_runtime: bool,
    #[serde(rename = "build-extension", alias = "build_extension", default)]
    build_extension: bool,
    base: Option<serde_json::Value>,
    #[serde(rename = "base-version", alias = "base_version")]
    base_version: Option<serde_json::Value>,
    #[serde(rename = "base-extensions", alias = "base_extensions", default)]
    base_extensions: Vec<serde_json::Value>,
    #[serde(rename = "sdk-extensions", alias = "sdk_extensions", default)]
    sdk_extensions: Vec<serde_json::Value>,
    #[serde(rename = "platform-extensions", alias = "platform_extensions", default)]
    platform_extensions: Vec<serde_json::Value>,
    #[serde(rename = "inherit-extensions", alias = "inherit_extensions", default)]
    inherit_extensions: Vec<serde_json::Value>,
    #[serde(
        rename = "inherit-sdk-extensions",
        alias = "inherit-sdk_extensions",
        alias = "inherit_sdk-extensions",
        alias = "inherit_sdk_extensions",
        default
    )]
    inherit_sdk_extensions: Vec<serde_json::Value>,
    #[serde(rename = "add-extensions", alias = "add_extensions")]
    add_extensions: Option<serde_json::Value>,
    #[serde(
        rename = "add-build-extensions",
        alias = "add-build_extensions",
        alias = "add_build-extensions",
        alias = "add_build_extensions"
    )]
    add_build_extensions: Option<serde_json::Value>,
    var: Option<serde_json::Value>,
    #[serde(rename = "build-options", alias = "build_options", default)]
    build_options: Option<RawBuildOptions>,
    #[serde(default)]
    modules: Vec<RawModuleEntry>,
}

impl RawManifest {
    fn into_manifest(
        self,
        build_version: String,
        build_version_declared: bool,
    ) -> Result<Manifest, BackendError> {
        for (key, present) in [
            ("build-runtime", self.build_runtime),
            ("build-extension", self.build_extension),
            ("base", self.base.is_some()),
            ("base-version", self.base_version.is_some()),
            ("base-extensions", !self.base_extensions.is_empty()),
            ("sdk-extensions", !self.sdk_extensions.is_empty()),
            ("platform-extensions", !self.platform_extensions.is_empty()),
            ("inherit-extensions", !self.inherit_extensions.is_empty()),
            (
                "inherit-sdk-extensions",
                !self.inherit_sdk_extensions.is_empty(),
            ),
            ("add-extensions", self.add_extensions.is_some()),
            ("add-build-extensions", self.add_build_extensions.is_some()),
            ("var", self.var.is_some()),
            ("extension-tag", self.extension_tag.is_some()),
            ("token-type", self.token_type != 0),
            ("id-platform", self.id_platform.is_some()),
            ("metadata-platform", self.metadata_platform.is_some()),
        ] {
            if present {
                return Err(BackendError::Unsupported(format!(
                    "flatpak manifest key {key:?}: not supported by this backend"
                )));
            }
        }

        let app_id = match (self.app_id, self.id) {
            (Some(app_id), Some(id)) if app_id != id => {
                return Err(BackendError::InvalidRecipe(
                    "flatpak manifest: app-id and id differ".into(),
                ));
            }
            (Some(app_id), _) | (None, Some(app_id)) => app_id,
            (None, None) => {
                return Err(BackendError::InvalidRecipe(
                    "flatpak manifest: missing app-id".into(),
                ));
            }
        };
        validate_id("app-id", &app_id)?;
        let runtime = required("runtime", self.runtime)?;
        validate_id("runtime", &runtime)?;
        let sdk = required("sdk", self.sdk)?;
        validate_id("sdk", &sdk)?;
        let runtime_version = match self.runtime_version {
            Some(VersionScalar::Text(text)) if !text.trim().is_empty() => text,
            Some(VersionScalar::Integer(value)) if value >= 0 => value.to_string(),
            Some(VersionScalar::Float) => {
                return Err(BackendError::InvalidRecipe(
                    "flatpak manifest: runtime-version must be quoted; \
                     an unquoted number loses trailing zeroes"
                        .into(),
                ));
            }
            Some(_) => {
                return Err(BackendError::InvalidRecipe(
                    "flatpak manifest: invalid runtime-version".into(),
                ));
            }
            None => {
                return Err(BackendError::InvalidRecipe(
                    "flatpak manifest: missing runtime-version".into(),
                ));
            }
        };
        validate_branch("runtime-version", &runtime_version)?;
        if let Some(branch) = &self.branch {
            validate_branch("branch", branch)?;
        }
        let modules = self
            .modules
            .into_iter()
            .map(RawModuleEntry::into_module)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Manifest {
            app_id,
            runtime,
            runtime_version,
            sdk,
            branch: self.branch,
            metadata: self.metadata,
            appstream_compose: self.appstream_compose,
            build_version,
            build_version_declared,
            build_options: self
                .build_options
                .map_or_default(|options| options.into_build_options()),
            modules,
        })
    }
}

fn required(key: &str, value: Option<String>) -> Result<String, BackendError> {
    match value {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => Err(BackendError::InvalidRecipe(format!(
            "flatpak manifest: missing {key}"
        ))),
    }
}

/// Validate the ref components of a manifest. Parsing runs this
/// through the field checks; the declaration and argv builders run
/// it again so a directly constructed [`Manifest`] is held to the
/// same shape before anything is handed to the engine.
pub(crate) fn validate_manifest(manifest: &Manifest) -> Result<(), BackendError> {
    validate_id("app-id", &manifest.app_id)?;
    validate_id("runtime", &manifest.runtime)?;
    validate_id("sdk", &manifest.sdk)?;
    validate_branch("runtime-version", &manifest.runtime_version)?;
    validate_branch("build-version", &manifest.build_version)?;
    if let Some(branch) = &manifest.branch {
        validate_branch("branch", branch)?;
    }
    Ok(())
}

/// Flatpak ids are reverse-DNS names with at least three
/// elements; the same shape names the runtime and SDK. Hyphens
/// are allowed only in the final element, matching libflatpak
/// ref parsing. The check also keeps ids safe to embed in the
/// bundle file name.
pub(crate) fn validate_id(key: &str, value: &str) -> Result<(), BackendError> {
    let elements = value.split('.').count();
    let valid = value.len() <= 255
        && elements >= 3
        && value.split('.').enumerate().all(|(index, element)| {
            !element.is_empty()
                && element
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && element.chars().all(|c| {
                    c.is_ascii_alphanumeric() || c == '_' || (c == '-' && index + 1 == elements)
                })
        });
    if valid {
        Ok(())
    } else {
        Err(BackendError::InvalidRecipe(format!(
            "flatpak manifest: invalid {key}"
        )))
    }
}

/// A flatpak ref branch component: one path element, so no `/`.
/// The same shape covers `branch`, `runtime-version`, and the
/// build version used as the default branch. A leading `-` is
/// refused so the value cannot be read as an option in argv.
pub(crate) fn validate_branch(key: &str, branch: &str) -> Result<(), BackendError> {
    let valid = !branch.is_empty()
        && !branch.starts_with('-')
        && !branch.starts_with('.')
        && !branch.contains("..")
        && branch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if valid {
        Ok(())
    } else {
        Err(BackendError::InvalidRecipe(format!(
            "flatpak manifest: invalid {key}"
        )))
    }
}

/// A manifest-provided local file name, emitted as a declared
/// input: nonempty and relative to the source tree, with no
/// parent, root, or drive component escaping it.
pub(crate) fn validate_source_path(what: &str, path: &Path) -> Result<(), BackendError> {
    validate_relative(what, path, false)
}

/// The directory form: `.` and a trailing separator name the
/// directory itself, for `dest` and module `subdir`.
pub(crate) fn validate_source_dir(what: &str, path: &Path) -> Result<(), BackendError> {
    validate_relative(what, path, true)
}

fn validate_relative(what: &str, path: &Path, directory: bool) -> Result<(), BackendError> {
    let mut has_normal = false;
    let mut has_cur_dir = false;
    let mut last_is_cur_dir = false;
    let mut valid = true;
    for component in path.components() {
        match component {
            Component::Normal(_) => {
                has_normal = true;
                last_is_cur_dir = false;
            }
            Component::CurDir => {
                has_cur_dir = true;
                last_is_cur_dir = true;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => valid = false,
        }
    }
    match path.to_str() {
        Some(text) => {
            let bytes = text.as_bytes();
            let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
            valid &= !text.contains('\\')
                && !text.contains('\0')
                && !drive
                && (directory || (!text.ends_with('/') && !text.ends_with("/.")));
        }
        // A non-UTF-8 path cannot be checked for the spellings
        // above; it fails closed instead of skipping them.
        None => valid = false,
    }
    let named = if directory {
        has_normal || has_cur_dir
    } else {
        has_normal && !last_is_cur_dir
    };
    if valid && named {
        Ok(())
    } else {
        Err(BackendError::InvalidRecipe(format!(
            "flatpak manifest: {what} must be a nonempty \
             source-tree-relative path"
        )))
    }
}

/// `runtime-version` as written: a string, or a bare integer.
/// A bare decimal is kept distinct so it can be refused instead of
/// silently reformatted.
enum VersionScalar {
    Text(String),
    Integer(i64),
    Float,
}

impl<'de> Deserialize<'de> for VersionScalar {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = VersionScalar;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a runtime version string or integer")
            }

            fn visit_str<E>(self, value: &str) -> Result<VersionScalar, E> {
                Ok(VersionScalar::Text(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<VersionScalar, E> {
                Ok(VersionScalar::Text(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<VersionScalar, E> {
                Ok(VersionScalar::Integer(value))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<VersionScalar, E> {
                i64::try_from(value)
                    .map(VersionScalar::Integer)
                    .map_err(|_| serde::de::Error::custom("runtime-version out of range"))
            }

            fn visit_f64<E>(self, _value: f64) -> Result<VersionScalar, E> {
                // Kept distinct from a string/integer so the
                // caller refuses it; the value is not carried.
                Ok(VersionScalar::Float)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawModuleEntry {
    Inline(Box<RawModule>),
    External(String),
}

impl RawModuleEntry {
    fn into_module(self) -> Result<Module, BackendError> {
        match self {
            RawModuleEntry::External(_path) => Err(BackendError::Unsupported(
                "flatpak manifest: external module file is not supported".into(),
            )),
            RawModuleEntry::Inline(module) => module.into_module(),
        }
    }
}

/// A `build-options` mapping, reduced to its env
/// carriers: the `env` entries, the `secret-env` host
/// variables transferred into the build-commands/
/// post-install environment, the `build-args` extra
/// `flatpak build` options (which carry `--env=` /
/// `--unset-env=` / `--env-fd=`), and the
/// per-architecture `arch` mapping of build-options
/// objects overriding the main one for that arch.
/// These are the only parts the backend judges (against the reproducible profile);
/// other build options stay flatpak-builder's to
/// interpret at build time. Values stay as written so
/// the judge can fail closed on a canonical carrier it
/// cannot parse, while an entry for another arch or an
/// inactive module passes unjudged.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BuildOptions {
    pub env: BTreeMap<String, serde_json::Value>,
    pub secret_env: Vec<serde_json::Value>,
    pub build_args: Vec<serde_json::Value>,
    pub arch: BTreeMap<String, BuildOptions>,
}

#[derive(Deserialize, Default)]
struct RawBuildOptions {
    #[serde(default)]
    env: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(rename = "secret-env", alias = "secret_env", default)]
    secret_env: Option<Vec<serde_json::Value>>,
    #[serde(rename = "build-args", alias = "build_args", default)]
    build_args: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    arch: Option<BTreeMap<String, Option<RawBuildOptions>>>,
}

impl RawBuildOptions {
    fn into_build_options(self) -> BuildOptions {
        BuildOptions {
            env: self.env.unwrap_or_default(),
            secret_env: self.secret_env.unwrap_or_default(),
            build_args: self.build_args.unwrap_or_default(),
            arch: self
                .arch
                .unwrap_or_default()
                .into_iter()
                .map(|(arch, options)| {
                    (
                        arch,
                        options.map_or_default(|options| options.into_build_options()),
                    )
                })
                .collect(),
        }
    }
}

#[derive(Deserialize)]
struct RawModule {
    name: Option<String>,
    subdir: Option<String>,
    #[serde(rename = "license-files", alias = "license_files", default)]
    license_files: Vec<String>,
    #[serde(default)]
    disabled: bool,
    #[serde(
        rename = "no-python-timestamp-fix",
        alias = "no-python-timestamp_fix",
        alias = "no-python_timestamp-fix",
        alias = "no-python_timestamp_fix",
        alias = "no_python-timestamp-fix",
        alias = "no_python-timestamp_fix",
        alias = "no_python_timestamp-fix",
        alias = "no_python_timestamp_fix",
        default
    )]
    no_python_timestamp_fix: bool,
    #[serde(rename = "only-arches", alias = "only_arches", default)]
    only_arches: Vec<String>,
    #[serde(rename = "skip-arches", alias = "skip_arches", default)]
    skip_arches: Vec<String>,
    #[serde(rename = "build-options", alias = "build_options", default)]
    build_options: Option<RawBuildOptions>,
    #[serde(rename = "secret-env", alias = "secret_env", default)]
    secret_env: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    sources: Vec<RawSourceEntry>,
    #[serde(default)]
    modules: Vec<RawModuleEntry>,
}

impl RawModule {
    fn into_module(self) -> Result<Module, BackendError> {
        let name = match self.name {
            Some(name)
                if !name.trim().is_empty()
                    && !name.chars().any(|c| c.is_whitespace() || c == '/') =>
            {
                name
            }
            _ => {
                return Err(BackendError::InvalidRecipe(
                    "flatpak manifest: module without a name".into(),
                ));
            }
        };
        let mut sources = Vec::with_capacity(self.sources.len());
        for entry in self.sources {
            let source = match entry {
                RawSourceEntry::External(_path) => {
                    return Err(BackendError::Unsupported(
                        "flatpak manifest: external source file is not supported".into(),
                    ));
                }
                RawSourceEntry::Inline(source) => source,
            };
            let kind = match source.kind {
                Some(kind) if !kind.trim().is_empty() => kind,
                _ => {
                    return Err(BackendError::InvalidRecipe(
                        "flatpak manifest: module has a source without a type".into(),
                    ));
                }
            };
            sources.push(Source {
                kind,
                url: source.url,
                mirror_urls: source.mirror_urls,
                path: source.path,
                paths: source.paths,
                dest: source.dest,
                dest_filename: source.dest_filename,
                only_arches: source.only_arches,
                skip_arches: source.skip_arches,
            });
        }
        let modules = self
            .modules
            .into_iter()
            .map(RawModuleEntry::into_module)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Module {
            name,
            subdir: self.subdir,
            license_files: self.license_files,
            disabled: self.disabled,
            no_python_timestamp_fix: self.no_python_timestamp_fix,
            only_arches: self.only_arches,
            skip_arches: self.skip_arches,
            build_options: self
                .build_options
                .map_or_default(|options| options.into_build_options()),
            secret_env: self.secret_env.unwrap_or_default(),
            sources,
            modules,
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawSourceEntry {
    Inline(Box<RawSource>),
    External(String),
}

#[derive(Deserialize)]
struct RawSource {
    #[serde(rename = "type")]
    kind: Option<String>,
    url: Option<String>,
    #[serde(rename = "mirror-urls", alias = "mirror_urls", default)]
    mirror_urls: Vec<String>,
    path: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    dest: Option<String>,
    #[serde(rename = "dest-filename", alias = "dest_filename")]
    dest_filename: Option<String>,
    #[serde(rename = "only-arches", alias = "only_arches", default)]
    only_arches: Vec<String>,
    #[serde(rename = "skip-arches", alias = "skip_arches", default)]
    skip_arches: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = "\
#!BuildVersion: 3.38.2
---
app-id: org.gnome.Mahjongg
runtime: org.gnome.Platform
sdk: org.gnome.Sdk
runtime-version: '3.38'
command: gnome-mahjongg
modules:
- name: gnome-mahjongg
  buildsystem: meson
  sources:
  - type: archive
    url: https://example.org/gnome-mahjongg-3.38.2.tar.xz
    sha256: '928708b4c625cad4b05199ca2948f6a545bfab368a1fc576feed0a7432e454f3'
";

    fn yaml(content: &str) -> Result<Manifest, BackendError> {
        parse_manifest(ManifestFormat::Yaml, content)
    }

    #[test]
    fn parses_yaml_manifest_with_build_version() {
        let manifest = yaml(YAML).unwrap();
        assert_eq!(manifest.app_id, "org.gnome.Mahjongg");
        assert_eq!(manifest.runtime, "org.gnome.Platform");
        assert_eq!(manifest.runtime_version, "3.38");
        assert_eq!(manifest.sdk, "org.gnome.Sdk");
        assert_eq!(manifest.build_version, "3.38.2");
        assert_eq!(manifest.branch, None);
        assert_eq!(manifest.effective_branch(), "3.38.2");
        assert_eq!(manifest.modules.len(), 1);
        assert_eq!(manifest.modules[0].sources[0].kind, "archive");
    }

    #[test]
    fn yaml_alias_expansion_refuses_at_the_bound() {
        // Anchor/alias expansion past the node bound
        // refuses naming the bound, without carrying any
        // manifest value in the error.
        let anchored = vec!["\"lol\""; 1000].join(", ");
        let mut text = format!(
            "#!BuildVersion: 1\napp-id: org.example.App\nruntime: org.gnome.Platform\n\
             sdk: org.gnome.Sdk\nruntime-version: '1'\ncommand: app\nmodules: []\n\
             xa: &a [{anchored}]\n"
        );
        let mut previous = "a";
        for name in ["b", "c", "d"] {
            let aliases = vec![format!("*{previous}"); 9].join(", ");
            text.push_str(&format!("x{name}: &{name} [{aliases}]\n"));
            previous = name;
        }
        let error = yaml(&text).unwrap_err();
        assert!(error.to_string().contains("bound"), "{error}");
        assert!(!error.to_string().contains("lol"), "{error}");
    }

    #[test]
    fn build_version_absence_is_recorded_not_stamped_as_zero() {
        // Stock defaults a missing BuildVersion to `0`;
        // the declaration records the absence so an
        // explicit `0` stays distinct from no comment.
        let absent = yaml(
            "app-id: org.example.App\nruntime: org.gnome.Platform\n\
             sdk: org.gnome.Sdk\nruntime-version: '1'\ncommand: app\nmodules: []\n",
        )
        .unwrap();
        assert_eq!(absent.build_version, "0");
        assert!(!absent.build_version_declared);
        let explicit = yaml(
            "#!BuildVersion: 0\napp-id: org.example.App\n\
             runtime: org.gnome.Platform\nsdk: org.gnome.Sdk\n\
             runtime-version: '1'\ncommand: app\nmodules: []\n",
        )
        .unwrap();
        assert_eq!(explicit.build_version, "0");
        assert!(explicit.build_version_declared);
        assert_ne!(absent, explicit);
    }

    #[test]
    fn json_build_version_comment_is_unsupported() {
        // flatpak-builder parses JSON manifests as JSON, where a
        // `#!BuildVersion:` line is a parse error; accepting it
        // here would declare a bundle the builder cannot build.
        let body = "{\"app-id\": \"org.gnome.Chess\", \
                    \"runtime\": \"org.gnome.Platform\", \
                    \"runtime-version\": \"3.36\", \
                    \"sdk\": \"org.gnome.Sdk\"}";
        for prefix in [
            "#!BuildVersion: 3.36.2\n",
            "\n#!BuildVersion: 3.36.2\n",
            "\u{feff}#!BuildVersion: 3.36.2\r\n",
            "#!BuildVersion: not-a-version\n",
            "  #!BuildVersion: 3.36.2\n",
            "# comment\n#!BuildVersion: 3.36.2\n",
            "#!BuildVersion: 1.0\n#!BuildVersion: 2.0\n",
        ] {
            let err = parse_manifest(ManifestFormat::Json, &format!("{prefix}{body}")).unwrap_err();
            assert!(
                matches!(err, BackendError::Unsupported(_)),
                "{prefix:?}: {err}"
            );
            assert!(err.to_string().contains("BuildVersion"), "{err}");
        }
        // Without the comment the same JSON manifest parses, with
        // the default build version; the text inside a string
        // value is content, not a declaration.
        let manifest = parse_manifest(ManifestFormat::Json, body).unwrap();
        assert_eq!(manifest.app_id, "org.gnome.Chess");
        assert_eq!(manifest.build_version, "0");
        let manifest = parse_manifest(
            ManifestFormat::Json,
            "{\"app-id\": \"org.gnome.Chess\", \
              \"runtime\": \"org.gnome.Platform\", \
              \"runtime-version\": \"3.36\", \
              \"sdk\": \"org.gnome.Sdk\", \
              \"command\": \"#!BuildVersion: 9.9\"}",
        )
        .unwrap();
        assert_eq!(manifest.build_version, "0");
    }

    #[test]
    fn build_version_defaults_to_zero_and_branch_wins() {
        let manifest = yaml(
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\nbranch: stable\n",
        )
        .unwrap();
        assert_eq!(manifest.build_version, "0");
        assert_eq!(manifest.effective_branch(), "stable");
    }

    #[test]
    fn id_is_an_app_id_alias_but_must_agree() {
        let manifest = yaml(
            "id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n",
        )
        .unwrap();
        assert_eq!(manifest.app_id, "org.example.App");
        let err = yaml(
            "app-id: org.example.App\nid: org.example.Other\n\
             runtime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\n",
        )
        .unwrap_err();
        assert!(matches!(err, BackendError::InvalidRecipe(_)), "{err}");
    }

    #[test]
    fn missing_required_keys_fail_loudly() {
        for content in [
            "runtime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nruntime: org.example.Platform\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nruntime: org.example.Platform\nruntime-version: '1'\n",
        ] {
            let err = yaml(content).unwrap_err();
            assert!(matches!(err, BackendError::InvalidRecipe(_)), "{err}");
        }
    }

    #[test]
    fn runtime_version_integer_is_exact_decimal_is_refused() {
        let manifest = yaml(
            "app-id: org.example.App\nruntime: org.gnome.Platform\n\
             runtime-version: 47\nsdk: org.gnome.Sdk\n",
        )
        .unwrap();
        assert_eq!(manifest.runtime_version, "47");
        let err = yaml(
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: 25.10\nsdk: org.example.Sdk\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("must be quoted"), "{err}");
    }

    #[test]
    fn invalid_build_version_fails_loudly() {
        for content in [
            "#!BuildVersion: 1.0-rc1\napp-id: org.example.App\n",
            "#!BuildVersion:\napp-id: org.example.App\n",
            "#!BuildVersion: 1..0\napp-id: org.example.App\n",
            "#!BuildVersion: 1.0\n#!BuildVersion: 2.0\napp-id: org.example.App\n",
        ] {
            let err = yaml(content).unwrap_err();
            assert!(matches!(err, BackendError::InvalidRecipe(_)), "{err}");
        }
    }

    #[test]
    fn keys_that_change_deps_or_output_are_unsupported() {
        for extra in [
            "build-runtime: true\n",
            "build-extension: true\n",
            "base: org.example.Base\n",
            "sdk-extensions: [org.example.Extension]\n",
            "add-build-extensions: {org.example.Extension: {directory: ext}}\n",
            "var: org.example.Platform\n",
            "extension-tag: stable\n",
            "token-type: 1\n",
            "id-platform: org.example.Platform\n",
        ] {
            let content = format!(
                "app-id: org.example.App\nruntime: org.example.Platform\n\
                 runtime-version: '1'\nsdk: org.example.Sdk\n{extra}"
            );
            let err = yaml(&content).unwrap_err();
            assert!(
                matches!(err, BackendError::Unsupported(_)),
                "{extra}: {err}"
            );
        }
    }

    #[test]
    fn external_module_file_is_unsupported() {
        let err = yaml(
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\nmodules: [shared-modules/example.json]\n",
        )
        .unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
    }

    #[test]
    fn external_source_file_is_unsupported() {
        let err = yaml(
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             modules:\n- name: app\n  sources: [cargo-sources.json]\n",
        )
        .unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
    }

    #[test]
    fn invalid_ids_and_branch_fail_loudly() {
        for content in [
            "app-id: ../evil\nruntime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            "app-id: org.App\nruntime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nruntime: org.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nruntime: org.example.Platform\nruntime-version: '1'\nsdk: org.Sdk\n",
            "app-id: org.ex-ample.App\nruntime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nruntime: org.free-desktop.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nruntime: org.example.Platform\nruntime-version: '1'\nsdk: org.ex-ample.Sdk\n",
            "app-id: org.example.App\nruntime: 'org/example Platform'\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nruntime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\nbranch: --gpg-sign=key\n",
            "app-id: org.example.App\nruntime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\nbranch: stable/test\n",
            "app-id: org.example.App\nruntime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\nbranch: ''\n",
            "app-id: org.example.App\nruntime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\nbranch: .stable\n",
            "app-id: org.example.App\nruntime: org.example.Platform\nruntime-version: '.1'\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nruntime: org.example.Platform\nruntime-version: '+1'\nsdk: org.example.Sdk\n",
        ] {
            let err = yaml(content).unwrap_err();
            assert!(matches!(err, BackendError::InvalidRecipe(_)), "{err}");
        }
    }

    #[test]
    fn hyphen_in_final_id_component_is_valid() {
        let manifest = yaml(
            "app-id: org.example.My-App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n",
        )
        .unwrap();
        assert_eq!(manifest.app_id, "org.example.My-App");
    }

    #[test]
    fn format_comes_from_extension_only() {
        assert_eq!(
            ManifestFormat::from_path(Path::new("flatpak.yaml")).unwrap(),
            ManifestFormat::Yaml
        );
        assert_eq!(
            ManifestFormat::from_path(Path::new("flatpak.yml")).unwrap(),
            ManifestFormat::Yaml
        );
        assert_eq!(
            ManifestFormat::from_path(Path::new("flatpak.json")).unwrap(),
            ManifestFormat::Json
        );
        assert!(matches!(
            ManifestFormat::from_path(Path::new("flatpak.toml")),
            Err(BackendError::Unsupported(_))
        ));
    }

    #[test]
    fn parse_errors_never_echo_manifest_values() {
        // A serde type error names the string it saw; only the
        // format and position may be carried.
        let err = yaml(
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             build-runtime: s3cr3tvalue\n",
        )
        .unwrap_err();
        let message = err.to_string();
        assert!(!message.contains("s3cr3tvalue"), "{message}");
        assert!(message.contains("invalid YAML at line 5"), "{message}");
        let err = parse_manifest(ManifestFormat::Json, "{\"build-runtime\": \"s3cr3tvalue\"}")
            .unwrap_err();
        let message = err.to_string();
        assert!(!message.contains("s3cr3tvalue"), "{message}");
        assert!(message.contains("invalid JSON at line 1"), "{message}");
        let err = yaml("app-id: [s3cr3tvalue\n").unwrap_err();
        assert!(!err.to_string().contains("s3cr3tvalue"), "{err}");
        // The removed BuildVersion comment still counts as a
        // line, so positions name manifest lines.
        let err = yaml("#!BuildVersion: 1.0\napp-id: [unclosed\n").unwrap_err();
        assert!(err.to_string().contains("line 2"), "{err}");
    }

    #[test]
    fn manifest_errors_never_echo_values() {
        for content in [
            "app-id: https://user:s3cr3tvalue@example.org\n\
             runtime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nid: org.s3cr3tvalue.App\n\
             runtime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\nbranch: s3cr3tvalue/test\n",
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\nmodules: [s3cr3tvalue.json]\n",
            "#!BuildVersion: s3cr3tvalue\napp-id: org.example.App\n",
        ] {
            let err = yaml(content).unwrap_err();
            assert!(!err.to_string().contains("s3cr3tvalue"), "{err}");
        }
        let err = ManifestFormat::from_path(Path::new("s3cr3tvalue.toml")).unwrap_err();
        assert!(!err.to_string().contains("s3cr3tvalue"), "{err}");
        let err = validate_source_path("source path", Path::new("../s3cr3tvalue")).unwrap_err();
        assert!(!err.to_string().contains("s3cr3tvalue"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_source_path_fails_closed() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(OsStr::from_bytes(b"dir/\xff.tar"));
        assert!(validate_source_path("source path", path).is_err());
    }

    #[test]
    fn malformed_manifest_is_invalid_not_unsupported() {
        let err = yaml("app-id: [unclosed\n").unwrap_err();
        assert!(matches!(err, BackendError::InvalidRecipe(_)), "{err}");
        let err = parse_manifest(ManifestFormat::Json, "{not json").unwrap_err();
        assert!(matches!(err, BackendError::InvalidRecipe(_)), "{err}");
    }
}
