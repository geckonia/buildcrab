//! Typed build contract shared by the engine, backends, and callers.
//!
//! Distro identifiers, release strings, architecture names, version
//! constraints, and artifact kinds are opaque strings owned by the
//! backend or distro config, not enums in the core. Distro config is
//! data: keys and values the core does not model round-trip
//! unchanged, so config shapes outside the modelled set remain
//! representable. Unknown fields in the modelled types are rejected
//! on deserialize; [`DistroConfig`] settings are the extension point.
//!
//! Every type validates on construction and on deserialize, so a
//! value read from the wire carries the same invariants as a value
//! built in code.

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::metrics::{Metrics, stage_metric};

/// A contract value that cannot be represented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractError {
    /// A required field is empty.
    EmptyField {
        /// Field name, as serialized.
        field: &'static str,
    },
    /// A field value breaks its format rule.
    InvalidField {
        /// Field name, as serialized.
        field: &'static str,
        /// The rule the value breaks.
        reason: &'static str,
    },
    /// A path breaks its layout rule.
    InvalidPath {
        /// Field name, as serialized.
        field: &'static str,
        /// The rejected path.
        path: PathBuf,
        /// The rule the path breaks.
        reason: &'static str,
    },
    /// Two layout directories name the same directory.
    DuplicateLayoutDirectory {
        /// The directory named twice.
        directory: PathBuf,
    },
    /// The serialized contract version is not supported.
    UnsupportedContractVersion {
        /// Version found on the wire.
        found: u32,
        /// Version this build supports.
        supported: u32,
    },
}

impl std::fmt::Display for ContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContractError::EmptyField { field } => write!(f, "{field} must not be empty"),
            ContractError::InvalidField { field, reason } => write!(f, "{field} {reason}"),
            ContractError::InvalidPath {
                field,
                path,
                reason,
            } => write!(f, "{field} path {path:?} {reason}"),
            ContractError::DuplicateLayoutDirectory { directory } => {
                write!(f, "layout directory {directory:?} is named more than once")
            }
            ContractError::UnsupportedContractVersion { found, supported } => write!(
                f,
                "unsupported contract_version {found}; supported version is {supported}"
            ),
        }
    }
}

impl std::error::Error for ContractError {}

fn validate_token(field: &'static str, value: &str) -> Result<(), ContractError> {
    if value.is_empty() {
        return Err(ContractError::EmptyField { field });
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ContractError::InvalidField {
            field,
            reason: "must not contain whitespace or control characters",
        });
    }
    Ok(())
}

fn validate_text(field: &'static str, value: &str) -> Result<(), ContractError> {
    if value.trim().is_empty() {
        return Err(ContractError::EmptyField { field });
    }
    if value != value.trim() {
        return Err(ContractError::InvalidField {
            field,
            reason: "must not have leading or trailing whitespace",
        });
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(ContractError::InvalidField {
            field,
            reason: "must not contain control characters",
        });
    }
    Ok(())
}

fn validate_setting_value(value: &str) -> Result<(), ContractError> {
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(ContractError::InvalidField {
            field: "settings",
            reason: "values must not contain control characters",
        });
    }
    Ok(())
}

fn validate_path_text<'a>(field: &'static str, path: &'a Path) -> Result<&'a str, ContractError> {
    if path.as_os_str().is_empty() {
        return Err(ContractError::InvalidPath {
            field,
            path: path.to_owned(),
            reason: "must not be empty",
        });
    }
    let Some(text) = path.to_str() else {
        return Err(ContractError::InvalidPath {
            field,
            path: path.to_owned(),
            reason: "must be valid UTF-8",
        });
    };
    if text.chars().any(|c| c.is_control()) {
        return Err(ContractError::InvalidPath {
            field,
            path: path.to_owned(),
            reason: "must not contain control characters",
        });
    }
    Ok(text)
}

/// Whether a raw path segment is `.`. `components()` drops interior
/// and trailing `.` segments, so the check runs on the raw spelling
/// split by platform separators.
fn has_current_dir_segment(text: &str) -> bool {
    text.split(std::path::is_separator)
        .any(|segment| segment == ".")
}

/// A path inside the build root: relative, with normal components
/// only. Component-clean is a lexical property; filesystem
/// containment (symlinks) is the collector's check at use time.
fn validate_relative_path(field: &'static str, path: &Path) -> Result<(), ContractError> {
    let text = validate_path_text(field, path)?;
    if path.is_absolute() {
        return Err(ContractError::InvalidPath {
            field,
            path: path.to_owned(),
            reason: "must be relative",
        });
    }
    if has_current_dir_segment(text)
        || !path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ContractError::InvalidPath {
            field,
            path: path.to_owned(),
            reason: "must not contain root, parent, or current-directory components",
        });
    }
    Ok(())
}

fn validate_root_path(path: &Path) -> Result<(), ContractError> {
    let text = validate_path_text("root", path)?;
    if !path.is_absolute() {
        return Err(ContractError::InvalidPath {
            field: "root",
            path: path.to_owned(),
            reason: "must be absolute",
        });
    }
    if has_current_dir_segment(text)
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ContractError::InvalidPath {
            field: "root",
            path: path.to_owned(),
            reason: "must not contain parent or current-directory components",
        });
    }
    Ok(())
}

fn validate_recipe_path(path: &Path) -> Result<(), ContractError> {
    validate_path_text("recipe", path)?;
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ContractError::InvalidPath {
            field: "recipe",
            path: path.to_owned(),
            reason: "must not contain parent-directory components",
        });
    }
    if !path
        .components()
        .any(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ContractError::InvalidPath {
            field: "recipe",
            path: path.to_owned(),
            reason: "must name a recipe file",
        });
    }
    Ok(())
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// A build stage, reported structurally instead of scraped from logs.
/// Declaration order is execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// Prepare the container root.
    Init,
    /// Install build dependencies into the root.
    Install,
    /// Run recipe scriptlets.
    Scriptlet,
    /// Run the recipe build tool.
    Build,
}

impl Stage {
    /// Every stage, in execution order.
    pub const ALL: [Stage; 4] = [Stage::Init, Stage::Install, Stage::Scriptlet, Stage::Build];

    /// Stable lowercase name for machine-readable verdicts. The
    /// serialized form is the same string.
    pub fn name(self) -> &'static str {
        match self {
            Stage::Init => "init",
            Stage::Install => "install",
            Stage::Scriptlet => "scriptlet",
            Stage::Build => "build",
        }
    }
}

/// How a stage ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StageOutcome {
    /// The stage completed.
    Succeeded,
    /// The stage ran and failed.
    Failed,
    /// The stage did not run.
    Skipped,
}

impl StageOutcome {
    /// Stable lowercase name for machine-readable verdicts. The
    /// serialized form is the same string.
    pub fn name(self) -> &'static str {
        match self {
            StageOutcome::Succeeded => "succeeded",
            StageOutcome::Failed => "failed",
            StageOutcome::Skipped => "skipped",
        }
    }
}

/// The structured result of one stage.
///
/// Invariants hold for constructed and deserialized values alike: a
/// succeeded stage has no failure message and no nonzero exit code,
/// a failed stage carries a message and no zero exit code, and a
/// skipped stage has no exit code and zero duration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawStageResult")]
pub struct StageResult {
    stage: Stage,
    outcome: StageOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStageResult {
    stage: Stage,
    outcome: StageOutcome,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    message: Option<String>,
}

impl TryFrom<RawStageResult> for StageResult {
    type Error = ContractError;

    fn try_from(raw: RawStageResult) -> Result<Self, ContractError> {
        let result = StageResult {
            stage: raw.stage,
            outcome: raw.outcome,
            exit_code: raw.exit_code,
            duration_ms: raw.duration_ms,
            message: raw.message,
        };
        result.validate()?;
        Ok(result)
    }
}

impl StageResult {
    /// A stage that completed in `duration`.
    pub fn succeeded(stage: Stage, duration: Duration) -> Self {
        StageResult {
            stage,
            outcome: StageOutcome::Succeeded,
            exit_code: None,
            duration_ms: duration_ms(duration),
            message: None,
        }
    }

    /// A stage that ran for `duration` and failed. `exit_code` is
    /// `None` when no process exit code exists (signal, engine
    /// error before exec). The message is the structured failure
    /// reason and must be non-empty.
    pub fn failed(
        stage: Stage,
        duration: Duration,
        exit_code: Option<i32>,
        message: impl Into<String>,
    ) -> Result<Self, ContractError> {
        let result = StageResult {
            stage,
            outcome: StageOutcome::Failed,
            exit_code,
            duration_ms: duration_ms(duration),
            message: Some(message.into()),
        };
        result.validate()?;
        Ok(result)
    }

    /// A stage that did not run, with the reason it was skipped.
    pub fn skipped(stage: Stage, message: impl Into<String>) -> Result<Self, ContractError> {
        let result = StageResult {
            stage,
            outcome: StageOutcome::Skipped,
            exit_code: None,
            duration_ms: 0,
            message: Some(message.into()),
        };
        result.validate()?;
        Ok(result)
    }

    fn validate(&self) -> Result<(), ContractError> {
        if let Some(message) = &self.message {
            validate_text("message", message)?;
        }
        let invalid = |reason: &'static str| ContractError::InvalidField {
            field: "outcome",
            reason,
        };
        match self.outcome {
            StageOutcome::Succeeded => {
                if self.message.is_some() {
                    return Err(invalid("succeeded stage must not carry a failure message"));
                }
                if matches!(self.exit_code, Some(code) if code != 0) {
                    return Err(invalid(
                        "succeeded stage must not carry a nonzero exit code",
                    ));
                }
            }
            StageOutcome::Failed => {
                if self.message.is_none() {
                    return Err(invalid("failed stage must carry a failure message"));
                }
                if self.exit_code == Some(0) {
                    return Err(invalid("failed stage must not carry a zero exit code"));
                }
            }
            StageOutcome::Skipped => {
                if self.message.is_none() {
                    return Err(invalid("skipped stage must carry a skip reason"));
                }
                if self.exit_code.is_some() {
                    return Err(invalid("skipped stage must not carry an exit code"));
                }
                if self.duration_ms != 0 {
                    return Err(invalid("skipped stage must have zero duration"));
                }
            }
        }
        Ok(())
    }

    /// The stage this result reports.
    pub fn stage(&self) -> Stage {
        self.stage
    }

    /// How the stage ended.
    pub fn outcome(&self) -> StageOutcome {
        self.outcome
    }

    /// Process exit code, when one exists.
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Wall-clock duration of the stage, in milliseconds as
    /// serialized.
    pub fn duration_ms(&self) -> u64 {
        self.duration_ms
    }

    /// Wall-clock duration of the stage.
    pub fn duration(&self) -> Duration {
        Duration::from_millis(self.duration_ms)
    }

    /// Failure message or skip reason, when present.
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Whether the stage succeeded.
    pub fn is_success(&self) -> bool {
        self.outcome == StageOutcome::Succeeded
    }

    /// Record this result in the metrics store: the stage duration
    /// aggregate (`stage.<stage>`) and one outcome counter
    /// (`stage.<stage>.<outcome>`). Metric names derive from the
    /// stage and outcome enums only.
    pub fn record_metrics(&self, metrics: &Metrics) {
        metrics.record(&stage_metric(self.stage), self.duration());
        metrics.increment(&format!(
            "stage.{}.{}",
            self.stage.name(),
            self.outcome.name()
        ));
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Record every stage result in the metrics store. See
/// [`StageResult::record_metrics`].
pub fn record_stage_metrics(metrics: &Metrics, results: &[StageResult]) {
    for result in results {
        result.record_metrics(metrics);
    }
}

/// One declared build dependency. The name and the version
/// constraint are opaque strings: constraint syntax is the distro's,
/// not the core's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawDependencyRef")]
pub struct DependencyRef {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    constraint: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    preinstall: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDependencyRef {
    name: String,
    #[serde(default)]
    constraint: Option<String>,
    #[serde(default)]
    preinstall: bool,
    #[serde(default)]
    location: Option<PathBuf>,
}

impl TryFrom<RawDependencyRef> for DependencyRef {
    type Error = ContractError;

    fn try_from(raw: RawDependencyRef) -> Result<Self, ContractError> {
        let mut dependency = DependencyRef::new(raw.name)?;
        if let Some(constraint) = raw.constraint {
            dependency = dependency.with_constraint(constraint)?;
        }
        dependency.preinstall = raw.preinstall;
        if let Some(location) = raw.location {
            dependency = dependency.with_location(location)?;
        }
        Ok(dependency)
    }
}

impl DependencyRef {
    /// A dependency with no version constraint, installed in the
    /// main install pass.
    pub fn new(name: impl Into<String>) -> Result<Self, ContractError> {
        let name = name.into();
        validate_token("name", &name)?;
        Ok(DependencyRef {
            name,
            constraint: None,
            preinstall: false,
            location: None,
        })
    }

    /// Attach an opaque version constraint, verbatim.
    pub fn with_constraint(mut self, constraint: impl Into<String>) -> Result<Self, ContractError> {
        let constraint = constraint.into();
        validate_text("constraint", &constraint)?;
        self.constraint = Some(constraint);
        Ok(self)
    }

    /// Mark whether the dependency installs in the preinstall pass,
    /// before the main install pass.
    pub fn with_preinstall(mut self, preinstall: bool) -> Self {
        self.preinstall = preinstall;
        self
    }

    /// Attach the caller-side location of the downloaded dependency
    /// package. The engine installs from this location; it does not
    /// solve or fetch dependencies.
    pub fn with_location(mut self, location: impl Into<PathBuf>) -> Result<Self, ContractError> {
        let location = location.into();
        validate_path_text("location", &location)?;
        self.location = Some(location);
        Ok(self)
    }

    /// Dependency name, opaque to the core.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Opaque version constraint, when declared.
    pub fn constraint(&self) -> Option<&str> {
        self.constraint.as_deref()
    }

    /// Whether the dependency installs in the preinstall pass.
    pub fn is_preinstall(&self) -> bool {
        self.preinstall
    }

    /// Caller-side location of the downloaded dependency package,
    /// when declared.
    pub fn location(&self) -> Option<&Path> {
        self.location.as_deref()
    }
}

/// The dependencies declared for one build, in install order.
///
/// Exact duplicates (same name, constraint, preinstall flag, and
/// location) collapse to the first occurrence, in code and on
/// deserialize. The same name with a different constraint,
/// preinstall flag, or location is a distinct entry, so distinct
/// package files are retained. Order is significant and is
/// preserved by serialization as a list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<DependencyRef>", into = "Vec<DependencyRef>")]
pub struct DepSet {
    dependencies: Vec<DependencyRef>,
}

impl From<DepSet> for Vec<DependencyRef> {
    fn from(deps: DepSet) -> Self {
        deps.dependencies
    }
}

impl TryFrom<Vec<DependencyRef>> for DepSet {
    type Error = ContractError;

    fn try_from(dependencies: Vec<DependencyRef>) -> Result<Self, ContractError> {
        Ok(dependencies.into_iter().collect())
    }
}

impl FromIterator<DependencyRef> for DepSet {
    fn from_iter<I: IntoIterator<Item = DependencyRef>>(iter: I) -> Self {
        let mut deps = DepSet::new();
        deps.extend(iter);
        deps
    }
}

impl Extend<DependencyRef> for DepSet {
    fn extend<I: IntoIterator<Item = DependencyRef>>(&mut self, iter: I) {
        for dependency in iter {
            self.insert(dependency);
        }
    }
}

impl<'a> IntoIterator for &'a DepSet {
    type Item = &'a DependencyRef;
    type IntoIter = std::slice::Iter<'a, DependencyRef>;

    fn into_iter(self) -> Self::IntoIter {
        self.dependencies.iter()
    }
}

impl DepSet {
    /// An empty dependency set.
    pub fn new() -> Self {
        DepSet::default()
    }

    /// Insert a dependency at the end of the install order. Returns
    /// `false` when an exact duplicate is already present and the
    /// set is unchanged.
    pub fn insert(&mut self, dependency: DependencyRef) -> bool {
        if self.dependencies.contains(&dependency) {
            return false;
        }
        self.dependencies.push(dependency);
        true
    }

    /// Whether an exact duplicate of `dependency` is present.
    pub fn contains(&self, dependency: &DependencyRef) -> bool {
        self.dependencies.contains(dependency)
    }

    /// Dependencies in install order.
    pub fn iter(&self) -> impl Iterator<Item = &DependencyRef> {
        self.dependencies.iter()
    }

    /// Preinstall-pass dependencies, in install order.
    pub fn preinstall_dependencies(&self) -> impl Iterator<Item = &DependencyRef> {
        self.dependencies
            .iter()
            .filter(|dependency| dependency.is_preinstall())
    }

    /// Number of dependencies.
    pub fn len(&self) -> usize {
        self.dependencies.len()
    }

    /// Whether no dependencies are declared.
    pub fn is_empty(&self) -> bool {
        self.dependencies.is_empty()
    }
}

/// Distro configuration as data.
///
/// The identifier and release are opaque strings; the core parses
/// neither as a version. Settings are unmodelled key/value data:
/// unknown keys, empty values, and value order within a key
/// round-trip unchanged. A config shape the core does not model
/// remains representable through settings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawDistroConfig")]
pub struct DistroConfig {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    release: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    settings: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDistroConfig {
    id: String,
    #[serde(default)]
    release: Option<String>,
    #[serde(default)]
    settings: BTreeMap<String, Vec<String>>,
}

impl TryFrom<RawDistroConfig> for DistroConfig {
    type Error = ContractError;

    fn try_from(raw: RawDistroConfig) -> Result<Self, ContractError> {
        let mut config = DistroConfig::new(raw.id)?;
        if let Some(release) = raw.release {
            config = config.with_release(release)?;
        }
        for (key, values) in raw.settings {
            config = config.with_setting(key, values)?;
        }
        Ok(config)
    }
}

impl DistroConfig {
    /// A distro config with no release and no settings.
    pub fn new(id: impl Into<String>) -> Result<Self, ContractError> {
        let id = id.into();
        validate_token("id", &id)?;
        Ok(DistroConfig {
            id,
            release: None,
            settings: BTreeMap::new(),
        })
    }

    /// Attach the opaque release string, verbatim.
    pub fn with_release(mut self, release: impl Into<String>) -> Result<Self, ContractError> {
        let release = release.into();
        validate_text("release", &release)?;
        self.release = Some(release);
        Ok(self)
    }

    /// Set one unmodelled setting, replacing any previous values for
    /// the key. An empty value list is a flag-style setting.
    pub fn with_setting(
        mut self,
        key: impl Into<String>,
        values: Vec<String>,
    ) -> Result<Self, ContractError> {
        let key = key.into();
        validate_text("settings", &key)?;
        for value in &values {
            validate_setting_value(value)?;
        }
        self.settings.insert(key, values);
        Ok(self)
    }

    /// Distro identifier, opaque to the core.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Opaque release string, when declared.
    pub fn release(&self) -> Option<&str> {
        self.release.as_deref()
    }

    /// Unmodelled settings, keyed by setting name.
    pub fn settings(&self) -> &BTreeMap<String, Vec<String>> {
        &self.settings
    }

    /// Values for one setting, in declared order.
    pub fn setting(&self, key: &str) -> Option<&[String]> {
        self.settings.get(key).map(Vec::as_slice)
    }
}

/// A reference to one build artifact.
///
/// The path is relative to the build root and component-clean (no
/// root, parent, or current-directory components). The kind is an
/// opaque backend-defined string.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawArtifactRef")]
pub struct ArtifactRef {
    kind: String,
    path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArtifactRef {
    kind: String,
    path: PathBuf,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    sha256: Option<String>,
}

impl TryFrom<RawArtifactRef> for ArtifactRef {
    type Error = ContractError;

    fn try_from(raw: RawArtifactRef) -> Result<Self, ContractError> {
        let mut artifact = ArtifactRef::new(raw.kind, raw.path)?;
        if let Some(size_bytes) = raw.size_bytes {
            artifact = artifact.with_size_bytes(size_bytes);
        }
        if let Some(sha256) = raw.sha256 {
            artifact = artifact.with_sha256(sha256)?;
        }
        Ok(artifact)
    }
}

impl ArtifactRef {
    /// An artifact of `kind` at a root-relative `path`, with no size
    /// or digest recorded.
    pub fn new(kind: impl Into<String>, path: impl Into<PathBuf>) -> Result<Self, ContractError> {
        let kind = kind.into();
        validate_token("kind", &kind)?;
        let path = path.into();
        validate_relative_path("path", &path)?;
        Ok(ArtifactRef {
            kind,
            path,
            size_bytes: None,
            sha256: None,
        })
    }

    /// Record the artifact size in bytes.
    pub fn with_size_bytes(mut self, size_bytes: u64) -> Self {
        self.size_bytes = Some(size_bytes);
        self
    }

    /// Record the artifact SHA-256 digest as 64 hex characters;
    /// stored lowercase.
    pub fn with_sha256(mut self, sha256: impl Into<String>) -> Result<Self, ContractError> {
        let sha256 = sha256.into();
        if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ContractError::InvalidField {
                field: "sha256",
                reason: "must be 64 hex characters",
            });
        }
        self.sha256 = Some(sha256.to_ascii_lowercase());
        Ok(self)
    }

    /// Backend-defined artifact kind, opaque to the core.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Root-relative artifact path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Artifact size in bytes, when recorded.
    pub fn size_bytes(&self) -> Option<u64> {
        self.size_bytes
    }

    /// Lowercase hex SHA-256 digest, when recorded.
    pub fn sha256(&self) -> Option<&str> {
        self.sha256.as_deref()
    }
}

/// Directory layout of one build root.
///
/// The root is absolute; every named directory is a component-clean
/// relative path under it, and no two named directories coincide.
/// Named directories may nest inside one another.
/// Defaults are `SOURCES`, `BUILD`, `OTHER`, `RPMS`, `SRPMS`, and
/// `home`; each directory is data and can be set to another relative
/// path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawRootLayout")]
pub struct RootLayout {
    root: PathBuf,
    sources: PathBuf,
    build: PathBuf,
    other: PathBuf,
    rpms: PathBuf,
    srpms: PathBuf,
    home: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRootLayout {
    root: PathBuf,
    #[serde(default = "default_sources_dir")]
    sources: PathBuf,
    #[serde(default = "default_build_dir")]
    build: PathBuf,
    #[serde(default = "default_other_dir")]
    other: PathBuf,
    #[serde(default = "default_rpms_dir")]
    rpms: PathBuf,
    #[serde(default = "default_srpms_dir")]
    srpms: PathBuf,
    #[serde(default = "default_home_dir")]
    home: PathBuf,
}

fn default_sources_dir() -> PathBuf {
    PathBuf::from("SOURCES")
}

fn default_build_dir() -> PathBuf {
    PathBuf::from("BUILD")
}

fn default_other_dir() -> PathBuf {
    PathBuf::from("OTHER")
}

fn default_rpms_dir() -> PathBuf {
    PathBuf::from("RPMS")
}

fn default_srpms_dir() -> PathBuf {
    PathBuf::from("SRPMS")
}

fn default_home_dir() -> PathBuf {
    PathBuf::from("home")
}

impl TryFrom<RawRootLayout> for RootLayout {
    type Error = ContractError;

    fn try_from(raw: RawRootLayout) -> Result<Self, ContractError> {
        let layout = RootLayout {
            root: raw.root,
            sources: raw.sources,
            build: raw.build,
            other: raw.other,
            rpms: raw.rpms,
            srpms: raw.srpms,
            home: raw.home,
        };
        layout.validate()?;
        Ok(layout)
    }
}

impl RootLayout {
    /// A layout with default directory names under `root`.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, ContractError> {
        let layout = RootLayout {
            root: root.into(),
            sources: default_sources_dir(),
            build: default_build_dir(),
            other: default_other_dir(),
            rpms: default_rpms_dir(),
            srpms: default_srpms_dir(),
            home: default_home_dir(),
        };
        layout.validate()?;
        Ok(layout)
    }

    /// Set the sources directory, relative to the root.
    pub fn with_sources(mut self, sources: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.sources = sources.into();
        self.validate()?;
        Ok(self)
    }

    /// Set the build directory, relative to the root.
    pub fn with_build(mut self, build: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.build = build.into();
        self.validate()?;
        Ok(self)
    }

    /// Set the other-artifacts directory, relative to the root.
    pub fn with_other(mut self, other: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.other = other.into();
        self.validate()?;
        Ok(self)
    }

    /// Set the binary-packages directory, relative to the root.
    pub fn with_rpms(mut self, rpms: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.rpms = rpms.into();
        self.validate()?;
        Ok(self)
    }

    /// Set the source-packages directory, relative to the root.
    pub fn with_srpms(mut self, srpms: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.srpms = srpms.into();
        self.validate()?;
        Ok(self)
    }

    /// Set the build-user home directory, relative to the root.
    pub fn with_home(mut self, home: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.home = home.into();
        self.validate()?;
        Ok(self)
    }

    fn validate(&self) -> Result<(), ContractError> {
        validate_root_path(&self.root)?;
        let directories: [(&'static str, &PathBuf); 6] = [
            ("sources", &self.sources),
            ("build", &self.build),
            ("other", &self.other),
            ("rpms", &self.rpms),
            ("srpms", &self.srpms),
            ("home", &self.home),
        ];
        for (field, directory) in directories {
            validate_relative_path(field, directory)?;
        }
        for (index, (_, directory)) in directories.iter().enumerate() {
            if directories[..index]
                .iter()
                .any(|(_, earlier)| earlier == directory)
            {
                return Err(ContractError::DuplicateLayoutDirectory {
                    directory: (*directory).clone(),
                });
            }
        }
        Ok(())
    }

    /// Absolute build root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Sources directory, relative to the root.
    pub fn sources(&self) -> &Path {
        &self.sources
    }

    /// Build directory, relative to the root.
    pub fn build(&self) -> &Path {
        &self.build
    }

    /// Other-artifacts directory, relative to the root.
    pub fn other(&self) -> &Path {
        &self.other
    }

    /// Binary-packages directory, relative to the root.
    pub fn rpms(&self) -> &Path {
        &self.rpms
    }

    /// Source-packages directory, relative to the root.
    pub fn srpms(&self) -> &Path {
        &self.srpms
    }

    /// Build-user home directory, relative to the root.
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// Absolute sources directory.
    pub fn sources_dir(&self) -> PathBuf {
        self.root.join(&self.sources)
    }

    /// Absolute build directory.
    pub fn build_dir(&self) -> PathBuf {
        self.root.join(&self.build)
    }

    /// Absolute other-artifacts directory.
    pub fn other_dir(&self) -> PathBuf {
        self.root.join(&self.other)
    }

    /// Absolute binary-packages directory.
    pub fn rpms_dir(&self) -> PathBuf {
        self.root.join(&self.rpms)
    }

    /// Absolute source-packages directory.
    pub fn srpms_dir(&self) -> PathBuf {
        self.root.join(&self.srpms)
    }

    /// Absolute build-user home directory.
    pub fn home_dir(&self) -> PathBuf {
        self.root.join(&self.home)
    }
}

/// One build request, in distro-neutral terms.
///
/// The backend id, architecture, and variant are opaque strings.
/// An absent backend id selects recipe detection, with ambiguity
/// surfaced for explicit selection. The recipe path names a file
/// without parent-directory components; the sources path is the
/// host source tree. Network access and credentials are not part
/// of the contract.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawBuildRequest")]
pub struct BuildRequest {
    contract_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    backend: Option<String>,
    recipe: PathBuf,
    sources: PathBuf,
    arch: String,
    distro: DistroConfig,
    #[serde(skip_serializing_if = "DepSet::is_empty")]
    dependencies: DepSet,
    root_layout: RootLayout,
    #[serde(skip_serializing_if = "Option::is_none")]
    variant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jobs: Option<NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_secs: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_bytes: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_bytes: Option<NonZeroU64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuildRequest {
    #[serde(default = "default_contract_version")]
    contract_version: u32,
    #[serde(default)]
    backend: Option<String>,
    recipe: PathBuf,
    sources: PathBuf,
    arch: String,
    distro: DistroConfig,
    #[serde(default)]
    dependencies: DepSet,
    root_layout: RootLayout,
    #[serde(default)]
    variant: Option<String>,
    #[serde(default)]
    jobs: Option<NonZeroU32>,
    #[serde(default)]
    timeout_secs: Option<NonZeroU64>,
    #[serde(default)]
    memory_bytes: Option<NonZeroU64>,
    #[serde(default)]
    disk_bytes: Option<NonZeroU64>,
}

fn default_contract_version() -> u32 {
    BuildRequest::CONTRACT_VERSION
}

impl TryFrom<RawBuildRequest> for BuildRequest {
    type Error = ContractError;

    fn try_from(raw: RawBuildRequest) -> Result<Self, ContractError> {
        if raw.contract_version != BuildRequest::CONTRACT_VERSION {
            return Err(ContractError::UnsupportedContractVersion {
                found: raw.contract_version,
                supported: BuildRequest::CONTRACT_VERSION,
            });
        }
        let mut request = BuildRequest::new(
            raw.backend,
            raw.recipe,
            raw.sources,
            raw.arch,
            raw.distro,
            raw.root_layout,
        )?;
        request.dependencies = raw.dependencies;
        if let Some(variant) = raw.variant {
            request = request.with_variant(variant)?;
        }
        request.jobs = raw.jobs;
        request.timeout_secs = raw.timeout_secs;
        request.memory_bytes = raw.memory_bytes;
        request.disk_bytes = raw.disk_bytes;
        Ok(request)
    }
}

impl BuildRequest {
    /// Serialized contract version.
    pub const CONTRACT_VERSION: u32 = 1;

    /// A request with no dependencies, variant, or resource
    /// limits. `backend` is the explicit backend id, or `None` for
    /// recipe detection.
    pub fn new(
        backend: Option<String>,
        recipe: impl Into<PathBuf>,
        sources: impl Into<PathBuf>,
        arch: impl Into<String>,
        distro: DistroConfig,
        root_layout: RootLayout,
    ) -> Result<Self, ContractError> {
        if let Some(backend) = &backend {
            validate_token("backend", backend)?;
        }
        let recipe = recipe.into();
        validate_recipe_path(&recipe)?;
        let sources = sources.into();
        validate_path_text("sources", &sources)?;
        let arch = arch.into();
        validate_token("arch", &arch)?;
        Ok(BuildRequest {
            contract_version: Self::CONTRACT_VERSION,
            backend,
            recipe,
            sources,
            arch,
            distro,
            dependencies: DepSet::new(),
            root_layout,
            variant: None,
            jobs: None,
            timeout_secs: None,
            memory_bytes: None,
            disk_bytes: None,
        })
    }

    /// Set the declared dependencies, in install order.
    pub fn with_dependencies(mut self, dependencies: DepSet) -> Self {
        self.dependencies = dependencies;
        self
    }

    /// Set the opaque build variant (flavor) name.
    pub fn with_variant(mut self, variant: impl Into<String>) -> Result<Self, ContractError> {
        let variant = variant.into();
        validate_token("variant", &variant)?;
        self.variant = Some(variant);
        Ok(self)
    }

    /// Set the parallel job limit.
    pub fn with_jobs(mut self, jobs: NonZeroU32) -> Self {
        self.jobs = Some(jobs);
        self
    }

    /// Set the build timeout in seconds.
    pub fn with_timeout_secs(mut self, timeout_secs: NonZeroU64) -> Self {
        self.timeout_secs = Some(timeout_secs);
        self
    }

    /// Set the memory limit in bytes.
    pub fn with_memory_bytes(mut self, memory_bytes: NonZeroU64) -> Self {
        self.memory_bytes = Some(memory_bytes);
        self
    }

    /// Set the disk limit in bytes.
    pub fn with_disk_bytes(mut self, disk_bytes: NonZeroU64) -> Self {
        self.disk_bytes = Some(disk_bytes);
        self
    }

    /// Serialized contract version.
    pub fn contract_version(&self) -> u32 {
        self.contract_version
    }

    /// Explicit backend id, opaque to the core. `None` selects
    /// recipe detection.
    pub fn backend(&self) -> Option<&str> {
        self.backend.as_deref()
    }

    /// Recipe file path.
    pub fn recipe(&self) -> &Path {
        &self.recipe
    }

    /// Host source tree path.
    pub fn sources(&self) -> &Path {
        &self.sources
    }

    /// Target architecture, opaque to the core.
    pub fn arch(&self) -> &str {
        &self.arch
    }

    /// Distro configuration data.
    pub fn distro(&self) -> &DistroConfig {
        &self.distro
    }

    /// Declared dependencies, in install order.
    pub fn dependencies(&self) -> &DepSet {
        &self.dependencies
    }

    /// Build root layout.
    pub fn root_layout(&self) -> &RootLayout {
        &self.root_layout
    }

    /// Opaque build variant name, when declared.
    pub fn variant(&self) -> Option<&str> {
        self.variant.as_deref()
    }

    /// Parallel job limit, when declared.
    pub fn jobs(&self) -> Option<NonZeroU32> {
        self.jobs
    }

    /// Build timeout in seconds, when declared.
    pub fn timeout_secs(&self) -> Option<NonZeroU64> {
        self.timeout_secs
    }

    /// Memory limit in bytes, when declared.
    pub fn memory_bytes(&self) -> Option<NonZeroU64> {
        self.memory_bytes
    }

    /// Disk limit in bytes, when declared.
    pub fn disk_bytes(&self) -> Option<NonZeroU64> {
        self.disk_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_root() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\build\root")
        } else {
            PathBuf::from("/build/root")
        }
    }

    fn legacy_distro() -> DistroConfig {
        DistroConfig::new("legacy")
            .unwrap()
            .with_release("legacy-release.1+build")
            .unwrap()
            .with_setting("LegacyFlag", vec![])
            .unwrap()
            .with_setting("Macros", vec!["%_legacy 1".into(), "%_empty".into()])
            .unwrap()
            .with_setting("Prefer", vec!["legacy-compiler".into(), "".into()])
            .unwrap()
            .with_setting("UnmodelledKey", vec!["first".into(), "second".into()])
            .unwrap()
    }

    fn layout() -> RootLayout {
        RootLayout::new(test_root()).unwrap()
    }

    fn request() -> BuildRequest {
        let dependencies: DepSet = [
            DependencyRef::new("legacy-base")
                .unwrap()
                .with_preinstall(true),
            DependencyRef::new("compiler")
                .unwrap()
                .with_constraint(">= 1.0")
                .unwrap()
                .with_location("packages/compiler.pkg")
                .unwrap(),
        ]
        .into_iter()
        .collect();
        BuildRequest::new(
            Some("example".into()),
            "pkg.example",
            "sources",
            "x86_64",
            legacy_distro(),
            layout(),
        )
        .unwrap()
        .with_dependencies(dependencies)
        .with_variant("legacy-variant")
        .unwrap()
        .with_jobs(NonZeroU32::new(4).unwrap())
        .with_timeout_secs(NonZeroU64::new(3600).unwrap())
        .with_memory_bytes(NonZeroU64::new(1 << 30).unwrap())
        .with_disk_bytes(NonZeroU64::new(1 << 31).unwrap())
    }

    #[test]
    fn stage_names_and_serialized_forms_are_stable() {
        assert_eq!(
            Stage::ALL.map(Stage::name),
            ["init", "install", "scriptlet", "build"]
        );
        for stage in Stage::ALL {
            let json = serde_json::to_string(&stage).unwrap();
            assert_eq!(json, format!("{:?}", stage.name()));
            assert_eq!(serde_json::from_str::<Stage>(&json).unwrap(), stage);
        }
        assert_eq!(StageOutcome::Succeeded.name(), "succeeded");
        assert_eq!(
            serde_json::to_string(&StageOutcome::Failed).unwrap(),
            "\"failed\""
        );
        assert!(serde_json::from_str::<Stage>("\"collect\"").is_err());
    }

    #[test]
    fn build_request_round_trips_through_json() {
        let request = request();
        let json = serde_json::to_string(&request).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["contract_version"], BuildRequest::CONTRACT_VERSION);
        assert_eq!(value["backend"], "example");
        assert_eq!(value["distro"]["id"], "legacy");
        assert_eq!(value["dependencies"][0]["preinstall"], true);
        assert_eq!(value["dependencies"][1]["constraint"], ">= 1.0");
        assert_eq!(
            value["dependencies"][1]["location"],
            serde_json::to_value(Path::new("packages/compiler.pkg")).unwrap()
        );
        assert_eq!(value["root_layout"]["sources"], "SOURCES");
        assert_eq!(
            serde_json::from_str::<BuildRequest>(&json).unwrap(),
            request
        );
    }

    #[test]
    fn build_request_defaults_apply_to_absent_optional_fields() {
        let json = serde_json::json!({
            "recipe": "pkg.example",
            "sources": ".",
            "arch": "x86_64",
            "distro": { "id": "legacy" },
            "root_layout": { "root": test_root() },
        });
        let request: BuildRequest = serde_json::from_value(json).unwrap();
        assert_eq!(request.contract_version(), BuildRequest::CONTRACT_VERSION);
        assert_eq!(request.backend(), None);
        assert!(request.dependencies().is_empty());
        assert_eq!(request.variant(), None);
        assert_eq!(request.jobs(), None);
        assert_eq!(request.timeout_secs(), None);
        assert_eq!(request.memory_bytes(), None);
        assert_eq!(request.disk_bytes(), None);
        assert_eq!(request.distro().release(), None);
        assert!(request.distro().settings().is_empty());
        assert_eq!(request.root_layout().rpms(), Path::new("RPMS"));
    }

    #[test]
    fn build_request_rejects_unknown_fields_and_contract_versions() {
        let mut value = serde_json::to_value(request()).unwrap();
        value["job"] = serde_json::json!(4);
        assert!(serde_json::from_value::<BuildRequest>(value).is_err());

        let mut value = serde_json::to_value(request()).unwrap();
        value["contract_version"] = serde_json::json!(BuildRequest::CONTRACT_VERSION + 1);
        let error = serde_json::from_value::<BuildRequest>(value).unwrap_err();
        assert!(error.to_string().contains("unsupported contract_version"));

        let mut value = serde_json::to_value(request()).unwrap();
        value["jobs"] = serde_json::json!(0);
        assert!(serde_json::from_value::<BuildRequest>(value).is_err());
    }

    #[test]
    fn build_request_rejects_empty_tokens_and_escaping_recipe() {
        let make = |backend: Option<String>, recipe: &str, arch: &str| {
            BuildRequest::new(backend, recipe, "sources", arch, legacy_distro(), layout())
        };
        assert!(matches!(
            make(Some(String::new()), "pkg.example", "x86_64"),
            Err(ContractError::EmptyField { field: "backend" })
        ));
        assert!(make(None, "pkg.example", "x86_64").is_ok());
        assert!(make(Some("example".into()), "pkg.example", "x86 64").is_err());
        assert!(make(Some("example".into()), "../pkg.example", "x86_64").is_err());
        assert!(make(Some("example".into()), "debian/control", "x86_64").is_ok());
        assert!(request().with_variant("").is_err());
    }

    #[test]
    fn legacy_distro_config_round_trips_unmodelled_settings() {
        let config = legacy_distro();
        assert_eq!(config.release(), Some("legacy-release.1+build"));
        assert_eq!(config.setting("LegacyFlag"), Some(&[][..]));
        assert_eq!(
            config.setting("UnmodelledKey"),
            Some(&["first".to_owned(), "second".to_owned()][..])
        );
        let json = serde_json::to_string(&config).unwrap();
        assert_eq!(serde_json::from_str::<DistroConfig>(&json).unwrap(), config);
        // A release string is data, not a parsed version.
        assert!(
            DistroConfig::new("legacy")
                .unwrap()
                .with_release("1.2.3.4.5-legacy")
                .is_ok()
        );
    }

    #[test]
    fn distro_config_rejects_empty_and_control_values() {
        assert!(DistroConfig::new("").is_err());
        assert!(DistroConfig::new("legacy\nenterprise").is_err());
        assert!(
            DistroConfig::new("legacy")
                .unwrap()
                .with_release(" 1.0")
                .is_err()
        );
        assert!(
            DistroConfig::new("legacy")
                .unwrap()
                .with_setting("Key", vec!["value\ninjected".into()])
                .is_err()
        );
        let json = r#"{"id":"legacy","settings":{"Key":["a"],"Unknown":1}}"#;
        assert!(serde_json::from_str::<DistroConfig>(json).is_err());
        let json = r#"{"id":"legacy","surprise":true}"#;
        assert!(serde_json::from_str::<DistroConfig>(json).is_err());
    }

    #[test]
    fn dep_set_preserves_install_order_and_collapses_exact_duplicates() {
        let mut deps = DepSet::new();
        let compiler = DependencyRef::new("compiler").unwrap();
        assert!(deps.insert(DependencyRef::new("zlib").unwrap()));
        assert!(deps.insert(compiler.clone()));
        assert!(!deps.insert(compiler));
        // Same name, different constraint or preinstall flag: distinct.
        assert!(
            deps.insert(
                DependencyRef::new("compiler")
                    .unwrap()
                    .with_constraint(">= 1.0")
                    .unwrap()
            )
        );
        assert!(
            deps.insert(
                DependencyRef::new("compiler")
                    .unwrap()
                    .with_preinstall(true)
            )
        );
        let names: Vec<&str> = deps.iter().map(DependencyRef::name).collect();
        assert_eq!(names, ["zlib", "compiler", "compiler", "compiler"]);
        assert_eq!(deps.len(), 4);
        assert_eq!(deps.preinstall_dependencies().count(), 1);

        let json = serde_json::to_string(&deps).unwrap();
        assert_eq!(serde_json::from_str::<DepSet>(&json).unwrap(), deps);
        // Duplicates on the wire collapse to the first occurrence.
        let wire = r#"[{"name":"a"},{"name":"b"},{"name":"a"}]"#;
        let parsed: DepSet = serde_json::from_str(wire).unwrap();
        let names: Vec<&str> = parsed.iter().map(DependencyRef::name).collect();
        assert_eq!(names, ["a", "b"]);
    }

    #[test]
    fn dependency_ref_rejects_empty_name_and_constraint() {
        assert!(DependencyRef::new("").is_err());
        assert!(DependencyRef::new("two words").is_err());
        assert!(
            DependencyRef::new("compiler")
                .unwrap()
                .with_constraint("")
                .is_err()
        );
        assert!(
            DependencyRef::new("compiler")
                .unwrap()
                .with_location("")
                .is_err()
        );
        assert!(serde_json::from_str::<DependencyRef>(r#"{"name":""}"#).is_err());
        assert!(serde_json::from_str::<DependencyRef>(r#"{"name":"a","surprise":1}"#).is_err());
    }

    #[test]
    fn artifact_ref_validates_path_kind_and_digest() {
        let artifact = ArtifactRef::new("example-package", "pkg.example")
            .unwrap()
            .with_size_bytes(42)
            .with_sha256("A".repeat(64))
            .unwrap();
        assert_eq!(artifact.sha256(), Some("a".repeat(64).as_str()));
        let json = serde_json::to_string(&artifact).unwrap();
        assert_eq!(
            serde_json::from_str::<ArtifactRef>(&json).unwrap(),
            artifact
        );

        assert!(ArtifactRef::new("", "pkg.example").is_err());
        assert!(ArtifactRef::new("kind", "../pkg.example").is_err());
        assert!(ArtifactRef::new("kind", "./pkg.example").is_err());
        assert!(ArtifactRef::new("kind", test_root().join("pkg.example")).is_err());
        assert!(
            ArtifactRef::new("kind", "pkg.example")
                .unwrap()
                .with_sha256("abc")
                .is_err()
        );
        assert!(
            ArtifactRef::new("kind", "pkg.example")
                .unwrap()
                .with_sha256("g".repeat(64))
                .is_err()
        );
        // Validation applies on deserialize, not only in constructors.
        let wire = r#"{"kind":"kind","path":"../pkg.example"}"#;
        assert!(serde_json::from_str::<ArtifactRef>(wire).is_err());
    }

    #[test]
    fn component_clean_paths_reject_current_dir_segments() {
        for path in ["dir/./a", "dir/.", "./a", ".", "dir/./"] {
            assert!(ArtifactRef::new("pkg", path).is_err(), "accepted {path}");
            let wire = serde_json::json!({ "kind": "pkg", "path": path });
            assert!(
                serde_json::from_value::<ArtifactRef>(wire).is_err(),
                "accepted wire {path}"
            );
        }
        let wire = r#"{"kind":"pkg","path":"dir/./a"}"#;
        assert!(serde_json::from_str::<ArtifactRef>(wire).is_err());
        assert!(ArtifactRef::new("pkg", "dir/.hidden/a").is_ok());
        #[cfg(windows)]
        assert!(ArtifactRef::new("pkg", r"dir\.\a").is_err());

        let layout = layout();
        assert!(layout.clone().with_sources("dir/./a").is_err());
        assert!(layout.clone().with_build("dir/./a").is_err());
        assert!(layout.clone().with_other("dir/./a").is_err());
        assert!(layout.clone().with_rpms("dir/./a").is_err());
        assert!(layout.clone().with_srpms("dir/./a").is_err());
        assert!(layout.clone().with_home("dir/./a").is_err());
        assert!(layout.with_build("dir/.").is_err());

        let dotted_root = if cfg!(windows) {
            r"C:\root\.\test"
        } else {
            "/root/./test"
        };
        assert!(RootLayout::new(dotted_root).is_err());
        let trailing_dotted_root = if cfg!(windows) {
            r"C:\root\."
        } else {
            "/root/."
        };
        assert!(RootLayout::new(trailing_dotted_root).is_err());
        let wire = serde_json::json!({ "root": dotted_root });
        assert!(serde_json::from_value::<RootLayout>(wire).is_err());
        let wire = serde_json::json!({ "root": test_root(), "build": "dir/./a" });
        assert!(serde_json::from_value::<RootLayout>(wire).is_err());
    }

    #[test]
    fn root_layout_defaults_custom_dirs_and_duplicates() {
        let layout = layout();
        assert_eq!(layout.sources_dir(), test_root().join("SOURCES"));
        assert_eq!(layout.build_dir(), test_root().join("BUILD"));
        assert_eq!(layout.other_dir(), test_root().join("OTHER"));
        assert_eq!(layout.rpms_dir(), test_root().join("RPMS"));
        assert_eq!(layout.srpms_dir(), test_root().join("SRPMS"));
        assert_eq!(layout.home_dir(), test_root().join("home"));

        let custom = layout
            .clone()
            .with_sources("legacy-sources")
            .unwrap()
            .with_home("home/builder")
            .unwrap();
        assert_eq!(custom.sources(), Path::new("legacy-sources"));
        let json = serde_json::to_string(&custom).unwrap();
        assert_eq!(serde_json::from_str::<RootLayout>(&json).unwrap(), custom);

        assert!(RootLayout::new("relative/root").is_err());
        assert!(layout.clone().with_sources("../sources").is_err());
        assert!(layout.clone().with_sources(test_root()).is_err());
        assert!(matches!(
            layout.clone().with_build("SOURCES"),
            Err(ContractError::DuplicateLayoutDirectory { .. })
        ));
        // Lexical variants of the same directory are duplicates.
        assert!(matches!(
            layout.clone().with_build("SOURCES/"),
            Err(ContractError::DuplicateLayoutDirectory { .. })
        ));
        // Nesting one named directory inside another is allowed.
        assert!(layout.with_build("home/build").is_ok());
        let wire = serde_json::json!({
            "root": test_root(),
            "sources": "same",
            "build": "same",
        });
        assert!(serde_json::from_value::<RootLayout>(wire).is_err());
    }

    #[test]
    fn stage_result_constructors_enforce_outcome_invariants() {
        let ok = StageResult::succeeded(Stage::Build, Duration::from_millis(7));
        assert!(ok.is_success());
        assert_eq!(ok.duration_ms(), 7);
        assert_eq!(ok.message(), None);

        let failed = StageResult::failed(
            Stage::Install,
            Duration::from_millis(3),
            Some(1),
            "dependency install failed",
        )
        .unwrap();
        assert!(!failed.is_success());
        assert_eq!(failed.exit_code(), Some(1));

        assert!(StageResult::failed(Stage::Install, Duration::ZERO, Some(0), "failed").is_err());
        assert!(StageResult::failed(Stage::Install, Duration::ZERO, None, "").is_err());
        assert!(StageResult::failed(Stage::Install, Duration::ZERO, None, "line\nbreak").is_err());
        let skipped = StageResult::skipped(Stage::Scriptlet, "no scriptlets declared").unwrap();
        assert_eq!(skipped.duration(), Duration::ZERO);
        assert!(StageResult::skipped(Stage::Scriptlet, "").is_err());

        let saturated = StageResult::succeeded(Stage::Init, Duration::MAX);
        assert_eq!(saturated.duration_ms(), u64::MAX);
    }

    #[test]
    fn stage_result_wire_values_enforce_outcome_invariants() {
        let ok = StageResult::succeeded(Stage::Build, Duration::from_millis(7));
        let json = serde_json::to_string(&ok).unwrap();
        assert_eq!(serde_json::from_str::<StageResult>(&json).unwrap(), ok);

        for wire in [
            r#"{"stage":"build","outcome":"succeeded","exit_code":1}"#,
            r#"{"stage":"build","outcome":"succeeded","message":"failed"}"#,
            r#"{"stage":"build","outcome":"failed","exit_code":0,"message":"failed"}"#,
            r#"{"stage":"build","outcome":"failed","exit_code":1}"#,
            r#"{"stage":"build","outcome":"skipped","message":"skip","duration_ms":1}"#,
            r#"{"stage":"build","outcome":"skipped","message":"skip","exit_code":1}"#,
            r#"{"stage":"build","outcome":"skipped"}"#,
        ] {
            assert!(
                serde_json::from_str::<StageResult>(wire).is_err(),
                "accepted invalid stage result: {wire}"
            );
        }
    }

    #[test]
    fn stage_metrics_record_duration_and_outcome_counters_per_stage() {
        let metrics = Metrics::new();
        let results = [
            StageResult::succeeded(Stage::Init, Duration::from_millis(1)),
            StageResult::succeeded(Stage::Install, Duration::from_millis(2)),
            StageResult::skipped(Stage::Scriptlet, "no scriptlets declared").unwrap(),
            StageResult::failed(
                Stage::Build,
                Duration::from_millis(4),
                Some(1),
                "build failed",
            )
            .unwrap(),
        ];
        record_stage_metrics(&metrics, &results);
        let snapshot = metrics.snapshot();
        let by_name = |name: &str| {
            snapshot
                .iter()
                .find(|entry| entry.name == name)
                .unwrap_or_else(|| panic!("missing metric {name}"))
                .counter
        };
        for stage in Stage::ALL {
            let duration = by_name(&format!("stage.{}", stage.name()));
            assert_eq!(duration.count, 1);
        }
        assert_eq!(by_name("stage.build").total, Duration::from_millis(4));
        assert_eq!(by_name("stage.init.succeeded").count, 1);
        assert_eq!(by_name("stage.install.succeeded").count, 1);
        assert_eq!(by_name("stage.scriptlet.skipped").count, 1);
        assert_eq!(by_name("stage.build.failed").count, 1);
        assert_eq!(snapshot.len(), 8);
    }

    #[test]
    fn contract_error_display_escapes_rejected_paths() {
        let error = ArtifactRef::new("kind", "a\nb").unwrap_err();
        let rendered = error.to_string();
        assert_eq!(rendered.lines().count(), 1);
        assert!(rendered.contains(r"\n"));
    }
}
