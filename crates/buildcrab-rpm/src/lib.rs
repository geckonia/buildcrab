//! RPM/spec recipe backend.
//!
//! Detection claims `*.spec` recipes. Declaration parses the spec
//! with the `rpm-spec` crate (macros preserved, never expanded);
//! the build command delegates expansion, Lua, and building to
//! `rpmbuild` inside the prepared root. Distro differences are
//! macro data in [`config::RpmConfig`], not code branches.
//! Constructs declaration cannot represent fail closed as
//! [`BackendError::Unsupported`] naming the construct.

pub mod artifacts;
pub mod build;
pub mod buildconfig;
pub mod config;
pub mod failure;
pub mod plan;
pub mod spec;

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildRequest, Declaration, Dependency, Input, InputSource, Output,
    RecipeBackend,
};
use buildcrab_core::metrics::Metrics;

pub use artifacts::{
    ArtifactKind, ArtifactReport, ExpectedArtifact, FoundArtifact, RpmFileName, discover_artifacts,
    expected_artifacts, parse_rpm_file_name, scan_artifacts,
};
pub use build::{is_spec_recipe, rpmbuild_command, rpmbuild_command_for_stage};
pub use buildconfig::{BuildConfig, SolverHints, Substitute, apply_buildconfig, parse_buildconfig};
pub use config::{BuildMode, MacroDefine, MacroSet, RpmConfig, Stage, Verbosity};
pub use failure::{FailureKind, RpmbuildFailure, RpmbuildOutcome, classify_rpmbuild};
pub use plan::{StagedInput, StagedKind, StagedReport, StagingPlan, TopdirLayout, staging_plan};
pub use spec::{SpecInput, SpecPackage, SpecSummary, parse_spec};

/// The rpm/spec backend.
#[derive(Debug)]
pub struct RpmBackend {
    config: RpmConfig,
    metrics: Arc<Metrics>,
}

impl Default for RpmBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl RpmBackend {
    pub fn new() -> Self {
        Self::with_config(RpmConfig::default())
    }

    pub fn with_config(config: RpmConfig) -> Self {
        Self {
            config,
            metrics: Metrics::new(),
        }
    }

    pub fn with_metrics(config: RpmConfig, metrics: Arc<Metrics>) -> Self {
        Self { config, metrics }
    }

    pub fn config(&self) -> &RpmConfig {
        &self.config
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// `rpmbuild` command for one explicit stage (for example
    /// [`Stage::BuildRequires`] when the spec declares dynamic
    /// build-requires).
    pub fn stage_command(
        &self,
        request: &BuildRequest,
        stage: Stage,
    ) -> Result<BuildCommand, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.stage_command");
        let result = rpmbuild_command_for_stage(&self.config, request, stage);
        self.metrics.increment(&format!(
            "backend.rpm.stage_command.{}.{}",
            stage.name(),
            if result.is_ok() { "ok" } else { "error" }
        ));
        result
    }

    /// Topdir layout for this backend's configuration.
    pub fn layout(&self) -> TopdirLayout {
        TopdirLayout::from_config(&self.config)
    }

    /// Source staging plan for a parsed spec.
    pub fn staging_plan(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
    ) -> Result<StagingPlan, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.staging_plan");
        let result = staging_plan(&self.config, request, summary);
        self.metrics.increment(match &result {
            Ok(plan) if plan.unresolved().is_empty() => "backend.rpm.staging_plan.ok",
            Ok(_) => "backend.rpm.staging_plan.unresolved",
            Err(_) => "backend.rpm.staging_plan.error",
        });
        result
    }

    /// Artifacts the configured stage produces for a parsed spec.
    pub fn expected_artifacts(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
    ) -> Result<Vec<ExpectedArtifact>, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.expected_artifacts");
        let result = expected_artifacts(&self.config, request, summary);
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.expected_artifacts.ok",
            Err(_) => "backend.rpm.expected_artifacts.error",
        });
        result
    }

    /// Compare expected artifacts with files present under the
    /// topdir, recording the outcome.
    pub fn discover_artifacts(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
        present: &[PathBuf],
    ) -> Result<ArtifactReport, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.artifacts");
        let result = discover_artifacts(&self.config, request, summary, present);
        self.metrics.increment(match &result {
            Ok(report) if report.is_complete() => "backend.rpm.artifacts.complete",
            Ok(_) => "backend.rpm.artifacts.incomplete",
            Err(_) => "backend.rpm.artifacts.error",
        });
        result
    }

    /// Classify one `rpmbuild` run, recording the outcome kind.
    pub fn classify_rpmbuild(&self, exit_code: Option<i32>, output: &str) -> RpmbuildOutcome {
        let _timer = self.metrics.timer("backend.rpm.classify_rpmbuild");
        let outcome = classify_rpmbuild(exit_code, output);
        self.metrics.increment(&match &outcome {
            RpmbuildOutcome::Success => "backend.rpm.rpmbuild.success".to_owned(),
            RpmbuildOutcome::Failed(failure) => {
                format!("backend.rpm.rpmbuild.{}", failure.kind.as_str())
            }
        });
        outcome
    }

    /// Parse buildconfig text, recording the outcome. Applying
    /// it is the caller's choice via [`apply_buildconfig`].
    pub fn parse_buildconfig(&self, text: &str) -> Result<BuildConfig, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.buildconfig");
        let result = parse_buildconfig(text);
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.buildconfig.ok",
            Err(_) => "backend.rpm.buildconfig.error",
        });
        result
    }

    /// Declaration for an already-parsed spec summary. Input
    /// values stay unexpanded; parser warnings, unsafe input
    /// paths, and arch restrictions the request violates or the
    /// summary cannot verify fail loudly instead of being
    /// dropped.
    pub fn declaration(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
    ) -> Result<Declaration, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.declaration");
        let result = self.declaration_inner(request, summary);
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.declaration.ok",
            Err(_) => "backend.rpm.declaration.error",
        });
        result
    }

    fn declaration_inner(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
    ) -> Result<Declaration, BackendError> {
        validate_declaration(request, summary)?;
        if summary.dynamic_build_requires {
            self.metrics
                .increment("backend.rpm.declare.dynamic_build_requires");
        }
        let mut inputs = vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe.clone()),
        }];
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for input in &summary.inputs {
            let source = input_source(&request.sources, &input.value)?;
            let count = seen.entry(input.label.clone()).or_default();
            *count += 1;
            let name = if *count == 1 {
                input.label.clone()
            } else {
                // Conditional branches may declare the same
                // label; the union keeps both.
                format!("{}#{count}", input.label)
            };
            inputs.push(Input { name, source });
        }

        let mut outputs: Vec<Output> = Vec::new();
        if self.config.effective_stage().produces_binary() {
            outputs.extend(summary.package_names().map(|name| Output {
                name: name.to_owned(),
                kind: "rpm".into(),
            }));
        }
        if self.config.effective_stage().produces_source() {
            outputs.push(Output {
                name: summary.name.clone(),
                kind: "srpm".into(),
            });
        }
        Ok(Declaration {
            inputs,
            dependencies: dedup_dependencies(&summary.build_requires),
            outputs,
        })
    }

    fn declare_inner(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        build::validate_recipe_path(&request.recipe)?;
        let path: PathBuf = if request.recipe.is_absolute() {
            request.recipe.clone()
        } else {
            request.sources.join(&request.recipe)
        };
        let source = std::fs::read_to_string(&path).map_err(|error| {
            BackendError::InvalidRecipe(format!("cannot read recipe {}: {error}", path.display()))
        })?;
        let summary = parse_spec(&source)?;
        self.declaration(request, &summary)
    }
}

fn dedup_dependencies(dependencies: &[Dependency]) -> Vec<Dependency> {
    let mut deduped: Vec<Dependency> = Vec::new();
    for dependency in dependencies {
        if !deduped.contains(dependency) {
            deduped.push(dependency.clone());
        }
    }
    deduped
}

/// Validation shared by declaration, staging, and expected
/// artifacts: recipe path, request tokens, parser warnings,
/// input classification, and arch restrictions. Every entry
/// point runs the same set, so an input one rejects cannot pass
/// another.
pub(crate) fn validate_declaration(
    request: &BuildRequest,
    summary: &SpecSummary,
) -> Result<(), BackendError> {
    build::validate_recipe_path(&request.recipe)?;
    build::validate_token("target architecture", &request.arch)?;
    build::validate_token("target distro", &request.distro)?;
    if !summary.warnings.is_empty() {
        return Err(BackendError::InvalidRecipe(format!(
            "spec parser warnings: {}",
            summary.warnings.join("; ")
        )));
    }
    // Identity values carry the RPM grammar even in a summary
    // built without parse_spec, so no entry point declares an
    // output rpmbuild would reject: non-empty, literal segments
    // grammatical, macro segments well-formed and not Lua.
    spec::validate_literal_scalar("Name", &summary.name, spec::package_name_grammar())?;
    for package in &summary.packages {
        spec::validate_literal_scalar(
            "%package name",
            &package.name,
            spec::package_name_grammar(),
        )?;
    }
    spec::validate_literal_scalar("Version", &summary.version, spec::version_release_grammar())?;
    spec::validate_literal_scalar("Release", &summary.release, spec::version_release_grammar())?;
    if let Some(epoch) = &summary.epoch {
        spec::validate_literal_scalar("Epoch", epoch, spec::epoch_grammar())?;
    }
    // Package names are unique across the main package and every
    // subpackage, wherever the duplicates sit in the list.
    let mut names: Vec<&str> = Vec::new();
    for name in summary.package_names() {
        if names.contains(&name) {
            return Err(BackendError::InvalidRecipe(format!(
                "duplicate package name: {name:?}"
            )));
        }
        names.push(name);
    }
    spec::validate_exclusions(
        &summary.inputs,
        &summary.excluded_sources,
        &summary.excluded_patches,
    )?;
    for input in &summary.inputs {
        input_source(&request.sources, &input.value)?;
    }
    check_arch_restrictions(request, summary)
}

/// Literal arch restrictions are enforced; a restriction only a
/// macro could satisfy or violate cannot be verified from the
/// summary and fails closed as unsupported.
fn check_arch_restrictions(
    request: &BuildRequest,
    summary: &SpecSummary,
) -> Result<(), BackendError> {
    let arch = &request.arch;
    let unverifiable = |tag: &str, values: &[String]| {
        BackendError::Unsupported(format!(
            "{tag} {} carries macros; the restriction cannot be verified without expansion",
            values.join(", ")
        ))
    };
    if !summary.exclusive_arch.is_empty()
        && !summary.exclusive_arch.iter().any(|value| value == arch)
    {
        if summary.exclusive_arch.iter().any(|v| v.contains('%')) {
            return Err(unverifiable("ExclusiveArch", &summary.exclusive_arch));
        }
        return Err(BackendError::Unsupported(format!(
            "target architecture {arch:?} is not in ExclusiveArch: {}",
            summary.exclusive_arch.join(", ")
        )));
    }
    if summary.exclude_arch.iter().any(|value| value == arch) {
        return Err(BackendError::Unsupported(format!(
            "target architecture {arch:?} is in ExcludeArch"
        )));
    }
    if summary.exclude_arch.iter().any(|v| v.contains('%')) {
        return Err(unverifiable("ExcludeArch", &summary.exclude_arch));
    }
    check_build_arch(arch, "BuildArch", &summary.build_arch)?;
    // Subpackage BuildArch values are restrictions on the same
    // target, validated in the same set: a subpackage the target
    // cannot build fails declaration, not artifact prediction.
    for package in &summary.packages {
        check_build_arch(
            arch,
            &format!("%package {} BuildArch", package.name),
            &package.build_arch,
        )?;
    }
    Ok(())
}

fn check_build_arch(arch: &str, tag: &str, values: &[String]) -> Result<(), BackendError> {
    if !values.is_empty()
        && !values
            .iter()
            .any(|value| value == arch || value == "noarch")
    {
        if values.iter().any(|v| v.contains('%')) {
            return Err(BackendError::Unsupported(format!(
                "{tag} {} carries macros; the restriction cannot be verified without expansion",
                values.join(", ")
            )));
        }
        return Err(BackendError::Unsupported(format!(
            "target architecture {arch:?} does not match {tag}: {}",
            values.join(", ")
        )));
    }
    Ok(())
}

/// Classify one declared input value: an `http`/`https`/`ftp`
/// URL the engine materializes host-side, or a file confined to
/// the source tree. Anything else fails closed. A URL is
/// validated with a URL parser and declared verbatim: macros in
/// the path stay preserved for expansion, while a macro where
/// the parser needs a literal scheme, host, or port prevents
/// validation and fails closed.
pub(crate) fn input_source(sources: &Path, value: &str) -> Result<InputSource, BackendError> {
    let unsupported = |what: &str| BackendError::Unsupported(format!("{what}: {value:?}"));
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(unsupported("invalid source input"));
    }
    if value.contains("://") {
        if value.contains('\\') {
            return Err(unsupported("source URL contains a backslash"));
        }
        let parsed = url::Url::parse(value)
            .map_err(|_| unsupported("source URL does not parse or carries macros where a literal scheme, host, or port is required"))?;
        if !matches!(parsed.scheme(), "http" | "https" | "ftp") {
            return Err(unsupported("unsupported source URL scheme"));
        }
        if parsed.host_str().is_none_or(str::is_empty) {
            return Err(unsupported("source URL has no host"));
        }
        // Any userinfo, even empty, is credentials the declaration
        // does not carry; the parser does not surface empty
        // userinfo, so the raw authority segment is checked.
        let authority = value
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default())
            .unwrap_or_default();
        if authority.contains('@') {
            return Err(unsupported("source URL carries credentials"));
        }
        let file_name = parsed
            .path_segments()
            .and_then(|mut segments| segments.next_back())
            .unwrap_or_default();
        if file_name.is_empty() || file_name == "." || file_name == ".." {
            return Err(unsupported("source URL names no file"));
        }
        // The declared value stays verbatim (macros preserved);
        // only its shape was validated.
        return Ok(InputSource::Url(value.to_owned()));
    }
    // A macro in any directory component could expand to a scheme,
    // an absolute path, or `..` and escape the source tree, so the
    // input cannot be classified as confined. A macro inside the
    // file name itself stays a confined file input; its staging
    // destination is unresolved until expansion.
    if let Some((directories, _)) = value.rsplit_once('/')
        && directories.contains('%')
    {
        return Err(unsupported(
            "source input directory carries macros and cannot be confined to the source tree",
        ));
    }
    if value.contains('\\') || value.contains(':') {
        return Err(unsupported(
            "source input is neither a supported URL nor a confined path",
        ));
    }
    if matches!(value.rsplit('/').next(), Some("" | "." | "..")) {
        return Err(unsupported("source input names no file"));
    }
    let path = Path::new(value);
    let confined = path
        .components()
        .all(|component| matches!(component, Component::Normal(_) | Component::CurDir));
    if !confined {
        return Err(unsupported("source input path escapes the source tree"));
    }
    Ok(InputSource::File(sources.join(path)))
}

impl RecipeBackend for RpmBackend {
    fn id(&self) -> &'static str {
        "rpm"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        build::RECIPE_PATTERNS
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.declare");
        let result = self.declare_inner(request);
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.declare.ok",
            Err(_) => "backend.rpm.declare.error",
        });
        result
    }

    fn build_command(&self, request: &BuildRequest) -> Result<BuildCommand, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.build_command");
        let result = rpmbuild_command(&self.config, request);
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.build_command.ok",
            Err(_) => "backend.rpm.build_command.error",
        });
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> BuildRequest {
        BuildRequest {
            recipe: "demo.spec".into(),
            sources: "sources".into(),
            arch: "x86_64".into(),
            distro: "example".into(),
        }
    }

    #[test]
    fn declaration_from_summary() {
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/demo-1.tar.gz\nPatch0: fix.patch\nBuildRequires: gcc\nBuildRequires: gcc\n\n%package devel\n",
        )
        .unwrap();
        let declaration = RpmBackend::new().declaration(&request(), &summary).unwrap();
        assert_eq!(declaration.inputs.len(), 3);
        assert_eq!(
            declaration.inputs[1].source,
            InputSource::Url("https://example.invalid/demo-1.tar.gz".into())
        );
        assert_eq!(
            declaration.inputs[2].source,
            InputSource::File(PathBuf::from("sources/fix.patch"))
        );
        assert_eq!(declaration.dependencies.len(), 1);
        assert_eq!(
            declaration
                .outputs
                .iter()
                .map(|o| (o.name.as_str(), o.kind.as_str()))
                .collect::<Vec<_>>(),
            [("demo", "rpm"), ("demo-devel", "rpm"), ("demo", "srpm")]
        );
    }

    #[test]
    fn unsafe_inputs_and_arch_fail_closed() {
        for source in [
            "../escape.tar.gz",
            "/absolute.tar.gz",
            "file:///etc/passwd",
            "%{url}/demo.tar.gz",
            "https://?q/a",
            "https://%{host}/demo.tar.gz",
            "https://user@example.invalid/demo.tar.gz",
            "https://@example.invalid/demo.tar.gz",
            "https://example.invalid/",
            "https://example.invalid:99999/demo.tar.gz",
        ] {
            let summary = parse_spec(&format!(
                "Name: demo\nVersion: 1\nRelease: 1\nSource0: {source}\n"
            ))
            .unwrap();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_err(),
                "{source}"
            );
        }
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: aarch64\n").unwrap();
        assert!(RpmBackend::new().declaration(&request(), &summary).is_err());
    }

    #[test]
    fn subpackage_build_arch_is_validated() {
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch: aarch64\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch: %{arch}\n",
        ] {
            let summary = parse_spec(source).unwrap();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_err(),
                "{source:?}"
            );
        }
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch: noarch\n")
                .unwrap();
        assert!(RpmBackend::new().declaration(&request(), &summary).is_ok());
    }

    #[test]
    fn hand_built_identity_is_validated() {
        let base = parse_spec("Name: demo\nVersion: 1\nRelease: 1\n").unwrap();
        let mut empty = base.clone();
        empty.name = String::new();
        empty.version = String::new();
        empty.release = String::new();
        empty.epoch = Some(String::new());
        assert!(RpmBackend::new().declaration(&request(), &empty).is_err());

        // A macro segment does not bypass the literal grammar
        // around it, and Lua forms fail closed.
        for name in ["bad@%{lua:print(1)}/evil", "%{lua:print(1)}", "demo%%"] {
            let mut summary = base.clone();
            summary.name = name.into();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_err(),
                "{name}"
            );
        }
        let mut summary = base.clone();
        summary.name = "demo%{?flavor:-%{flavor}}".into();
        summary.version = "%{ver}".into();
        assert!(RpmBackend::new().declaration(&request(), &summary).is_ok());

        // Duplicate package names are refused wherever they sit.
        let mut summary = base;
        summary.packages = vec![
            SpecPackage {
                name: "demo-devel".into(),
                build_arch: vec![],
            },
            SpecPackage {
                name: "demo".into(),
                build_arch: vec![],
            },
            SpecPackage {
                name: "demo-devel".into(),
                build_arch: vec![],
            },
        ];
        assert!(RpmBackend::new().declaration(&request(), &summary).is_err());
    }

    #[test]
    fn macro_directory_inputs_are_not_confined() {
        for source in [
            "a/%{x}/demo.tar.gz",
            "a%{x}/demo.tar.gz",
            "pre%{dir}/demo.tar.gz",
            "%{x}/demo.tar.gz",
        ] {
            let summary = parse_spec(&format!(
                "Name: demo\nVersion: 1\nRelease: 1\nSource0: {source}\n"
            ))
            .unwrap();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_err(),
                "{source}"
            );
        }
        // A macro in the file name stays a confined file input.
        for source in ["%{name}-%{version}.tar.gz", "sub/%{name}.tar.gz"] {
            let summary = parse_spec(&format!(
                "Name: demo\nVersion: 1\nRelease: 1\nSource0: {source}\n"
            ))
            .unwrap();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_ok(),
                "{source}"
            );
        }
    }

    #[test]
    fn macro_path_url_is_declared_verbatim() {
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{name}-%{version}.tar.gz\n",
        )
        .unwrap();
        let declaration = RpmBackend::new().declaration(&request(), &summary).unwrap();
        assert_eq!(
            declaration.inputs[1].source,
            InputSource::Url("https://example.invalid/%{name}-%{version}.tar.gz".into())
        );
    }
}
