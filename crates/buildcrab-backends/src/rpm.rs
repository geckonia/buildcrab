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
pub mod baselibs;
pub mod build;
pub mod buildconfig;
pub mod changelog;
pub mod config;
pub mod failure;
pub mod plan;
pub(crate) mod scan;
pub mod spec;

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, ConfigFile, Declaration, Dependency,
    FailureClassification, Input, InputSource, Output, PlanContext, RecipeBackend, StagingEntry,
    StagingSource, recipe_inside_sources, staged_dependencies, validate_dependency_flags,
    validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ErrorKind, ExecutionMode, Stage as ContractStage};
use buildcrab_core::install::{InstallPhase, InstallPlan, Step};
use buildcrab_core::metrics::Metrics;

use super::validate_declared_source_url;

pub use artifacts::{
    ArtifactKind, ArtifactReport, ExpectedArtifact, FoundArtifact, RpmFileName, discover_artifacts,
    expected_artifacts, parse_rpm_file_name, scan_artifacts,
};
pub use baselibs::{validate_baselibs_internal, validate_baselibs_internal_recipe};
pub use build::{is_spec_recipe, rpmbuild_command, rpmbuild_command_for_stage};
pub use buildconfig::{BuildConfig, SolverHints, Substitute, apply_buildconfig, parse_buildconfig};
pub use changelog::{escape_changelog_percent, stamp_changelog};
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
        if !summary.build_conflicts.is_empty() {
            return Err(BackendError::Unsupported(
                "BuildConflicts cannot be honoured by root preparation; refusing \
                 to drop the conflict"
                    .into(),
            ));
        }
        if summary.dynamic_build_requires {
            return Err(BackendError::Unsupported(
                "dynamic build-requires (%generate_buildrequires) is not supported; \
                 the dependency set is not static"
                    .into(),
            ));
        }
        if summary.dynamic_build_requires {
            self.metrics
                .increment("backend.rpm.declare.dynamic_build_requires");
        }
        let mut inputs = vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }];
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for input in &summary.inputs {
            let source = input_source(request.sources(), &input.value)?;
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
                name_is_placeholder: false,
            }));
        }
        if self.config.effective_stage().produces_source() {
            outputs.push(Output {
                name: summary.name.clone(),
                kind: "srpm".into(),
                name_is_placeholder: false,
            });
        }
        let mut declaration = Declaration {
            inputs,
            dependencies: dedup_dependencies(&summary.build_requires),
            outputs,
        };
        buildcrab_core::sccache::declare_dependency(&mut declaration, request)?;
        Ok(declaration)
    }

    fn plan_inner(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(BackendError::Unsupported(format!(
                "rpm supports engine-root only, not {}",
                context.mode().name()
            )));
        }
        validate_request_fields(request, self.supported_request_fields())?;
        // `installonly` has no differentiated install step;
        // it is refused rather than claimed.
        validate_dependency_flags(request, &["preinstall", "runscripts", "noinstall"])?;

        // Effective config: backend config, topdir from the
        // request layout, distro macros, caller defines/features.
        let mut config = self.config.clone();
        config.set_topdir(topdir_from_layout(request)?)?;
        // Only `macros` and `release` are applied; every other
        // setting is refused naming the key, never dropped
        // unverified. Solver-side buildconfig directives belong
        // in the resolved dependency set the caller sends.
        let mut distro_release: Option<&str> = None;
        for (key, values) in request.distro().settings() {
            match key.as_str() {
                "macros" => {
                    if values.is_empty() || values.iter().any(|value| value.trim().is_empty()) {
                        return Err(BackendError::Unsupported(
                            "distro setting \"macros\" carries no macro definitions".into(),
                        ));
                    }
                    for value in values {
                        let macros = MacroSet::parse_rpmmacros(value)?;
                        config.macros_mut().merge(&macros);
                    }
                }
                "release" => {
                    let [setting] = values.as_slice() else {
                        return Err(BackendError::Unsupported(
                            "distro setting \"release\" must carry exactly one value".into(),
                        ));
                    };
                    if let Some(release) = request.release()
                        && setting != release
                    {
                        return Err(BackendError::Unsupported(
                            "distro release setting conflicts with the request release".into(),
                        ));
                    }
                    distro_release = Some(setting);
                }
                _ => {
                    return Err(BackendError::Unsupported(format!(
                        "distro setting {key:?} is not supported by this backend"
                    )));
                }
            }
        }
        for define in request.defines() {
            let (name, value) = match define.split_once([' ', '\t']) {
                Some((name, value)) => (name, value.trim()),
                None => (define.as_str(), ""),
            };
            config.macros_mut().define(name, value)?;
        }
        if let Some(release) = request.release().or(distro_release) {
            config.macros_mut().define("release", release)?;
        }
        for feature in request.with_features() {
            config.with_feature(feature.clone())?;
        }
        for feature in request.without_features() {
            config.without_feature(feature.clone())?;
        }
        if request.checks() == Some(false) {
            config.set_nocheck(true);
        }
        if let Some(jobs) = request.jobs() {
            config.set_jobs(Some(jobs));
        }

        build::validate_recipe_path(request.recipe())?;
        let path = recipe_inside_sources(request)?;
        let source = std::fs::read_to_string(&path)
            .map_err(|error| BackendError::InvalidRecipe(format!("cannot read recipe: {error}")))?;
        let summary = parse_spec(&source)?;
        // Internal baselibs generation is honoured only as the
        // stock no-op: a baselibs.conf naming a built package
        // for an architecture with a baselibs target refuses
        // naming it, never builds without the baselibs packages
        // stock would create.
        if request.baselibs_internal() {
            baselibs::validate_baselibs_internal(
                request.sources(),
                request.recipe(),
                &summary,
                request.arch(),
            )?;
        }
        let declaration = self.declaration(request, &summary)?;

        // Staging from the topdir plan; a macro-bearing
        // destination cannot be staged literally.
        let staging_plan = staging_plan(&config, request, &summary)?;
        let mut staging = Vec::new();
        let mut recipe_destination = None;
        for entry in &staging_plan.entries {
            let destination = entry.destination.clone().ok_or_else(|| {
                BackendError::Unsupported(format!(
                    "staging destination for {} carries macros; cannot stage literally",
                    entry.label
                ))
            })?;
            if entry.kind == StagedKind::Recipe {
                recipe_destination = Some(destination.clone());
            }
            let source = match &entry.origin {
                // A relative origin is already source-tree-relative.
                // An absolute origin must name a file inside the
                // source tree and is reduced to that form; one
                // outside is refused, never staged as given.
                InputSource::File(path) if !path.is_absolute() => StagingSource::File(path.clone()),
                InputSource::File(path) => StagingSource::File(
                    path.strip_prefix(request.sources())
                        .map(Path::to_owned)
                        .map_err(|_| {
                            BackendError::Unsupported(
                                "staging source file is outside the source tree".into(),
                            )
                        })?,
                ),
                InputSource::Url(url) => StagingSource::Materialized(url.clone()),
                InputSource::Generated => {
                    return Err(BackendError::Unsupported(format!(
                        "generated input {} cannot be staged",
                        entry.label
                    )));
                }
            };
            staging.push(StagingEntry {
                label: entry.label.clone(),
                source,
                destination,
            });
        }
        let recipe_destination = recipe_destination
            .ok_or_else(|| BackendError::Unsupported("staging plan carries no recipe".into()))?;

        // Install: rpm into the root, scripts deferred to the
        // scriptlet pass for runscripts dependencies.
        let staged = staged_dependencies(request)?;
        let mut install_steps = Vec::new();
        for (id, phase, select) in [
            ("preinstall", InstallPhase::Bulk, 0),
            ("install", InstallPhase::Bulk, 1),
            ("scriptlets", InstallPhase::Scriptlet, 2),
        ] {
            let files: Vec<String> = staged
                .iter()
                .filter(|(_, dependency, _)| {
                    if dependency.is_noinstall() {
                        return false;
                    }
                    match select {
                        0 => dependency.is_preinstall(),
                        1 => !dependency.is_preinstall(),
                        _ => dependency.is_runscripts(),
                    }
                })
                .map(|(_, _, path)| buildcrab_core::backend::posix_path(path))
                .collect::<Result<_, _>>()?;
            if files.is_empty() {
                continue;
            }
            let mut args = vec![
                "--root".into(),
                ".".into(),
                "--install".into(),
                "--nodeps".into(),
            ];
            if phase == InstallPhase::Scriptlet {
                args.push("--replacepkgs".into());
            } else {
                args.push("--noscripts".into());
            }
            args.extend(files);
            install_steps.push(Step::install(id, phase, BuildCommand::new("rpm", args)?));
        }
        let install = InstallPlan::new(install_steps)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;

        // Build: rpmbuild on the staged recipe; the request
        // recipe path is replaced by its staged destination.
        let staged_request = request
            .clone()
            .with_recipe(recipe_destination.clone())
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        // The _topdir macro must be absolute when rpmbuild
        // runs — it cds into the build directory, where a
        // relative _topdir breaks %{SOURCE0} expansion — but
        // absolute in the executor namespace, not the host
        // layout root. The config topdir stays root-relative
        // here; the command carries it as a root-relative path
        // for the executor to resolve.
        let build_step = Step::build("rpmbuild", rpmbuild_command(&config, &staged_request)?);

        // Artifacts: exact expected paths only. A summary whose
        // expected names cannot be derived fails closed; no
        // glob fallback collects whatever packages are present.
        let mut specs = Vec::new();
        for artifact in expected_artifacts(&config, request, &summary)? {
            let kind = match artifact.kind {
                ArtifactKind::Binary => "rpm",
                ArtifactKind::Source => "srpm",
                ArtifactKind::DebugInfo => "debuginfo",
                ArtifactKind::DebugSource => "debugsource",
            };
            specs.push(
                ArtifactSpec::new(
                    kind,
                    format!(
                        "{}/{}",
                        buildcrab_core::backend::posix_path(&artifact.directory)?,
                        artifact.file_name
                    ),
                )
                .map_err(|error| BackendError::Unsupported(error.to_string()))?,
            );
        }

        // A stamped changelog replaces the staged recipe with
        // the same spec carrying the changelog section; the
        // stamped spec must still parse to the same declaration,
        // so stamping can never change what is built beyond the
        // changelog itself.
        let mut config_files = Vec::new();
        if let Some(changelog) = request.changelog() {
            let stamped = changelog::stamp_changelog(&source, changelog)?;
            let stamped_summary = parse_spec(&stamped)?;
            let stamped_declaration = self.declaration(request, &stamped_summary)?;
            if stamped_declaration != declaration {
                return Err(BackendError::Unsupported(
                    "stamping the changelog changed the spec declaration; refusing".into(),
                ));
            }
            staging.retain(|entry| entry.destination != recipe_destination);
            config_files.push(ConfigFile {
                path: recipe_destination.clone(),
                contents: stamped,
                mode: 0o644,
            });
        }

        let directories = TopdirLayout::from_config(&config).directories();
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install)
            .with_config_files(config_files)
            .with_staging(staging)
            .with_directories(directories)
            .with_build_steps(vec![build_step])
            .with_artifact_specs(specs);
        let plan = buildcrab_core::sccache::apply(plan, request)?;
        plan.validate()?;
        Ok(plan)
    }

    fn declare_inner(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        build::validate_recipe_path(request.recipe())?;
        let path = recipe_inside_sources(request)?;
        let source = std::fs::read_to_string(&path)
            .map_err(|error| BackendError::InvalidRecipe(format!("cannot read recipe: {error}")))?;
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
    build::validate_recipe_path(request.recipe())?;
    recipe_inside_sources(request)?;
    build::validate_token("target architecture", request.arch())?;
    buildcrab_core::contract::validate_canonical_distro(request.distro().id())
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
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
            return Err(BackendError::InvalidRecipe("duplicate package name".into()));
        }
        names.push(name);
    }
    spec::validate_exclusions(
        &summary.inputs,
        &summary.excluded_sources,
        &summary.excluded_patches,
    )?;
    for input in &summary.inputs {
        input_source(request.sources(), &input.value)?;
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
    let arch = request.arch();
    let unverifiable = |tag: &str| {
        BackendError::Unsupported(format!(
            "{tag} carries macros; the restriction cannot be verified without expansion"
        ))
    };
    if !summary.exclusive_arch.is_empty()
        && !summary.exclusive_arch.iter().any(|value| value == arch)
    {
        if summary.exclusive_arch.iter().any(|v| v.contains('%')) {
            return Err(unverifiable("ExclusiveArch"));
        }
        return Err(BackendError::Unsupported(
            "target architecture is not in ExclusiveArch".into(),
        ));
    }
    if summary.exclude_arch.iter().any(|value| value == arch) {
        return Err(BackendError::Unsupported(
            "target architecture is in ExcludeArch".into(),
        ));
    }
    if summary.exclude_arch.iter().any(|v| v.contains('%')) {
        return Err(unverifiable("ExcludeArch"));
    }
    check_build_arch(arch, "BuildArch", &summary.build_arch)?;
    // Subpackage BuildArch values are restrictions on the same
    // target, validated in the same set: a subpackage the target
    // cannot build fails declaration, not artifact prediction.
    for package in &summary.packages {
        check_build_arch(arch, "%package BuildArch", &package.build_arch)?;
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
                "{tag} carries macros; the restriction cannot be verified without expansion"
            )));
        }
        return Err(BackendError::Unsupported(format!(
            "target architecture does not match {tag}"
        )));
    }
    Ok(())
}

/// Classify one declared input value: an `http`/`https`/`ftp`
/// URL the engine materializes host-side, or a file confined to
/// the source tree. Anything else fails closed. A macro URL
/// cannot be materialized as declared (the contract URL form
/// rejects `%{`), so it is refused naming the construct; the
/// value is never named in an error, as it may carry
/// credentials.
pub(crate) fn input_source(sources: &Path, value: &str) -> Result<InputSource, BackendError> {
    let unsupported = |what: &str| BackendError::Unsupported(what.to_owned());
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(unsupported("invalid source input"));
    }
    if value.contains("://") {
        if value.contains("%{") || value.contains("%(") {
            return Err(unsupported(
                "macro URL source input is not supported; the declared URL must be literal",
            ));
        }
        validate_declared_source_url("source", value, &["http", "https", "ftp"])?;
        let parsed =
            url::Url::parse(value).map_err(|_| unsupported("source URL does not parse"))?;
        let file_name = parsed
            .path_segments()
            .and_then(|mut segments| segments.next_back())
            .unwrap_or_default();
        if file_name.is_empty() || file_name == "." || file_name == ".." {
            return Err(unsupported("source URL names no file"));
        }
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
    // A `./` spelling names the same confined file; the declared
    // form is component-clean.
    let mut cleaned = PathBuf::new();
    for component in path.components() {
        if let Component::Normal(part) = component {
            cleaned.push(part);
        }
    }
    Ok(InputSource::File(sources.join(cleaned)))
}

/// The rpm `_topdir` implied by the contract layout: `SOURCES`,
/// `BUILD`, `RPMS`, and `SRPMS` are siblings under it. A layout
/// that does not have that shape cannot drive `rpmbuild` through
/// `_topdir` alone and is refused naming the layout.
fn topdir_from_layout(request: &BuildRequest) -> Result<PathBuf, BackendError> {
    let layout = request.root_layout();
    let parent = layout.sources().parent().unwrap_or_else(|| Path::new(""));
    let shaped = layout
        .sources()
        .file_name()
        .is_some_and(|name| name == "SOURCES")
        && layout.build() == parent.join("BUILD")
        && layout.rpms() == parent.join("RPMS")
        && layout.srpms() == parent.join("SRPMS");
    if !shaped {
        return Err(BackendError::Unsupported(
            "root layout is not an rpm topdir shape \
             (SOURCES/BUILD/RPMS/SRPMS siblings)"
                .into(),
        ));
    }
    Ok(if parent.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        parent.to_owned()
    })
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

    fn capabilities(&self) -> &'static [&'static str] {
        &[
            "rpm-spec",
            "changelog",
            "baselibs-internal",
            buildcrab_core::sccache::CAPABILITY,
        ]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot]
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        &[
            "defines",
            "with_features",
            "without_features",
            "checks",
            "release",
            "changelog",
            "baselibs_internal",
            buildcrab_core::sccache::FIELD_STORE,
            buildcrab_core::sccache::FIELD_CREATE_ARCHIVE,
        ]
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        &["preinstall", "runscripts", "noinstall"]
    }

    fn distro_setting_keys(&self) -> &'static [&'static str] {
        // Only the settings the plan applies. Solver-side
        // buildconfig directives are caller data already
        // reflected in the resolved dependency set; carrying
        // them as settings is refused, not dropped unverified.
        &["macros", "release"]
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.plan");
        let result = self.plan_inner(context);
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.plan.ok",
            Err(_) => "backend.rpm.plan.error",
        });
        result
    }

    fn classify_failure(
        &self,
        _stage: ContractStage,
        exit_code: Option<i32>,
        output: &str,
    ) -> FailureClassification {
        let failure = match classify_rpmbuild(exit_code, output) {
            RpmbuildOutcome::Failed(failure) => failure,
            RpmbuildOutcome::Success => {
                return FailureClassification {
                    kind: ErrorKind::Recipe,
                    detail: "rpmbuild exited successfully but the step failed".into(),
                };
            }
        };
        let kind = match failure.kind {
            FailureKind::MissingBuildDependencies => ErrorKind::Engine,
            FailureKind::SpecError | FailureKind::MacroError | FailureKind::ArchExcluded => {
                ErrorKind::Unsupported
            }
            FailureKind::PatchFailed
            | FailureKind::BuildScriptFailed
            | FailureKind::UnpackagedFiles
            | FailureKind::MissingFiles
            | FailureKind::MissingSource
            | FailureKind::Unknown => ErrorKind::Recipe,
        };
        let mut detail = format!("rpmbuild failure: {}", failure.kind.as_str());
        if let Some(section) = &failure.section {
            detail.push_str(&format!(" in {section}"));
        }
        FailureClassification { kind, detail }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> BuildRequest {
        BuildRequest::new(
            None,
            "demo.spec",
            "sources",
            "x86_64",
            buildcrab_core::contract::DistroConfig::new("example").unwrap(),
            buildcrab_core::contract::RootLayout::new(crate::test_root()).unwrap(),
        )
        .unwrap()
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
    fn plan_sequences_install_build_and_artifacts() {
        let dir = std::env::temp_dir().join(format!("buildcrab-rpm-plan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo-1.tar.gz\nBuildRequires: gcc\n",
        )
        .unwrap();
        let request = request().with_sources(dir.clone()).unwrap();
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "rpmbuild");
        assert!(
            plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg == "SPECS/demo.spec")
        );
        assert_eq!(plan.artifact_specs().len(), 2);
        assert_eq!(plan.staging().len(), 2);
        // BuildConflicts and dynamic build-requires fail closed.
        for spec in [
            "Name: demo\nVersion: 1\nRelease: 1\nBuildConflicts: bad\n",
            "Name: demo\nVersion: 1\nRelease: 1\n%generate_buildrequires\n",
        ] {
            std::fs::write(dir.join("demo.spec"), spec).unwrap();
            assert!(RpmBackend::new().declare(&request).is_err(), "{spec}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_stamps_changelog_onto_the_staged_spec() {
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpm-changelog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo-1.tar.gz\n\n%changelog\n* Mon Jan 01 2024 old@example.com\n- old entry\n",
        )
        .unwrap();
        let request = request()
            .with_sources(dir.clone())
            .unwrap()
            .with_changelog("* Mon Dec  1 2025 a@example.com\n- fix thing\n")
            .unwrap();
        assert!(RpmBackend::new().capabilities().contains(&"changelog"));
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        // The stamped spec is a config file at the recipe
        // destination; no staging entry also claims it.
        assert_eq!(plan.config_files().len(), 1);
        let stamped = &plan.config_files()[0];
        assert!(
            stamped.path.ends_with("SPECS/demo.spec"),
            "{:?}",
            stamped.path
        );
        assert!(
            stamped.contents.contains("- fix thing"),
            "{}",
            stamped.contents
        );
        assert!(
            !stamped.contents.contains("old entry"),
            "{}",
            stamped.contents
        );
        assert!(
            plan.staging()
                .iter()
                .all(|entry| entry.destination != stamped.path)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_steps_run_at_root_with_root_relative_argv() {
        use buildcrab_core::contract::DependencyRef;
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpm-install-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo-1.tar.gz\nBuildRequires: gcc\n",
        )
        .unwrap();
        let preinstall = DependencyRef::new("gcc")
            .unwrap()
            .with_preinstall(true)
            .with_location("gcc.rpm")
            .unwrap();
        let scriptlets = DependencyRef::new("glibc")
            .unwrap()
            .with_runscripts(true)
            .with_location("glibc.rpm")
            .unwrap();
        let request = request()
            .with_sources(dir.clone())
            .unwrap()
            .with_dependencies([preinstall, scriptlets].into_iter().collect());
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.install().steps();
        assert_eq!(steps.len(), 3);
        let expected: [&[&str]; 3] = [
            &[
                "--root",
                ".",
                "--install",
                "--nodeps",
                "--noscripts",
                "deps/0-gcc.rpm",
            ],
            &[
                "--root",
                ".",
                "--install",
                "--nodeps",
                "--noscripts",
                "deps/1-glibc.rpm",
            ],
            &[
                "--root",
                ".",
                "--install",
                "--nodeps",
                "--replacepkgs",
                "deps/1-glibc.rpm",
            ],
        ];
        for (step, args) in steps.iter().zip(expected) {
            assert_eq!(step.command.program(), "rpm");
            assert_eq!(step.command.args(), args);
            // `--root .` and `deps/...` only name the prepared
            // root from the root itself.
            assert_eq!(step.workdir, None);
            assert_eq!(step.effective_workdir().as_str(), "/");
        }
        // The build step's staged recipe path is root-relative.
        assert_eq!(plan.build_steps()[0].workdir, None);
        assert_eq!(plan.build_steps()[0].effective_workdir().as_str(), "/");
        let _ = std::fs::remove_dir_all(&dir);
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
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: s3cr3tvalue\n").unwrap();
        let error = RpmBackend::new()
            .declaration(&request(), &summary)
            .unwrap_err();
        assert!(!error.to_string().contains("s3cr3tvalue"), "{error}");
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
                name: "s3cr3tvalue-devel".into(),
                build_arch: vec![],
                build_arch_conditional: false,
                conditional: false,
            },
            SpecPackage {
                name: "demo".into(),
                build_arch: vec![],
                build_arch_conditional: false,
                conditional: false,
            },
            SpecPackage {
                name: "s3cr3tvalue-devel".into(),
                build_arch: vec![],
                build_arch_conditional: false,
                conditional: false,
            },
        ];
        let error = RpmBackend::new()
            .declaration(&request(), &summary)
            .unwrap_err();
        assert!(!error.to_string().contains("s3cr3tvalue"), "{error}");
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
    fn macro_url_refused_at_declaration() {
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{name}-%{version}.tar.gz\n",
        )
        .unwrap();
        let error = RpmBackend::new()
            .declaration(&request(), &summary)
            .unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
        assert!(error.to_string().contains("macro URL"), "{error}");
        // A credential URL is refused without echoing it.
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://user:secret@example.invalid/demo.tar.gz\n",
        )
        .unwrap();
        let error = RpmBackend::new()
            .declaration(&request(), &summary)
            .unwrap_err();
        assert!(!error.to_string().contains("secret"), "{error}");
    }

    fn plan_fixture(spec: &str) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-rpm-plan-fixture-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("demo.spec"), spec).unwrap();
        let request = request().with_sources(dir.clone()).unwrap();
        (dir, request)
    }

    #[test]
    fn macro_version_plan_fails_closed_without_glob_fallback() {
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: %{ver}\nRelease: 1\nSource0: demo.tar.gz\n");
        let error = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn distro_settings_applied_or_refused() {
        use buildcrab_core::contract::DistroConfig;
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let backend = RpmBackend::new();
        let plan = |request: &BuildRequest| {
            backend.plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
        };
        // Unknown and solver-side keys are refused naming the key.
        for key in ["prefer", "substitute", "nonsense"] {
            let bad = request.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting(key, vec!["gcc".into()])
                    .unwrap(),
            );
            let error = plan(&bad).unwrap_err();
            assert!(error.to_string().contains(key), "{key}: {error}");
        }
        // A release setting with extra values is refused; a
        // single value is applied as the release macro when the
        // request carries no release.
        let bad = request.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("release", vec!["2".into(), "3".into()])
                .unwrap(),
        );
        assert!(plan(&bad).is_err());
        let good = request.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("release", vec!["2".into()])
                .unwrap(),
        );
        let built = plan(&good).unwrap();
        assert!(
            built.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg.contains("release 2")),
            "{:?}",
            built.build_steps()[0].command.args()
        );
        // Empty macros are refused, not dropped.
        let bad = request.with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("macros", vec![])
                .unwrap(),
        );
        assert!(plan(&bad).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn installonly_dependency_refused() {
        use buildcrab_core::contract::DependencyRef;
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let dependency = DependencyRef::new("gcc")
            .unwrap()
            .with_installonly(true)
            .with_location("gcc.rpm")
            .unwrap();
        let request = request.with_dependencies([dependency].into_iter().collect());
        let error = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("installonly"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn container_executor_resolves_topdir_under_mount_point() {
        use std::sync::{Arc, Mutex};

        use buildcrab_core::contract::{DistroConfig, RootLayout};
        use buildcrab_core::install::StepExecutor;
        use buildcrab_core::runner::{
            BuildUser, ContainerEngine, ContainerExecutor, Invocation, ProcessError,
            ProcessExecutor, ProcessOutcome, RootSpec,
        };

        // Host layout root, engine bind source, and mount point
        // differ: `_topdir` must
        // address the topdir as the container sees it, or
        // rpmbuild writes outside the collected tree.
        let (dir, _) = plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let layout = RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("TOPDIR/SOURCES")
            .unwrap()
            .with_build("TOPDIR/BUILD")
            .unwrap()
            .with_other("TOPDIR/OTHER")
            .unwrap()
            .with_rpms("TOPDIR/RPMS")
            .unwrap()
            .with_srpms("TOPDIR/SRPMS")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap();
        let built = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();

        #[derive(Clone, Default)]
        struct Recording(Arc<Mutex<Vec<Invocation>>>);
        impl ProcessExecutor for Recording {
            fn execute(
                &mut self,
                invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.0.lock().unwrap().push(invocation.clone());
                Ok(ProcessOutcome::exited(0))
            }
        }
        let recording = Recording::default();
        let root = RootSpec::new(
            crate::test_engine_root(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/rpm:latest",
            root,
            Box::new(recording.clone()),
        )
        .unwrap();
        executor.run_step(&built.build_steps()[0], None).unwrap();
        let invocations = recording.0.lock().unwrap();
        let args = &invocations[0].args;
        assert!(
            args.contains(&"_topdir /buildroot/TOPDIR".to_owned()),
            "{args:?}"
        );
        assert!(
            args.contains(
                &"--mount=type=bind,source=/srv/root,target=/buildroot,relabel=shared".to_owned()
            ),
            "{args:?}"
        );
        // The bind mount source names the engine root; no step
        // argument may name either root prefix.
        for root in [crate::test_root(), crate::test_engine_root()] {
            let leaked_topdir = format!("_topdir {}", root.display());
            assert!(
                !args.iter().any(|arg| arg.contains(&leaked_topdir)),
                "{args:?}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn container_executor_refuses_expansion_unsafe_mount_point_for_topdir() {
        use std::sync::{Arc, Mutex};

        use buildcrab_core::contract::{DistroConfig, RootLayout};
        use buildcrab_core::install::StepExecutor;
        use buildcrab_core::runner::{
            BuildUser, ContainerEngine, ContainerExecutor, Invocation, PosixPath, ProcessError,
            ProcessExecutor, ProcessOutcome, RootSpec,
        };

        // `_topdir` expands into spec shell sections, so an
        // unsafe mount point refuses before rpmbuild runs, the
        // same shape as the apk signing environment.
        let (dir, _) = plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let layout = RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("TOPDIR/SOURCES")
            .unwrap()
            .with_build("TOPDIR/BUILD")
            .unwrap()
            .with_other("TOPDIR/OTHER")
            .unwrap()
            .with_rpms("TOPDIR/RPMS")
            .unwrap()
            .with_srpms("TOPDIR/SRPMS")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap();
        let built = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();

        #[derive(Clone, Default)]
        struct Recording(Arc<Mutex<Vec<Invocation>>>);
        impl ProcessExecutor for Recording {
            fn execute(
                &mut self,
                invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.0.lock().unwrap().push(invocation.clone());
                Ok(ProcessOutcome::exited(0))
            }
        }
        // `/build%nil` is shell-safe text but RPM macro
        // syntax: `_topdir /build%nil/TOPDIR` expands to
        // `/build/TOPDIR`, outside the mount, so it refuses
        // the same way a whitespace mount point does.
        for mount in ["/build root", "/build%nil"] {
            let recording = Recording::default();
            let root = RootSpec::new(
                crate::test_engine_root(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap()
            .with_mount_point(PosixPath::new(mount).unwrap())
            .unwrap();
            let mut executor = ContainerExecutor::new(
                ContainerEngine::Podman,
                "example.invalid/rpm:latest",
                root,
                Box::new(recording.clone()),
            )
            .unwrap();
            let error = executor
                .run_step(&built.build_steps()[0], None)
                .unwrap_err();
            assert!(
                error.message.contains("expansion-safe"),
                "{mount}: {}",
                error.message
            );
            assert!(recording.0.lock().unwrap().is_empty(), "{mount}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plan_accepts_tilde_layout_topdir() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        // The layout topdir is root-relative, so a first
        // component starting with `~` renders under the
        // executor prefix as a plain name character.
        let (dir, _) = plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let layout = RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("~top/SOURCES")
            .unwrap()
            .with_build("~top/BUILD")
            .unwrap()
            .with_other("~top/OTHER")
            .unwrap()
            .with_rpms("~top/RPMS")
            .unwrap()
            .with_srpms("~top/SRPMS")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap();
        assert!(
            RpmBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_ok()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plan_refuses_macro_syntax_in_layout_topdir() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        // The layout topdir becomes the `_topdir` macro body;
        // `%nil` in it would expand away before rpmbuild uses
        // the path, so planning refuses it.
        let (dir, _) = plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let layout = RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("TOP%nil/SOURCES")
            .unwrap()
            .with_build("TOP%nil/BUILD")
            .unwrap()
            .with_other("TOP%nil/OTHER")
            .unwrap()
            .with_rpms("TOP%nil/RPMS")
            .unwrap()
            .with_srpms("TOP%nil/SRPMS")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap();
        let error = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("expansion-safe"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
