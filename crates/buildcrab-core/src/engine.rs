//! Engine orchestration: one request in, one verdict out.
//!
//! The engine selects a backend, checks the request against its
//! declared capabilities, execution modes, distro-setting keys, and
//! claimed entries, obtains the backend's [`BuildPlan`], prepares
//! and stages the root (unless the provider owns it), runs install
//! and build steps through the caller's [`StepExecutor`], collects
//! artifacts with a partial manifest on failure, and reports every
//! stage structurally. Unsupported or unclaimed targets are refused
//! at `init`, naming what is unsupported; nothing is silently
//! ignored, approximated, or fetched.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::artifacts::{ArtifactError, collect_partial};
use crate::backend::{
    BackendError, BuildPlan, InputSource, PlanContext, RecipeBackend, Registry, StagingSource,
    dependency_staging_path,
};
use crate::contract::{
    ArtifactManifest, ArtifactRef, BuildRequest, ErrorKind, ExecutionMode, Info, MetricCounter,
    RetryHint, RootPreparation, Stage, StageResult, StagingMode, Verdict, validate_declared_url,
};
use crate::install::{ExecutorErrorKind, StepExecutor, StepReport, StepsError, execute_steps};
use crate::metrics::{Metrics, stage_metric};

/// Engine version reported in info and verdicts.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Discovery output for a registry: engine version, supported
/// contract range, and each backend's capabilities, execution
/// modes, and claimed entries.
pub fn info(registry: &Registry) -> Result<Info, BackendError> {
    let backends = registry
        .backends()
        .map(|backend| backend.info())
        .collect::<Result<Vec<_>, _>>()?;
    Info::new(ENGINE_VERSION, backends)
        .map_err(|error| BackendError::Unsupported(error.to_string()))
}

/// Run one build request to a verdict. This never panics on a
/// refused or failed build: every outcome is the verdict, with the
/// failing stage, error kind, diagnostic, partial manifest, stage
/// results, counters, and log location.
pub fn run(
    request: &BuildRequest,
    registry: &Registry,
    executor: &mut dyn StepExecutor,
) -> Verdict {
    let mut state = RunState::new();
    state.log(format!(
        "buildcrab {ENGINE_VERSION} contract {} recipe {} arch {} distro {}",
        request.contract_version(),
        request.recipe().display(),
        request.arch(),
        request.distro().id()
    ));

    let (backend, mode, plan) = match validate_and_plan(request, registry, &mut state) {
        Ok(prepared) => prepared,
        Err(failure) => return state.finish_failure(request, Stage::Init, failure, None),
    };
    state.backend = Some(backend.id().to_owned());
    state.log(format!("backend {} mode {}", backend.id(), mode.name()));
    if let Some(reason) = request.reason() {
        state.log(format!("reason {reason}"));
    }

    if let Err(failure) = prepare_root(request, mode, &plan, &mut state) {
        state.collect_partial(request, backend.id(), &plan);
        return state.finish_failure(request, Stage::Init, failure, None);
    }
    state.add_duration(Stage::Init, state.started.elapsed());
    state.metrics.record(
        &stage_metric(Stage::Init),
        state.stage_duration(Stage::Init),
    );

    // Install steps (none for declaration-less, reuse, or an empty
    // install plan).
    let install_steps = plan.install().steps();
    let skip_install = match (mode, request.root_preparation()) {
        (ExecutionMode::DeclarationLess, _) => {
            Some("declaration-less mode installs no dependencies")
        }
        (_, RootPreparation::Reuse | RootPreparation::ReuseTopdir) => {
            Some("root preparation reuses the installed root")
        }
        _ if install_steps.is_empty() => Some("no install steps"),
        _ => None,
    };
    if let Some(reason) = skip_install {
        state.mark_succeeded(Stage::Init);
        state.mark_skipped(Stage::Install, reason);
        state.mark_skipped(Stage::Scriptlet, reason);
    } else {
        match state.execute(request, backend, install_steps, executor) {
            Ok(reports) => {
                state.mark_succeeded(Stage::Init);
                if reports
                    .iter()
                    .any(|report| matches!(report.stage, Stage::Install))
                {
                    state.mark_succeeded(Stage::Install);
                } else {
                    state.mark_skipped(Stage::Install, "no bulk install steps");
                }
                if reports
                    .iter()
                    .any(|report| matches!(report.stage, Stage::Scriptlet))
                {
                    state.mark_succeeded(Stage::Scriptlet);
                } else {
                    state.mark_skipped(Stage::Scriptlet, "no scriptlet steps");
                }
            }
            Err(failure) => {
                let stage = failure.stage;
                let exit_code = failure.exit_code;
                state.mark_stages_before(stage, &plan);
                state.collect_partial(request, backend.id(), &plan);
                return state.finish_failure(request, stage, failure.into(), exit_code);
            }
        }
    }

    if let Err(failure) = state.check_deadline(request, Stage::Build) {
        state.collect_partial(request, backend.id(), &plan);
        return state.finish_failure(request, Stage::Build, failure, None);
    }
    match state.execute(request, backend, plan.build_steps(), executor) {
        Ok(_) => state.mark_succeeded(Stage::Build),
        Err(failure) => {
            let stage = failure.stage;
            let exit_code = failure.exit_code;
            state.collect_partial(request, backend.id(), &plan);
            return state.finish_failure(request, stage, failure.into(), exit_code);
        }
    }

    // Artifacts: partial collection first, then the declared-output
    // cross-check, unchanged detection, and artifact return.
    let collect_started = Instant::now();
    let (manifest, error) = collect_partial(
        request.root_layout().root(),
        backend.id(),
        plan.artifact_specs(),
        &state.metrics,
    );
    state.add_duration(Stage::Artifacts, collect_started.elapsed());
    state.manifest = contract_manifest(&manifest, error.is_none());
    if let Some(error) = error {
        let failure = artifact_failure(&error);
        return state.finish_failure(request, Stage::Artifacts, failure, None);
    }
    if let Err(failure) = check_declared_outputs(&plan, &state.manifest) {
        state.manifest = incomplete(state.manifest.clone());
        return state.finish_failure(request, Stage::Artifacts, failure, None);
    }
    if let Err(failure) = state.check_deadline(request, Stage::Artifacts) {
        state.manifest = incomplete(state.manifest.clone());
        return state.finish_failure(request, Stage::Artifacts, failure, None);
    }
    let unchanged = match detect_unchanged(request, &state.manifest) {
        Ok(unchanged) => unchanged,
        Err(failure) => {
            state.manifest = incomplete(state.manifest.clone());
            return state.finish_failure(request, Stage::Artifacts, failure, None);
        }
    };
    if let Some(artifact_dir) = request.artifact_dir() {
        let copy_started = Instant::now();
        let result = copy_artifacts(request.root_layout().root(), artifact_dir, &state.manifest);
        state.add_duration(Stage::Artifacts, copy_started.elapsed());
        if let Err(failure) = result {
            state.manifest = incomplete(state.manifest.clone());
            return state.finish_failure(request, Stage::Artifacts, failure, None);
        }
    }
    state.mark_succeeded(Stage::Artifacts);
    state.finish_success(request, unchanged)
}

#[derive(Debug)]
struct Failure {
    kind: ErrorKind,
    diagnostic: String,
    retry: RetryHint,
}

impl Failure {
    fn new(kind: ErrorKind, diagnostic: impl Into<String>) -> Self {
        Failure {
            kind,
            diagnostic: diagnostic.into(),
            retry: RetryHint::None,
        }
    }

    fn unsupported(diagnostic: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unsupported, diagnostic)
    }

    fn invalid(diagnostic: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidRequest, diagnostic)
    }

    fn engine(diagnostic: impl Into<String>) -> Self {
        Self::new(ErrorKind::Engine, diagnostic)
    }

    fn with_retry(mut self, retry: RetryHint) -> Self {
        self.retry = retry;
        self
    }
}

#[derive(Debug)]
struct StepFailure {
    stage: Stage,
    exit_code: Option<i32>,
    failure: Failure,
}

impl From<StepFailure> for Failure {
    fn from(failure: StepFailure) -> Self {
        failure.failure
    }
}

struct RunState {
    started: Instant,
    metrics: Arc<Metrics>,
    backend: Option<String>,
    log: Vec<String>,
    durations: BTreeMap<Stage, Duration>,
    stages: BTreeMap<Stage, StageResult>,
    manifest: ArtifactManifest,
}

impl RunState {
    fn new() -> Self {
        RunState {
            started: Instant::now(),
            metrics: Metrics::new(),
            backend: None,
            log: Vec::new(),
            durations: BTreeMap::new(),
            stages: BTreeMap::new(),
            manifest: ArtifactManifest::empty_incomplete(),
        }
    }

    fn log(&mut self, line: impl AsRef<str>) {
        for part in line.as_ref().lines() {
            self.log.push(format!(
                "[{:5}s] {}",
                self.started.elapsed().as_secs(),
                part
            ));
        }
        if line.as_ref().is_empty() {
            self.log
                .push(format!("[{:5}s] ", self.started.elapsed().as_secs()));
        }
    }

    fn add_duration(&mut self, stage: Stage, duration: Duration) {
        *self.durations.entry(stage).or_default() += duration;
    }

    fn stage_duration(&self, stage: Stage) -> Duration {
        self.durations.get(&stage).copied().unwrap_or_default()
    }

    fn mark_succeeded(&mut self, stage: Stage) {
        self.stages.insert(
            stage,
            StageResult::succeeded(stage, self.stage_duration(stage)),
        );
    }

    fn mark_skipped(&mut self, stage: Stage, reason: &str) {
        if let Ok(result) = StageResult::skipped(stage, sanitize_message(reason)) {
            self.stages.insert(stage, result);
        }
    }

    fn mark_failed(&mut self, stage: Stage, exit_code: Option<i32>, message: &str) {
        let result = StageResult::failed(
            stage,
            self.stage_duration(stage),
            exit_code.filter(|code| *code != 0),
            sanitize_message(message),
        )
        .unwrap_or_else(|_| {
            StageResult::failed(
                stage,
                self.stage_duration(stage),
                None,
                "stage failed".to_owned(),
            )
            .expect("static stage failure is valid")
        });
        self.stages.insert(stage, result);
    }

    /// Mark stages before a failed install/scriptlet stage from
    /// what the plan contained.
    fn mark_stages_before(&mut self, failed: Stage, plan: &BuildPlan) {
        if failed != Stage::Init && !self.stages.contains_key(&Stage::Init) {
            self.mark_succeeded(Stage::Init);
        }
        if failed == Stage::Scriptlet && !self.stages.contains_key(&Stage::Install) {
            if plan
                .install()
                .steps()
                .iter()
                .any(|step| step.stage == Stage::Install)
            {
                self.mark_succeeded(Stage::Install);
            } else {
                self.mark_skipped(Stage::Install, "no bulk install steps");
            }
        }
    }

    fn deadline(&self, request: &BuildRequest) -> Option<Instant> {
        request
            .timeout_secs()
            .map(|secs| self.started + Duration::from_secs(secs.get()))
    }

    fn check_deadline(&self, request: &BuildRequest, stage: Stage) -> Result<(), Failure> {
        if self
            .deadline(request)
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            Err(Failure::new(
                ErrorKind::Caller,
                format!(
                    "build timed out after {}s at stage {}",
                    request.timeout_secs().map(|secs| secs.get()).unwrap_or(0),
                    stage.name()
                ),
            )
            .with_retry(RetryHint::Retry))
        } else {
            Ok(())
        }
    }

    fn execute(
        &mut self,
        request: &BuildRequest,
        backend: &dyn RecipeBackend,
        steps: &[crate::install::Step],
        executor: &mut dyn StepExecutor,
    ) -> Result<Vec<StepReport>, StepFailure> {
        let segment_started = Instant::now();
        let result = execute_steps(steps, executor, &self.metrics, self.deadline(request));
        match result {
            Ok(report) => {
                for step in &report.steps {
                    self.log_step(step);
                    self.add_duration(step.stage, step.duration);
                }
                Ok(report.steps)
            }
            Err(error) => {
                let completed = error.completed().to_vec();
                let mut accounted = Duration::ZERO;
                for step in &completed {
                    self.log_step(step);
                    self.add_duration(step.stage, step.duration);
                    accounted += step.duration;
                }
                let remaining = segment_started.elapsed().saturating_sub(accounted);
                self.add_duration(error.stage(), remaining);
                Err(classify_step_error(backend, error, self))
            }
        }
    }

    fn log_step(&mut self, step: &StepReport) {
        self.log(format!(
            "step {} stage {} exit {:?} signal {:?}{}",
            step.id,
            step.stage.name(),
            step.exit_code,
            step.signal,
            if step.allowed_failure {
                " (allowed failure)"
            } else {
                ""
            }
        ));
        if !step.output.is_empty() {
            self.log(step.output.trim_end_matches('\n'));
        }
        if let Some(error) = &step.error {
            self.log(format!("step {} executor error: {error}", step.id));
        }
    }

    fn collect_partial(&mut self, request: &BuildRequest, backend: &str, plan: &BuildPlan) {
        if !request.root_layout().root().is_dir() {
            return;
        }
        let (manifest, _error) = collect_partial(
            request.root_layout().root(),
            backend,
            plan.artifact_specs(),
            &self.metrics,
        );
        self.manifest = contract_manifest(&manifest, false);
    }

    fn counters(&self) -> Vec<MetricCounter> {
        self.metrics
            .snapshot()
            .into_iter()
            .filter_map(|snapshot| {
                MetricCounter::new(
                    snapshot.name,
                    snapshot.counter.count,
                    u64::try_from(snapshot.counter.total.as_millis()).unwrap_or(u64::MAX),
                    u64::try_from(snapshot.counter.max.as_millis()).unwrap_or(u64::MAX),
                )
                .ok()
            })
            .collect()
    }

    fn stage_results(&mut self, failed: Option<Stage>) -> Vec<StageResult> {
        for stage in Stage::ALL {
            if !self.stages.contains_key(&stage) {
                let reason = match failed {
                    Some(failed) if stage > failed => {
                        format!("not run: {} failed", failed.name())
                    }
                    _ => "not run".to_owned(),
                };
                self.mark_skipped(stage, &reason);
            }
        }
        Stage::ALL
            .into_iter()
            .filter_map(|stage| self.stages.get(&stage).cloned())
            .collect()
    }

    fn write_log(&mut self, request: &BuildRequest) -> Result<Option<PathBuf>, String> {
        let Some(path) = request.log_path() else {
            return Ok(None);
        };
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|error| {
                format!("cannot create log directory {}: {error}", parent.display())
            })?;
        }
        let mut content = self.log.join("\n");
        content.push('\n');
        fs::write(path, content)
            .map_err(|error| format!("cannot write log {}: {error}", path.display()))?;
        Ok(Some(path.to_owned()))
    }

    fn finish_success(&mut self, request: &BuildRequest, unchanged: bool) -> Verdict {
        self.log(format!(
            "build succeeded{}",
            if unchanged { " (unchanged)" } else { "" }
        ));
        if let Some(backend) = &self.backend {
            self.metrics.increment(&format!("builds.{backend}.ok"));
        }
        self.metrics.increment("engine.run.ok");
        let log_path = match self.write_log(request) {
            Ok(path) => path,
            Err(diagnostic) => {
                self.manifest = incomplete(self.manifest.clone());
                return self.finish_failure(
                    request,
                    Stage::Artifacts,
                    Failure::engine(diagnostic),
                    None,
                );
            }
        };
        let stages = self.stage_results(None);
        Verdict::success(
            ENGINE_VERSION,
            self.backend.clone(),
            self.manifest.clone(),
            stages,
            self.counters(),
            log_path,
        )
        .and_then(|verdict| verdict.with_unchanged(unchanged))
        .unwrap_or_else(|error| {
            Verdict::stable_refusal(
                ENGINE_VERSION,
                ErrorKind::Engine,
                format!("engine produced an invalid success verdict: {error}"),
            )
        })
    }

    fn finish_failure(
        &mut self,
        request: &BuildRequest,
        stage: Stage,
        failure: Failure,
        exit_code: Option<i32>,
    ) -> Verdict {
        if stage == Stage::Init && self.stage_duration(Stage::Init).is_zero() {
            self.add_duration(Stage::Init, self.started.elapsed());
            self.metrics
                .record(&stage_metric(Stage::Init), self.stage_duration(Stage::Init));
        }
        self.manifest = incomplete(self.manifest.clone());
        self.mark_failed(stage, exit_code, &failure.diagnostic);
        self.log(format!(
            "build failed stage {} kind {}: {}",
            stage.name(),
            failure.kind.name(),
            failure.diagnostic
        ));
        if let Some(backend) = &self.backend {
            self.metrics.increment(&format!("builds.{backend}.error"));
        }
        self.metrics.increment("engine.run.error");
        let (log_path, diagnostic) = match self.write_log(request) {
            Ok(path) => (path, failure.diagnostic.clone()),
            Err(log_error) => (None, format!("{}; {log_error}", failure.diagnostic)),
        };
        let stages = self.stage_results(Some(stage));
        Verdict::failure(
            ENGINE_VERSION,
            self.backend.clone(),
            stage,
            failure.kind,
            sanitize_message(&diagnostic),
            self.manifest.clone(),
            stages,
            self.counters(),
            log_path,
        )
        .and_then(|verdict| verdict.with_retry(failure.retry))
        .unwrap_or_else(|error| {
            Verdict::stable_refusal(
                ENGINE_VERSION,
                ErrorKind::Engine,
                format!("engine produced an invalid failure verdict: {error}"),
            )
        })
    }
}

fn sanitize_message(message: &str) -> String {
    let cleaned: String = message
        .chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\t' | '\n') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "build failed".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn incomplete(manifest: ArtifactManifest) -> ArtifactManifest {
    if manifest.is_complete() {
        ArtifactManifest::new(manifest.artifacts().to_vec(), false)
            .unwrap_or_else(|_| ArtifactManifest::empty_incomplete())
    } else {
        manifest
    }
}

fn contract_manifest(manifest: &crate::artifacts::Manifest, complete: bool) -> ArtifactManifest {
    let artifacts = manifest
        .artifacts
        .iter()
        .filter_map(|artifact| {
            ArtifactRef::new(artifact.kind.clone(), artifact.path.clone())
                .ok()
                .map(|reference| reference.with_size_bytes(artifact.size))
                .and_then(|reference| reference.with_sha256(artifact.sha256.clone()).ok())
        })
        .collect();
    ArtifactManifest::new(artifacts, complete)
        .unwrap_or_else(|_| ArtifactManifest::empty_incomplete())
}

fn classify_step_error(
    backend: &dyn RecipeBackend,
    error: StepsError,
    state: &mut RunState,
) -> StepFailure {
    match error {
        StepsError::StepFailed {
            step_id,
            stage,
            exit_code,
            signal,
            output,
            timed_out,
            ..
        } => {
            if !output.is_empty() {
                state.log(output.trim_end_matches('\n'));
            }
            if timed_out {
                return StepFailure {
                    stage,
                    exit_code,
                    failure: Failure::new(
                        ErrorKind::Caller,
                        format!("step {step_id:?} timed out at stage {}", stage.name()),
                    )
                    .with_retry(RetryHint::Retry),
                };
            }
            let failure = match stage {
                Stage::Build => {
                    let classification = backend.classify_failure(stage, exit_code, &output);
                    Failure::new(
                        classification.kind,
                        format!("step {step_id:?}: {}", classification.detail),
                    )
                }
                Stage::Scriptlet => Failure::new(
                    ErrorKind::Recipe,
                    format!(
                        "scriptlet step {step_id:?} failed: exit_code={exit_code:?} signal={signal:?}"
                    ),
                ),
                Stage::Init | Stage::Install => Failure::engine(format!(
                    "install step {step_id:?} failed at stage {}: exit_code={exit_code:?} signal={signal:?}",
                    stage.name()
                )),
                Stage::Artifacts => {
                    Failure::engine(format!("step {step_id:?} failed at stage artifacts"))
                }
            };
            StepFailure {
                stage,
                exit_code,
                failure,
            }
        }
        StepsError::ExecutorFailed {
            step_id,
            stage,
            error,
            ..
        } => StepFailure {
            stage,
            exit_code: None,
            failure: Failure::engine(format!(
                "step {step_id:?} could not run at stage {}: {error}",
                stage.name()
            ))
            .with_retry(match error.kind {
                ExecutorErrorKind::Spawn => RetryHint::Retry,
                ExecutorErrorKind::Invocation | ExecutorErrorKind::Other => RetryHint::None,
            }),
        },
    }
}

fn artifact_failure(error: &ArtifactError) -> Failure {
    let kind = match error {
        ArtifactError::NoMatch { .. }
        | ArtifactError::PathEscape { .. }
        | ArtifactError::SymlinkEscape { .. }
        | ArtifactError::SymlinkDirectory { .. }
        | ArtifactError::UnsupportedFileType { .. }
        | ArtifactError::NonUtf8Path { .. } => ErrorKind::Recipe,
        ArtifactError::InvalidSpec { .. }
        | ArtifactError::EmptyDeclaration
        | ArtifactError::InvalidBackend { .. }
        | ArtifactError::RootNotDirectory { .. }
        | ArtifactError::Io { .. } => ErrorKind::Engine,
    };
    Failure::new(kind, error.to_string())
}

fn check_declared_outputs(plan: &BuildPlan, manifest: &ArtifactManifest) -> Result<(), Failure> {
    let collected: BTreeSet<&str> = manifest
        .artifacts()
        .iter()
        .map(|artifact| artifact.kind())
        .collect();
    for output in &plan.declaration().outputs {
        if !collected.contains(output.kind.as_str()) {
            return Err(Failure::new(
                ErrorKind::Recipe,
                format!(
                    "declared output {:?} of kind {:?} was not collected",
                    output.name, output.kind
                ),
            ));
        }
    }
    Ok(())
}

fn validate_and_plan<'a>(
    request: &BuildRequest,
    registry: &'a Registry,
    state: &mut RunState,
) -> Result<(&'a dyn RecipeBackend, ExecutionMode, BuildPlan), Failure> {
    // Engine-level fields no executor signature can honour yet.
    for (field, set) in [
        ("memory_bytes", request.memory_bytes().is_some()),
        ("disk_bytes", request.disk_bytes().is_some()),
        ("preinstall_image", request.preinstall_image().is_some()),
        ("sccache_store", request.sccache_store().is_some()),
        ("sccache_create_archive", request.sccache_create_archive()),
        ("build_user", request.build_user().is_some()),
    ] {
        if set {
            return Err(Failure::unsupported(format!(
                "request field {field} is not supported by the engine"
            )));
        }
    }
    for dependency in request.dependencies().iter() {
        if dependency.is_vminstall() {
            return Err(Failure::unsupported(format!(
                "dependency {:?} sets vminstall, which container isolation does not support",
                dependency.name()
            )));
        }
    }
    for extra in request.extra_packages() {
        if !request
            .dependencies()
            .iter()
            .any(|dependency| dependency.name() == extra)
        {
            return Err(Failure::unsupported(format!(
                "extra package {extra:?} is not in the resolved dependency set"
            )));
        }
    }
    validate_paths(request)?;

    let backend = select_backend(request, registry)?;
    state.backend = Some(backend.id().to_owned());

    for capability in request.required_capabilities() {
        if !backend.capabilities().contains(&capability.as_str()) {
            return Err(Failure::unsupported(format!(
                "backend {:?} does not declare required capability {capability:?}",
                backend.id()
            )));
        }
    }
    for key in request.distro().settings().keys() {
        if !backend.distro_setting_keys().contains(&key.as_str()) {
            return Err(Failure::unsupported(format!(
                "backend {:?} does not understand distro setting {key:?}",
                backend.id()
            )));
        }
    }
    let mode = request
        .execution_mode()
        .unwrap_or_else(|| backend.default_mode());
    if !backend.execution_modes().contains(&mode) {
        return Err(Failure::unsupported(format!(
            "backend {:?} does not support execution mode {}",
            backend.id(),
            mode.name()
        )));
    }
    if mode == ExecutionMode::ProviderOwnsRoot
        && request.root_preparation() != RootPreparation::Init
    {
        return Err(Failure::unsupported(format!(
            "root preparation {} cannot be honoured in provider-owns-root mode",
            request.root_preparation().name()
        )));
    }
    if !backend
        .claimed()
        .iter()
        .any(|claimed| claimed.matches(request, mode))
    {
        return Err(Failure::unsupported(format!(
            "backend {:?} does not claim distro {:?} release {:?} arch {:?} mode {}",
            backend.id(),
            request.distro().id(),
            request.distro().release(),
            request.arch(),
            mode.name()
        )));
    }

    let plan = backend
        .plan(&PlanContext::new(request, mode))
        .map_err(|error| match error {
            BackendError::Unsupported(message) => Failure::unsupported(message),
            BackendError::InvalidRecipe(message) => Failure::new(ErrorKind::Recipe, message),
            BackendError::DuplicateBackend { id } => {
                Failure::engine(format!("backend id {id:?} is registered more than once"))
            }
            BackendError::AmbiguousBackend { recipe, backends } => Failure::invalid(format!(
                "recipe {recipe:?} is claimed by backends {}; select one explicitly",
                backends.join(", ")
            )),
        })?;
    if plan.mode() != mode {
        return Err(Failure::engine(format!(
            "backend {:?} planned mode {} for selected mode {}",
            backend.id(),
            plan.mode().name(),
            mode.name()
        )));
    }
    plan.validate()
        .map_err(|error| Failure::unsupported(error.to_string()))?;
    if plan.build_steps().is_empty() {
        return Err(Failure::unsupported(format!(
            "backend {:?} plan carries no build steps",
            backend.id()
        )));
    }
    if plan.artifact_specs().is_empty() {
        return Err(Failure::unsupported(format!(
            "backend {:?} plan carries no artifact specs",
            backend.id()
        )));
    }
    if mode == ExecutionMode::DeclarationLess && !plan.install().is_empty() {
        return Err(Failure::unsupported(format!(
            "backend {:?} plan carries install steps in declaration-less mode",
            backend.id()
        )));
    }
    validate_plan(request, &plan)?;
    state.check_deadline(request, Stage::Init)?;
    Ok((backend, mode, plan))
}

fn select_backend<'a>(
    request: &BuildRequest,
    registry: &'a Registry,
) -> Result<&'a dyn RecipeBackend, Failure> {
    if let Some(id) = request.backend() {
        return registry.get(id).ok_or_else(|| {
            Failure::unsupported(format!(
                "unknown backend {id:?}; registered backends: {}",
                registry.ids().join(", ")
            ))
        });
    }
    let recipe = request.recipe().to_str().ok_or_else(|| {
        Failure::invalid(format!(
            "recipe path {} is not valid UTF-8",
            request.recipe().display()
        ))
    })?;
    match registry.detect(recipe) {
        Ok(Some(backend)) => Ok(backend),
        Ok(None) => Err(Failure::unsupported(format!(
            "no backend claims recipe {recipe:?}; registered backends: {}",
            registry.ids().join(", ")
        ))),
        Err(BackendError::AmbiguousBackend { recipe, backends }) => Err(Failure::invalid(format!(
            "recipe {recipe:?} is claimed by backends {}; select one explicitly",
            backends.join(", ")
        ))),
        Err(error) => Err(Failure::unsupported(error.to_string())),
    }
}

fn validate_plan(request: &BuildRequest, plan: &BuildPlan) -> Result<(), Failure> {
    let mut input_names = BTreeSet::new();
    let mut declared_urls = BTreeSet::new();
    for input in &plan.declaration().inputs {
        if !input_names.insert(input.name.clone()) {
            return Err(Failure::engine(format!(
                "declaration repeats input name {:?}",
                input.name
            )));
        }
        if let InputSource::Url(url) = &input.source {
            validate_declared_url(url).map_err(|_| {
                Failure::unsupported(format!(
                    "declared URL input {:?} is not a valid credential-free URL",
                    input.name
                ))
            })?;
            declared_urls.insert(url.clone());
        }
    }
    for entry in plan.staging() {
        if let StagingSource::Materialized(url) = &entry.source {
            validate_declared_url(url).map_err(|_| {
                Failure::unsupported(format!(
                    "staged URL input {:?} is not a valid credential-free URL",
                    entry.label
                ))
            })?;
            declared_urls.insert(url.clone());
        }
    }
    let materialized: BTreeSet<&str> = request
        .materialized_inputs()
        .iter()
        .map(|input| input.url())
        .collect();
    for url in &declared_urls {
        if !materialized.contains(url.as_str()) {
            return Err(Failure::invalid(
                "a declared URL input has no materialized file; the engine never fetches",
            ));
        }
    }
    for input in request.materialized_inputs() {
        if !declared_urls.contains(input.url()) {
            return Err(Failure::invalid(
                "a materialized input does not match any declared URL input",
            ));
        }
        validate_caller_file("materialized input", input.file())?;
    }
    for dependency in request.dependencies().iter() {
        match dependency.location() {
            Some(location) => validate_caller_file("dependency", location)?,
            None => {
                return Err(Failure::unsupported(format!(
                    "dependency {:?} has no caller-side location; the engine never fetches",
                    dependency.name()
                )));
            }
        }
    }
    for file in plan.config_files() {
        if file.mode > 0o777 {
            return Err(Failure::unsupported(format!(
                "config file {:?} mode {:o} carries bits beyond 0777",
                file.path, file.mode
            )));
        }
    }
    Ok(())
}

fn validate_caller_file(what: &str, path: &Path) -> Result<(), Failure> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(Failure::invalid(format!(
            "{what} {} is not a regular file",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Failure::invalid(
            format!("{what} {} does not exist", path.display()),
        )),
        Err(error) => Err(Failure::engine(format!(
            "cannot stat {what} {}: {error}",
            path.display()
        ))),
    }
}

fn validate_paths(request: &BuildRequest) -> Result<(), Failure> {
    let root = canonical_or_parent(request.root_layout().root());
    let sources = canonical_or_parent(request.sources());
    if overlaps(&root, &sources) {
        return Err(Failure::invalid(format!(
            "build root {} overlaps source tree {}",
            request.root_layout().root().display(),
            request.sources().display()
        )));
    }
    for (what, path) in [
        ("log path", request.log_path()),
        ("artifact directory", request.artifact_dir()),
        ("oldpackages directory", request.oldpackages_dir()),
    ] {
        if let Some(path) = path
            && overlaps(&root, &canonical_or_parent(path))
        {
            return Err(Failure::invalid(format!(
                "{what} {} overlaps build root {}",
                path.display(),
                request.root_layout().root().display()
            )));
        }
    }
    if let Some(oldpackages) = request.oldpackages_dir()
        && !oldpackages.is_dir()
    {
        return Err(Failure::invalid(format!(
            "oldpackages directory {} does not exist",
            oldpackages.display()
        )));
    }
    for dependency in request.dependencies().iter() {
        if let Some(location) = dependency.location()
            && canonical_or_parent(location).starts_with(&root)
        {
            return Err(Failure::invalid(format!(
                "dependency {:?} location {} is inside the build root",
                dependency.name(),
                location.display()
            )));
        }
    }
    for input in request.materialized_inputs() {
        if canonical_or_parent(input.file()).starts_with(&root) {
            return Err(Failure::invalid(
                "a materialized input file is inside the build root",
            ));
        }
    }
    Ok(())
}

fn prepare_root(
    request: &BuildRequest,
    mode: ExecutionMode,
    plan: &BuildPlan,
    state: &mut RunState,
) -> Result<(), Failure> {
    let root = request.root_layout().root();
    match mode {
        ExecutionMode::ProviderOwnsRoot => {
            state.log("provider owns the root; engine root preparation skipped");
            return Ok(());
        }
        _ if request.root_preparation() == RootPreparation::ReuseTopdir => {
            if !root.is_dir() {
                return Err(Failure::invalid(format!(
                    "reuse-topdir root {} does not exist",
                    root.display()
                )));
            }
            state.log("reusing prepared root and layout");
            return Ok(());
        }
        _ => {}
    }

    let root_fs = ensure_root(request)?;
    let layout = request.root_layout();
    for directory in [
        layout.sources(),
        layout.build(),
        layout.other(),
        layout.rpms(),
        layout.srpms(),
        layout.home(),
    ] {
        ensure_dir(&root_fs, directory)?;
    }
    for directory in plan.directories() {
        ensure_dir(&root_fs, directory)?;
    }

    stage_source_tree(request, &root_fs)?;
    for entry in plan.staging() {
        let source = match &entry.source {
            StagingSource::File(path) => {
                if path.is_absolute() {
                    path.clone()
                } else {
                    request.sources().join(path)
                }
            }
            StagingSource::Materialized(url) => request
                .materialized_inputs()
                .iter()
                .find(|input| input.url() == url)
                .map(|input| input.file().to_owned())
                .ok_or_else(|| {
                    Failure::invalid(format!(
                        "staged input {:?} has no materialized file",
                        entry.label
                    ))
                })?,
        };
        copy_file(
            &source,
            &root_fs,
            &entry.destination,
            request.staging_mode(),
        )?;
    }
    for file in plan.config_files() {
        write_config_file(&root_fs, file)?;
    }
    for (index, dependency) in request.dependencies().iter().enumerate() {
        let location = dependency.location().ok_or_else(|| {
            Failure::unsupported(format!(
                "dependency {:?} has no caller-side location",
                dependency.name()
            ))
        })?;
        copy_file(
            location,
            &root_fs,
            &dependency_staging_path(index, dependency),
            StagingMode::Copy,
        )?;
    }
    state.log(format!("root prepared at {}", root.display()));
    state.check_deadline(request, Stage::Init)
}

fn ensure_root(request: &BuildRequest) -> Result<PathBuf, Failure> {
    let root = request.root_layout().root();
    if request.root_preparation() == RootPreparation::Clean {
        if root.parent().is_none() {
            return Err(Failure::invalid("refusing to clean the filesystem root"));
        }
        match fs::symlink_metadata(root) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(Failure::invalid(format!(
                    "refusing to clean symlinked build root {}",
                    root.display()
                )));
            }
            Ok(metadata) if metadata.is_dir() => {
                for entry in fs::read_dir(root).map_err(|error| {
                    Failure::engine(format!(
                        "cannot read build root {}: {error}",
                        root.display()
                    ))
                })? {
                    let entry = entry.map_err(|error| {
                        Failure::engine(format!(
                            "cannot read build root {}: {error}",
                            root.display()
                        ))
                    })?;
                    let path = entry.path();
                    let file_type = entry.file_type().map_err(|error| {
                        Failure::engine(format!("cannot stat {}: {error}", path.display()))
                    })?;
                    let result = if file_type.is_dir() {
                        fs::remove_dir_all(&path)
                    } else {
                        fs::remove_file(&path)
                    };
                    result.map_err(|error| {
                        Failure::engine(format!("cannot clean {}: {error}", path.display()))
                    })?;
                }
            }
            Ok(_) => {
                return Err(Failure::invalid(format!(
                    "build root {} is not a directory",
                    root.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Failure::engine(format!(
                    "cannot stat build root {}: {error}",
                    root.display()
                )));
            }
        }
    }
    fs::create_dir_all(root).map_err(|error| {
        Failure::engine(format!(
            "cannot create build root {}: {error}",
            root.display()
        ))
    })?;
    root.canonicalize().map_err(|error| {
        Failure::engine(format!(
            "cannot resolve build root {}: {error}",
            root.display()
        ))
    })
}

fn ensure_dir(root: &Path, relative: &Path) -> Result<PathBuf, Failure> {
    let mut current = root.to_owned();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(Failure::unsupported(format!(
                "root-relative directory {relative:?} is not component-clean"
            )));
        };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(Failure::engine(format!(
                    "root directory {} is not a plain directory",
                    current.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|error| {
                    Failure::engine(format!(
                        "cannot create root directory {}: {error}",
                        current.display()
                    ))
                })?;
            }
            Err(error) => {
                return Err(Failure::engine(format!(
                    "cannot stat root directory {}: {error}",
                    current.display()
                )));
            }
        }
    }
    Ok(current)
}

fn stage_source_tree(request: &BuildRequest, root: &Path) -> Result<(), Failure> {
    let sources = request.sources();
    let metadata = fs::metadata(sources).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Failure::invalid(format!("source tree {} does not exist", sources.display()))
        } else {
            Failure::engine(format!(
                "cannot stat source tree {}: {error}",
                sources.display()
            ))
        }
    })?;
    if !metadata.is_dir() {
        return Err(Failure::invalid(format!(
            "source tree {} is not a directory",
            sources.display()
        )));
    }
    let destination = request.root_layout().sources();
    let mut stack = vec![PathBuf::new()];
    while let Some(relative) = stack.pop() {
        let directory = sources.join(&relative);
        let mut entries: Vec<_> = fs::read_dir(&directory)
            .map_err(|error| {
                Failure::engine(format!(
                    "cannot read source directory {}: {error}",
                    directory.display()
                ))
            })?
            .collect::<Result<_, _>>()
            .map_err(|error| {
                Failure::engine(format!(
                    "cannot read source directory {}: {error}",
                    directory.display()
                ))
            })?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let child = relative.join(entry.file_name());
            let file_type = entry.file_type().map_err(|error| {
                Failure::engine(format!("cannot stat {}: {error}", entry.path().display()))
            })?;
            if file_type.is_symlink() {
                return Err(Failure::unsupported(format!(
                    "source tree entry {} is a symlink; refusing to stage it",
                    child.display()
                )));
            }
            if file_type.is_dir() {
                ensure_dir(root, &destination.join(&child))?;
                stack.push(child);
            } else if file_type.is_file() {
                copy_file(
                    &entry.path(),
                    root,
                    &destination.join(&child),
                    request.staging_mode(),
                )?;
            } else {
                return Err(Failure::unsupported(format!(
                    "source tree entry {} is not a regular file or directory",
                    child.display()
                )));
            }
        }
    }
    Ok(())
}

fn copy_file(
    source: &Path,
    root: &Path,
    destination: &Path,
    mode: StagingMode,
) -> Result<(), Failure> {
    validate_caller_file("staged file", source)?;
    if let Some(parent) = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        ensure_dir(root, parent)?;
    }
    let target = root.join(destination);
    match fs::symlink_metadata(&target) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            if mode == StagingMode::Link {
                fs::remove_file(&target).map_err(|error| {
                    Failure::engine(format!("cannot replace {}: {error}", target.display()))
                })?;
            }
        }
        Ok(_) => {
            return Err(Failure::engine(format!(
                "staging destination {} is not a plain file",
                target.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Failure::engine(format!(
                "cannot stat staging destination {}: {error}",
                target.display()
            )));
        }
    }
    if mode == StagingMode::Link && fs::hard_link(source, &target).is_ok() {
        return Ok(());
    }
    fs::copy(source, &target).map_err(|error| {
        Failure::engine(format!(
            "cannot stage {} to {}: {error}",
            source.display(),
            target.display()
        ))
    })?;
    preserve_mode(source, &target, mode)
}

fn preserve_mode(source: &Path, target: &Path, mode: StagingMode) -> Result<(), Failure> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let source_mode = fs::metadata(source)
            .map_err(|error| Failure::engine(format!("cannot stat {}: {error}", source.display())))?
            .permissions()
            .mode();
        let bits = match mode {
            StagingMode::CopyAsIs => source_mode & 0o777,
            StagingMode::Copy | StagingMode::Link => {
                let target_mode = fs::metadata(target)
                    .map_err(|error| {
                        Failure::engine(format!("cannot stat {}: {error}", target.display()))
                    })?
                    .permissions()
                    .mode();
                (target_mode & !0o111) | (source_mode & 0o111)
            }
        };
        fs::set_permissions(target, fs::Permissions::from_mode(bits)).map_err(|error| {
            Failure::engine(format!("cannot set mode on {}: {error}", target.display()))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = (source, target, mode);
    }
    Ok(())
}

fn write_config_file(root: &Path, file: &crate::backend::ConfigFile) -> Result<(), Failure> {
    if let Some(parent) = file
        .path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        ensure_dir(root, parent)?;
    }
    let target = root.join(&file.path);
    match fs::symlink_metadata(&target) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(Failure::engine(format!(
                "config file destination {} is not a plain file",
                target.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Failure::engine(format!(
                "cannot stat config file {}: {error}",
                target.display()
            )));
        }
    }
    fs::write(&target, &file.contents).map_err(|error| {
        Failure::engine(format!(
            "cannot write config file {}: {error}",
            target.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target, fs::Permissions::from_mode(file.mode)).map_err(|error| {
            Failure::engine(format!("cannot set mode on {}: {error}", target.display()))
        })?;
    }
    Ok(())
}

fn detect_unchanged(request: &BuildRequest, manifest: &ArtifactManifest) -> Result<bool, Failure> {
    let Some(oldpackages) = request.oldpackages_dir() else {
        return Ok(false);
    };
    let mut previous = BTreeSet::new();
    let mut stack = vec![oldpackages.to_owned()];
    while let Some(directory) = stack.pop() {
        for entry in fs::read_dir(&directory).map_err(|error| {
            Failure::engine(format!(
                "cannot read oldpackages directory {}: {error}",
                directory.display()
            ))
        })? {
            let entry = entry.map_err(|error| {
                Failure::engine(format!(
                    "cannot read oldpackages directory {}: {error}",
                    directory.display()
                ))
            })?;
            let file_type = entry.file_type().map_err(|error| {
                Failure::engine(format!("cannot stat {}: {error}", entry.path().display()))
            })?;
            if file_type.is_dir() && !file_type.is_symlink() {
                stack.push(entry.path());
            } else if file_type.is_file() && !file_type.is_symlink() {
                let name = entry.file_name().to_string_lossy().into_owned();
                previous.insert((name, hash_file(&entry.path())?));
            } else {
                return Err(Failure::unsupported(format!(
                    "oldpackages entry {} is not a regular file or directory",
                    entry.path().display()
                )));
            }
        }
    }
    let current: BTreeSet<(String, String)> = manifest
        .artifacts()
        .iter()
        .filter_map(|artifact| {
            let name = artifact.path().file_name()?.to_str()?.to_owned();
            Some((name, artifact.sha256()?.to_owned()))
        })
        .collect();
    Ok(!current.is_empty() && current == previous)
}

fn hash_file(path: &Path) -> Result<String, Failure> {
    let mut file = fs::File::open(path)
        .map_err(|error| Failure::engine(format!("cannot open {}: {error}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| Failure::engine(format!("cannot read {}: {error}", path.display())))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn copy_artifacts(
    root: &Path,
    artifact_dir: &Path,
    manifest: &ArtifactManifest,
) -> Result<(), Failure> {
    fs::create_dir_all(artifact_dir).map_err(|error| {
        Failure::engine(format!(
            "cannot create artifact directory {}: {error}",
            artifact_dir.display()
        ))
    })?;
    let mut names = BTreeSet::new();
    for artifact in manifest.artifacts() {
        let name = artifact.path().file_name().ok_or_else(|| {
            Failure::engine(format!(
                "artifact path {} names no file",
                artifact.path().display()
            ))
        })?;
        if !names.insert(name.to_owned()) {
            return Err(Failure::engine(format!(
                "artifacts repeat file name {:?}; refusing to overwrite in the artifact directory",
                name
            )));
        }
        let source = root.join(artifact.path());
        let target = artifact_dir.join(name);
        match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(Failure::engine(format!(
                    "artifact destination {} is not a plain file",
                    target.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Failure::engine(format!(
                    "cannot stat artifact destination {}: {error}",
                    target.display()
                )));
            }
        }
        fs::copy(&source, &target).map_err(|error| {
            Failure::engine(format!(
                "cannot copy artifact {} to {}: {error}",
                source.display(),
                target.display()
            ))
        })?;
    }
    Ok(())
}

fn absolute_lexical(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::RootDir => normalized.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
        }
    }
    normalized
}

fn canonical_or_parent(path: &Path) -> PathBuf {
    let absolute = absolute_lexical(path);
    let mut ancestor = absolute.as_path();
    let mut remainder = Vec::new();
    loop {
        if let Ok(canonical) = ancestor.canonicalize() {
            let mut resolved = canonical;
            for part in remainder.iter().rev() {
                resolved.push(part);
            }
            return resolved;
        }
        match (ancestor.parent(), ancestor.file_name()) {
            (Some(parent), Some(name)) => {
                remainder.push(name.to_owned());
                ancestor = parent;
            }
            _ => return absolute,
        }
    }
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{
        BuildCommand, Claimed, ConfigFile, Declaration, Dependency, FailureClassification, Input,
        Output, StagingEntry,
    };
    use crate::contract::{
        DepSet, DependencyRef, DistroConfig, MaterializedInput, Outcome, RootLayout, StageOutcome,
    };
    use crate::install::{InstallPhase, InstallPlan, Step, StepOutcome};
    use std::num::{NonZeroU32, NonZeroU64};

    const URL: &str = "https://example.org/input.txt";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Behavior {
        Success,
        InstallFails,
        BuildFails,
        BuildTimesOut,
        PartialArtifacts,
    }

    struct FakeBackend {
        claimed: &'static [Claimed],
        modes: &'static [ExecutionMode],
        behavior: Behavior,
    }

    const CLAIMED: &[Claimed] = &[
        Claimed {
            format: "fake",
            distro: "example",
            release: None,
            arches: &["x86_64"],
            mode: ExecutionMode::EngineRoot,
        },
        Claimed {
            format: "fake",
            distro: "example",
            release: None,
            arches: &["x86_64"],
            mode: ExecutionMode::ProviderOwnsRoot,
        },
        Claimed {
            format: "fake",
            distro: "example",
            release: None,
            arches: &["x86_64"],
            mode: ExecutionMode::DeclarationLess,
        },
    ];

    impl FakeBackend {
        fn new(behavior: Behavior) -> Self {
            FakeBackend {
                claimed: CLAIMED,
                modes: &[
                    ExecutionMode::EngineRoot,
                    ExecutionMode::ProviderOwnsRoot,
                    ExecutionMode::DeclarationLess,
                ],
                behavior,
            }
        }
    }

    impl RecipeBackend for FakeBackend {
        fn id(&self) -> &'static str {
            "fake"
        }

        fn recipe_patterns(&self) -> &'static [&'static str] {
            &["*.fake"]
        }

        fn capabilities(&self) -> &'static [&'static str] {
            &["fake-cap"]
        }

        fn execution_modes(&self) -> &'static [ExecutionMode] {
            self.modes
        }

        fn claimed(&self) -> &'static [Claimed] {
            self.claimed
        }

        fn distro_setting_keys(&self) -> &'static [&'static str] {
            &["known"]
        }

        fn declare(&self, _request: &BuildRequest) -> Result<Declaration, BackendError> {
            Ok(Declaration {
                inputs: vec![Input {
                    name: "input".into(),
                    source: InputSource::Url(URL.into()),
                }],
                dependencies: vec![Dependency {
                    name: "compiler".into(),
                    constraint: None,
                }],
                outputs: vec![Output {
                    name: "pkg".into(),
                    kind: "fake-artifact".into(),
                }],
            })
        }

        fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
            let declaration = self.declare(context.request())?;
            let install = if context.mode() == ExecutionMode::DeclarationLess {
                InstallPlan::new(Vec::new()).unwrap()
            } else {
                InstallPlan::new(vec![
                    Step::install(
                        "install",
                        InstallPhase::Bulk,
                        BuildCommand::new("install-tool", Vec::new()).unwrap(),
                    ),
                    Step::install(
                        "scriptlets",
                        InstallPhase::Scriptlet,
                        BuildCommand::new("scriptlet-tool", Vec::new()).unwrap(),
                    ),
                ])
                .unwrap()
            };
            let mut specs = vec![
                crate::artifacts::ArtifactSpec::new("fake-artifact", "OTHER/*.fake")
                    .map_err(|error| BackendError::Unsupported(error.to_string()))?,
            ];
            if self.behavior == Behavior::PartialArtifacts {
                specs.push(
                    crate::artifacts::ArtifactSpec::new("fake-extra", "OTHER/*.extra")
                        .map_err(|error| BackendError::Unsupported(error.to_string()))?,
                );
            }
            let plan = BuildPlan::new(declaration, context.mode())
                .with_install(install)
                .with_config_files(vec![ConfigFile {
                    path: PathBuf::from("etc/fake.conf"),
                    contents: "key=value\n".into(),
                    mode: 0o644,
                }])
                .with_staging(vec![StagingEntry {
                    label: "input".into(),
                    source: StagingSource::Materialized(URL.into()),
                    destination: PathBuf::from("SOURCES/input.txt"),
                }])
                .with_directories(vec![PathBuf::from("OTHER")])
                .with_build_steps(vec![Step::build(
                    "build",
                    BuildCommand::new("build-tool", Vec::new()).unwrap(),
                )])
                .with_artifact_specs(specs);
            plan.validate()?;
            Ok(plan)
        }

        fn classify_failure(
            &self,
            _stage: Stage,
            _exit_code: Option<i32>,
            _output: &str,
        ) -> FailureClassification {
            FailureClassification {
                kind: ErrorKind::Unsupported,
                detail: "fake classifier detail".into(),
            }
        }
    }

    struct FakeExecutor {
        root: PathBuf,
        behavior: Behavior,
        ran: Vec<String>,
    }

    impl StepExecutor for FakeExecutor {
        fn run_step(
            &mut self,
            step: &Step,
            _timeout: Option<Duration>,
        ) -> Result<StepOutcome, crate::install::ExecutorError> {
            self.ran.push(step.id.clone());
            match (step.id.as_str(), self.behavior) {
                ("install", Behavior::InstallFails) => {
                    fs::create_dir_all(self.root.join("OTHER")).unwrap();
                    fs::write(self.root.join("OTHER/pkg.fake"), b"partial").unwrap();
                    Ok(StepOutcome {
                        exit_code: Some(1),
                        output: "install failed\n".into(),
                        ..StepOutcome::default()
                    })
                }
                ("build", Behavior::BuildFails) => Ok(StepOutcome {
                    exit_code: Some(2),
                    output: "build failed\n".into(),
                    ..StepOutcome::default()
                }),
                ("build", Behavior::BuildTimesOut) => Ok(StepOutcome {
                    exit_code: None,
                    output: String::new(),
                    timed_out: true,
                    ..StepOutcome::default()
                }),
                ("build", _) => {
                    fs::create_dir_all(self.root.join("OTHER")).unwrap();
                    fs::write(self.root.join("OTHER/pkg.fake"), b"artifact").unwrap();
                    Ok(StepOutcome {
                        exit_code: Some(0),
                        output: "built\n".into(),
                        ..StepOutcome::default()
                    })
                }
                _ => Ok(StepOutcome::exited(0)),
            }
        }
    }

    struct Fixture {
        dir: tempfile::TempDir,
        request: BuildRequest,
    }

    fn make_fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        fs::write(sources.join("pkg.fake"), "recipe\n").unwrap();
        let materialized = dir.path().join("input.txt");
        fs::write(&materialized, "input\n").unwrap();
        let dependency = dir.path().join("compiler.pkg");
        fs::write(&dependency, "compiler\n").unwrap();
        let mut dependencies = DepSet::new();
        dependencies.insert(
            DependencyRef::new("compiler")
                .unwrap()
                .with_location(dependency)
                .unwrap(),
        );
        let request = BuildRequest::new(
            None,
            "pkg.fake",
            sources,
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(dir.path().join("root")).unwrap(),
        )
        .unwrap()
        .with_dependencies(dependencies)
        .with_required_capabilities(vec!["fake-cap".into()])
        .unwrap()
        .with_materialized_inputs(vec![MaterializedInput::new(URL, materialized).unwrap()])
        .unwrap()
        .with_jobs(NonZeroU32::new(2).unwrap())
        .with_log_path(dir.path().join("build.log"))
        .unwrap()
        .with_artifact_dir(dir.path().join("artifacts"))
        .unwrap();
        Fixture { dir, request }
    }

    fn registry(backend: FakeBackend) -> Registry {
        let mut registry = Registry::new();
        registry.register(Box::new(backend)).unwrap();
        registry
    }

    fn make_executor(fixture: &Fixture, behavior: Behavior) -> FakeExecutor {
        FakeExecutor {
            root: fixture.request.root_layout().root().to_owned(),
            behavior,
            ran: Vec::new(),
        }
    }

    #[test]
    fn success_stages_installs_builds_collects_and_logs() {
        let fixture = make_fixture();
        let oldpackages = fixture.dir.path().join("oldpackages");
        fs::create_dir_all(&oldpackages).unwrap();
        fs::write(oldpackages.join("pkg.fake"), b"artifact").unwrap();
        let request = fixture
            .request
            .clone()
            .with_oldpackages_dir(oldpackages)
            .unwrap()
            .with_reason("manual rebuild")
            .unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        assert!(verdict.unchanged());
        assert_eq!(verdict.backend(), Some("fake"));
        assert!(verdict.manifest().is_complete());
        assert_eq!(verdict.manifest().artifacts().len(), 1);
        assert_eq!(executor.ran, ["install", "scriptlets", "build"]);
        assert!(
            verdict
                .stages()
                .iter()
                .all(|stage| stage.outcome() == StageOutcome::Succeeded)
        );
        assert!(!verdict.counters().is_empty());
        let root = request.root_layout().root();
        assert_eq!(
            fs::read_to_string(root.join("SOURCES/pkg.fake")).unwrap(),
            "recipe\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("SOURCES/input.txt")).unwrap(),
            "input\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/fake.conf")).unwrap(),
            "key=value\n"
        );
        assert!(root.join("deps/0-compiler.pkg").is_file());
        assert_eq!(
            fs::read(fixture.dir.path().join("artifacts/pkg.fake")).unwrap(),
            b"artifact"
        );
        let log = fs::read_to_string(fixture.dir.path().join("build.log")).unwrap();
        assert!(log.lines().all(|line| line.starts_with('[')), "{log}");
        assert!(log.contains("] built"), "{log}");
        assert!(log.contains("reason manual rebuild"), "{log}");
    }

    #[test]
    fn unclaimed_and_unknown_targets_refuse_at_init() {
        let fixture = make_fixture();
        let mut backend = FakeBackend::new(Behavior::Success);
        backend.claimed = &[];
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(&fixture.request, &registry(backend), &mut executor);
        assert_eq!(verdict.stage().known(), Some(Stage::Init));
        assert_eq!(
            verdict.error_kind().and_then(|kind| kind.known()),
            Some(ErrorKind::Unsupported)
        );
        assert!(verdict.diagnostic().unwrap().contains("does not claim"));
        assert!(executor.ran.is_empty());

        for request in [
            fixture
                .request
                .clone()
                .with_required_capabilities(vec!["missing-cap".into()])
                .unwrap(),
            fixture.request.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting("unknown", vec!["x".into()])
                    .unwrap(),
            ),
            fixture
                .request
                .clone()
                .with_execution_mode(ExecutionMode::ProviderOwnsRoot)
                .with_root_preparation(RootPreparation::Clean),
        ] {
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(
                &request,
                &registry(FakeBackend::new(Behavior::Success)),
                &mut executor,
            );
            assert_eq!(verdict.stage().known(), Some(Stage::Init), "{verdict:?}");
            assert_eq!(
                verdict.error_kind().and_then(|kind| kind.known()),
                Some(ErrorKind::Unsupported)
            );
            assert!(executor.ran.is_empty());
        }
    }

    #[test]
    fn install_failure_reports_partial_manifest() {
        let fixture = make_fixture();
        let mut executor = make_executor(&fixture, Behavior::InstallFails);
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::InstallFails)),
            &mut executor,
        );
        assert_eq!(verdict.stage().known(), Some(Stage::Install));
        assert_eq!(
            verdict.error_kind().and_then(|kind| kind.known()),
            Some(ErrorKind::Engine)
        );
        assert!(!verdict.manifest().is_complete());
        assert_eq!(verdict.manifest().artifacts().len(), 1);
        assert_eq!(executor.ran, ["install"]);
    }

    #[test]
    fn build_failure_uses_backend_classifier_and_timeout_is_caller() {
        let fixture = make_fixture();
        let mut executor = make_executor(&fixture, Behavior::BuildFails);
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::BuildFails)),
            &mut executor,
        );
        assert_eq!(verdict.stage().known(), Some(Stage::Build));
        assert_eq!(
            verdict.error_kind().and_then(|kind| kind.known()),
            Some(ErrorKind::Unsupported)
        );
        assert!(verdict.diagnostic().unwrap().contains("fake classifier"));

        let request = fixture
            .request
            .clone()
            .with_timeout_secs(NonZeroU64::new(60).unwrap());
        let mut executor = make_executor(&fixture, Behavior::BuildTimesOut);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::BuildTimesOut)),
            &mut executor,
        );
        assert_eq!(
            verdict.error_kind().and_then(|kind| kind.known()),
            Some(ErrorKind::Caller)
        );
        assert_eq!(verdict.retry(), RetryHint::Retry);
    }

    #[test]
    fn collect_failure_keeps_partial_manifest() {
        let fixture = make_fixture();
        let mut executor = make_executor(&fixture, Behavior::PartialArtifacts);
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::PartialArtifacts)),
            &mut executor,
        );
        assert_eq!(verdict.stage().known(), Some(Stage::Artifacts));
        assert_eq!(
            verdict.error_kind().and_then(|kind| kind.known()),
            Some(ErrorKind::Recipe)
        );
        assert!(!verdict.manifest().is_complete());
        assert_eq!(verdict.manifest().artifacts().len(), 1);
    }

    #[test]
    fn provider_and_declaration_less_modes_skip_engine_install() {
        let fixture = make_fixture();
        let request = fixture
            .request
            .clone()
            .with_execution_mode(ExecutionMode::ProviderOwnsRoot);
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        assert!(!request.root_layout().root().join("SOURCES").exists());

        let fixture = make_fixture();
        let request = fixture
            .request
            .clone()
            .with_execution_mode(ExecutionMode::DeclarationLess);
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        assert_eq!(executor.ran, ["build"]);
        assert_eq!(
            verdict.stages()[1].outcome(),
            StageOutcome::Skipped,
            "{verdict:?}"
        );
    }

    #[test]
    fn clean_root_preparation_removes_stale_contents() {
        let fixture = make_fixture();
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("stale.txt"), "stale\n").unwrap();
        let request = fixture
            .request
            .clone()
            .with_root_preparation(RootPreparation::Clean);
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        assert!(!root.join("stale.txt").exists());
    }

    #[test]
    fn info_reports_claimed_entries() {
        let info = info(&registry(FakeBackend::new(Behavior::Success))).unwrap();
        assert_eq!(info.engine_version(), ENGINE_VERSION);
        assert_eq!(info.backends().len(), 1);
        assert_eq!(info.backends()[0].claimed().len(), 3);
    }
}
