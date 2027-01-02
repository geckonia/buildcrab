//! Engine orchestration: one request in, one verdict out.
//!
//! The engine selects a backend, checks the request against its
//! declared capabilities, execution modes, and distro-setting
//! keys, obtains the backend's [`BuildPlan`], prepares
//! and stages the root (unless the provider owns it), runs install
//! and build steps through the caller's [`StepExecutor`], collects
//! artifacts with a partial manifest on failure, and reports every
//! stage structurally. Unmodelled semantics are refused
//! at `init`, naming the construct; nothing is silently
//! ignored, approximated, or fetched.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::artifacts::{
    ArtifactError, ArtifactSnapshot, collect_partial_fresh, copy_hashing_sha256, snapshot_artifacts,
};
use crate::backend::{
    BackendError, BuildPlan, Declaration, InputSource, PlanContext, RecipeBackend, Registry,
    StagingSource, backend_snapshot, dependency_staging_path, recipe_inside_sources,
    validate_backend_init_snapshot,
};
use crate::contract::{
    ArtifactManifest, ArtifactRef, BuildRequest, ContractError, ErrorKind, ExecutionMode, Info,
    MaterializedInput, MetricCounter, RetryHint, RootPreparation, Stage, StageResult, StagingMode,
    Verdict, is_unsafe_build_root, validate_declared_url,
};
use crate::install::{
    ExecutorErrorKind, ExecutorFields, StepExecutor, StepReport, StepsError, execute_steps,
};
use crate::metrics::{Metrics, stage_metric};

/// Engine version reported in info and verdicts.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Discovery output for a registry: engine version, supported
/// contract range, and each backend's capabilities, execution
/// modes, and claimed entries.
pub fn info(registry: &Registry) -> Result<Info, BackendError> {
    let backends = registry
        .entries()
        .map(|(key, backend)| {
            let snapshot = crate::backend::backend_snapshot(backend);
            if snapshot.id != key {
                return Err(BackendError::Unsupported(format!(
                    "backend registered as {key:?} no longer identifies as itself"
                )));
            }
            snapshot.info()
        })
        .collect::<Result<Vec<_>, _>>()?;
    Info::new(ENGINE_VERSION, backends)
        .map_err(|error| BackendError::Unsupported(error.to_string()))
}

/// Pair every declared URL input the request does not
/// already materialize with the file it names in the source
/// tree, when that file is present: the fragment's last
/// segment for the rename form (`.../v1.tar.gz#/name-1.tar.gz`),
/// else the URL path's last segment. Source trees handed to
/// the engine already carry the fetched file for each
/// declared URL (an OBS checkout, a caller source directory),
/// so the present file is the materialized input; a URL
/// naming no present file stays unpaired and the engine
/// refuses it as before. Explicit materialized inputs are
/// kept verbatim and win over pairing. Both the OBS surface
/// (source view) and the JSON surface (request sources) pair
/// through here, so a declared URL stages identically on
/// either.
///
/// Returns the replacement request only when pairing added
/// an input; `Ok(None)` means unchanged and the caller
/// retains its original request, so a declaration with no
/// pairable URL clones neither the request nor its
/// materialized list. A pairing that would break the
/// request contract -- the materialized-input bound, a
/// declared URL or present file the contract rejects --
/// is `Err`, never `Ok(None)`: the caller surfaces the
/// contract error instead of keeping the original request
/// and losing why pairing failed.
pub fn pair_source_tree_url_inputs(
    request: &BuildRequest,
    declaration: &Declaration,
    sources: &Path,
) -> Result<Option<BuildRequest>, ContractError> {
    let mut materialized: Option<Vec<MaterializedInput>> = None;
    for input in &declaration.inputs {
        let InputSource::Url(url) = &input.source else {
            continue;
        };
        let already = request
            .materialized_inputs()
            .iter()
            .chain(materialized.iter().flatten())
            .any(|entry| entry.url() == url);
        if already {
            continue;
        }
        let Some(name) = declared_url_file_name(url) else {
            continue;
        };
        let file = sources.join(&name);
        if file.is_file() {
            let entry = MaterializedInput::new(url.clone(), file)?;
            materialized
                .get_or_insert_with(|| request.materialized_inputs().to_vec())
                .push(entry);
        }
    }
    match materialized {
        None => Ok(None),
        Some(materialized) => request
            .clone()
            .with_materialized_inputs(materialized)
            .map(Some),
    }
}

/// The source-tree file name a declared URL names: the
/// fragment's last segment when the URL carries a rename
/// fragment, else the path's last segment. `None` when the
/// URL names no plain file.
pub fn declared_url_file_name(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let name = match parsed
        .fragment()
        .filter(|fragment| fragment.starts_with('/') && fragment.len() > 1)
    {
        Some(fragment) => fragment.rsplit('/').next()?.to_owned(),
        None => parsed
            .path_segments()?
            .next_back()
            .filter(|segment| !segment.is_empty())?
            .to_owned(),
    };
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(|c| c.is_control())
    {
        return None;
    }
    Some(name)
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
    let backend_id = state.backend.clone().unwrap_or_default();
    state.log(format!("backend {backend_id} mode {}", mode.name()));
    // Executor-owned fields (build user, memory and disk
    // limits) apply or refuse by name before the root is
    // prepared, so a refused limit deletes and writes
    // nothing.
    if let Err(error) = executor.apply_executor_fields(&ExecutorFields::from_request(request)) {
        let failure = Failure::unsupported(error.message);
        return state.finish_failure(request, Stage::Init, failure, None);
    }
    if let Some(reason) = request.reason() {
        state.log(format!("reason {reason}"));
    }

    // Snapshot artifact-matching files before any partial
    // collection can run: a reused root's previous outputs are
    // stale, and a prepare_root failure collects a partial
    // manifest too, so the snapshot must precede it. Refreshed
    // after preparation so staged files matching an artifact
    // glob are stale for later stages as well.
    state.artifact_snapshot =
        snapshot_artifacts(request.root_layout().root(), plan.artifact_specs());
    if let Err(failure) = prepare_root(request, mode, &plan, &mut state) {
        state.collect_partial(request, &backend_id, &plan);
        return state.finish_failure(request, Stage::Init, failure, None);
    }
    state.artifact_snapshot =
        snapshot_artifacts(request.root_layout().root(), plan.artifact_specs());
    state.add_duration(Stage::Init, state.started.elapsed());
    state.metrics.record(
        &stage_metric(Stage::Init),
        state.stage_duration(Stage::Init),
    );

    // Install steps (none for root reuse or an empty install
    // plan). Declaration-less plans install the caller-resolved
    // closure like engine-root plans; only the declaration is
    // absent.
    let install_steps = plan.install().steps();
    let skip_install = match (mode, request.root_preparation()) {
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
                if let Err(failure) = validate_created_sccache_archive(request) {
                    state.log(&failure.diagnostic);
                }
                state.collect_partial(request, &backend_id, &plan);
                return state.finish_failure(request, stage, failure.into(), exit_code);
            }
        }
    }

    if let Err(failure) = state.check_deadline(request, Stage::Build) {
        if let Err(failure) = validate_created_sccache_archive(request) {
            state.log(&failure.diagnostic);
        }
        state.collect_partial(request, &backend_id, &plan);
        return state.finish_failure(request, Stage::Build, failure, None);
    }
    // The executor hands the build trees to the build user
    // before the first build step; it needs every directory
    // the build writes, not only the layout ones the caller
    // named at construction (plan SPECS/BUILDROOT and the
    // sccache directory included).
    {
        let layout = request.root_layout();
        let mut directories: Vec<std::path::PathBuf> = [
            layout.sources(),
            layout.build(),
            layout.other(),
            layout.rpms(),
            layout.srpms(),
            layout.home(),
        ]
        .iter()
        .map(|dir| (*dir).to_owned())
        .collect();
        directories.extend(plan.directories().iter().cloned());
        if crate::sccache::enabled(request) {
            directories.push(std::path::PathBuf::from(crate::sccache::CACHE_DIR));
        }
        executor.declare_build_directories(&directories);
    }
    // Prepare before the freshness snapshot: the hand-over
    // chown (and the payload directory order perturbation)
    // touches every file in the build trees, moving inode
    // change times, so a snapshot taken first would count a
    // stale artifact the preparation touched as produced by
    // the build. A preparation failure still refreshes the
    // snapshot before the partial collection, for the same
    // reason: a half-finished hand-over must not resurrect
    // stale artifacts into the partial manifest. The
    // preparation time counts in the Build stage duration on
    // both paths: it is build work between the deadline
    // check and the first step, and a long recursive chown
    // must not be invisible in the stage metrics merely
    // because it produces no step report.
    let prepare_result = if plan.build_steps().is_empty() {
        Ok(())
    } else {
        let prepare_started = Instant::now();
        let result = executor.prepare_build_steps();
        state.add_duration(Stage::Build, prepare_started.elapsed());
        result
    };
    if let Err(error) = prepare_result {
        state.artifact_snapshot =
            snapshot_artifacts(request.root_layout().root(), plan.artifact_specs());
        if let Err(failure) = validate_created_sccache_archive(request) {
            state.log(&failure.diagnostic);
        }
        state.collect_partial(request, &backend_id, &plan);
        let failure = Failure::new(
            match error.kind {
                ExecutorErrorKind::Unsupported => ErrorKind::Unsupported,
                ExecutorErrorKind::Spawn
                | ExecutorErrorKind::Invocation
                | ExecutorErrorKind::Other => ErrorKind::Engine,
            },
            format!("build preparation could not run at stage build: {error}"),
        )
        .with_retry(match error.kind {
            ExecutorErrorKind::Spawn => RetryHint::Retry,
            ExecutorErrorKind::Invocation
            | ExecutorErrorKind::Unsupported
            | ExecutorErrorKind::Other => RetryHint::None,
        });
        return state.finish_failure(request, Stage::Build, failure, None);
    }
    // Refresh the snapshot after install steps and executor
    // preparation: only the build steps produce artifacts.
    state.artifact_snapshot =
        snapshot_artifacts(request.root_layout().root(), plan.artifact_specs());
    match state.execute(request, backend, plan.build_steps(), executor) {
        Ok(_) => state.mark_succeeded(Stage::Build),
        Err(failure) => {
            let stage = failure.stage;
            let exit_code = failure.exit_code;
            if let Err(failure) = validate_created_sccache_archive(request) {
                state.log(&failure.diagnostic);
            }
            state.collect_partial(request, &backend_id, &plan);
            return state.finish_failure(request, stage, failure.into(), exit_code);
        }
    }
    if let Err(failure) = validate_created_sccache_archive(request) {
        state.collect_partial(request, &backend_id, &plan);
        return state.finish_failure(request, Stage::Artifacts, failure, None);
    }

    // Artifacts: partial collection first, then the declared-output
    // cross-check, unchanged detection, and artifact return.
    let collect_started = Instant::now();
    let (manifest, error) = collect_partial_fresh(
        request.root_layout().root(),
        &backend_id,
        plan.artifact_specs(),
        &state.metrics,
        &state.artifact_snapshot,
    );
    state.add_duration(Stage::Artifacts, collect_started.elapsed());
    let (contract, conversion_error) = contract_manifest(&manifest, error.is_none());
    state.manifest = contract;
    if let Some(failure) = conversion_error {
        state.manifest = incomplete(state.manifest.clone());
        return state.finish_failure(request, Stage::Artifacts, failure, None);
    }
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
    artifact_snapshot: ArtifactSnapshot,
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
            artifact_snapshot: ArtifactSnapshot::default(),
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
        let entry = self.durations.entry(stage).or_default();
        *entry = entry.saturating_add(duration);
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
        let result =
            StageResult::skipped(stage, sanitize_stage_message(reason)).unwrap_or_else(|error| {
                self.log(format!(
                    "skip reason for stage {} is not representable ({error}): {reason}",
                    stage.name()
                ));
                StageResult::skipped(stage, "not run").expect("static skip reason is valid")
            });
        self.stages.insert(stage, result);
    }

    fn mark_failed(&mut self, stage: Stage, exit_code: Option<i32>, message: &str) {
        let result = StageResult::failed(
            stage,
            self.stage_duration(stage),
            exit_code.filter(|code| *code != 0),
            sanitize_stage_message(message),
        )
        .unwrap_or_else(|error| {
            self.log(format!(
                "failure message for stage {} is not representable ({error}): {message}",
                stage.name()
            ));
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

    /// The build deadline as an instant, when it is representable.
    /// A timeout too large to add to the start instant never
    /// expires within any representable duration, so it yields no
    /// deadline instead of panicking on overflow.
    fn deadline(&self, request: &BuildRequest) -> Option<Instant> {
        request
            .timeout_secs()
            .and_then(|secs| self.started.checked_add(Duration::from_secs(secs.get())))
    }

    fn check_deadline(&self, request: &BuildRequest, stage: Stage) -> Result<(), Failure> {
        let expired = request
            .timeout_secs()
            .is_some_and(|secs| self.started.elapsed() >= Duration::from_secs(secs.get()));
        if expired {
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
                    accounted = accounted.saturating_add(step.duration);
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
        let (manifest, error) = collect_partial_fresh(
            request.root_layout().root(),
            backend,
            plan.artifact_specs(),
            &self.metrics,
            &self.artifact_snapshot,
        );
        if let Some(error) = error {
            self.log(format!("partial artifact collection: {error}"));
        }
        let (contract, conversion_error) = contract_manifest(&manifest, false);
        if let Some(failure) = conversion_error {
            self.log(format!(
                "partial manifest conversion: {}",
                failure.diagnostic
            ));
        }
        self.manifest = contract;
    }

    fn counters(&mut self) -> Vec<MetricCounter> {
        let mut counters = Vec::new();
        let mut dropped = 0u64;
        for snapshot in self.metrics.snapshot() {
            match MetricCounter::new(
                snapshot.name.clone(),
                snapshot.counter.count,
                u64::try_from(snapshot.counter.total.as_millis()).unwrap_or(u64::MAX),
                u64::try_from(snapshot.counter.max.as_millis()).unwrap_or(u64::MAX),
            ) {
                Ok(counter) => counters.push(counter),
                Err(error) => {
                    dropped += 1;
                    self.log(format!(
                        "counter {:?} is not representable ({error}); counted under engine.counter_error",
                        snapshot.name
                    ));
                }
            }
        }
        if dropped > 0 {
            counters.push(
                MetricCounter::new("engine.counter_error", dropped, 0, 0)
                    .expect("static counter name is valid"),
            );
        }
        counters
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
            .map(|stage| {
                self.stages.get(&stage).cloned().unwrap_or_else(|| {
                    StageResult::skipped(stage, "not run").expect("static skip reason is valid")
                })
            })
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
            // The log parent is caller-owned, outside the
            // managed layout: created components honor the
            // caller's umask, never pin staging 0o755.
            crate::paths::create_dir_all_caller(parent).map_err(|error| {
                format!("cannot create log directory {}: {error}", parent.display())
            })?;
        }
        let mut content = self.log.join("\n");
        content.push('\n');
        // Publish masked like every other staged file: the
        // rename replaces this name only, so a multiply-
        // linked log's other name keeps its bytes and a
        // failed write leaves the log standing. A
        // pre-existing log at 0o4755/0o666 must not keep
        // that mode, and a restrictive log (the OBS private
        // temp file at 0o600) must not be widened. Existing
        // mode masked to at most 0o644, read from the
        // still-existing log; a new log keeps the private
        // creation mode 0o600.
        // Only absence takes the new-log default: an
        // existing symlink, FIFO, or other non-regular
        // destination refuses instead of being destroyed
        // by the rename publish, and any other stat
        // failure propagates.
        let mode = match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    metadata.permissions().mode() & 0o777 & 0o644
                }
                #[cfg(not(unix))]
                {
                    0o600
                }
            }
            Ok(_) => {
                return Err(format!(
                    "cannot write log {}: not a plain file",
                    path.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0o600,
            Err(error) => {
                return Err(format!("cannot stat log {}: {error}", path.display()));
            }
        };
        crate::paths::write_file_masked(path, content.as_bytes(), mode)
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
        let counters = self.counters();
        let stages = self.stage_results(None);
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
        Verdict::success(
            ENGINE_VERSION,
            self.backend.clone(),
            self.manifest.clone(),
            stages,
            counters,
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
        let retry = if matches!(failure.kind, ErrorKind::Engine | ErrorKind::Caller) {
            failure.retry
        } else {
            if failure.retry != RetryHint::None {
                self.log(format!(
                    "retry hint {} does not apply to {} failures; dropped",
                    failure.retry.name(),
                    failure.kind.name()
                ));
            }
            RetryHint::None
        };
        let counters = self.counters();
        let stages = self.stage_results(Some(stage));
        let (log_path, diagnostic) = match self.write_log(request) {
            Ok(path) => (path, failure.diagnostic.clone()),
            Err(log_error) => (None, format!("{}; {log_error}", failure.diagnostic)),
        };
        Verdict::failure(
            ENGINE_VERSION,
            self.backend.clone(),
            stage,
            failure.kind,
            sanitize_message(&diagnostic),
            self.manifest.clone(),
            stages,
            counters,
            log_path,
        )
        .and_then(|verdict| verdict.with_retry(retry))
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

/// One-line form of a diagnostic for a stage result: the first
/// non-empty line, plus a count of the remaining lines so a
/// multiline diagnostic is summarized, never silently replaced
/// with a generic message. The full text stays in the verdict
/// diagnostic and the log.
fn sanitize_stage_message(message: &str) -> String {
    let cleaned = sanitize_message(message);
    let mut lines = cleaned.lines().filter(|line| !line.trim().is_empty());
    let Some(first) = lines.next() else {
        return "build failed".to_owned();
    };
    let remaining = lines.count();
    let first = first.trim();
    if remaining == 0 {
        first.to_owned()
    } else {
        format!("{first} (+{remaining} more lines)")
    }
}

fn incomplete(manifest: ArtifactManifest) -> ArtifactManifest {
    if manifest.is_complete() {
        ArtifactManifest::new(manifest.artifacts().to_vec(), false)
            .expect("an already-validated manifest stays valid when marked incomplete")
    } else {
        manifest
    }
}

/// Convert a collected manifest to the contract form. Every
/// artifact must convert: one that cannot (kind, path, or digest
/// not representable) fails naming the artifact, and the returned
/// manifest carries the converted prefix marked incomplete —
/// never a complete manifest silently missing artifacts.
fn contract_manifest(
    manifest: &crate::artifacts::Manifest,
    complete: bool,
) -> (ArtifactManifest, Option<Failure>) {
    let mut artifacts = Vec::new();
    for artifact in &manifest.artifacts {
        let converted = ArtifactRef::new(artifact.kind.clone(), artifact.path.clone())
            .map(|reference| reference.with_size_bytes(artifact.size))
            .and_then(|reference| reference.with_sha256(artifact.sha256.clone()));
        match converted {
            Ok(reference) => artifacts.push(reference),
            Err(error) => {
                let partial = partial_manifest(artifacts);
                return (
                    partial,
                    Some(Failure::engine(format!(
                        "collected artifact {:?} of kind {:?} is not representable: {error}",
                        artifact.path, artifact.kind
                    ))),
                );
            }
        }
    }
    match ArtifactManifest::new(artifacts.clone(), complete) {
        Ok(manifest) => (manifest, None),
        Err(error) => {
            let partial = partial_manifest(artifacts);
            (
                partial,
                Some(Failure::engine(format!(
                    "collected manifest is not representable: {error}"
                ))),
            )
        }
    }
}

/// Incomplete manifest over the converted prefix, deduplicated by
/// path so construction cannot fail and drop the prefix.
fn partial_manifest(artifacts: Vec<ArtifactRef>) -> ArtifactManifest {
    let mut seen = BTreeSet::new();
    let artifacts: Vec<ArtifactRef> = artifacts
        .into_iter()
        .filter(|artifact| seen.insert(artifact.path().to_owned()))
        .collect();
    ArtifactManifest::new(artifacts, false).expect("deduplicated incomplete manifest is valid")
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
                    let classification =
                        backend.classify_failure(stage, &step_id, exit_code, &output);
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
            failure: Failure::new(
                match error.kind {
                    ExecutorErrorKind::Unsupported => ErrorKind::Unsupported,
                    ExecutorErrorKind::Spawn
                    | ExecutorErrorKind::Invocation
                    | ExecutorErrorKind::Other => ErrorKind::Engine,
                },
                format!(
                    "step {step_id:?} could not run at stage {}: {error}",
                    stage.name()
                ),
            )
            .with_retry(match error.kind {
                ExecutorErrorKind::Spawn => RetryHint::Retry,
                ExecutorErrorKind::Invocation
                | ExecutorErrorKind::Unsupported
                | ExecutorErrorKind::Other => RetryHint::None,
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
        ArtifactError::SnapshotInvalid { recipe: true, .. } => ErrorKind::Recipe,
        ArtifactError::InvalidSpec { .. }
        | ArtifactError::EmptyDeclaration
        | ArtifactError::InvalidBackend { .. }
        | ArtifactError::RootNotDirectory { .. }
        | ArtifactError::SnapshotInvalid { recipe: false, .. }
        | ArtifactError::Io { .. } => ErrorKind::Engine,
    };
    Failure::new(kind, error.to_string())
}

/// Validate a collected manifest against a plan's declared
/// outputs, as the artifacts stage does: every declared
/// output must match a distinct produced artifact (see
/// `check_declared_outputs`). The diagnostic names the
/// output that was not produced.
pub fn validate_declared_outputs(
    plan: &BuildPlan,
    manifest: &ArtifactManifest,
) -> Result<(), String> {
    check_declared_outputs(plan, manifest).map_err(|failure| failure.diagnostic)
}

/// Every declared output must match a distinct produced artifact
/// of the same kind whose file name parses as that output in
/// the kind's naming grammar (see `output_matches_artifact`):
/// a package output is satisfied by its own versioned file
/// name, never by a same-kind debuginfo, debug, dbgsym, or
/// subpackage file extending the name, and never by a backup
/// suffix on the real name. Produced artifacts beyond the
/// declared set (optional index or debuginfo specs) are
/// allowed; a declared output with no distinct produced
/// artifact fails naming the output.
///
/// An output whose name is a placeholder for a package name
/// unknowable before the build (declaration-less and
/// provider-owns-root plans; plan validation refuses it in
/// engine-root mode) is satisfied by a distinct produced
/// artifact of the kind alone. Every other output name is
/// matched against the produced file name, in every mode.
fn check_declared_outputs(plan: &BuildPlan, manifest: &ArtifactManifest) -> Result<(), Failure> {
    let outputs = &plan.declaration().outputs;
    let artifacts = manifest.artifacts();
    let matches = |output: &crate::backend::Output, artifact: &ArtifactRef| {
        output.kind == artifact.kind()
            && (output.name_is_placeholder || output_matches_artifact(output, artifact))
    };
    // Bipartite matching (augmenting paths): outputs sharing a
    // name prefix must not steal each other's artifact.
    let mut artifact_owner: Vec<Option<usize>> = vec![None; artifacts.len()];
    fn assign(
        output_index: usize,
        outputs: &[crate::backend::Output],
        artifacts: &[ArtifactRef],
        matches: &dyn Fn(&crate::backend::Output, &ArtifactRef) -> bool,
        artifact_owner: &mut [Option<usize>],
        seen: &mut [bool],
    ) -> bool {
        for (artifact_index, artifact) in artifacts.iter().enumerate() {
            if seen[artifact_index] || !matches(&outputs[output_index], artifact) {
                continue;
            }
            seen[artifact_index] = true;
            let free = match artifact_owner[artifact_index] {
                None => true,
                Some(owner) => assign(owner, outputs, artifacts, matches, artifact_owner, seen),
            };
            if free {
                artifact_owner[artifact_index] = Some(output_index);
                return true;
            }
        }
        false
    }
    for (index, output) in outputs.iter().enumerate() {
        let mut seen = vec![false; artifacts.len()];
        if !assign(
            index,
            outputs,
            artifacts,
            &matches,
            &mut artifact_owner,
            &mut seen,
        ) {
            return Err(Failure::new(
                ErrorKind::Recipe,
                format!(
                    "declared output {:?} of kind {:?} was not produced as a distinct artifact",
                    output.name, output.kind
                ),
            ));
        }
    }
    Ok(())
}

/// Whether `artifact`'s file name is the declared `output`
/// under the output kind's naming grammar. Each modelled
/// package/product kind parses its versioned file name
/// exactly, so a same-kind file for a different package
/// whose name extends the declared one (debuginfo, debug,
/// dbgsym, subpackage), a suffix appended to the real name
/// (`.bak`), and the bare declared name itself never
/// satisfy the declaration: for those kinds the declared
/// name is a package or product name, not a file name.
/// Exact matching is scoped to declarations that already
/// carry the full file name (exact-name kinds, path-shaped
/// bundle names, docker sidecars declared with their
/// suffix, the preinstallimage tar). A kind with no
/// modelled grammar matches the exact name, or the name
/// plus one extension when the name itself carries none.
fn output_matches_artifact(output: &crate::backend::Output, artifact: &ArtifactRef) -> bool {
    let Some(file_name) = artifact.path().file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let name = output.name.as_str();
    // The exact path covers path-shaped names; the exact
    // file name covers full-file-name declarations in any
    // artifact directory.
    let exact = file_name == name || artifact.path() == Path::new(name);
    // A sidecar kind is declared either under the stable
    // recipe-name stem (kiwi: the versioned bundle stem is
    // unknown until it runs, so the grammar must parse) or
    // with its suffix as the full file name (docker: exact
    // only). The suffix in the declared name is what tells
    // the two shapes apart.
    let sidecar = |suffix: &str| {
        if name.ends_with(suffix) {
            exact
        } else {
            kiwi_sidecar_name(name, file_name, suffix)
        }
    };
    match output.kind.as_str() {
        "rpm" | "debuginfo" | "debugsource" => rpm_artifact_name(name, file_name, false),
        "srpm" => rpm_artifact_name(name, file_name, true),
        "deb" => deb_artifact_name(name, file_name),
        "pkg.tar.zst" => arch_artifact_name(name, file_name),
        "kiwi-image" => kiwi_image_name(name, file_name),
        "containerinfo" => sidecar(".containerinfo"),
        "pkgsummaries" => sidecar(".pkgsummaries"),
        "sbom-spdx" => sidecar(".spdx.json"),
        "sbom-cyclonedx" => sidecar(".cdx.json"),
        "sbom-spdx3" => sidecar(".spdx3.json"),
        // The declared name is the uncompressed tar; the
        // stock artifact is that exact name or carries
        // exactly one compression suffix.
        "preinstallimage" => {
            (exact && name.ends_with(".tar"))
                || [".zst", ".gz"]
                    .iter()
                    .any(|suffix| file_name.strip_suffix(suffix) == Some(name))
        }
        "productcompose" => productcompose_artifact_name(name, file_name),
        // Exact-name kinds: the declaration already carries
        // the full file name (sidecars, bundles, logs).
        "container-image"
        | "packages"
        | "basepackages"
        | "sbom"
        | "flatpak-bundle"
        | "rpmlint"
        | "rpmcrab"
        | "modulemd"
        | "generated-buildreqs"
        | "preinstallimage-info"
        | "changes"
        | "buildinfo"
        | "dsc"
        | "source-tarball" => exact,
        _ => {
            exact
                || (!name.contains(['.', '/'])
                    && file_name
                        .strip_prefix(name)
                        .and_then(|rest| rest.strip_prefix('.'))
                        .is_some_and(|extension| name_token(extension, "")))
        }
    }
}

/// A non-empty token of ASCII alphanumerics plus `extra`.
fn name_token(value: &str, extra: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// `<name>-<version>-<release>.<arch>.rpm`, or
/// `<name>-<version>-<release>.src.rpm` for a source package.
/// Version and release carry no hyphen in rpm naming, so a
/// debuginfo or subpackage file extending the declared name
/// leaves an extra hyphen and never parses.
fn rpm_artifact_name(name: &str, file_name: &str, source: bool) -> bool {
    let Some(stem) = file_name.strip_suffix(".rpm") else {
        return false;
    };
    let stem = if source {
        let Some(stem) = stem.strip_suffix(".src") else {
            return false;
        };
        stem
    } else {
        let Some((stem, arch)) = stem.rsplit_once('.') else {
            return false;
        };
        if arch == "src" || !name_token(arch, "_") {
            return false;
        }
        stem
    };
    let Some(rest) = stem
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('-'))
    else {
        return false;
    };
    let Some((version, release)) = rest.split_once('-') else {
        return false;
    };
    name_token(version, "._+~^") && name_token(release, "._+~^")
}

/// `<name>_<version>_<arch>.deb`: the underscore after the
/// name is what separates the package from a `-dbgsym` or
/// subpackage file extending it.
fn deb_artifact_name(name: &str, file_name: &str) -> bool {
    let Some(rest) = file_name
        .strip_suffix(".deb")
        .and_then(|stem| stem.strip_prefix(name))
        .and_then(|rest| rest.strip_prefix('_'))
    else {
        return false;
    };
    let Some((version, arch)) = rest.rsplit_once('_') else {
        return false;
    };
    version.starts_with(|c: char| c.is_ascii_digit())
        && name_token(version, ".+-~:")
        && name_token(arch, "-")
}

/// `<name>-[<epoch>:]<pkgver>-<pkgrel>-<arch>.pkg.tar.zst`.
/// Pkgver carries no hyphen, so the `-debug` package
/// extending the declared name never parses as it.
fn arch_artifact_name(name: &str, file_name: &str) -> bool {
    let Some(rest) = file_name
        .strip_suffix(".pkg.tar.zst")
        .and_then(|stem| stem.strip_prefix(name))
        .and_then(|rest| rest.strip_prefix('-'))
    else {
        return false;
    };
    let Some((rest, arch)) = rest.rsplit_once('-') else {
        return false;
    };
    let Some((pkgver, pkgrel)) = rest.rsplit_once('-') else {
        return false;
    };
    let pkgver = match pkgver.split_once(':') {
        Some((epoch, pkgver)) => {
            if epoch.is_empty() || !epoch.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
            pkgver
        }
        None => pkgver,
    };
    name_token(arch, "_") && name_token(pkgrel, ".") && name_token(pkgver, ".+_~")
}

/// The remainder of a kiwi bundle file name after
/// `<name>.<arch>-`: the versioned stem every kiwi image and
/// sidecar carries. A name extended by `-debuginfo` or the
/// like never reaches the arch segment.
fn kiwi_stem_rest<'a>(name: &str, file_name: &'a str) -> Option<&'a str> {
    let rest = file_name
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('.'))?;
    let (arch, rest) = rest.split_once('-')?;
    if !name_token(arch, "_") || !rest.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    Some(rest)
}

/// A kiwi image file: the versioned stem plus a modelled
/// image extension. Sidecars collected under the image kind
/// (checksums, package lists) carry other extensions and
/// never satisfy the image output alone.
fn kiwi_image_name(name: &str, file_name: &str) -> bool {
    const EXTENSIONS: &[&str] = &[
        "raw", "qcow2", "vmdk", "vhd", "vhdfixed", "iso", "tar", "xz", "gz", "zst", "bz2", "lzma",
        "ext2", "ext3", "ext4", "btrfs", "xfs", "squashfs", "cpio", "img", "appx", "wsl", "tbz",
        "ova", "ovf", "box", "zip", "7z", "disk", "vdi",
    ];
    let Some(rest) = kiwi_stem_rest(name, file_name) else {
        return false;
    };
    name_token(rest, "._+-~")
        && rest
            .rsplit_once('.')
            .is_some_and(|(_, extension)| EXTENSIONS.contains(&extension))
}

/// A kiwi sidecar under the versioned bundle stem with
/// exactly its own suffix.
fn kiwi_sidecar_name(name: &str, file_name: &str, suffix: &str) -> bool {
    file_name
        .strip_suffix(suffix)
        .and_then(|stem| kiwi_stem_rest(name, stem))
        .is_some_and(|rest| name_token(rest, "._+-~"))
}

/// A productcompose output file for the declared product:
/// the product name, a separator, a version segment, any
/// further modelled tail segments (arch, media, milestone
/// words ride there, so a word segment after the version
/// cannot be told from them), and a modelled composer
/// suffix. The version segment itself is digit-led and
/// carries letters only past a dot (`1.0rc1`), so a glued
/// word (`1evil`) and a backup suffix never parse.
fn productcompose_artifact_name(name: &str, file_name: &str) -> bool {
    const SUFFIXES: &[&str] = &[".report", ".iso", ".tar", ".tar.gz", ".tar.xz", ".tar.zst"];
    let Some(rest) = file_name
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix(['-', '_', '.']))
    else {
        return false;
    };
    let Some(stem) = SUFFIXES.iter().find_map(|suffix| rest.strip_suffix(suffix)) else {
        return false;
    };
    if !stem.starts_with(|c: char| c.is_ascii_digit()) || !name_token(stem, "._+-~") {
        return false;
    }
    let version = stem.split(['-', '_']).next().unwrap_or(stem);
    version.contains('.')
        || version
            .chars()
            .all(|c| c.is_ascii_digit() || ".+~".contains(c))
}

fn backend_failure(error: BackendError) -> Failure {
    match error {
        BackendError::Unsupported(message) => Failure::unsupported(message),
        BackendError::InvalidRecipe(message) => Failure::new(ErrorKind::Recipe, message),
        BackendError::DuplicateBackend { id } => {
            Failure::engine(format!("backend id {id:?} is registered more than once"))
        }
        BackendError::AmbiguousBackend { recipe, backends } => Failure::invalid(format!(
            "recipe {recipe:?} is claimed by backends {}; select one explicitly",
            backends.join(", ")
        )),
    }
}

fn validate_and_plan<'a>(
    request: &BuildRequest,
    registry: &'a Registry,
    state: &mut RunState,
) -> Result<(&'a dyn RecipeBackend, ExecutionMode, BuildPlan), Failure> {
    // Request paths refuse before backend selection, so an
    // unselectable request cannot mask them.
    validate_paths(request)?;
    let selected = select_backend(request, registry)?;
    let (key, backend) = (selected.key(), selected.backend());
    state.backend = Some(key.to_owned());
    // One declaration snapshot: init validation and matching
    // all read it, never the trait again. Its id must still
    // be the registry key selection bound to.
    let snapshot = backend_snapshot(backend);
    if snapshot.id != key {
        return Err(Failure::unsupported(format!(
            "backend registered as {key:?} no longer identifies as itself"
        )));
    }
    // Refused fields, flags, capabilities, and settings name
    // themselves at init.
    let mode = validate_backend_init_snapshot(request, &snapshot).map_err(backend_failure)?;
    // The backend's own init validation runs on every
    // surface, not only through adapters that call
    // validate_backend_init: the trait contract is engine
    // enforced.
    backend.validate_init(request).map_err(backend_failure)?;
    // Declaration shape validates; the claimed parity record
    // does not gate execution, only info output.
    snapshot.validate_declarations().map_err(backend_failure)?;
    let plan = backend
        .plan(&PlanContext::new(request, mode))
        .map_err(backend_failure)?;
    if plan.mode() != mode {
        return Err(Failure::engine(format!(
            "backend {:?} planned mode {} for selected mode {}",
            snapshot.id,
            plan.mode().name(),
            mode.name()
        )));
    }
    plan.validate()
        .map_err(|error| Failure::unsupported(error.to_string()))?;
    validate_plan(request, &plan)?;
    state.check_deadline(request, Stage::Init)?;
    Ok((backend, mode, plan))
}

fn select_backend<'a>(
    request: &BuildRequest,
    registry: &'a Registry,
) -> Result<crate::backend::SelectedBackend<'a>, Failure> {
    if let Some(id) = request.backend() {
        return registry.select(id).ok_or_else(|| {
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
    match registry.detect_selection(recipe) {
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

fn physical(path: &Path, what: &str) -> Result<PathBuf, Failure> {
    crate::paths::physical_path(path).map_err(|error| {
        Failure::invalid(format!("cannot resolve {what} {}: {error}", path.display()))
    })
}

fn validate_plan(request: &BuildRequest, plan: &BuildPlan) -> Result<(), Failure> {
    let mut declared_urls = BTreeSet::new();
    for input in &plan.declaration().inputs {
        match &input.source {
            InputSource::Url(url) => {
                validate_declared_url(url).map_err(|_| {
                    Failure::unsupported(format!(
                        "declared URL input {:?} is not a valid credential-free URL",
                        input.name
                    ))
                })?;
                declared_urls.insert(url.clone());
            }
            InputSource::File(path) => {
                let resolved = physical(&request.sources().join(path), "declared input")?;
                let sources = physical(request.sources(), "source tree")?;
                if !crate::paths::is_within(&resolved, &sources) {
                    return Err(Failure::unsupported(format!(
                        "declared input {:?} file {} resolves outside the source tree",
                        input.name,
                        path.display()
                    )));
                }
            }
            InputSource::Generated => {}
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
    validate_staging_destinations(request, plan)
}

/// Staging and config destinations must not silently overwrite
/// anything the engine owns or already staged: a source-tree file
/// (unless the staging source is that same file), a dependency
/// staging path or the `deps` tree, a root-layout directory or its
/// ancestor, or the caller's log, artifact, or oldpackages paths.
/// Plan directories get the same treatment against staged files
/// and source files. All checks run before any write.
fn validate_staging_destinations(request: &BuildRequest, plan: &BuildPlan) -> Result<(), Failure> {
    // Reserved sccache paths refuse as staging/config
    // destinations whether or not the capability is enabled:
    // leftover clearing owns those names in every build.
    let reserved = [
        PathBuf::from(crate::sccache::STAGED_ARCHIVE),
        PathBuf::from(crate::sccache::VALID_SENTINEL),
        PathBuf::from(crate::sccache::NAMES_TMP),
        request
            .root_layout()
            .other()
            .join(crate::sccache::ARCHIVE_NAME),
        request
            .root_layout()
            .other()
            .join(format!("{}.tmp", crate::sccache::ARCHIVE_NAME)),
    ];
    for entry in plan.staging() {
        if reserved.iter().any(|path| {
            entry.destination == *path
                || entry.destination.starts_with(path)
                || path.starts_with(&entry.destination)
        }) {
            return Err(Failure::unsupported(format!(
                "staging destination {:?} collides with a reserved sccache path",
                entry.destination
            )));
        }
    }
    for file in plan.config_files() {
        if reserved.iter().any(|path| {
            file.path == *path || file.path.starts_with(path) || path.starts_with(&file.path)
        }) {
            return Err(Failure::unsupported(format!(
                "config file path {:?} collides with a reserved sccache path",
                file.path
            )));
        }
    }
    // Plan and layout directories at or under a reserved
    // name refuse before any write; ancestors are ordinary.
    let layout = request.root_layout();
    let mut directories: Vec<&Path> = vec![
        layout.sources(),
        layout.build(),
        layout.other(),
        layout.rpms(),
        layout.srpms(),
        layout.home(),
    ];
    directories.extend(plan.directories().iter().map(PathBuf::as_path));
    for directory in directories {
        if reserved
            .iter()
            .any(|path| directory == path || directory.starts_with(path))
        {
            return Err(Failure::unsupported(format!(
                "directory {directory:?} collides with a reserved sccache path"
            )));
        }
    }
    // Source-tree destinations strictly under a reserved
    // name would turn it into a directory; the exact file
    // shape is ordinary staging after the clear.
    if layout.sources().starts_with(layout.other()) || layout.other().starts_with(layout.sources())
    {
        let mut stack = vec![PathBuf::new()];
        while let Some(relative) = stack.pop() {
            let directory = request.sources().join(&relative);
            // An unreadable subtree refuses naming the
            // directory: skipping it would leave the
            // reserved-name judgement unmade for everything
            // under it and fail later on staging instead.
            let entries = std::fs::read_dir(&directory).map_err(|error| {
                Failure::unsupported(format!(
                    "cannot read source directory {directory:?} for the reserved \
                     sccache judgement: {error}"
                ))
            })?;
            for entry in entries {
                let entry = entry.map_err(|error| {
                    Failure::unsupported(format!(
                        "cannot read source directory {directory:?} entry for the \
                         reserved sccache judgement: {error}"
                    ))
                })?;
                let child = relative.join(entry.file_name());
                let destination = layout.sources().join(&child);
                let exact_reserved = reserved.contains(&destination);
                let under_reserved = reserved
                    .iter()
                    .any(|path| destination.starts_with(path) && destination != *path);
                let kind = entry.file_type().map_err(|error| {
                    Failure::unsupported(format!(
                        "cannot judge source entry {:?} for the reserved sccache \
                         judgement: {error}",
                        directory.join(entry.file_name())
                    ))
                })?;
                let exact_not_file = exact_reserved && !(kind.is_file() && !kind.is_symlink());
                if under_reserved || exact_not_file {
                    return Err(Failure::unsupported(format!(
                        "source destination {destination:?} sits under a reserved \
                         sccache path"
                    )));
                }
                if kind.is_dir() {
                    stack.push(child);
                }
            }
        }
    }
    let layout = request.root_layout();
    let root = physical(layout.root(), "build root")?;
    let sources = physical(request.sources(), "source tree")?;
    let layout_dirs = [
        layout.sources(),
        layout.build(),
        layout.other(),
        layout.rpms(),
        layout.srpms(),
        layout.home(),
    ];
    let deps_dir = Path::new("deps");
    let dep_paths: Vec<PathBuf> = request
        .dependencies()
        .iter()
        .enumerate()
        .map(|(index, dependency)| dependency_staging_path(index, dependency))
        .collect();
    let caller_paths: Vec<(&str, PathBuf)> = [
        ("log path", request.log_path()),
        ("artifact directory", request.artifact_dir()),
        ("oldpackages directory", request.oldpackages_dir()),
    ]
    .into_iter()
    .filter_map(|(what, path)| path.map(|path| (what, path.to_owned())))
    .map(|(what, path)| Ok((what, physical(&path, what)?)))
    .collect::<Result<_, Failure>>()?;

    // The staged source entry a destination under the layout
    // sources directory would collide with: the destination
    // itself naming an existing source entry (for a directory
    // destination, an existing source directory is the same
    // directory and stays allowed), or an ancestor naming an
    // existing source file.
    let source_collision = |destination: &Path, want_dir: bool| -> Option<PathBuf> {
        let relative = destination.strip_prefix(layout.sources()).ok()?;
        if relative.as_os_str().is_empty() {
            return None;
        }
        let components: Vec<_> = relative.components().collect();
        let mut current = PathBuf::new();
        for (index, component) in components.iter().enumerate() {
            current.push(component);
            let Ok(metadata) = fs::symlink_metadata(request.sources().join(&current)) else {
                continue;
            };
            let is_last = index + 1 == components.len();
            if is_last {
                if want_dir && metadata.is_dir() && !metadata.file_type().is_symlink() {
                    return None;
                }
                return Some(current);
            }
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Some(current);
            }
        }
        None
    };

    let check_destination = |destination: &Path,
                             identity_source: Option<&Path>|
     -> Result<(), Failure> {
        for directory in layout_dirs {
            if destination == directory || directory.starts_with(destination) {
                return Err(Failure::unsupported(format!(
                    "staging destination {destination:?} collides with root layout directory {directory:?}"
                )));
            }
        }
        if destination == deps_dir || destination.starts_with(deps_dir) {
            return Err(Failure::unsupported(format!(
                "staging destination {destination:?} collides with the dependency staging tree"
            )));
        }
        for dep_path in &dep_paths {
            if destination == dep_path
                || destination.starts_with(dep_path)
                || dep_path.starts_with(destination)
            {
                return Err(Failure::unsupported(format!(
                    "staging destination {destination:?} collides with dependency staging path {dep_path:?}"
                )));
            }
        }
        if let Some(colliding) = source_collision(destination, false) {
            let staged = sources.join(&colliding);
            let identity = match identity_source {
                Some(source) => physical(source, "staging source")? == staged,
                None => false,
            };
            if !identity {
                return Err(Failure::unsupported(format!(
                    "staging destination {destination:?} would overwrite staged source file {}",
                    colliding.display()
                )));
            }
        }
        let host_destination = physical(&root.join(destination), "staging destination")?;
        for (what, caller_path) in &caller_paths {
            if crate::paths::overlaps(&host_destination, caller_path) {
                return Err(Failure::unsupported(format!(
                    "staging destination {destination:?} collides with the {what}"
                )));
            }
        }
        Ok(())
    };

    for entry in plan.staging() {
        let identity_source = match &entry.source {
            StagingSource::File(path) => {
                let joined = if path.is_absolute() {
                    path.clone()
                } else {
                    request.sources().join(path)
                };
                let resolved = physical(&joined, "staging source")?;
                if !crate::paths::is_within(&resolved, &sources) {
                    return Err(Failure::unsupported(format!(
                        "staging source for {:?} {} resolves outside the source tree",
                        entry.label,
                        path.display()
                    )));
                }
                Some(joined)
            }
            StagingSource::Materialized(url) => request
                .materialized_inputs()
                .iter()
                .find(|input| input.url() == url)
                .map(|input| input.file().to_owned()),
        };
        check_destination(&entry.destination, identity_source.as_deref())?;
    }
    for file in plan.config_files() {
        check_destination(&file.path, None)?;
    }
    for directory in plan.directories() {
        if directory.starts_with(deps_dir) && directory != deps_dir {
            return Err(Failure::unsupported(format!(
                "plan directory {directory:?} collides with the dependency staging tree"
            )));
        }
        for dep_path in &dep_paths {
            if directory == dep_path || directory.starts_with(dep_path) {
                return Err(Failure::unsupported(format!(
                    "plan directory {directory:?} collides with dependency staging path {dep_path:?}"
                )));
            }
        }
        if let Some(colliding) = source_collision(directory, true) {
            return Err(Failure::unsupported(format!(
                "plan directory {directory:?} collides with staged source file {}",
                colliding.display()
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

/// Every host path the engine writes or cleans is checked against
/// every other on physical locations: root, sources, recipe
/// (inside sources), log, artifact directory, oldpackages, and
/// caller files (dependencies, materialized inputs). A symlink
/// plus `..` cannot alias one onto another.
fn validate_paths(request: &BuildRequest) -> Result<(), Failure> {
    // Sccache request shape refuses before backend selection,
    // whether or not a store is present, so an unknown
    // backend cannot mask an invalid field.
    crate::sccache::validate(request).map_err(|error| Failure::unsupported(error.to_string()))?;
    let root = physical(request.root_layout().root(), "build root")?;
    // The contract refuses a shallow system or home root as
    // spelled; the physical location is judged too, so a
    // symlinked parent cannot alias a dedicated spelling
    // onto one Clean would wipe.
    if is_unsafe_build_root(&root) {
        return Err(Failure::invalid(format!(
            "build root {} resolves to {}, a shallow system or home directory; refusing",
            request.root_layout().root().display(),
            root.display()
        )));
    }
    let sources = physical(request.sources(), "source tree")?;
    recipe_inside_sources(request).map_err(|error| Failure::invalid(error.to_string()))?;

    let mut areas: Vec<(&str, PathBuf, PathBuf)> = vec![
        (
            "build root",
            request.root_layout().root().to_owned(),
            root.clone(),
        ),
        ("source tree", request.sources().to_owned(), sources),
    ];
    for (what, path) in [
        ("log path", request.log_path()),
        ("artifact directory", request.artifact_dir()),
        ("oldpackages directory", request.oldpackages_dir()),
    ] {
        if let Some(path) = path {
            areas.push((what, path.to_owned(), physical(path, what)?));
        }
    }
    for (index, (what, path, resolved)) in areas.iter().enumerate() {
        for (other_what, other_path, other_resolved) in &areas[..index] {
            if crate::paths::overlaps(resolved, other_resolved) {
                return Err(Failure::invalid(format!(
                    "{what} {} overlaps {other_what} {}",
                    path.display(),
                    other_path.display()
                )));
            }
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
    // Caller files must not be truncated by the log, overwritten
    // by artifact return, read as oldpackages, or cleaned with
    // the root. A caller file inside the source tree is staged
    // like any source file and stays allowed.
    let mut caller_files: Vec<(String, &Path)> = Vec::new();
    for dependency in request.dependencies().iter() {
        if let Some(location) = dependency.location() {
            caller_files.push((format!("dependency {:?}", dependency.name()), location));
        }
    }
    for input in request.materialized_inputs() {
        caller_files.push(("materialized input".to_owned(), input.file()));
    }
    // The sccache store is checked separately below: it is a
    // read-only caller file the engine copies, and the stock
    // reuse shape places it inside oldpackages, so that one
    // area does not refuse it. Root, log, and artifact areas
    // still do.
    if let Some(store) = request.sccache_store() {
        if matches!(
            request.root_preparation(),
            RootPreparation::Reuse | RootPreparation::ReuseTopdir
        ) {
            return Err(Failure::unsupported(
                "sccache store with reuse/no-init root preparation is not supported: \
                 the existing cache stands and the store would never be unpacked",
            ));
        }
        validate_caller_file("sccache store", store)?;
        crate::sccache::validate_archive(store)
            .map_err(|error| Failure::unsupported(error.to_string()))?;
        let resolved = physical(store, "sccache store")?;
        for (area_what, area_path, area_resolved) in &areas {
            if *area_what == "source tree" || *area_what == "oldpackages directory" {
                continue;
            }
            if crate::paths::overlaps(&resolved, area_resolved) {
                return Err(Failure::invalid(format!(
                    "sccache store {} overlaps {area_what} {}",
                    store.display(),
                    area_path.display()
                )));
            }
        }
    }
    if let Some(image) = request.preinstall_image() {
        // The image is a caller file the engine extracts into
        // the root: it must not be cleaned with the root,
        // truncated by the log, or overwritten by artifact
        // return. The archive itself judges whole in the
        // backend-init snapshot validation, once per engine
        // run and before the root is prepared, so a refused
        // image writes nothing without a second decompression
        // pass here.
        validate_caller_file("preinstall_image", image)?;
        let resolved = physical(image, "preinstall_image")?;
        for (area_what, area_path, area_resolved) in &areas {
            if *area_what == "source tree" {
                continue;
            }
            if crate::paths::overlaps(&resolved, area_resolved) {
                return Err(Failure::invalid(format!(
                    "preinstall_image {} overlaps {area_what} {}",
                    image.display(),
                    area_path.display()
                )));
            }
        }
    }
    for (what, path) in caller_files {
        let resolved = physical(path, &what)?;
        for (area_what, area_path, area_resolved) in &areas {
            if *area_what == "source tree" {
                continue;
            }
            if crate::paths::overlaps(&resolved, area_resolved) {
                return Err(Failure::invalid(format!(
                    "{what} {} overlaps {area_what} {}",
                    path.display(),
                    area_path.display()
                )));
            }
        }
    }
    Ok(())
}

/// The archive wrapup packed must pass the same model the
/// next init applies to a store; an archive that would
/// refuse there is deleted and named here instead.
fn validate_created_sccache_archive(request: &BuildRequest) -> Result<(), Failure> {
    if !crate::sccache::enabled(request) || !request.sccache_create_archive() {
        return Ok(());
    }
    let root = request.root_layout().root();
    let mut current = root.to_owned();
    for component in request.root_layout().other().components() {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            _ => return Ok(()),
        }
    }
    let archive = current.join(crate::sccache::ARCHIVE_NAME);
    match std::fs::symlink_metadata(&archive) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(Failure::engine(format!(
                "cannot stat created sccache archive {}: {error}",
                archive.display()
            )));
        }
    }
    crate::sccache::validate_archive(&archive).map_err(|error| {
        let _ = std::fs::remove_file(&archive);
        Failure::unsupported(format!(
            "created sccache archive does not validate: {error}"
        ))
    })
}

/// Clear stale staged/sentinel/created archives so nothing
/// stale is packed or read as fresh. Targets under the cache
/// and other directories clear only when every component of
/// the parent is a plain directory, so clearing never deletes
/// through a symlink (a non-sccache build never creates the
/// cache directory first, so the clear guards it itself).
fn clear_sccache_leftovers(request: &BuildRequest, root_fs: &Path) -> Result<(), Failure> {
    let plain_dir = |relative: &Path| {
        let mut current = root_fs.to_owned();
        for component in relative.components() {
            current.push(component);
            match std::fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
                _ => return false,
            }
        }
        true
    };
    let other_plain = plain_dir(request.root_layout().other());
    let cache_plain = plain_dir(Path::new(crate::sccache::CACHE_DIR));
    let mut targets = vec![Path::new(crate::sccache::STAGED_ARCHIVE).to_owned()];
    if cache_plain {
        targets.push(Path::new(crate::sccache::VALID_SENTINEL).to_owned());
        targets.push(Path::new(crate::sccache::NAMES_TMP).to_owned());
    }
    if other_plain {
        targets.push(
            request
                .root_layout()
                .other()
                .join(crate::sccache::ARCHIVE_NAME),
        );
        targets.push(
            request
                .root_layout()
                .other()
                .join(format!("{}.tmp", crate::sccache::ARCHIVE_NAME)),
        );
    }
    for relative in targets {
        let target = root_fs.join(&relative);
        match std::fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                return Err(Failure::unsupported(format!(
                    "reserved sccache path {} is a directory",
                    target.display()
                )));
            }
            Ok(_) => std::fs::remove_file(&target).map_err(|error| {
                Failure::engine(format!(
                    "cannot clear stale sccache path {}: {error}",
                    target.display()
                ))
            })?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Failure::engine(format!(
                    "cannot stat sccache path {}: {error}",
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

fn stage_sccache_store(request: &BuildRequest, root_fs: &Path) -> Result<(), Failure> {
    if matches!(
        request.root_preparation(),
        RootPreparation::Reuse | RootPreparation::ReuseTopdir
    ) {
        // No-init: existing cache stands, store not unpacked.
        return Ok(());
    }
    if let Some(store) = request.sccache_store() {
        copy_file(
            store,
            root_fs,
            Path::new(crate::sccache::STAGED_ARCHIVE),
            StagingMode::Copy,
        )?;
        // validate_paths already scanned the store before
        // planning (and the OBS adapter before root
        // adoption); this second scan is over the staged
        // copy, the exact bytes setup unpacks, so a store
        // replaced or mutated between validation and staging
        // cannot smuggle an unvalidated archive into the
        // root. The guarantee is on the staged bytes, not on
        // the caller path staying unchanged.
        let staged = root_fs.join(crate::sccache::STAGED_ARCHIVE);
        crate::sccache::validate_archive(&staged).map_err(|error| {
            let _ = std::fs::remove_file(&staged);
            Failure::unsupported(error.to_string())
        })?;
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
            crate::paths::sanitize_dir_mode(root).map_err(|error| {
                Failure::engine(format!(
                    "cannot set mode on build root {}: {error}",
                    root.display()
                ))
            })?;
            state.log("reusing prepared root and layout");
            // Reuse is the no-init shape: the cache and
            // profile already in the root stand (stock
            // ccache_setup is DO_INIT-gated), so the store
            // archive is not re-unpacked over newer cache
            // entries. Stale staged/sentinel/created archives
            // from the previous build are cleared so nothing
            // stale is packed or read as fresh.
            {
                let root_fs = root.canonicalize().map_err(|error| {
                    Failure::engine(format!(
                        "cannot resolve build root {}: {error}",
                        root.display()
                    ))
                })?;
                if crate::sccache::enabled(request) {
                    ensure_dir(&root_fs, Path::new(crate::sccache::CACHE_DIR))?;
                }
                // Enabled builds ensure the other directory
                // (ensure_dir refuses symlink components);
                // non-sccache builds rely on the clear's
                // component-wise plain-directory check and a
                // missing other directory stays missing.
                let other = request.root_layout().other();
                if crate::sccache::enabled(request) {
                    ensure_dir(&root_fs, other)?;
                }
                clear_sccache_leftovers(request, &root_fs)?;
            }
            return Ok(());
        }
        _ => {}
    }

    let root_fs = ensure_root(request)?;
    if let Some(image) = request.preinstall_image() {
        crate::preinstall::extract_image(image, &root_fs)
            .map_err(|error| Failure::unsupported(error.to_string()))?;
        state.log("preinstall image extracted into the root");
    }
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

    // Stale cache leftovers clear before staging so a legit
    // staged file at a reserved name is never deleted after
    // staging; destination collisions refuse in validation.
    clear_sccache_leftovers(request, &root_fs)?;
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
    stage_sccache_store(request, &root_fs)?;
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
    if root.parent().is_none() {
        return Err(Failure::invalid(
            "refusing to prepare the filesystem root as a build root",
        ));
    }
    // Re-judge the physical root immediately before preparing
    // it: a parent symlink swapped since validation must not
    // redirect the clean (or the layout writes) onto a system
    // or home directory. The physical judge carries a
    // nonexistent leaf, so a swapped parent cannot hide
    // behind the leaf not resolving yet; a root that does
    // not resolve at all keeps the existing handling below.
    if let Ok(physical) = crate::paths::physical_path(root)
        && is_unsafe_build_root(&physical)
    {
        return Err(Failure::invalid(format!(
            "refusing to prepare build root {}: it resolves to {}, \
             a shallow system or home directory",
            root.display(),
            physical.display()
        )));
    }
    if request.root_preparation() == RootPreparation::Clean {
        match crate::paths::named_symlink_metadata(root) {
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
    // Symlink-to-directory is the root container;
    // symlink-to-file (or plain file) refuses before
    // sanitize could chmod through the link.
    match crate::paths::named_symlink_metadata(root) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(metadata) if metadata.file_type().is_symlink() => {
            // A resolution failure propagates as itself;
            // only a dangling or non-directory target is
            // the not-a-directory verdict.
            match crate::paths::symlink_target_is_dir(root) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(Failure::invalid(format!(
                        "build root {} is not a directory",
                        root.display()
                    )));
                }
                Err(error) => {
                    return Err(Failure::engine(format!(
                        "cannot stat build root {}: {error}",
                        root.display()
                    )));
                }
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
    crate::paths::create_dir_all_leaf_pinned(root).map_err(|error| {
        Failure::engine(format!(
            "cannot create build root {}: {error}",
            root.display()
        ))
    })?;
    crate::paths::sanitize_dir_mode(root).map_err(|error| {
        Failure::engine(format!(
            "cannot set mode on build root {}: {error}",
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
    let mut prefix = PathBuf::new();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(Failure::unsupported(format!(
                "root-relative directory {relative:?} is not component-clean"
            )));
        };
        current.push(part);
        prefix.push(part);
        let created = match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => false,
            Ok(_) => {
                return Err(Failure::engine(format!(
                    "root directory {} is not a plain directory",
                    current.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::paths::create_dir_capped(&current).map_err(|error| {
                    Failure::engine(format!(
                        "cannot create root directory {}: {error}",
                        current.display()
                    ))
                })?;
                true
            }
            Err(error) => {
                return Err(Failure::engine(format!(
                    "cannot stat root directory {}: {error}",
                    current.display()
                )));
            }
        };
        // Created components pin 0o755; existing ancestors
        // keep a restrictive mode, stripped of unsafe bits.
        // `tmp` takes the runner's planned 0o1777. The
        // engine carries no shm configuration, so no
        // other component is the planned shared directory
        // here and an existing 0o1777 sanitizes.
        crate::paths::ensure_root_component_mode(&prefix, &current, created, None).map_err(
            |error| {
                Failure::engine(format!(
                    "cannot set mode on root directory {}: {error}",
                    current.display()
                ))
            },
        )?;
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
    let sources_physical = physical(sources, "source tree")?;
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
                // A link whose referent resolves inside the
                // source tree stages as the regular file it
                // names (the recipe containment judgement
                // allows the same shape); an escaping,
                // dangling, looping, or non-regular target
                // refuses fail-closed. This check names the
                // refusal; the copy itself re-verifies the
                // opened file against the tree, so a link
                // swapped after the check cannot stage an
                // outside file.
                let resolved = physical(&entry.path(), "source tree entry").map_err(|_| {
                    Failure::unsupported(format!(
                        "source tree entry {} is a symlink that does not resolve inside the source tree; refusing to stage it",
                        child.display()
                    ))
                })?;
                if !crate::paths::is_within(&resolved, &sources_physical) {
                    return Err(Failure::unsupported(format!(
                        "source tree entry {} is a symlink resolving outside the source tree; refusing to stage it",
                        child.display()
                    )));
                }
                match fs::metadata(entry.path()) {
                    Ok(metadata) if metadata.is_file() => {}
                    _ => {
                        return Err(Failure::unsupported(format!(
                            "source tree entry {} is a symlink to a non-regular or missing file; refusing to stage it",
                            child.display()
                        )));
                    }
                }
                copy_file_with(
                    &entry.path(),
                    root,
                    &destination.join(&child),
                    request.staging_mode(),
                    Some(&sources_physical),
                )?;
                continue;
            }
            if file_type.is_dir() {
                ensure_dir(root, &destination.join(&child))?;
                stack.push(child);
            } else if file_type.is_file() {
                copy_file_with(
                    &entry.path(),
                    root,
                    &destination.join(&child),
                    request.staging_mode(),
                    Some(&sources_physical),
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
    copy_file_with(source, root, destination, mode, None)
}

/// `copy_file` with an optional source-tree containment
/// root: a contained source is verified through its opened
/// descriptor at copy time (see
/// `paths::open_contained_file`), so a tree entry swapped
/// after the caller's check cannot stage an outside file.
fn copy_file_with(
    source: &Path,
    root: &Path,
    destination: &Path,
    mode: StagingMode,
    contained_root: Option<&Path>,
) -> Result<(), Failure> {
    if let Some(parent) = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        ensure_dir(root, parent)?;
    }
    let target = root.join(destination);
    match fs::symlink_metadata(&target) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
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
    // After the symlink-checked ensure and plain-file check,
    // before any source stat: a failed copy must not leave a
    // pre-existing special-bit file at the staged name, and
    // the removal never traverses a symlinked parent.
    crate::paths::remove_special_bit_file(&target).map_err(|error| {
        Failure::engine(format!("cannot replace {}: {error}", target.display()))
    })?;
    validate_caller_file("staged file", source)?;
    // A hard link shares the source inode, so special bits
    // would survive into the root; those sources copy and
    // normalize instead. Every publish below replaces the
    // destination name by rename only on success: a
    // rejected or unreadable source, and a failed link
    // falling back to a failed copy, leave a pre-existing
    // ordinary staged file standing. Only the special-bit
    // cleanup above runs early.
    // A symlink source copies its referent even in Link
    // mode: hardlinking links the symlink itself on
    // Linux, and a relative link would dangle in the
    // staging tree. Only a plain regular source links.
    let plain_source = fs::symlink_metadata(source)
        .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink());
    // A contained source hardlinks only where the linked
    // inode can be compared with the verified opened one
    // (Unix); elsewhere it copies through the descriptor.
    // Its special bits are judged on that descriptor
    // below, never by path: a source swapped to a
    // special-bit file before the verification open must
    // not hardlink those bits into the root. An
    // uncontained source keeps the by-path judgement.
    if mode == StagingMode::Link
        && plain_source
        && (contained_root.is_some() || !crate::paths::has_special_bits(source))
        && (contained_root.is_none() || cfg!(unix))
    {
        let _verified = match contained_root {
            Some(root_physical) => Some(
                crate::paths::open_contained_file(source, root_physical)
                    .map_err(|error| contained_failure(source, &target, error))?,
            ),
            None => None,
        };
        match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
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
        #[cfg(unix)]
        if let (Some(verified), Some(root_physical)) = (&_verified, contained_root) {
            use std::os::unix::fs::PermissionsExt;
            let plain_mode = verified
                .metadata()
                .is_ok_and(|metadata| metadata.permissions().mode() & 0o7000 == 0);
            if !plain_mode {
                return copy_contained(source, root_physical, &target);
            }
        }
        match crate::paths::hard_link_publish(source, &target) {
            Ok(true) => {
                // The link was taken by path: only the
                // verified inode may stand at the staged
                // name. A source swapped between the
                // verification and the link falls through
                // to the contained copy, which re-verifies
                // the source at copy time, or refuses. The
                // mismatched linked name is removed before
                // that re-copy, so a refusal leaves no
                // outside inode or link standing at the
                // staged name.
                #[cfg(unix)]
                if let (Some(verified), Some(root_physical)) = (&_verified, contained_root) {
                    use std::os::unix::fs::MetadataExt;
                    let same = match (verified.metadata(), fs::symlink_metadata(&target)) {
                        (Ok(opened), Ok(linked)) => {
                            opened.dev() == linked.dev() && opened.ino() == linked.ino()
                        }
                        _ => false,
                    };
                    if !same {
                        match fs::remove_file(&target) {
                            Ok(()) => {}
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                            Err(error) => {
                                return Err(Failure::engine(format!(
                                    "cannot remove mismatched staged file {}: {error}",
                                    target.display()
                                )));
                            }
                        }
                        return copy_contained(source, root_physical, &target);
                    }
                }
                return Ok(());
            }
            Ok(false) => {}
            Err(error) => {
                return Err(Failure::engine(format!(
                    "cannot replace {}: {error}",
                    target.display()
                )));
            }
        }
    }
    // The published mode derives from the input and the
    // staging policy alone (strip special bits, keep plain
    // rwx in every mode; a hard link shares the input mode
    // the same way), never from a stale destination a
    // reused root kept: fresh and reused roots publish the
    // same mode for the same input.
    if let Some(root_physical) = contained_root {
        return copy_contained(source, root_physical, &target);
    }
    let bits = crate::paths::masked_file_mode(source)
        .map_err(|error| Failure::engine(format!("cannot stat {}: {error}", source.display())))?;
    crate::paths::copy_file_masked(source, &target, bits).map_err(|error| {
        Failure::engine(format!(
            "cannot stage {} to {}: {error}",
            source.display(),
            target.display()
        ))
    })?;
    Ok(())
}

/// Stage a contained source through its verified opened
/// descriptor; the published mode is the opened file's
/// plain rwx bits.
fn copy_contained(source: &Path, root_physical: &Path, target: &Path) -> Result<(), Failure> {
    crate::paths::copy_contained_file_masked(source, root_physical, target, |mode| mode & 0o777)
        .map_err(|error| contained_failure(source, target, error))?;
    Ok(())
}

/// A contained-copy refusal (escaping or changed source)
/// is unsupported input; an I/O failure is an engine
/// failure. Both name the source and the staged name.
fn contained_failure(source: &Path, target: &Path, error: std::io::Error) -> Failure {
    let diagnostic = format!(
        "cannot stage {} to {}: {error}",
        source.display(),
        target.display()
    );
    if error.kind() == std::io::ErrorKind::InvalidInput {
        Failure::unsupported(diagnostic)
    } else {
        Failure::engine(diagnostic)
    }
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
    // Rename publish replaces this name only on success: a
    // multiply-linked destination's other name keeps its
    // bytes and a failed write leaves the destination
    // standing.
    crate::paths::write_file_masked(&target, file.contents.as_bytes(), file.mode).map_err(
        |error| {
            Failure::engine(format!(
                "cannot write config file {}: {error}",
                target.display()
            ))
        },
    )?;
    Ok(())
}

/// Unchanged only on an exact full-set match of artifact file
/// names to digests. An artifact without a digest or a UTF-8 file
/// name, a repeated file name on either side, or a subset match
/// reads as changed, never unchanged.
fn detect_unchanged(request: &BuildRequest, manifest: &ArtifactManifest) -> Result<bool, Failure> {
    let Some(oldpackages) = request.oldpackages_dir() else {
        return Ok(false);
    };
    // The cache archive rides in oldpackages but is not an
    // artifact whenever the capability is enabled, whatever
    // store shape was consumed.
    let skip_archive = crate::sccache::enabled(request);
    let mut previous: BTreeMap<String, String> = BTreeMap::new();
    let mut previous_repeated = false;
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
            // Top-level cache archive only, any type: it
            // rides in oldpackages but is not an artifact.
            if skip_archive
                && directory == oldpackages
                && entry.file_name().to_str() == Some(crate::sccache::ARCHIVE_NAME)
            {
                continue;
            }
            if file_type.is_dir() && !file_type.is_symlink() {
                stack.push(entry.path());
            } else if file_type.is_file() && !file_type.is_symlink() {
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    return Ok(false);
                };
                if previous.insert(name, hash_file(&entry.path())?).is_some() {
                    previous_repeated = true;
                }
            } else {
                return Err(Failure::unsupported(format!(
                    "oldpackages entry {} is not a regular file or directory",
                    entry.path().display()
                )));
            }
        }
    }
    let mut current: BTreeMap<String, String> = BTreeMap::new();
    for artifact in manifest.artifacts() {
        let (Some(name), Some(sha256)) = (
            artifact
                .path()
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned),
            artifact.sha256().map(str::to_owned),
        ) else {
            return Ok(false);
        };
        if crate::sccache::enabled(request)
            && artifact.path()
                == request
                    .root_layout()
                    .other()
                    .join(crate::sccache::ARCHIVE_NAME)
        {
            continue;
        }
        if current.insert(name, sha256).is_some() {
            return Ok(false);
        }
    }
    Ok(!previous_repeated && !current.is_empty() && current == previous)
}

fn hash_file(path: &Path) -> Result<String, Failure> {
    let mut file = fs::File::open(path)
        .map_err(|error| Failure::engine(format!("cannot open {}: {error}", path.display())))?;
    // The one hashing copy, through a sink: the digest
    // covers exactly the bytes read.
    let (_, sha256) = copy_hashing_sha256(&mut file, &mut std::io::sink())
        .map_err(|error| Failure::engine(format!("cannot read {}: {error}", path.display())))?;
    Ok(sha256)
}

/// The two rename phases of artifact publication, named
/// for the failure-injection hook in
/// `copy_artifacts_with`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyArtifactsPhase {
    Backup,
    Publish,
}

fn copy_artifacts(
    root: &Path,
    artifact_dir: &Path,
    manifest: &ArtifactManifest,
) -> Result<(), Failure> {
    copy_artifacts_with(root, artifact_dir, manifest, &mut |_, _, _| {})
}

fn copy_artifacts_with(
    root: &Path,
    artifact_dir: &Path,
    manifest: &ArtifactManifest,
    before_rename: &mut dyn FnMut(CopyArtifactsPhase, usize, &Path),
) -> Result<(), Failure> {
    // The artifact directory is a caller-side publication
    // directory outside the build root. An existing one is
    // left exactly intact: chmodding a shared 0o2775
    // directory would destroy the caller's sharing setup
    // and can fail with EPERM for a non-owner writer. Only
    // a directory created here takes the container policy;
    // published files take the masked artifact mode either
    // way.
    // No existed-stat plus sanitize: the stat cannot tell
    // who created the directory, and a shared directory
    // race-created after it would be chmodded. The helper
    // pins only a leaf it creates, leaves an existing or
    // race-created leaf exactly intact, and creates any
    // missing caller-owned ancestors with the caller umask.
    crate::paths::create_dir_all_leaf_pinned(artifact_dir).map_err(|error| {
        Failure::engine(format!(
            "cannot create artifact directory {}: {error}",
            artifact_dir.display()
        ))
    })?;
    // Publication is all-or-nothing as far as the
    // filesystem allows: the whole set preflights (repeated
    // names, destination shapes, source validation) and
    // stages beside its destinations before any destination
    // is replaced, so a validation or copy failure leaves
    // the caller's previous set standing whole, never a
    // mixed old/new set. Publishing renames each previous
    // destination to a private backup first; a rename
    // failure part-way removes the published names and
    // renames the backups back.
    struct Planned {
        source: PathBuf,
        target: PathBuf,
        bits: u32,
        existed: bool,
        staged: PathBuf,
        backup: PathBuf,
    }
    let mut names = BTreeSet::new();
    let mut planned: Vec<Planned> = Vec::new();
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
        let existed = match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => true,
            Ok(_) => {
                return Err(Failure::engine(format!(
                    "artifact destination {} is not a plain file",
                    target.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                return Err(Failure::engine(format!(
                    "cannot stat artifact destination {}: {error}",
                    target.display()
                )));
            }
        };
        validate_caller_file("artifact", &source)?;
        let bits = crate::paths::masked_file_mode(&source).map_err(|error| {
            Failure::engine(format!("cannot stat {}: {error}", source.display()))
        })?;
        planned.push(Planned {
            source,
            target,
            bits,
            existed,
            staged: PathBuf::new(),
            backup: PathBuf::new(),
        });
    }
    // Private staged/backup names beside the destinations:
    // absent now, and never a manifest file name.
    let private_name = |names: &BTreeSet<std::ffi::OsString>, index: usize, role: &str| {
        (0..64).find_map(|attempt| {
            let candidate = format!(
                ".buildcrab-artifact-{}-{index}-{role}-{attempt}",
                std::process::id()
            );
            let path = artifact_dir.join(&candidate);
            (!names.contains(std::ffi::OsStr::new(&candidate))
                && fs::symlink_metadata(&path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound))
            .then_some(path)
        })
    };
    for (index, entry) in planned.iter_mut().enumerate() {
        let (Some(staged), Some(backup)) = (
            private_name(&names, index, "staged"),
            private_name(&names, index, "backup"),
        ) else {
            return Err(Failure::engine(format!(
                "cannot name a private staging file in {}",
                artifact_dir.display()
            )));
        };
        entry.staged = staged;
        entry.backup = backup;
    }
    let remove_staged = |planned: &[Planned]| {
        for entry in planned {
            let _ = fs::remove_file(&entry.staged);
        }
    };
    for entry in &planned {
        if let Err(error) = crate::paths::copy_file_masked(&entry.source, &entry.staged, entry.bits)
        {
            remove_staged(&planned);
            return Err(Failure::engine(format!(
                "cannot copy artifact {} to {}: {error}",
                entry.source.display(),
                entry.target.display()
            )));
        }
    }
    // Publish: previous destinations move to their backups,
    // then staged files rename into place. Any failure
    // rolls the previous set back whole.
    let mut backed_up = 0usize;
    let mut published = 0usize;
    let publish = |planned: &[Planned],
                   backed_up: &mut usize,
                   published: &mut usize,
                   before_rename: &mut dyn FnMut(CopyArtifactsPhase, usize, &Path)|
     -> Result<(), Failure> {
        for (index, entry) in planned.iter().enumerate() {
            before_rename(CopyArtifactsPhase::Backup, index, &entry.target);
            if entry.existed {
                // The destination was a plain file at
                // preflight; a swap since then refuses
                // rather than moving a planted link aside.
                match fs::symlink_metadata(&entry.target) {
                    Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
                    _ => {
                        return Err(Failure::engine(format!(
                            "artifact destination {} is not a plain file",
                            entry.target.display()
                        )));
                    }
                }
                // The private backup name was absent at
                // planning; an entry planted there since
                // then refuses rather than being silently
                // overwritten by the backup rename.
                match fs::symlink_metadata(&entry.backup) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Ok(_) => {
                        return Err(Failure::engine(format!(
                            "artifact backup {} appeared during publication; refusing to replace it",
                            entry.backup.display()
                        )));
                    }
                    Err(error) => {
                        return Err(Failure::engine(format!(
                            "cannot stat artifact backup {}: {error}",
                            entry.backup.display()
                        )));
                    }
                }
                fs::rename(&entry.target, &entry.backup).map_err(|error| {
                    Failure::engine(format!(
                        "cannot replace {}: {error}",
                        entry.target.display()
                    ))
                })?;
            }
            *backed_up += 1;
        }
        for (index, entry) in planned.iter().enumerate() {
            before_rename(CopyArtifactsPhase::Publish, index, &entry.target);
            // The target name must still be absent: an
            // existed destination was renamed to its
            // backup above, and an absent one was absent
            // at preflight. An entry planted since then
            // (file or link) refuses rather than being
            // silently replaced by the staged rename.
            match fs::symlink_metadata(&entry.target) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => {
                    return Err(Failure::engine(format!(
                        "artifact destination {} appeared during publication; refusing to replace it",
                        entry.target.display()
                    )));
                }
                Err(error) => {
                    return Err(Failure::engine(format!(
                        "cannot stat artifact destination {}: {error}",
                        entry.target.display()
                    )));
                }
            }
            // The staged name must still be the plain
            // file the copy published: a staged entry
            // swapped for a link (or anything else) since
            // staging refuses rather than publishing as a
            // symlink artifact.
            match fs::symlink_metadata(&entry.staged) {
                Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
                Ok(_) => {
                    return Err(Failure::engine(format!(
                        "staged artifact {} is not a plain file; refusing to publish it",
                        entry.staged.display()
                    )));
                }
                Err(error) => {
                    return Err(Failure::engine(format!(
                        "cannot stat staged artifact {}: {error}",
                        entry.staged.display()
                    )));
                }
            }
            fs::rename(&entry.staged, &entry.target).map_err(|error| {
                Failure::engine(format!(
                    "cannot copy artifact {} to {}: {error}",
                    entry.source.display(),
                    entry.target.display()
                ))
            })?;
            *published += 1;
        }
        Ok(())
    };
    if let Err(mut failure) = publish(&planned, &mut backed_up, &mut published, before_rename) {
        for entry in planned.iter().take(published) {
            let _ = fs::remove_file(&entry.target);
        }
        // Roll a backup back only onto an absent target:
        // an entry planted at the destination after its
        // old file moved aside (the publish absence check
        // refused it) must not be silently overwritten by
        // the rollback rename. Its backup stays beside it
        // and is named in the failure; a rollback rename
        // failure reports the same way.
        let mut left = Vec::new();
        for entry in planned.iter().take(backed_up) {
            if !entry.existed {
                continue;
            }
            let absent = fs::symlink_metadata(&entry.target)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
            if absent && fs::rename(&entry.backup, &entry.target).is_ok() {
                continue;
            }
            left.push(format!(
                "{} (previous {})",
                entry.backup.display(),
                entry.target.display()
            ));
        }
        remove_staged(&planned);
        if !left.is_empty() {
            failure.diagnostic = format!(
                "{}; previous artifact backup(s) left beside planted destination(s): {}",
                failure.diagnostic,
                left.join(", ")
            );
        }
        return Err(failure);
    }
    // The new set is live; backup cleanup is best-effort
    // across the whole set, and a removal failure reports
    // the litter left beside the published artifacts
    // rather than stopping at the first failure.
    let litter = remove_files_best_effort(
        planned
            .iter()
            .filter(|entry| entry.existed)
            .map(|entry| entry.backup.as_path()),
    );
    if !litter.is_empty() {
        return Err(Failure::engine(format!(
            "artifacts published but cannot remove replaced artifact backup(s): {}",
            litter.join(", ")
        )));
    }
    Ok(())
}

/// Remove every named file, continuing past failures;
/// returns one `path: error` string per file left behind.
fn remove_files_best_effort<'a>(paths: impl Iterator<Item = &'a Path>) -> Vec<String> {
    let mut failures = Vec::new();
    for path in paths {
        if let Err(error) = fs::remove_file(path) {
            failures.push(format!("{}: {error}", path.display()));
        }
    }
    failures
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{
        BuildCommand, Claimed, ConfigFile, Declaration, Dependency, FailureClassification, Input,
        Output, StagingEntry,
    };
    use crate::contract::{
        BuildMetadata, BuildUserRef, DepSet, DependencyRef, DistroConfig, MaterializedInput,
        Outcome, RootLayout, StageOutcome,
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
        BuildProducesNothing,
        PartialArtifacts,
        ExecutorUnsupported,
    }

    struct FakeBackend {
        claimed: &'static [Claimed],
        modes: &'static [ExecutionMode],
        behavior: Behavior,
        extra_staging: Vec<StagingEntry>,
        extra_config: Vec<ConfigFile>,
        outputs: Option<Vec<Output>>,
        supported_fields: &'static [&'static str],
        supported_flags: &'static [&'static str],
        recipe_name: Option<&'static str>,
    }

    const CLAIMED: &[Claimed] = &[
        Claimed {
            format: "fake",
            distro: "example",
            release: None,
            arches: &["x86_64"],
            mode: ExecutionMode::EngineRoot,
            waived_differences: &[],
        },
        Claimed {
            format: "fake",
            distro: "example",
            release: None,
            arches: &["x86_64"],
            mode: ExecutionMode::ProviderOwnsRoot,
            waived_differences: &[],
        },
        Claimed {
            format: "fake",
            distro: "example",
            release: None,
            arches: &["x86_64"],
            mode: ExecutionMode::DeclarationLess,
            waived_differences: &[],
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
                extra_staging: Vec::new(),
                extra_config: Vec::new(),
                outputs: None,
                supported_fields: &["jobs"],
                supported_flags: &[],
                recipe_name: None,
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

        fn supported_request_fields(&self) -> &'static [&'static str] {
            self.supported_fields
        }

        fn supported_dependency_flags(&self) -> &'static [&'static str] {
            self.supported_flags
        }

        fn recipe_name(&self) -> Option<&'static str> {
            self.recipe_name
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
                outputs: self.outputs.clone().unwrap_or_else(|| {
                    vec![Output {
                        name: "pkg".into(),
                        kind: "fake-artifact".into(),
                        name_is_placeholder: false,
                    }]
                }),
                ..Default::default()
            })
        }

        fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
            let declaration = self.declare(context.request())?;
            let install = {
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
                .with_config_files(
                    std::iter::once(ConfigFile {
                        path: PathBuf::from("etc/fake.conf"),
                        contents: "key=value\n".into(),
                        mode: 0o644,
                    })
                    .chain(self.extra_config.iter().cloned())
                    .collect(),
                )
                .with_staging(
                    std::iter::once(StagingEntry {
                        label: "input".into(),
                        source: StagingSource::Materialized(URL.into()),
                        destination: PathBuf::from("SOURCES/input.txt"),
                    })
                    .chain(self.extra_staging.iter().cloned())
                    .collect(),
                )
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
            _step_id: &str,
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
        prepared: bool,
        hand_over_touches_stale: bool,
        prepare_fails: bool,
        prepare_sleep: Duration,
        accept_executor_fields: bool,
        applied_executor_fields: Option<ExecutorFields>,
    }

    impl StepExecutor for FakeExecutor {
        fn prepare_build_steps(&mut self) -> Result<(), crate::install::ExecutorError> {
            self.prepared = true;
            if !self.prepare_sleep.is_zero() {
                std::thread::sleep(self.prepare_sleep);
            }
            if self.hand_over_touches_stale {
                // The ownership hand-over in root mode: a
                // recursive chown of the build trees moves
                // every stale artifact's inode change time,
                // root-owned ones change owner outright. A
                // chmod moves the same marker here.
                std::thread::sleep(Duration::from_millis(2));
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(
                        self.root.join("OTHER/pkg.fake"),
                        fs::Permissions::from_mode(0o600),
                    )
                    .unwrap();
                }
            }
            if self.prepare_fails {
                return Err(crate::install::ExecutorError::other(
                    "build ownership hand-over cannot chown OTHER: denied".into(),
                ));
            }
            Ok(())
        }

        fn apply_executor_fields(
            &mut self,
            fields: &ExecutorFields,
        ) -> Result<(), crate::install::ExecutorError> {
            if self.accept_executor_fields {
                self.applied_executor_fields = Some(*fields);
                Ok(())
            } else {
                // The trait default: refuse set fields by name.
                match fields.first_set() {
                    Some(field) => Err(crate::install::ExecutorError::unsupported(format!(
                        "request field {field} is not supported by this executor"
                    ))),
                    None => Ok(()),
                }
            }
        }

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
                ("build", Behavior::BuildProducesNothing) => Ok(StepOutcome::exited(0)),
                ("build", Behavior::ExecutorUnsupported) => {
                    Err(crate::install::ExecutorError::unsupported(
                        "unsupported: setgroups([]) denied".into(),
                    ))
                }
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

    #[test]
    fn pair_source_tree_url_inputs_pairs_present_files() {
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        fs::write(sources.join("demo-1.2.tar.gz"), "tarball\n").unwrap();
        fs::write(sources.join("plain-1.tar.gz"), "tarball\n").unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            sources.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(dir.path().join("root")).unwrap(),
        )
        .unwrap();
        let declaration = Declaration {
            inputs: vec![
                // Rename fragment: the present file is the
                // fragment name, not the URL path name.
                Input {
                    name: "Source".into(),
                    source: InputSource::Url(
                        "https://example.invalid/v1.2.tar.gz#/demo-1.2.tar.gz".into(),
                    ),
                },
                Input {
                    name: "Source1".into(),
                    source: InputSource::Url("https://example.invalid/plain-1.tar.gz".into()),
                },
                // No present file: stays unpaired.
                Input {
                    name: "Source2".into(),
                    source: InputSource::Url("https://example.invalid/absent-1.tar.gz".into()),
                },
            ],
            ..Declaration::default()
        };
        let paired = pair_source_tree_url_inputs(&request, &declaration, &sources)
            .unwrap()
            .expect("present files pair");
        let urls: Vec<&str> = paired
            .materialized_inputs()
            .iter()
            .map(|input| input.url())
            .collect();
        assert_eq!(
            urls,
            [
                "https://example.invalid/v1.2.tar.gz#/demo-1.2.tar.gz",
                "https://example.invalid/plain-1.tar.gz",
            ]
        );
        assert!(
            paired.materialized_inputs()[0]
                .file()
                .ends_with("demo-1.2.tar.gz")
        );
        // An explicit materialized input wins over pairing.
        let explicit = dir.path().join("explicit.tar.gz");
        fs::write(&explicit, "explicit\n").unwrap();
        let request = request
            .with_materialized_inputs(vec![
                MaterializedInput::new(
                    "https://example.invalid/v1.2.tar.gz#/demo-1.2.tar.gz",
                    explicit.clone(),
                )
                .unwrap(),
            ])
            .unwrap();
        let paired = pair_source_tree_url_inputs(&request, &declaration, &sources)
            .unwrap()
            .expect("the unpaired URL still pairs");
        assert_eq!(paired.materialized_inputs()[0].file(), explicit);
        assert_eq!(paired.materialized_inputs().len(), 2);
        assert_eq!(declared_url_file_name("https://example.invalid/"), None);
        // Nothing pairable is no replacement at all: the
        // caller retains its original request.
        let absent = Declaration {
            inputs: vec![Input {
                name: "Source".into(),
                source: InputSource::Url("https://example.invalid/absent-1.tar.gz".into()),
            }],
            ..Declaration::default()
        };
        assert!(
            pair_source_tree_url_inputs(&request, &absent, &sources)
                .unwrap()
                .is_none()
        );
        assert!(
            pair_source_tree_url_inputs(&request, &Declaration::default(), &sources)
                .unwrap()
                .is_none()
        );
        // A request already at the materialized-input bound
        // plus one pairable URL is a contract error, not an
        // unchanged request: the caller must see why pairing
        // failed instead of retaining the original request.
        let full = request
            .clone()
            .with_materialized_inputs(
                (0..4096)
                    .map(|index| {
                        MaterializedInput::new(
                            format!("https://example.invalid/input-{index}.tar.gz"),
                            explicit.clone(),
                        )
                        .unwrap()
                    })
                    .collect(),
            )
            .unwrap();
        let error = pair_source_tree_url_inputs(&full, &declaration, &sources).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("must carry at most 4096 materialized inputs"),
            "{error}"
        );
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
        .unwrap()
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
            prepared: false,
            hand_over_touches_stale: false,
            prepare_fails: false,
            prepare_sleep: Duration::ZERO,
            accept_executor_fields: false,
            applied_executor_fields: None,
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
    fn targets_build_and_unknown_targets_refuse_at_init() {
        let fixture = make_fixture();
        // Claimed entries record proven parity and never
        // gate execution: a backend claiming nothing
        // builds its target.
        let mut backend = FakeBackend::new(Behavior::Success);
        backend.claimed = &[];
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(&fixture.request, &registry(backend), &mut executor);
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        assert!(!executor.ran.is_empty());

        // A malformed, duplicate, or foreign claimed set is a
        // broken parity record, never an execution gate: the
        // build proceeds, and only info output refuses it.
        const DUPLICATE: &[Claimed] = &[CLAIMED[0], CLAIMED[0]];
        const FOREIGN: &[Claimed] = &[Claimed {
            format: "other",
            ..CLAIMED[0]
        }];
        const MALFORMED: &[Claimed] = &[Claimed {
            distro: "not canonical!",
            ..CLAIMED[0]
        }];
        for claimed in [DUPLICATE, FOREIGN, MALFORMED] {
            let mut backend = FakeBackend::new(Behavior::Success);
            backend.claimed = claimed;
            let registry = registry(backend);
            assert!(info(&registry).is_err(), "{claimed:?}");
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(&fixture.request, &registry, &mut executor);
            assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
            assert!(!executor.ran.is_empty());
        }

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
    fn stale_artifact_in_reused_root_does_not_satisfy_build() {
        let fixture = make_fixture();
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(root.join("OTHER")).unwrap();
        let stale = root.join("OTHER/pkg.fake");
        fs::write(&stale, b"artifact").unwrap();
        fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        // A build producing nothing cannot pass on the stale file.
        let mut executor = make_executor(&fixture, Behavior::BuildProducesNothing);
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::BuildProducesNothing)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert_eq!(verdict.stage().known(), Some(Stage::Artifacts));
        assert!(verdict.manifest().artifacts().is_empty(), "{verdict:?}");
        // Rewriting the identical bytes counts as produced.
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        assert_eq!(verdict.manifest().artifacts().len(), 1);
    }

    #[test]
    fn hand_over_touch_does_not_resurrect_stale_artifact() {
        // Root chroot mode: the executor hands the build
        // trees to the build user before the first build
        // step, and the recursive chown moves a stale
        // artifact's inode change time. The freshness
        // snapshot must be taken after that preparation, or
        // the untouched-by-the-build artifact counts as
        // produced and satisfies the required spec.
        let fixture = make_fixture();
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/pkg.fake"), b"artifact").unwrap();
        let mut executor = make_executor(&fixture, Behavior::BuildProducesNothing);
        executor.hand_over_touches_stale = true;
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::BuildProducesNothing)),
            &mut executor,
        );
        assert!(executor.prepared, "engine never prepared the executor");
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert_eq!(verdict.stage().known(), Some(Stage::Artifacts));
        assert!(verdict.manifest().artifacts().is_empty(), "{verdict:?}");
    }

    #[test]
    fn executor_prepare_failure_excludes_touched_stale_from_partial() {
        // A hand-over that touches the stale artifact and
        // then fails: the partial manifest still excludes
        // it, because the snapshot refreshes after the
        // failed preparation too, and no build step ran.
        let fixture = make_fixture();
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/pkg.fake"), b"artifact").unwrap();
        let mut executor = make_executor(&fixture, Behavior::BuildProducesNothing);
        executor.hand_over_touches_stale = true;
        executor.prepare_fails = true;
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::BuildProducesNothing)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert_eq!(verdict.stage().known(), Some(Stage::Build));
        assert_eq!(
            verdict.error_kind().and_then(|kind| kind.known()),
            Some(ErrorKind::Engine)
        );
        assert!(verdict.manifest().artifacts().is_empty(), "{verdict:?}");
        assert!(!executor.ran.iter().any(|id| id == "build"));
    }

    #[test]
    fn preparation_time_counts_in_the_build_stage_duration() {
        // Preparation (the recursive hand-over chown) runs
        // between the Build deadline check and the first
        // step and produces no step report; its time still
        // belongs to the Build stage duration, on the
        // success path and on the preparation-failure path
        // alike, or a long chown is invisible in the stage
        // metrics.
        let fixture = make_fixture();
        let mut executor = make_executor(&fixture, Behavior::Success);
        executor.prepare_sleep = Duration::from_millis(40);
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        let build = verdict
            .stages()
            .iter()
            .find(|stage| stage.stage().known() == Some(Stage::Build))
            .unwrap();
        assert!(
            build.duration_ms() >= 40,
            "preparation time missing from the Build stage: {build:?}"
        );

        let fixture = make_fixture();
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/pkg.fake"), b"artifact").unwrap();
        let mut executor = make_executor(&fixture, Behavior::BuildProducesNothing);
        executor.prepare_sleep = Duration::from_millis(40);
        executor.prepare_fails = true;
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::BuildProducesNothing)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert_eq!(verdict.stage().known(), Some(Stage::Build));
        let build = verdict
            .stages()
            .iter()
            .find(|stage| stage.stage().known() == Some(Stage::Build))
            .unwrap();
        assert!(
            build.duration_ms() >= 40,
            "failed preparation time missing from the Build stage: {build:?}"
        );
    }

    #[test]
    fn prepare_failure_partial_manifest_excludes_stale_artifacts() {
        // A reused root carrying a previous run's output, then
        // preparation fails (staging a missing file): the
        // partial manifest must not list the stale output as
        // this run's.
        let fixture = make_fixture();
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/pkg.fake"), b"stale").unwrap();
        let mut backend = FakeBackend::new(Behavior::Success);
        backend.extra_staging = vec![StagingEntry {
            label: "missing".into(),
            source: StagingSource::File(PathBuf::from("missing.txt")),
            destination: PathBuf::from("SOURCES/missing.txt"),
        }];
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(&fixture.request, &registry(backend), &mut executor);
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert_eq!(verdict.stage().known(), Some(Stage::Init));
        assert!(
            verdict.manifest().artifacts().is_empty(),
            "stale artifact entered the partial manifest: {verdict:?}"
        );
        assert!(executor.ran.is_empty());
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
    fn executor_unsupported_is_unsupported_verdict_not_engine() {
        let fixture = make_fixture();
        let mut executor = make_executor(&fixture, Behavior::ExecutorUnsupported);
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::ExecutorUnsupported)),
            &mut executor,
        );
        assert_eq!(verdict.stage().known(), Some(Stage::Build));
        assert_eq!(
            verdict.error_kind().and_then(|kind| kind.known()),
            Some(ErrorKind::Unsupported)
        );
        assert_eq!(verdict.retry(), RetryHint::None);
        assert!(
            verdict.diagnostic().unwrap().contains("setgroups"),
            "{verdict:?}"
        );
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
    fn provider_mode_skips_root_preparation_declaration_less_installs() {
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
        assert_eq!(executor.ran, ["install", "scriptlets", "build"]);
        assert_eq!(
            verdict.stages()[1].outcome(),
            StageOutcome::Succeeded,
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

    #[cfg(unix)]
    #[test]
    fn clean_root_preparation_refuses_symlinked_root_spellings() {
        // Clean deletes the root content, so a symlinked root
        // refuses in every spelling the contract accepts:
        // trailing separators must not turn the symlink check
        // into a check of its target. (Final dot components
        // are refused by root validation itself.)
        for suffix in ["", "/", "//"] {
            let fixture = make_fixture();
            let dir = fixture.dir.path();
            let target = dir.join("target");
            fs::create_dir_all(&target).unwrap();
            fs::write(target.join("keep"), "keep").unwrap();
            let link = dir.join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let root = PathBuf::from(format!("{}{suffix}", link.display()));
            let request = BuildRequest::new(
                None,
                "pkg.fake",
                dir.join("sources"),
                "x86_64",
                DistroConfig::new("example").unwrap(),
                RootLayout::new(root).unwrap(),
            )
            .unwrap()
            .with_materialized_inputs(vec![
                MaterializedInput::new(URL, dir.join("input.txt")).unwrap(),
            ])
            .unwrap()
            .with_root_preparation(RootPreparation::Clean);
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(
                &request,
                &registry(FakeBackend::new(Behavior::Success)),
                &mut executor,
            );
            assert_eq!(
                verdict.outcome(),
                Outcome::Failure,
                "{suffix:?} {verdict:?}"
            );
            assert!(
                verdict
                    .diagnostic()
                    .unwrap()
                    .contains("refusing to clean symlinked build root"),
                "{suffix:?} {verdict:?}"
            );
            assert_eq!(
                fs::read_to_string(target.join("keep")).unwrap(),
                "keep",
                "root suffix {suffix:?}"
            );
            assert!(executor.ran.is_empty(), "root suffix {suffix:?}");
        }
    }

    #[test]
    fn info_reports_claimed_entries() {
        let info = info(&registry(FakeBackend::new(Behavior::Success))).unwrap();
        assert_eq!(info.engine_version(), ENGINE_VERSION);
        assert_eq!(info.backends().len(), 1);
        assert_eq!(info.backends()[0].claimed().len(), 3);
    }

    #[test]
    fn max_timeout_does_not_panic_and_build_succeeds() {
        let fixture = make_fixture();
        let request = fixture.request.clone().with_timeout_secs(NonZeroU64::MAX);
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_parent_dir_overlap_refuses_before_clean() {
        // sources = <dir>/link/../root physically names the root
        // (link points into <dir>/real/inner, so link/.. is
        // <dir>/real and the root is <dir>/real/root). Lexical
        // resolution would name <dir>/root and miss the overlap;
        // Clean would then delete the source tree.
        let fixture = make_fixture();
        let dir = fixture.dir.path();
        let inner = dir.join("real/inner");
        fs::create_dir_all(&inner).unwrap();
        let root = dir.join("real/root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("pkg.fake"), "recipe\n").unwrap();
        std::os::unix::fs::symlink(&inner, dir.join("link")).unwrap();
        let request = BuildRequest::new(
            None,
            "pkg.fake",
            dir.join("link/../root"),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(root.clone()).unwrap(),
        )
        .unwrap()
        .with_root_preparation(RootPreparation::Clean);
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(
            verdict.diagnostic().unwrap().contains("overlaps"),
            "{verdict:?}"
        );
        assert!(root.join("pkg.fake").is_file(), "source tree was cleaned");
        assert!(executor.ran.is_empty());
    }

    #[test]
    fn staging_and_config_collisions_refuse_before_any_write() {
        // Config naming the staged recipe.
        let fixture = make_fixture();
        let mut backend = FakeBackend::new(Behavior::Success);
        backend.extra_config = vec![ConfigFile {
            path: PathBuf::from("SOURCES/pkg.fake"),
            contents: "clobber\n".into(),
            mode: 0o644,
        }];
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(&fixture.request, &registry(backend), &mut executor);
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(
            verdict.diagnostic().unwrap().contains("SOURCES/pkg.fake"),
            "{verdict:?}"
        );
        assert!(executor.ran.is_empty());

        // Staging onto the dependency staging path.
        let fixture = make_fixture();
        let mut backend = FakeBackend::new(Behavior::Success);
        backend.extra_staging = vec![StagingEntry {
            label: "clobber".into(),
            source: StagingSource::Materialized(URL.into()),
            destination: PathBuf::from("deps/0-compiler.pkg"),
        }];
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(&fixture.request, &registry(backend), &mut executor);
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(
            verdict.diagnostic().unwrap().contains("deps"),
            "{verdict:?}"
        );
        assert!(executor.ran.is_empty());

        // Staging the recipe onto its own staged path is identity.
        let fixture = make_fixture();
        let mut backend = FakeBackend::new(Behavior::Success);
        backend.extra_staging = vec![StagingEntry {
            label: "recipe".into(),
            source: StagingSource::File(PathBuf::from("pkg.fake")),
            destination: PathBuf::from("SOURCES/pkg.fake"),
        }];
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(&fixture.request, &registry(backend), &mut executor);
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
    }

    #[cfg(unix)]
    #[test]
    fn recipe_escaping_sources_refuses_for_every_backend() {
        let fixture = make_fixture();
        let outside = fixture.dir.path().join("outside.fake");
        fs::write(&outside, "recipe\n").unwrap();
        // Absolute recipe outside the source tree.
        let request = fixture.request.clone().with_recipe(&outside).unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(
            verdict
                .diagnostic()
                .unwrap()
                .contains("outside the source tree"),
            "{verdict:?}"
        );
        // Symlinked recipe pointing outside.
        std::os::unix::fs::symlink(&outside, fixture.request.sources().join("linked.fake"))
            .unwrap();
        let request = fixture.request.clone().with_recipe("linked.fake").unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(executor.ran.is_empty());
    }

    #[test]
    fn declared_outputs_must_match_distinct_produced_artifacts() {
        // Two declared outputs, one produced artifact of the kind.
        let fixture = make_fixture();
        let mut backend = FakeBackend::new(Behavior::Success);
        backend.outputs = Some(vec![
            Output {
                name: "pkg".into(),
                kind: "fake-artifact".into(),
                name_is_placeholder: false,
            },
            Output {
                name: "pkg-extra".into(),
                kind: "fake-artifact".into(),
                name_is_placeholder: false,
            },
        ]);
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(&fixture.request, &registry(backend), &mut executor);
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert_eq!(verdict.stage().known(), Some(Stage::Artifacts));
        assert!(
            verdict.diagnostic().unwrap().contains("pkg-extra"),
            "{verdict:?}"
        );
        assert!(!verdict.manifest().is_complete());
    }

    #[test]
    fn declared_outputs_parse_exact_artifact_names_per_kind() {
        // A declared package output is satisfied only by a
        // file name that parses as that package in the
        // kind's naming grammar: a same-kind debuginfo,
        // debug, dbgsym, or subpackage file, and a backup
        // suffix on the real name, never stand in for the
        // missing main package.
        let cases: &[(&str, &str, &str, bool)] = &[
            ("rpm", "foo", "RPMS/foo-1.0-1.x86_64.rpm", true),
            ("rpm", "foo", "RPMS/foo-debuginfo-1.0-1.x86_64.rpm", false),
            ("rpm", "foo", "RPMS/foo-bar-1.0-1.x86_64.rpm", false),
            ("rpm", "foo", "RPMS/foo-1.0-1.x86_64.rpm.bak", false),
            ("rpm", "foo", "RPMS/foo.rpm", false),
            ("rpm", "foo", "RPMS/foo-1.0.x86_64.rpm", false),
            ("rpm", "foo", "RPMS/foo-1.0-1.src.rpm", false),
            ("srpm", "foo", "SRPMS/foo-1.0-1.src.rpm", true),
            ("srpm", "foo", "SRPMS/foo-debuginfo-1.0-1.src.rpm", false),
            ("deb", "foo", "foo_1.0-1_amd64.deb", true),
            ("deb", "foo", "foo_2:1.0-1_amd64.deb", true),
            ("deb", "foo", "foo-dbgsym_1.0-1_amd64.deb", false),
            ("deb", "foo", "foo_1.0-1_amd64.deb.bak", false),
            ("pkg.tar.zst", "foo", "foo-1.0-1-x86_64.pkg.tar.zst", true),
            ("pkg.tar.zst", "foo", "foo-1:1.0-1-x86_64.pkg.tar.zst", true),
            (
                "pkg.tar.zst",
                "foo",
                "foo-debug-1.0-1-x86_64.pkg.tar.zst",
                false,
            ),
            (
                "pkg.tar.zst",
                "foo",
                "foo-1.0-1-x86_64.pkg.tar.zst.bak",
                false,
            ),
            ("kiwi-image", "img", "kiwi/img.x86_64-1.0.raw.xz", true),
            (
                "kiwi-image",
                "img",
                "kiwi/img-debuginfo.x86_64-1.0.raw.xz",
                false,
            ),
            (
                "kiwi-image",
                "img",
                "kiwi/img.x86_64-1.0.raw.xz.sha256",
                false,
            ),
            ("kiwi-image", "img", "kiwi/img.x86_64-debuginfo.raw", false),
            (
                "containerinfo",
                "img",
                "kiwi/img.x86_64-1.0.docker.containerinfo",
                true,
            ),
            (
                "containerinfo",
                "img",
                "kiwi/img-debuginfo.x86_64-1.0.docker.containerinfo",
                false,
            ),
            (
                "preinstallimage",
                "preinstallimage.tar",
                "OTHER/preinstallimage.tar.zst",
                true,
            ),
            (
                "preinstallimage",
                "preinstallimage.tar",
                "OTHER/preinstallimage.tar.bak",
                false,
            ),
            (
                "preinstallimage",
                "preinstallimage.tar",
                "OTHER/preinstallimage.tar.zst.bak",
                false,
            ),
            ("productcompose", "example", "OTHER/example-1.0.iso", true),
            (
                "productcompose",
                "example",
                "OTHER/example-debuginfo-1.0.iso",
                false,
            ),
            (
                "productcompose",
                "example",
                "OTHER/example-1.0.iso.bak",
                false,
            ),
            // A bare declared name never satisfies a
            // package/product kind: the declaration is a
            // package or product name, not a file name, so
            // only its versioned file name parses.
            ("rpm", "foo", "foo", false),
            ("rpm", "foo", "RPMS/foo", false),
            ("srpm", "foo", "foo", false),
            (
                "debuginfo",
                "foo-debuginfo",
                "RPMS/foo-debuginfo-1.0-1.x86_64.rpm",
                true,
            ),
            ("debuginfo", "foo-debuginfo", "foo-debuginfo", false),
            ("deb", "foo", "foo", false),
            ("pkg.tar.zst", "foo", "foo", false),
            ("kiwi-image", "img", "kiwi/img", false),
            ("containerinfo", "img", "kiwi/img", false),
            ("pkgsummaries", "img", "kiwi/img", false),
            ("sbom-spdx", "img", "kiwi/img", false),
            ("productcompose", "example", "OTHER/example", false),
            (
                "productcompose",
                "example",
                "OTHER/example-1evil.iso",
                false,
            ),
            // Exact matching stays for declarations that
            // already carry the full file name: docker
            // sidecars, the preinstallimage tar, and
            // path-shaped bundle names.
            (
                "containerinfo",
                "img.x86_64-1.0.docker.containerinfo",
                "OTHER/img.x86_64-1.0.docker.containerinfo",
                true,
            ),
            (
                "pkgsummaries",
                "img.x86_64-1.0.pkgsummaries",
                "OTHER/img.x86_64-1.0.pkgsummaries",
                true,
            ),
            (
                "preinstallimage",
                "preinstallimage.tar",
                "OTHER/preinstallimage.tar",
                true,
            ),
            (
                "flatpak-bundle",
                "OTHER/org.example.App-1.0.flatpak",
                "OTHER/org.example.App-1.0.flatpak",
                true,
            ),
            (
                "container-image",
                "img.x86_64-1.0.tar",
                "OTHER/img.x86_64-1.0.tar",
                true,
            ),
            ("rpmlint", "rpmlint.log", "OTHER/rpmlint.log", true),
            ("rpmlint", "rpmlint.log", "OTHER/rpmlint.log.bak", false),
            ("fake-artifact", "pkg", "OTHER/pkg.fake", true),
            ("fake-artifact", "pkg", "OTHER/pkg-extra.fake", false),
            ("fake-artifact", "pkg", "OTHER/pkg.fake.bak", false),
        ];
        for (kind, name, path, produced) in cases {
            let plan = BuildPlan::new(
                Declaration {
                    outputs: vec![Output {
                        name: (*name).into(),
                        kind: (*kind).into(),
                        name_is_placeholder: false,
                    }],
                    ..Default::default()
                },
                ExecutionMode::EngineRoot,
            );
            let manifest =
                ArtifactManifest::new(vec![ArtifactRef::new(*kind, *path).unwrap()], false)
                    .unwrap();
            let result = validate_declared_outputs(&plan, &manifest);
            assert_eq!(
                result.is_ok(),
                *produced,
                "{kind} {name} vs {path}: {result:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn source_staging_allows_internal_symlinks_and_refuses_escapes() {
        let fixture = make_fixture();
        let sources = fixture.request.sources().to_owned();
        fs::create_dir_all(sources.join("sub")).unwrap();
        fs::write(sources.join("sub/real.txt"), "real\n").unwrap();
        std::os::unix::fs::symlink("sub/real.txt", sources.join("linked.txt")).unwrap();
        std::os::unix::fs::symlink("../pkg.fake", sources.join("sub/linked.fake")).unwrap();
        std::os::unix::fs::symlink(sources.join("sub/real.txt"), sources.join("absolute.txt"))
            .unwrap();
        let root = fixture.dir.path().join("rootfs");
        fs::create_dir_all(root.join("SOURCES")).unwrap();
        stage_source_tree(&fixture.request, &root).unwrap();
        for staged in ["linked.txt", "absolute.txt", "sub/linked.fake"] {
            let metadata = fs::symlink_metadata(root.join("SOURCES").join(staged)).unwrap();
            assert!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "{staged} stages as a plain file"
            );
        }
        assert_eq!(
            fs::read_to_string(root.join("SOURCES/linked.txt")).unwrap(),
            "real\n"
        );

        // Escaping, dangling, directory, and non-regular
        // targets refuse fail-closed.
        let outside = fixture.dir.path().join("outside.txt");
        fs::write(&outside, "outside\n").unwrap();
        for (label, target) in [
            ("escape.txt", outside.clone()),
            ("dangling.txt", sources.join("missing.txt")),
            ("dirlink", sources.join("sub")),
        ] {
            let link = sources.join(label);
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let error = stage_source_tree(&fixture.request, &root).unwrap_err();
            assert!(error.diagnostic.contains(label), "{label}: {error:?}");
            fs::remove_file(&link).unwrap();
        }
    }

    #[test]
    fn copy_artifacts_failure_leaves_the_whole_old_set() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/a.fake"), b"new-a").unwrap();
        let artifact_dir = dir.path().join("artifacts");
        fs::create_dir_all(&artifact_dir).unwrap();
        fs::write(artifact_dir.join("a.fake"), b"old-a").unwrap();
        fs::write(artifact_dir.join("b.fake"), b"old-b").unwrap();
        let listing = |dir: &Path| {
            let mut names: Vec<String> = fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        // The second source is missing: the first
        // destination must not already carry the new set.
        let manifest = mutants_manifest(&[("OTHER/a.fake", b"new-a"), ("OTHER/b.fake", b"new-b")]);
        assert!(copy_artifacts(&root, &artifact_dir, &manifest).is_err());
        assert_eq!(fs::read(artifact_dir.join("a.fake")).unwrap(), b"old-a");
        assert_eq!(fs::read(artifact_dir.join("b.fake")).unwrap(), b"old-b");
        assert_eq!(listing(&artifact_dir), ["a.fake", "b.fake"]);
        // A repeated file name refuses before any publish.
        fs::write(root.join("OTHER/b.fake"), b"new-b").unwrap();
        let repeated = mutants_manifest(&[("OTHER/a.fake", b"new-a"), ("RPMS/a.fake", b"other")]);
        let error = copy_artifacts(&root, &artifact_dir, &repeated).unwrap_err();
        assert!(error.diagnostic.contains("repeat file name"), "{error:?}");
        assert_eq!(fs::read(artifact_dir.join("a.fake")).unwrap(), b"old-a");
        assert_eq!(listing(&artifact_dir), ["a.fake", "b.fake"]);
        // The complete set publishes together, with no
        // staged leftovers beside it.
        copy_artifacts(&root, &artifact_dir, &manifest).unwrap();
        assert_eq!(fs::read(artifact_dir.join("a.fake")).unwrap(), b"new-a");
        assert_eq!(fs::read(artifact_dir.join("b.fake")).unwrap(), b"new-b");
        assert_eq!(listing(&artifact_dir), ["a.fake", "b.fake"]);
    }

    #[test]
    fn copy_artifacts_publish_failure_rolls_the_old_set_back() {
        // A destination planted after preflight (absent
        // then, present at the staged rename) refuses
        // instead of being silently replaced, and the
        // already-published first artifact rolls back to
        // the old set whole.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/a.fake"), b"new-a").unwrap();
        fs::write(root.join("OTHER/b.fake"), b"new-b").unwrap();
        let artifact_dir = dir.path().join("artifacts");
        fs::create_dir_all(&artifact_dir).unwrap();
        fs::write(artifact_dir.join("a.fake"), b"old-a").unwrap();
        let manifest = mutants_manifest(&[("OTHER/a.fake", b"new-a"), ("OTHER/b.fake", b"new-b")]);
        let planted = artifact_dir.join("b.fake");
        let error = copy_artifacts_with(
            &root,
            &artifact_dir,
            &manifest,
            &mut |phase, index, _target| {
                if phase == CopyArtifactsPhase::Publish && index == 1 {
                    fs::write(&planted, b"planted").unwrap();
                }
            },
        )
        .unwrap_err();
        assert!(
            error.diagnostic.contains("appeared during publication"),
            "{error:?}"
        );
        assert_eq!(fs::read(artifact_dir.join("a.fake")).unwrap(), b"old-a");
        assert_eq!(fs::read(&planted).unwrap(), b"planted");
        let mut names: Vec<String> = fs::read_dir(&artifact_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["a.fake", "b.fake"]);
    }

    #[cfg(unix)]
    #[test]
    fn copy_artifacts_backup_failure_rolls_the_old_set_back() {
        // A destination swapped for a link after preflight
        // refuses at the backup rename; the first
        // destination, already backed up, renames back and
        // the planted link stands untouched.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/a.fake"), b"new-a").unwrap();
        fs::write(root.join("OTHER/b.fake"), b"new-b").unwrap();
        let artifact_dir = dir.path().join("artifacts");
        fs::create_dir_all(&artifact_dir).unwrap();
        fs::write(artifact_dir.join("a.fake"), b"old-a").unwrap();
        fs::write(artifact_dir.join("b.fake"), b"old-b").unwrap();
        let manifest = mutants_manifest(&[("OTHER/a.fake", b"new-a"), ("OTHER/b.fake", b"new-b")]);
        let swapped = artifact_dir.join("b.fake");
        let error = copy_artifacts_with(
            &root,
            &artifact_dir,
            &manifest,
            &mut |phase, index, _target| {
                if phase == CopyArtifactsPhase::Backup && index == 1 {
                    fs::remove_file(&swapped).unwrap();
                    std::os::unix::fs::symlink("a.fake", &swapped).unwrap();
                }
            },
        )
        .unwrap_err();
        assert!(error.diagnostic.contains("not a plain file"), "{error:?}");
        assert_eq!(fs::read(artifact_dir.join("a.fake")).unwrap(), b"old-a");
        assert!(
            fs::symlink_metadata(&swapped)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the planted link stands"
        );
        let mut names: Vec<String> = fs::read_dir(&artifact_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["a.fake", "b.fake"]);
    }

    #[test]
    fn copy_artifacts_existed_destination_plant_keeps_plant_and_backup() {
        // Both destinations existed at preflight. The
        // second is planted after its old file moved to
        // the backup: the publish absence check refuses,
        // and rollback must not overwrite the plant with
        // the backup rename. The plant stands, the old
        // file stays in its backup beside it (named in
        // the failure), and the first artifact rolls back
        // whole.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/a.fake"), b"new-a").unwrap();
        fs::write(root.join("OTHER/b.fake"), b"new-b").unwrap();
        let artifact_dir = dir.path().join("artifacts");
        fs::create_dir_all(&artifact_dir).unwrap();
        fs::write(artifact_dir.join("a.fake"), b"old-a").unwrap();
        fs::write(artifact_dir.join("b.fake"), b"old-b").unwrap();
        let manifest = mutants_manifest(&[("OTHER/a.fake", b"new-a"), ("OTHER/b.fake", b"new-b")]);
        let planted = artifact_dir.join("b.fake");
        let error = copy_artifacts_with(
            &root,
            &artifact_dir,
            &manifest,
            &mut |phase, index, _target| {
                if phase == CopyArtifactsPhase::Publish && index == 1 {
                    fs::write(&planted, b"planted").unwrap();
                }
            },
        )
        .unwrap_err();
        assert!(
            error.diagnostic.contains("appeared during publication"),
            "{error:?}"
        );
        assert!(error.diagnostic.contains("backup(s) left"), "{error:?}");
        assert_eq!(fs::read(artifact_dir.join("a.fake")).unwrap(), b"old-a");
        assert_eq!(fs::read(&planted).unwrap(), b"planted");
        let mut names: Vec<String> = fs::read_dir(&artifact_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names.len(), 3, "{names:?}");
        let backup = names
            .iter()
            .find(|name| name.as_str() != "a.fake" && name.as_str() != "b.fake")
            .unwrap();
        assert!(backup.contains("-backup-"), "{backup}");
        assert!(error.diagnostic.contains(backup.as_str()), "{error:?}");
        assert_eq!(fs::read(artifact_dir.join(backup)).unwrap(), b"old-b");
    }

    #[test]
    fn copy_artifacts_backup_name_plant_refuses_without_overwrite() {
        // A file planted at the predictable private
        // backup name during staging refuses at the
        // backup rename instead of being overwritten;
        // the old set and the plant stand.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/a.fake"), b"new-a").unwrap();
        fs::write(root.join("OTHER/b.fake"), b"new-b").unwrap();
        let artifact_dir = dir.path().join("artifacts");
        fs::create_dir_all(&artifact_dir).unwrap();
        fs::write(artifact_dir.join("a.fake"), b"old-a").unwrap();
        fs::write(artifact_dir.join("b.fake"), b"old-b").unwrap();
        let manifest = mutants_manifest(&[("OTHER/a.fake", b"new-a"), ("OTHER/b.fake", b"new-b")]);
        let planted = artifact_dir.join(format!(
            ".buildcrab-artifact-{}-1-backup-0",
            std::process::id()
        ));
        let error = copy_artifacts_with(
            &root,
            &artifact_dir,
            &manifest,
            &mut |phase, index, _target| {
                if phase == CopyArtifactsPhase::Backup && index == 1 {
                    fs::write(&planted, b"planted").unwrap();
                }
            },
        )
        .unwrap_err();
        assert!(
            error.diagnostic.contains("artifact backup")
                && error.diagnostic.contains("appeared during publication"),
            "{error:?}"
        );
        assert_eq!(fs::read(artifact_dir.join("a.fake")).unwrap(), b"old-a");
        assert_eq!(fs::read(artifact_dir.join("b.fake")).unwrap(), b"old-b");
        assert_eq!(fs::read(&planted).unwrap(), b"planted");
    }

    #[cfg(unix)]
    #[test]
    fn copy_artifacts_staged_swap_refuses_and_rolls_back() {
        // A staged file swapped for a symlink before its
        // publish rename refuses instead of publishing
        // as a symlink artifact; the old set rolls back
        // whole with no staged litter.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/a.fake"), b"new-a").unwrap();
        fs::write(root.join("OTHER/b.fake"), b"new-b").unwrap();
        let artifact_dir = dir.path().join("artifacts");
        fs::create_dir_all(&artifact_dir).unwrap();
        fs::write(artifact_dir.join("a.fake"), b"old-a").unwrap();
        fs::write(artifact_dir.join("b.fake"), b"old-b").unwrap();
        let manifest = mutants_manifest(&[("OTHER/a.fake", b"new-a"), ("OTHER/b.fake", b"new-b")]);
        let scan_dir = artifact_dir.clone();
        let error = copy_artifacts_with(
            &root,
            &artifact_dir,
            &manifest,
            &mut |phase, index, _target| {
                if phase == CopyArtifactsPhase::Publish && index == 1 {
                    for entry in fs::read_dir(&scan_dir).unwrap() {
                        let entry = entry.unwrap();
                        if entry.file_name().to_string_lossy().contains("-1-staged-") {
                            fs::remove_file(entry.path()).unwrap();
                            std::os::unix::fs::symlink("a.fake", entry.path()).unwrap();
                        }
                    }
                }
            },
        )
        .unwrap_err();
        assert!(
            error.diagnostic.contains("staged artifact")
                && error.diagnostic.contains("not a plain file"),
            "{error:?}"
        );
        assert_eq!(fs::read(artifact_dir.join("a.fake")).unwrap(), b"old-a");
        assert_eq!(fs::read(artifact_dir.join("b.fake")).unwrap(), b"old-b");
        let mut names: Vec<String> = fs::read_dir(&artifact_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["a.fake", "b.fake"]);
    }

    #[test]
    fn remove_files_best_effort_removes_all_and_reports_litter() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first");
        let stuck = dir.path().join("stuck");
        let last = dir.path().join("last");
        fs::write(&first, b"first").unwrap();
        fs::create_dir(&stuck).unwrap();
        fs::write(&last, b"last").unwrap();
        let failures = remove_files_best_effort(
            [first.as_path(), stuck.as_path(), last.as_path()].into_iter(),
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("stuck"), "{failures:?}");
        assert!(!first.exists() && !last.exists(), "removal continued");
        assert!(stuck.exists());
    }

    #[test]
    fn placeholder_outputs_match_by_kind_in_both_non_engine_modes() {
        // The output name is a placeholder: no static declaration
        // exists to name the package before the build, in
        // declaration-less and provider-owns-root mode alike. The
        // produced artifact is pkg.fake, which the placeholder
        // name does not prefix.
        let placeholder = vec![Output {
            name: "unknown".into(),
            kind: "fake-artifact".into(),
            name_is_placeholder: true,
        }];
        for mode in [
            ExecutionMode::DeclarationLess,
            ExecutionMode::ProviderOwnsRoot,
        ] {
            let fixture = make_fixture();
            let mut backend = FakeBackend::new(Behavior::Success);
            backend.outputs = Some(placeholder.clone());
            let request = fixture.request.clone().with_execution_mode(mode);
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(&request, &registry(backend), &mut executor);
            assert_eq!(verdict.outcome(), Outcome::Success, "{mode:?} {verdict:?}");
        }

        // Two placeholder outputs still need two distinct
        // artifacts of the kind; one produced artifact fails.
        let fixture = make_fixture();
        let mut backend = FakeBackend::new(Behavior::Success);
        backend.outputs = Some(vec![
            Output {
                name: "unknown".into(),
                kind: "fake-artifact".into(),
                name_is_placeholder: true,
            },
            Output {
                name: "unknown-extra".into(),
                kind: "fake-artifact".into(),
                name_is_placeholder: true,
            },
        ]);
        let request = fixture
            .request
            .clone()
            .with_execution_mode(ExecutionMode::ProviderOwnsRoot);
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(&request, &registry(backend), &mut executor);
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert_eq!(verdict.stage().known(), Some(Stage::Artifacts));

        // A real declared name is matched in every mode: the
        // same name without the placeholder flag was not
        // produced under that name.
        let named = vec![Output {
            name: "unknown".into(),
            kind: "fake-artifact".into(),
            name_is_placeholder: false,
        }];
        for mode in [
            ExecutionMode::EngineRoot,
            ExecutionMode::ProviderOwnsRoot,
            ExecutionMode::DeclarationLess,
        ] {
            let fixture = make_fixture();
            let mut backend = FakeBackend::new(Behavior::Success);
            backend.outputs = Some(named.clone());
            let request = fixture.request.clone().with_execution_mode(mode);
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(&request, &registry(backend), &mut executor);
            assert_eq!(verdict.outcome(), Outcome::Failure, "{mode:?} {verdict:?}");
            assert_eq!(verdict.stage().known(), Some(Stage::Artifacts));
        }

        // A placeholder in engine-root mode is refused at plan
        // validation: engine-root carries a static declaration.
        let fixture = make_fixture();
        let mut backend = FakeBackend::new(Behavior::Success);
        backend.outputs = Some(placeholder);
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(&fixture.request, &registry(backend), &mut executor);
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(
            verdict.diagnostic().unwrap().contains("placeholder"),
            "{verdict:?}"
        );
        assert!(executor.ran.is_empty());
    }
    #[test]
    fn log_and_artifact_paths_overlap_checked_against_sources_and_each_other() {
        let fixture = make_fixture();
        let request = fixture
            .request
            .clone()
            .with_log_path(fixture.request.sources().join("build.log"))
            .unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(verdict.diagnostic().unwrap().contains("overlaps"));

        let fixture = make_fixture();
        let artifacts = fixture.dir.path().join("artifacts");
        let request = fixture
            .request
            .clone()
            .with_log_path(artifacts.join("build.log"))
            .unwrap()
            .with_artifact_dir(artifacts)
            .unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(verdict.diagnostic().unwrap().contains("overlaps"));
    }

    #[test]
    fn sccache_shape_refuses_before_backend_selection() {
        // Create-archive without the capability and without a
        // store names the field even when the backend is
        // unknown; selection must not mask it.
        let fixture = make_fixture();
        let request = BuildRequest::new(
            Some("no-such-backend".into()),
            fixture.request.recipe(),
            fixture.request.sources(),
            fixture.request.arch(),
            fixture.request.distro().clone(),
            fixture.request.root_layout().clone(),
        )
        .unwrap()
        .with_sccache_create_archive(true);
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        let diagnostic = verdict.diagnostic().unwrap_or_default();
        assert!(
            diagnostic.contains("sccache_create_archive"),
            "{diagnostic}"
        );
        assert!(!diagnostic.contains("unknown backend"), "{diagnostic}");
    }

    #[cfg(unix)]
    #[test]
    fn created_sccache_archive_dangling_symlink_refuses() {
        let fixture = make_fixture();
        let request = fixture
            .request
            .clone()
            .with_required_capabilities(vec![crate::sccache::CAPABILITY.into()])
            .unwrap()
            .with_sccache_create_archive(true);
        let other = fixture
            .request
            .root_layout()
            .root()
            .join(fixture.request.root_layout().other());
        std::fs::create_dir_all(&other).unwrap();
        std::os::unix::fs::symlink("missing", other.join(crate::sccache::ARCHIVE_NAME)).unwrap();
        let error = validate_created_sccache_archive(&request).unwrap_err();
        assert!(
            error.diagnostic.contains("created sccache archive"),
            "{}",
            error.diagnostic
        );
    }

    #[test]
    fn staged_sccache_store_validates_staged_bytes_and_clears_refusal() {
        let fixture = make_fixture();
        let store = fixture.dir.path().join("cache.tar");
        std::fs::write(&store, b"not a tar archive").unwrap();
        let request = fixture
            .request
            .clone()
            .with_required_capabilities(vec![crate::sccache::CAPABILITY.into()])
            .unwrap()
            .with_sccache_store(&store)
            .unwrap();
        let root_fs = fixture.dir.path().join("rootfs");
        std::fs::create_dir_all(&root_fs).unwrap();
        let error = stage_sccache_store(&request, &root_fs).unwrap_err();
        assert!(
            error.diagnostic.contains("sccache store archive")
                && error.diagnostic.contains("entry cannot be read"),
            "{error:?}"
        );
        assert!(
            !root_fs.join(crate::sccache::STAGED_ARCHIVE).exists(),
            "refused staged archive must be removed"
        );
    }

    #[test]
    fn request_fields_enforced_for_every_backend() {
        let fixture = make_fixture();
        let request = fixture.request.clone().with_variant("flavor").unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(verdict.diagnostic().unwrap().contains("variant"));
        assert!(executor.ran.is_empty());

        let mut backend = FakeBackend::new(Behavior::Success);
        backend.supported_fields = &["variant", "jobs"];
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(&request, &registry(backend), &mut executor);
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
    }

    #[test]
    fn refused_fields_name_the_field_at_init() {
        // Every field no layer honours refuses naming the
        // field at init.
        let fixture = make_fixture();
        let base = fixture.request.clone();
        let cases: Vec<(&str, BuildRequest)> = vec![
            ("variant", base.clone().with_variant("flavor").unwrap()),
            (
                "concrete architecture",
                base.clone().with_arch("any").unwrap(),
            ),
            ("release", base.clone().with_release("1").unwrap()),
            ("changelog", base.clone().with_changelog("entry").unwrap()),
            (
                "source_date_epoch",
                base.clone().with_source_date_epoch(1_765_972_800).unwrap(),
            ),
            (
                "baselibs_internal",
                base.clone().with_baselibs_internal(true),
            ),
            (
                "package_summaries",
                base.clone().with_package_summaries(true),
            ),
            (
                "sccache_store",
                base.clone()
                    .with_sccache_store(fixture.dir.path().join("cache.tar"))
                    .unwrap(),
            ),
            (
                "sccache_create_archive",
                base.clone().with_sccache_create_archive(true),
            ),
            (
                "defines",
                base.clone().with_defines(vec!["foo bar".into()]).unwrap(),
            ),
            (
                "with_features",
                base.clone().with_with_features(vec!["foo".into()]).unwrap(),
            ),
            (
                "without_features",
                base.clone()
                    .with_without_features(vec!["foo".into()])
                    .unwrap(),
            ),
            ("checks", base.clone().with_checks(false)),
            (
                "metadata",
                base.clone()
                    .with_metadata(BuildMetadata::default().with_incarnation(3)),
            ),
            (
                "memory_bytes",
                base.clone()
                    .with_memory_bytes(NonZeroU64::new(1024).unwrap()),
            ),
            (
                "disk_bytes",
                base.clone().with_disk_bytes(NonZeroU64::new(1024).unwrap()),
            ),
            (
                "build_user",
                base.clone()
                    .with_build_user(BuildUserRef::new(1000, 1000).unwrap()),
            ),
            (
                "changelog",
                base.clone()
                    .with_required_capabilities(vec!["changelog".into()])
                    .unwrap(),
            ),
            (
                "preinstall",
                base.clone()
                    .with_dependencies(
                        [DependencyRef::new("gcc").unwrap().with_preinstall(true)]
                            .into_iter()
                            .collect(),
                    )
                    .unwrap(),
            ),
        ];
        // The diagnostic must name the refused field itself,
        // never a claimed-tuple refusal, or a row whose
        // refusal regressed would still pass masked.
        let check = |field: &str,
                     flags: &'static [&'static str],
                     recipe_name: Option<&'static str>,
                     kind: ErrorKind,
                     request: &BuildRequest| {
            let mut backend = FakeBackend::new(Behavior::Success);
            backend.claimed = &[];
            backend.supported_flags = flags;
            backend.recipe_name = recipe_name;
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(request, &registry(backend), &mut executor);
            assert_eq!(verdict.outcome(), Outcome::Failure, "{field}: {verdict:?}");
            assert_eq!(
                verdict.error_kind().and_then(|kind| kind.known()),
                Some(kind),
                "{field}: {verdict:?}"
            );
            let diagnostic = verdict.diagnostic().unwrap_or_default();
            assert!(
                diagnostic.contains(field),
                "{field}: diagnostic does not name the field: {diagnostic}"
            );
            assert!(
                !diagnostic.contains("does not claim"),
                "{field}: refusal not named: {diagnostic}"
            );
            assert!(executor.ran.is_empty(), "{field}");
            assert!(
                !fixture.request.root_layout().root().exists(),
                "{field}: root was created"
            );
        };
        for (field, request) in cases {
            check(field, &[], None, ErrorKind::Unsupported, &request);
        }
        // jobs refuses by name on a backend that does not
        // declare it: the fixture request carries jobs and
        // the fake backend declares it, so strip the
        // declaration for this row.
        {
            let mut backend = FakeBackend::new(Behavior::Success);
            backend.claimed = &[];
            backend.supported_fields = &[];
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(&base, &registry(backend), &mut executor);
            assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
            let diagnostic = verdict.diagnostic().unwrap_or_default();
            assert!(diagnostic.contains("jobs"), "{diagnostic}");
            assert!(executor.ran.is_empty());
        }
        // Contradictory flag combinations refuse at init even
        // when the backend declares both flags supported.
        for (field, dependency) in [
            (
                "noinstall and preinstall",
                DependencyRef::new("gcc")
                    .unwrap()
                    .with_noinstall(true)
                    .with_preinstall(true),
            ),
            (
                "noinstall and runscripts",
                DependencyRef::new("gcc")
                    .unwrap()
                    .with_noinstall(true)
                    .with_runscripts(true),
            ),
        ] {
            let request = base
                .clone()
                .with_dependencies([dependency].into_iter().collect())
                .unwrap();
            check(
                field,
                &["preinstall", "runscripts", "noinstall"],
                None,
                ErrorKind::Unsupported,
                &request,
            );
        }
        // A fixed recipe name refuses at init the same way.
        check("PKGBUILD", &[], Some("PKGBUILD"), ErrorKind::Recipe, &base);
        // Extra-package validation refuses at init too: an extra
        // package outside the resolved set, and one staged-only.
        check(
            "extra package",
            &[],
            None,
            ErrorKind::Unsupported,
            &base
                .clone()
                .with_extra_packages(vec!["gcc".into()])
                .unwrap(),
        );
        check(
            "extra package",
            &["noinstall"],
            None,
            ErrorKind::Unsupported,
            &base
                .clone()
                .with_dependencies(
                    [DependencyRef::new("gcc").unwrap().with_noinstall(true)]
                        .into_iter()
                        .collect(),
                )
                .unwrap()
                .with_extra_packages(vec!["gcc".into()])
                .unwrap(),
        );
    }

    #[test]
    fn executor_fields_take_effect_when_executor_applies_them() {
        // build_user/memory_bytes/disk_bytes are executor
        // fields: no backend declaration gates them, and the
        // engine announces them to the executor, which
        // applies or refuses each by name.
        let fixture = make_fixture();
        let request = fixture
            .request
            .clone()
            .with_build_user(BuildUserRef::new(1000, 1001).unwrap())
            .with_memory_bytes(NonZeroU64::new(1 << 30).unwrap())
            .with_disk_bytes(NonZeroU64::new(1 << 31).unwrap());
        let mut executor = make_executor(&fixture, Behavior::Success);
        executor.accept_executor_fields = true;
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        let applied = executor.applied_executor_fields.unwrap();
        assert_eq!(applied.build_user, request.build_user());
        assert_eq!(applied.memory_bytes, request.memory_bytes());
        assert_eq!(applied.disk_bytes, request.disk_bytes());
    }

    #[test]
    fn executor_field_refusal_precedes_root_preparation() {
        let fixture = make_fixture();
        let request = fixture
            .request
            .clone()
            .with_root_preparation(RootPreparation::Clean)
            .with_memory_bytes(NonZeroU64::new(1024).unwrap());
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "keep").unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        let diagnostic = verdict.diagnostic().unwrap_or_default();
        assert!(diagnostic.contains("memory_bytes"), "{diagnostic}");
        assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "keep");
        assert!(executor.ran.is_empty());
    }

    #[test]
    fn preinstall_image_and_build_user_take_effect() {
        let fixture = make_fixture();
        let image = fixture.dir.path().join("preinstallimage.tar");
        {
            let file = fs::File::create(&image).unwrap();
            let mut builder = tar::Builder::new(file);
            let mut header = tar::Header::new_gnu();
            header.set_size(9);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "usr/lib/preinstalled", &b"installed"[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let request = fixture
            .request
            .clone()
            .with_preinstall_image(&image)
            .unwrap()
            .with_build_user(BuildUserRef::new(1000, 1000).unwrap());
        let mut executor = make_executor(&fixture, Behavior::Success);
        executor.accept_executor_fields = true;
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        assert_eq!(
            executor.applied_executor_fields.unwrap().build_user,
            request.build_user()
        );
        assert_eq!(
            fs::read_to_string(
                fixture
                    .request
                    .root_layout()
                    .root()
                    .join("usr/lib/preinstalled")
            )
            .unwrap(),
            "installed"
        );
    }

    fn write_preinstall_tar(path: &Path, entries: &[(&str, tar::EntryType, &[u8], Option<&str>)]) {
        let file = fs::File::create(path).unwrap();
        let mut builder = tar::Builder::new(file);
        for (name, kind, data, link) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(data.len() as u64);
            header.set_mode(if kind.is_dir() { 0o755 } else { 0o644 });
            if let Some(link) = link
                && header.set_link_name(link).is_err()
            {
                // Escaping link targets are the judged
                // shape; write the raw header field.
                let old = header.as_old_mut();
                old.linkname[..link.len()].copy_from_slice(link.as_bytes());
            }
            header.set_cksum();
            if builder.append_data(&mut header, name, *data).is_err() {
                // Escaping member names likewise.
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(*kind);
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                let old = header.as_old_mut();
                old.name[..name.len()].copy_from_slice(name.as_bytes());
                header.set_cksum();
                builder.append(&header, *data).unwrap();
            }
        }
        builder.finish().unwrap();
    }

    #[test]
    fn preinstall_image_compressed_forms_extract() {
        for form in ["gzip", "zstd"] {
            let fixture = make_fixture();
            let plain = fixture.dir.path().join("image.tar");
            write_preinstall_tar(
                &plain,
                &[
                    ("usr/lib/", tar::EntryType::Directory, b"", None),
                    (
                        "usr/lib/preinstalled",
                        tar::EntryType::Regular,
                        b"installed",
                        None,
                    ),
                    (
                        ".preinstall_image/gcc",
                        tar::EntryType::Regular,
                        b"abc gcc-1-1 1-x86_64\n",
                        None,
                    ),
                    ("usr/lib64", tar::EntryType::Symlink, b"", Some("lib")),
                ],
            );
            let bytes = fs::read(&plain).unwrap();
            let image = fixture.dir.path().join(format!("image.tar.{form}"));
            match form {
                "gzip" => {
                    let mut encoder = flate2::write::GzEncoder::new(
                        fs::File::create(&image).unwrap(),
                        flate2::Compression::default(),
                    );
                    std::io::Write::write_all(&mut encoder, &bytes).unwrap();
                    encoder.finish().unwrap();
                }
                _ => {
                    let compressed = ruzstd::encoding::compress_to_vec(
                        &bytes[..],
                        ruzstd::encoding::CompressionLevel::Fastest,
                    );
                    fs::write(&image, compressed).unwrap();
                }
            }
            let request = fixture
                .request
                .clone()
                .with_preinstall_image(&image)
                .unwrap();
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(
                &request,
                &registry(FakeBackend::new(Behavior::Success)),
                &mut executor,
            );
            assert_eq!(verdict.outcome(), Outcome::Success, "{form}: {verdict:?}");
            let root = fixture.request.root_layout().root();
            assert_eq!(
                fs::read_to_string(root.join("usr/lib/preinstalled")).unwrap(),
                "installed",
                "{form}"
            );
            assert_eq!(
                fs::read_link(root.join("usr/lib64")).unwrap(),
                Path::new("lib"),
                "{form}"
            );
            assert!(root.join(".preinstall_image/gcc").is_file(), "{form}");
        }
    }

    #[test]
    fn preinstall_image_escaping_members_refuse_before_root() {
        for entries in [
            vec![("../evil", tar::EntryType::Regular, &b"x"[..], None)],
            vec![("/evil", tar::EntryType::Regular, &b"x"[..], None)],
            vec![
                ("usr/link", tar::EntryType::Symlink, &b""[..], Some("/etc")),
                ("usr/link/evil", tar::EntryType::Regular, &b"x"[..], None),
            ],
            vec![(
                "usr/hard",
                tar::EntryType::Link,
                &b""[..],
                Some("../../etc/passwd"),
            )],
            // Hard link to a member the archive never planted.
            vec![(
                "usr/hard",
                tar::EntryType::Link,
                &b""[..],
                Some("usr/missing"),
            )],
            // Directory over a planted symlink.
            vec![
                ("usr/link", tar::EntryType::Symlink, &b""[..], Some("lib")),
                ("usr/link", tar::EntryType::Directory, &b""[..], None),
            ],
            // Member under a planted regular file.
            vec![
                ("usr/file", tar::EntryType::Regular, &b"x"[..], None),
                ("usr/file/evil", tar::EntryType::Regular, &b"x"[..], None),
            ],
            // Regular file over a planted directory.
            vec![
                ("usr/dir", tar::EntryType::Directory, &b""[..], None),
                ("usr/dir", tar::EntryType::Regular, &b"x"[..], None),
            ],
        ] {
            let fixture = make_fixture();
            let image = fixture.dir.path().join("image.tar");
            write_preinstall_tar(&image, &entries);
            // A refused image deletes and writes nothing:
            // the pre-existing root content survives even
            // under Clean, because the whole member
            // sequence judges at init.
            let root = fixture.request.root_layout().root().to_owned();
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("keep"), "keep").unwrap();
            let request = fixture
                .request
                .clone()
                .with_root_preparation(RootPreparation::Clean)
                .with_preinstall_image(&image)
                .unwrap();
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(
                &request,
                &registry(FakeBackend::new(Behavior::Success)),
                &mut executor,
            );
            assert_eq!(
                verdict.outcome(),
                Outcome::Failure,
                "{entries:?}: {verdict:?}"
            );
            assert_eq!(
                fs::read_to_string(root.join("keep")).unwrap(),
                "keep",
                "{entries:?}: refused image touched the root"
            );
            assert_eq!(
                fs::read_dir(&root).unwrap().count(),
                1,
                "{entries:?}: refused image wrote into the root"
            );
            let diagnostic = verdict.diagnostic().unwrap_or_default();
            assert!(
                diagnostic.contains("preinstall_image"),
                "{entries:?}: {diagnostic}"
            );
            assert!(executor.ran.is_empty(), "{entries:?}");
            assert!(
                !fixture.dir.path().join("evil").exists(),
                "{entries:?}: member escaped the root"
            );
        }
    }

    #[test]
    fn preinstall_image_refuses_shapes_that_cannot_extract() {
        let fixture = make_fixture();
        let image = fixture.dir.path().join("image.tar");
        write_preinstall_tar(
            &image,
            &[(
                "usr/lib/preinstalled",
                tar::EntryType::Regular,
                b"installed",
                None,
            )],
        );
        for request in [
            fixture
                .request
                .clone()
                .with_preinstall_image(&image)
                .unwrap()
                .with_root_preparation(RootPreparation::Reuse),
            fixture
                .request
                .clone()
                .with_preinstall_image(&image)
                .unwrap()
                .with_execution_mode(ExecutionMode::ProviderOwnsRoot),
            fixture
                .request
                .clone()
                .with_preinstall_image(fixture.dir.path().join("missing.tar"))
                .unwrap(),
        ] {
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(
                &request,
                &registry(FakeBackend::new(Behavior::Success)),
                &mut executor,
            );
            assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
            let diagnostic = verdict.diagnostic().unwrap_or_default();
            assert!(diagnostic.contains("preinstall_image"), "{diagnostic}");
            assert!(executor.ran.is_empty());
        }
    }

    #[test]
    fn preinstall_image_multi_stream_forms_extract_whole() {
        // Multi-member gzip and concatenated zstd frames
        // are valid stock streams: the tar spans the
        // stream boundary and extracts whole, never a
        // partial root reported as success.
        for form in ["gzip", "zstd"] {
            let fixture = make_fixture();
            let plain = fixture.dir.path().join("image.tar");
            write_preinstall_tar(
                &plain,
                &[
                    ("usr/lib/first", tar::EntryType::Regular, b"first", None),
                    ("usr/lib/second", tar::EntryType::Regular, b"second", None),
                ],
            );
            let bytes = fs::read(&plain).unwrap();
            let split = bytes.len() / 2;
            let image = fixture.dir.path().join(format!("image.tar.{form}"));
            match form {
                "gzip" => {
                    let mut out = Vec::new();
                    for part in [&bytes[..split], &bytes[split..]] {
                        let mut encoder = flate2::write::GzEncoder::new(
                            Vec::new(),
                            flate2::Compression::default(),
                        );
                        std::io::Write::write_all(&mut encoder, part).unwrap();
                        out.extend(encoder.finish().unwrap());
                    }
                    fs::write(&image, out).unwrap();
                }
                _ => {
                    let mut out = Vec::new();
                    for part in [&bytes[..split], &bytes[split..]] {
                        out.extend(ruzstd::encoding::compress_to_vec(
                            part,
                            ruzstd::encoding::CompressionLevel::Fastest,
                        ));
                    }
                    fs::write(&image, out).unwrap();
                }
            }
            let request = fixture
                .request
                .clone()
                .with_preinstall_image(&image)
                .unwrap();
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(
                &request,
                &registry(FakeBackend::new(Behavior::Success)),
                &mut executor,
            );
            assert_eq!(verdict.outcome(), Outcome::Success, "{form}: {verdict:?}");
            let root = fixture.request.root_layout().root();
            assert_eq!(
                fs::read_to_string(root.join("usr/lib/first")).unwrap(),
                "first",
                "{form}"
            );
            assert_eq!(
                fs::read_to_string(root.join("usr/lib/second")).unwrap(),
                "second",
                "{form}"
            );
        }
    }

    #[test]
    fn preinstall_image_trailing_garbage_refuses_before_root() {
        for form in ["plain", "gzip", "zstd"] {
            let fixture = make_fixture();
            let plain = fixture.dir.path().join("image.tar");
            write_preinstall_tar(
                &plain,
                &[("usr/lib/file", tar::EntryType::Regular, b"data", None)],
            );
            let bytes = fs::read(&plain).unwrap();
            let image = fixture.dir.path().join(format!("image.{form}"));
            let mut out = match form {
                "gzip" => {
                    let mut encoder =
                        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                    std::io::Write::write_all(&mut encoder, &bytes).unwrap();
                    encoder.finish().unwrap()
                }
                "zstd" => ruzstd::encoding::compress_to_vec(
                    &bytes[..],
                    ruzstd::encoding::CompressionLevel::Fastest,
                ),
                _ => bytes,
            };
            out.extend_from_slice(b"trailing garbage");
            fs::write(&image, out).unwrap();
            let root = fixture.request.root_layout().root().to_owned();
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("keep"), "keep").unwrap();
            let request = fixture
                .request
                .clone()
                .with_root_preparation(RootPreparation::Clean)
                .with_preinstall_image(&image)
                .unwrap();
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(
                &request,
                &registry(FakeBackend::new(Behavior::Success)),
                &mut executor,
            );
            assert_eq!(verdict.outcome(), Outcome::Failure, "{form}: {verdict:?}");
            assert_eq!(
                fs::read_to_string(root.join("keep")).unwrap(),
                "keep",
                "{form}: refused image touched the root"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn preinstall_image_dir_and_special_fixups_apply() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let fixture = make_fixture();
        let image = fixture.dir.path().join("image.tar");
        {
            let file = fs::File::create(&image).unwrap();
            let mut builder = tar::Builder::new(file);
            let mut append =
                |name: &str, kind: tar::EntryType, mode: u32, mtime: u64, data: &[u8]| {
                    let mut header = tar::Header::new_gnu();
                    header.set_entry_type(kind);
                    header.set_size(data.len() as u64);
                    header.set_mode(mode);
                    header.set_mtime(mtime);
                    header.set_cksum();
                    builder.append_data(&mut header, name, data).unwrap();
                };
            append("./", tar::EntryType::Directory, 0o751, 1_700_000_001, b"");
            append("usr/", tar::EntryType::Directory, 0o500, 1_700_000_002, b"");
            append(
                "usr/file",
                tar::EntryType::Regular,
                0o644,
                1_700_000_003,
                b"data",
            );
            append("dev/pipe", tar::EntryType::Fifo, 0o666, 1_700_000_004, b"");
            builder.finish().unwrap();
        }
        let request = fixture
            .request
            .clone()
            .with_preinstall_image(&image)
            .unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        let root = fixture.request.root_layout().root();
        // The root directory entry applies to the root.
        assert_eq!(fs::metadata(root).unwrap().mode() & 0o777, 0o751);
        // The read-only directory still received its child,
        // and its mode and mtime land after extraction.
        assert_eq!(fs::read_to_string(root.join("usr/file")).unwrap(), "data");
        let usr = fs::metadata(root.join("usr")).unwrap();
        assert_eq!(usr.mode() & 0o777, 0o500);
        assert_eq!(usr.mtime(), 1_700_000_002);
        // The fifo keeps its mode past the umask and its mtime.
        let pipe = fs::metadata(root.join("dev/pipe")).unwrap();
        assert_eq!(pipe.mode() & 0o777, 0o666);
        assert_eq!(pipe.mtime(), 1_700_000_004);
        fs::set_permissions(root.join("usr"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn preinstall_image_malformed_pax_refuses_before_root() {
        let fixture = make_fixture();
        let image = fixture.dir.path().join("image.tar");
        {
            let file = fs::File::create(&image).unwrap();
            let mut builder = tar::Builder::new(file);
            let pax: &[u8] = b"99 SCHILY.acl.access=user::rwx\n";
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::XHeader);
            header.set_size(pax.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, "pax", pax).unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(4);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "usr/file", &b"data"[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "keep").unwrap();
        let request = fixture
            .request
            .clone()
            .with_root_preparation(RootPreparation::Clean)
            .with_preinstall_image(&image)
            .unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "keep");
    }

    #[cfg(unix)]
    #[test]
    fn preinstall_image_blank_fields_apply_judged_values() {
        // Blank numeric header fields judge as zero and
        // extraction applies the judged values, never the
        // tar extractor's defaults or its zero-mtime
        // rewrite. (A root engine refuses blank ownership
        // on files and symlinks at init instead; the test
        // engine is not root.)
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        for shape in [
            "blank-mode",
            "blank-uid",
            "blank-gid",
            "blank-mtime",
            "zero-mtime",
        ] {
            let fixture = make_fixture();
            let image = fixture.dir.path().join("image.tar");
            {
                let file = fs::File::create(&image).unwrap();
                let mut builder = tar::Builder::new(file);
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(4);
                header.set_mode(0o644);
                header.set_mtime(if shape == "zero-mtime" {
                    0
                } else {
                    1_700_000_000
                });
                match shape {
                    "blank-mode" => header.as_old_mut().mode = [b' '; 8],
                    "blank-uid" => header.as_old_mut().uid = [b' '; 8],
                    "blank-gid" => header.as_old_mut().gid = [b' '; 8],
                    "blank-mtime" => header.as_old_mut().mtime = [b' '; 12],
                    _ => {}
                }
                let name = b"usr/file";
                header.as_old_mut().name[..name.len()].copy_from_slice(name);
                header.set_cksum();
                builder.append(&header, &b"data"[..]).unwrap();
                // A symlink with blank ownership and mtime
                // takes the judged zero mtime too.
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                header.as_old_mut().uid = [b' '; 8];
                header.as_old_mut().mtime = [b' '; 12];
                let name = b"usr/link";
                header.as_old_mut().name[..name.len()].copy_from_slice(name);
                let target = b"file";
                header.as_old_mut().linkname[..target.len()].copy_from_slice(target);
                header.set_cksum();
                builder.append(&header, &b""[..]).unwrap();
                builder.finish().unwrap();
            }
            let request = fixture
                .request
                .clone()
                .with_preinstall_image(&image)
                .unwrap();
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(
                &request,
                &registry(FakeBackend::new(Behavior::Success)),
                &mut executor,
            );
            assert_eq!(verdict.outcome(), Outcome::Success, "{shape}: {verdict:?}");
            let root = fixture.request.root_layout().root();
            let file = fs::metadata(root.join("usr/file")).unwrap();
            let want_mode = if shape == "blank-mode" { 0 } else { 0o644 };
            assert_eq!(file.mode() & 0o7777, want_mode, "{shape}");
            let want_mtime = if matches!(shape, "blank-mtime" | "zero-mtime") {
                0
            } else {
                1_700_000_000
            };
            assert_eq!(file.mtime(), want_mtime, "{shape}");
            let link = fs::symlink_metadata(root.join("usr/link")).unwrap();
            assert_eq!(link.mtime(), 0, "{shape}");
            fs::set_permissions(root.join("usr/file"), fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    #[test]
    fn preinstall_image_pax_overrides_refuse_before_root() {
        // Pax uid/gid/mtime overrides extraction cannot
        // apply refuse at init instead of extracting header
        // values in their place, root untouched.
        for key in ["uid", "gid", "mtime"] {
            let fixture = make_fixture();
            let image = fixture.dir.path().join("image.tar");
            {
                let file = fs::File::create(&image).unwrap();
                let mut builder = tar::Builder::new(file);
                let value = if key == "mtime" {
                    "1700000000.5"
                } else {
                    "1000"
                };
                let mut record = format!(" {key}={value}\n");
                record = format!("{}{record}", record.len() + 2);
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::XHeader);
                header.set_size(record.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, "pax", record.as_bytes())
                    .unwrap();
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(4);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, "usr/file", &b"data"[..])
                    .unwrap();
                builder.finish().unwrap();
            }
            let root = fixture.request.root_layout().root().to_owned();
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("keep"), "keep").unwrap();
            let request = fixture
                .request
                .clone()
                .with_root_preparation(RootPreparation::Clean)
                .with_preinstall_image(&image)
                .unwrap();
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(
                &request,
                &registry(FakeBackend::new(Behavior::Success)),
                &mut executor,
            );
            assert_eq!(verdict.outcome(), Outcome::Failure, "{key}: {verdict:?}");
            assert_eq!(
                fs::read_to_string(root.join("keep")).unwrap(),
                "keep",
                "{key}: refused image touched the root"
            );
        }
    }

    #[test]
    fn preinstall_image_zstd_checksum_mismatch_refuses_before_root() {
        // The ruzstd encoder writes a content checksum;
        // flipping a stored checksum byte must refuse at
        // init like stock zstd, never extract silently.
        let fixture = make_fixture();
        let plain = fixture.dir.path().join("image.tar");
        write_preinstall_tar(
            &plain,
            &[("usr/lib/file", tar::EntryType::Regular, b"data", None)],
        );
        let bytes = fs::read(&plain).unwrap();
        let mut out = ruzstd::encoding::compress_to_vec(
            &bytes[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let last = out.len() - 1;
        out[last] ^= 0xff;
        let image = fixture.dir.path().join("image.tar.zst");
        fs::write(&image, out).unwrap();
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "keep").unwrap();
        let request = fixture
            .request
            .clone()
            .with_root_preparation(RootPreparation::Clean)
            .with_preinstall_image(&image)
            .unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "keep");
    }

    #[test]
    fn multiline_diagnostic_preserved_in_verdict_and_summarized_in_stage() {
        let fixture = make_fixture();
        let mut state = RunState::new();
        let verdict = state.finish_failure(
            &fixture.request,
            Stage::Build,
            Failure::new(ErrorKind::Recipe, "first line\nsecond line\nthird line"),
            Some(1),
        );
        assert_eq!(
            verdict.diagnostic(),
            Some("first line\nsecond line\nthird line")
        );
        let build = verdict
            .stages()
            .iter()
            .find(|stage| stage.stage().known() == Some(Stage::Build))
            .unwrap();
        assert_eq!(build.message(), Some("first line (+2 more lines)"));
    }

    #[test]
    fn manifest_conversion_drop_fails_naming_artifact() {
        let manifest = crate::artifacts::Manifest {
            version: 1,
            backend: "fake".into(),
            artifacts: vec![crate::artifacts::Artifact {
                path: "OTHER/pkg.fake".into(),
                kind: "fake-artifact".into(),
                size: 1,
                sha256: "not-a-digest".into(),
            }],
        };
        let (contract, failure) = contract_manifest(&manifest, true);
        assert!(!contract.is_complete());
        let failure = failure.expect("dropped artifact must fail conversion");
        assert!(failure.diagnostic.contains("OTHER/pkg.fake"), "{failure:?}");
    }

    #[test]
    fn unchanged_requires_exact_full_set() {
        let fixture = make_fixture();
        let oldpackages = fixture.dir.path().join("oldpackages");
        fs::create_dir_all(&oldpackages).unwrap();
        // Previous set is a superset of the produced set.
        fs::write(oldpackages.join("pkg.fake"), b"artifact").unwrap();
        fs::write(oldpackages.join("extra.fake"), b"extra").unwrap();
        let request = fixture
            .request
            .clone()
            .with_oldpackages_dir(oldpackages)
            .unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        assert!(!verdict.unchanged());
    }

    struct EmptyInstallBackend(FakeBackend);

    impl RecipeBackend for EmptyInstallBackend {
        fn id(&self) -> &'static str {
            self.0.id()
        }
        fn recipe_patterns(&self) -> &'static [&'static str] {
            self.0.recipe_patterns()
        }
        fn capabilities(&self) -> &'static [&'static str] {
            self.0.capabilities()
        }
        fn execution_modes(&self) -> &'static [ExecutionMode] {
            self.0.execution_modes()
        }
        fn claimed(&self) -> &'static [Claimed] {
            self.0.claimed()
        }
        fn distro_setting_keys(&self) -> &'static [&'static str] {
            self.0.distro_setting_keys()
        }
        fn supported_request_fields(&self) -> &'static [&'static str] {
            self.0.supported_request_fields()
        }
        fn supported_dependency_flags(&self) -> &'static [&'static str] {
            self.0.supported_dependency_flags()
        }
        fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
            self.0.declare(request)
        }
        fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
            Ok(self
                .0
                .plan(context)?
                .with_install(InstallPlan::new(Vec::new()).unwrap()))
        }
    }

    fn mutants_stage_message(verdict: &crate::contract::Verdict, stage: Stage) -> Option<&str> {
        verdict
            .stages()
            .iter()
            .find(|result| result.stage().known() == Some(stage))
            .and_then(|result| result.message())
    }

    #[test]
    fn mutants_install_skip_reasons_are_exact() {
        // Declaration-less installs the caller-resolved closure:
        // the plan's install and scriptlet steps run, and only an
        // empty install plan skips (covered below).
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
        assert_eq!(executor.ran, ["install", "scriptlets", "build"]);
        assert_eq!(mutants_stage_message(&verdict, Stage::Install), None);
        assert_eq!(mutants_stage_message(&verdict, Stage::Scriptlet), None);
        // Reuse and reuse-topdir skip install on a prepared root.
        for preparation in [RootPreparation::Reuse, RootPreparation::ReuseTopdir] {
            let fixture = make_fixture();
            let root = fixture.request.root_layout().root().to_owned();
            for directory in ["SOURCES", "BUILD", "OTHER", "RPMS", "SRPMS", "home/abuild"] {
                fs::create_dir_all(root.join(directory)).unwrap();
            }
            let request = fixture.request.clone().with_root_preparation(preparation);
            let mut executor = make_executor(&fixture, Behavior::Success);
            let verdict = run(
                &request,
                &registry(FakeBackend::new(Behavior::Success)),
                &mut executor,
            );
            assert_eq!(
                verdict.outcome(),
                Outcome::Success,
                "{preparation:?} {verdict:?}"
            );
            assert_eq!(executor.ran, ["build"], "{preparation:?}");
            assert_eq!(
                mutants_stage_message(&verdict, Stage::Install),
                Some("root preparation reuses the installed root"),
                "{preparation:?}"
            );
        }
        // Empty install plan in engine-root mode.
        let fixture = make_fixture();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let mut registry = Registry::new();
        registry
            .register(Box::new(EmptyInstallBackend(FakeBackend::new(
                Behavior::Success,
            ))))
            .unwrap();
        let verdict = run(&fixture.request, &registry, &mut executor);
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
        assert_eq!(executor.ran, ["build"]);
        assert_eq!(
            mutants_stage_message(&verdict, Stage::Install),
            Some("no install steps")
        );
        assert_eq!(
            mutants_stage_message(&verdict, Stage::Scriptlet),
            Some("no install steps")
        );
    }

    #[test]
    fn mutants_reuse_topdir_missing_root_refuses() {
        let fixture = make_fixture();
        let request = fixture
            .request
            .clone()
            .with_root_preparation(RootPreparation::ReuseTopdir);
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(
            verdict.diagnostic().unwrap().contains("does not exist"),
            "{verdict:?}"
        );
        assert!(executor.ran.is_empty());
        // Init preparation creates a missing root instead.
        let fixture = make_fixture();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &fixture.request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Success, "{verdict:?}");
    }

    #[test]
    fn mutants_run_state_durations_and_stage_marks() {
        let mut state = RunState::new();
        assert_eq!(state.stage_duration(Stage::Build), Duration::ZERO);
        state.add_duration(Stage::Build, Duration::from_millis(30));
        state.add_duration(Stage::Build, Duration::from_millis(12));
        assert_eq!(
            state.stage_duration(Stage::Build),
            Duration::from_millis(42)
        );
        assert_eq!(state.stage_duration(Stage::Init), Duration::ZERO);
        state.mark_skipped(Stage::Install, "no install steps");
        let skipped = &state.stages[&Stage::Install];
        assert_eq!(skipped.outcome(), StageOutcome::Skipped);
        assert_eq!(skipped.message(), Some("no install steps"));
        // A zero exit code is not a failure exit code.
        state.mark_failed(Stage::Build, Some(0), "boom");
        assert_eq!(state.stages[&Stage::Build].exit_code(), None);
        state.mark_failed(Stage::Build, Some(7), "boom");
        assert_eq!(state.stages[&Stage::Build].exit_code(), Some(7));
        assert_eq!(
            state.stages[&Stage::Build].duration_ms(),
            42,
            "failed stage carries the recorded duration"
        );
    }

    #[test]
    fn mutants_mark_stages_before_failed_stage() {
        let fixture = make_fixture();
        let backend = FakeBackend::new(Behavior::Success);
        let plan = backend
            .plan(&PlanContext::new(
                &fixture.request,
                ExecutionMode::EngineRoot,
            ))
            .unwrap();
        // Scriptlet failure: init succeeded, install succeeded
        // (the plan has bulk install steps).
        let mut state = RunState::new();
        state.mark_stages_before(Stage::Scriptlet, &plan);
        assert_eq!(
            state.stages[&Stage::Init].outcome(),
            StageOutcome::Succeeded
        );
        assert_eq!(
            state.stages[&Stage::Install].outcome(),
            StageOutcome::Succeeded
        );
        // Install failure: only init is marked.
        let mut state = RunState::new();
        state.mark_stages_before(Stage::Install, &plan);
        assert_eq!(
            state.stages[&Stage::Init].outcome(),
            StageOutcome::Succeeded
        );
        assert!(!state.stages.contains_key(&Stage::Install));
        // Init failure: nothing before it is marked.
        let mut state = RunState::new();
        state.mark_stages_before(Stage::Init, &plan);
        assert!(state.stages.is_empty(), "{:?}", state.stages.keys());
        // Already-marked stages are not overwritten.
        let mut state = RunState::new();
        state.mark_skipped(Stage::Init, "already");
        state.mark_skipped(Stage::Install, "already");
        state.mark_stages_before(Stage::Scriptlet, &plan);
        assert_eq!(state.stages[&Stage::Init].message(), Some("already"));
        assert_eq!(state.stages[&Stage::Install].message(), Some("already"));
        // A plan without bulk install steps marks install skipped.
        let empty = EmptyInstallBackend(FakeBackend::new(Behavior::Success));
        let plan = empty
            .plan(&PlanContext::new(
                &fixture.request,
                ExecutionMode::EngineRoot,
            ))
            .unwrap();
        let mut state = RunState::new();
        state.mark_stages_before(Stage::Scriptlet, &plan);
        assert_eq!(
            state.stages[&Stage::Install].outcome(),
            StageOutcome::Skipped
        );
        assert_eq!(
            state.stages[&Stage::Install].message(),
            Some("no bulk install steps")
        );
    }

    #[test]
    fn mutants_deadline_and_check_deadline() {
        let fixture = make_fixture();
        let state = RunState::new();
        assert_eq!(state.deadline(&fixture.request), None);
        let timed = fixture
            .request
            .clone()
            .with_timeout_secs(NonZeroU64::new(3600).unwrap());
        let deadline = state.deadline(&timed).expect("deadline is set");
        assert!(deadline > state.started);
        assert!(state.check_deadline(&timed, Stage::Build).is_ok());
        assert!(state.check_deadline(&fixture.request, Stage::Build).is_ok());
        // An elapsed timeout refuses as caller with a retry hint.
        let mut state = RunState::new();
        state.started = Instant::now() - Duration::from_secs(10);
        let short = fixture
            .request
            .clone()
            .with_timeout_secs(NonZeroU64::new(1).unwrap());
        let error = state.check_deadline(&short, Stage::Build).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Caller);
        assert_eq!(error.retry, RetryHint::Retry);
        assert!(error.diagnostic.contains("timed out after 1s"), "{error:?}");
        // No timeout never expires, however long the run.
        assert!(state.check_deadline(&fixture.request, Stage::Build).is_ok());
    }

    #[test]
    fn mutants_counters_normalize_names() {
        let mut state = RunState::new();
        state.metrics.increment("engine.run.ok");
        state
            .metrics
            .record("stage.build", Duration::from_millis(5));
        state.metrics.increment("bad name");
        // A colliding variant recorded before the canonical
        // spelling, an empty name, and an over-long name:
        // every aggregate reaches the verdict counters
        // under a bounded identifier, none folded into
        // engine.counter_error.
        state.metrics.increment("builds.demo ok");
        state.metrics.increment("builds.demo_ok");
        state.metrics.increment("builds.demo_ok");
        state.metrics.increment("");
        state
            .metrics
            .increment(&format!("builds.{}.ok", "a".repeat(200)));
        let counters = state.counters();
        assert_eq!(counters.len(), 7, "{counters:?}");
        assert!(
            counters
                .iter()
                .any(|counter| counter.name() == "engine.run.ok" && counter.count() == 1),
            "{counters:?}"
        );
        assert!(
            counters
                .iter()
                .any(|counter| counter.name().starts_with("bad_name.x") && counter.count() == 1),
            "{counters:?}"
        );
        assert!(
            counters
                .iter()
                .any(|counter| counter.name() == "builds.demo_ok" && counter.count() == 2),
            "{counters:?}"
        );
        assert!(
            counters.iter().any(|counter| {
                counter.name().starts_with("builds.demo_ok.x") && counter.count() == 1
            }),
            "{counters:?}"
        );
        assert!(
            counters.iter().all(|counter| counter.name().len() <= 128),
            "{counters:?}"
        );
        assert!(
            !counters
                .iter()
                .any(|counter| counter.name() == "engine.counter_error"),
            "{counters:?}"
        );
    }

    #[test]
    fn mutants_stage_results_fill_unmarked_stages() {
        let mut state = RunState::new();
        state.mark_succeeded(Stage::Init);
        state.mark_failed(Stage::Build, Some(1), "boom");
        let results = state.stage_results(Some(Stage::Build));
        let message = |stage: Stage| {
            results
                .iter()
                .find(|result| result.stage().known() == Some(stage))
                .and_then(|result| result.message().map(str::to_owned))
        };
        assert_eq!(message(Stage::Install).as_deref(), Some("not run"));
        assert_eq!(message(Stage::Scriptlet).as_deref(), Some("not run"));
        assert_eq!(
            message(Stage::Artifacts).as_deref(),
            Some("not run: build failed")
        );
        // Without a failure every unmarked stage is plain not-run.
        let mut state = RunState::new();
        let results = state.stage_results(None);
        assert!(
            results
                .iter()
                .all(|result| result.message() == Some("not run")),
            "{results:?}"
        );
        // The failed stage itself, unmarked, is plain not-run.
        let mut state = RunState::new();
        let results = state.stage_results(Some(Stage::Install));
        let by_stage = |stage: Stage| {
            results
                .iter()
                .find(|result| result.stage().known() == Some(stage))
                .and_then(|result| result.message().map(str::to_owned))
        };
        assert_eq!(by_stage(Stage::Init).as_deref(), Some("not run"));
        assert_eq!(by_stage(Stage::Install).as_deref(), Some("not run"));
        assert_eq!(
            by_stage(Stage::Scriptlet).as_deref(),
            Some("not run: install failed")
        );
        assert_eq!(
            by_stage(Stage::Artifacts).as_deref(),
            Some("not run: install failed")
        );
    }

    #[cfg(unix)]
    #[test]
    fn reuse_prepare_keeps_planned_tmp_shared_mode() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = make_fixture();
        let root = fixture.dir.path().join("reuse-root");
        fs::create_dir_all(root.join("tmp")).unwrap();
        fs::set_permissions(root.join("tmp"), fs::Permissions::from_mode(0o1777)).unwrap();
        let request = BuildRequest::new(
            None,
            "pkg.fake",
            fixture.request.sources(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(&root)
                .unwrap()
                .with_home("tmp/abuild")
                .unwrap(),
        )
        .unwrap()
        .with_root_preparation(RootPreparation::Reuse);
        let plan = mutants_plan(Vec::new(), Vec::new(), Vec::new());
        let mut state = RunState::new();
        prepare_root(&request, ExecutionMode::EngineRoot, &plan, &mut state).unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode_of(&root.join("tmp")), 0o1777);
        assert_eq!(mode_of(&root.join("tmp/abuild")), 0o755);
    }

    #[cfg(unix)]
    #[test]
    fn prepare_keeps_var_tmp_private_and_sanitizes_unconfigured_shm() {
        use std::os::unix::fs::PermissionsExt;
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        // Home `var/tmp/abuild`: the runner plans `var/tmp`
        // as an ordinary parent, so a private existing
        // `var/tmp` stays private instead of being forced
        // to the shared 0o1777.
        let fixture = make_fixture();
        let root = fixture.dir.path().join("var-tmp-root");
        fs::create_dir_all(root.join("var/tmp")).unwrap();
        fs::set_permissions(root.join("var/tmp"), fs::Permissions::from_mode(0o700)).unwrap();
        let request = BuildRequest::new(
            None,
            "pkg.fake",
            fixture.request.sources(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(&root)
                .unwrap()
                .with_home("var/tmp/abuild")
                .unwrap(),
        )
        .unwrap()
        .with_root_preparation(RootPreparation::Reuse);
        let plan = mutants_plan(Vec::new(), Vec::new(), Vec::new());
        let mut state = RunState::new();
        prepare_root(&request, ExecutionMode::EngineRoot, &plan, &mut state).unwrap();
        assert_eq!(mode_of(&root.join("var/tmp")), 0o700);
        assert_eq!(mode_of(&root.join("var/tmp/abuild")), 0o755);
        // The engine carries no shm configuration, so a
        // `run/myshm` at 0o1777 is not the actual planned
        // shared directory here: traversal sanitizes it
        // instead of leaving it world-writable.
        let fixture = make_fixture();
        let root = fixture.dir.path().join("myshm-root");
        fs::create_dir_all(root.join("run/myshm")).unwrap();
        fs::set_permissions(root.join("run/myshm"), fs::Permissions::from_mode(0o1777)).unwrap();
        let request = BuildRequest::new(
            None,
            "pkg.fake",
            fixture.request.sources(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(&root)
                .unwrap()
                .with_home("run/myshm/abuild")
                .unwrap(),
        )
        .unwrap()
        .with_root_preparation(RootPreparation::Reuse);
        let plan = mutants_plan(Vec::new(), Vec::new(), Vec::new());
        let mut state = RunState::new();
        prepare_root(&request, ExecutionMode::EngineRoot, &plan, &mut state).unwrap();
        assert_eq!(mode_of(&root.join("run/myshm")), 0o755);
        assert_eq!(mode_of(&root.join("run/myshm/abuild")), 0o755);
    }

    #[test]
    fn mutants_write_log_creates_parents_and_replaces_hardlinked_name() {
        let fixture = make_fixture();
        let mut state = RunState::new();
        state.log("first line");
        // No log path: nothing written, no error.
        let bare = BuildRequest::new(
            None,
            "pkg.fake",
            fixture.request.sources(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            fixture.request.root_layout().clone(),
        )
        .unwrap();
        assert_eq!(state.write_log(&bare).unwrap(), None);
        let log_path = fixture.dir.path().join("nested/dir/build.log");
        let request = fixture.request.clone().with_log_path(&log_path).unwrap();
        assert_eq!(state.write_log(&request).unwrap(), Some(log_path.clone()));
        let content = fs::read_to_string(&log_path).unwrap();
        assert!(content.contains("first line"), "{content}");
        assert!(content.ends_with('\n'), "{content:?}");
        // A hardlinked log target is replaced by rename
        // publish, so the other name keeps the old content.
        #[cfg(unix)]
        {
            let other = fixture.dir.path().join("other.log");
            fs::hard_link(&log_path, &other).unwrap();
            state.log("second line");
            state.write_log(&request).unwrap();
            assert!(
                fs::read_to_string(&log_path)
                    .unwrap()
                    .contains("second line")
            );
            assert!(!fs::read_to_string(&other).unwrap().contains("second line"));
            // A pre-existing special-bit log does not keep its
            // special bits through the rewrite.
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&log_path, fs::Permissions::from_mode(0o4755)).unwrap();
            state.write_log(&request).unwrap();
            let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode & 0o7000, 0, "{mode:o}");
            // A restrictive existing log is never widened:
            // the OBS private temp file stays 0o600, and a
            // group-readable log keeps exactly that.
            for before in [0o600, 0o640] {
                fs::set_permissions(&log_path, fs::Permissions::from_mode(before)).unwrap();
                state.write_log(&request).unwrap();
                let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o7777;
                assert_eq!(mode, before, "{before:o}");
            }
            // A multiply-linked existing log keeps its mode:
            // the rename publish replaces this name only, the
            // other name keeps the old content, and the mode
            // derives from the still-existing log.
            fs::set_permissions(&log_path, fs::Permissions::from_mode(0o640)).unwrap();
            let other_multi = fixture.dir.path().join("other-multi.log");
            fs::hard_link(&log_path, &other_multi).unwrap();
            state.log("third line");
            state.write_log(&request).unwrap();
            let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o640);
            assert!(
                fs::read_to_string(&log_path)
                    .unwrap()
                    .contains("third line")
            );
            assert!(
                !fs::read_to_string(&other_multi)
                    .unwrap()
                    .contains("third line")
            );
            // A symlink or FIFO log destination refuses and
            // survives: rename publish must not destroy the
            // caller's link or pipe.
            let link_log = fixture.dir.path().join("link.log");
            std::os::unix::fs::symlink(&log_path, &link_log).unwrap();
            let link_request = fixture.request.clone().with_log_path(&link_log).unwrap();
            assert!(state.write_log(&link_request).is_err());
            assert!(
                fs::symlink_metadata(&link_log)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            let fifo_log = fixture.dir.path().join("fifo.log");
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&fifo_log)
                    .status()
                    .unwrap()
                    .success()
            );
            let fifo_request = fixture.request.clone().with_log_path(&fifo_log).unwrap();
            assert!(state.write_log(&fifo_request).is_err());
            assert!(!fs::symlink_metadata(&fifo_log).unwrap().is_file());
            // A new log keeps private creation permissions.
            let fresh_log = fixture.dir.path().join("fresh.log");
            let fresh_request = fixture.request.clone().with_log_path(&fresh_log).unwrap();
            state.write_log(&fresh_request).unwrap();
            let mode = fs::metadata(&fresh_log).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn mutants_write_log_relative_path_without_parent() {
        // A bare log filename resolves against the process working
        // directory, so the write runs in a child test process whose
        // working directory is a test-owned tempdir. The parent and
        // parallel tests keep their working directory, and nothing
        // is written into the crate source directory.
        if std::env::var_os("BUILDCRAB_RELATIVE_LOG_CHILD").is_none() {
            let dir = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("engine::tests::mutants_write_log_relative_path_without_parent")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("BUILDCRAB_RELATIVE_LOG_CHILD", "1")
                .current_dir(dir.path())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child failed: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            // libtest exits 0 when `--exact` selects zero
            // tests, so the exit status alone would let a
            // rename silently skip the child assertions:
            // the summary must report the one selected
            // test ran.
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
                "child selected no test: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let written = fs::read_to_string(dir.path().join("build.log")).unwrap();
            assert!(written.contains("relative log"), "{written}");
            return;
        }
        let fixture = make_fixture();
        let request = fixture
            .request
            .clone()
            .with_log_path(PathBuf::from("build.log"))
            .unwrap();
        let mut state = RunState::new();
        state.log("relative log");
        assert_eq!(
            state.write_log(&request).unwrap(),
            Some(PathBuf::from("build.log"))
        );
        let written = fs::read_to_string("build.log").unwrap();
        assert!(written.contains("relative log"), "{written}");
    }

    #[test]
    fn mutants_finish_failure_retry_and_init_duration() {
        let fixture = make_fixture();
        // Retry hints survive only on engine/caller failures.
        let mut state = RunState::new();
        let verdict = state.finish_failure(
            &fixture.request,
            Stage::Build,
            Failure::new(ErrorKind::Recipe, "recipe boom").with_retry(RetryHint::Retry),
            Some(3),
        );
        assert_eq!(verdict.retry(), RetryHint::None, "{verdict:?}");
        assert!(
            state.log.iter().any(|line| line.contains("dropped")),
            "{:?}",
            state.log
        );
        let mut state = RunState::new();
        let verdict = state.finish_failure(
            &fixture.request,
            Stage::Build,
            Failure::engine("engine boom").with_retry(RetryHint::RetryOtherHost),
            None,
        );
        assert_eq!(verdict.retry(), RetryHint::RetryOtherHost, "{verdict:?}");
        let mut state = RunState::new();
        let verdict = state.finish_failure(
            &fixture.request,
            Stage::Build,
            Failure::new(ErrorKind::Recipe, "recipe boom"),
            None,
        );
        assert_eq!(verdict.retry(), RetryHint::None);
        assert!(
            !state.log.iter().any(|line| line.contains("dropped")),
            "{:?}",
            state.log
        );
        // Init failure records the init stage duration counter;
        // a later-stage failure does not invent one.
        let mut state = RunState::new();
        state.started = Instant::now() - Duration::from_secs(2);
        let verdict = state.finish_failure(
            &fixture.request,
            Stage::Init,
            Failure::unsupported("nope"),
            None,
        );
        assert!(
            verdict
                .counters()
                .iter()
                .any(|counter| counter.name() == "stage.init"),
            "{verdict:?}"
        );
        let init = verdict
            .stages()
            .iter()
            .find(|result| result.stage().known() == Some(Stage::Init))
            .unwrap();
        assert!(init.duration_ms() >= 2000, "{init:?}");
        let mut state = RunState::new();
        state.started = Instant::now() - Duration::from_secs(2);
        let verdict = state.finish_failure(
            &fixture.request,
            Stage::Build,
            Failure::new(ErrorKind::Recipe, "boom"),
            Some(1),
        );
        assert!(
            !verdict
                .counters()
                .iter()
                .any(|counter| counter.name() == "stage.init"),
            "{verdict:?}"
        );
    }

    #[test]
    fn mutants_classify_step_error_logs_output_only_when_present() {
        let backend = FakeBackend::new(Behavior::Success);
        let make_error = |output: &str| crate::install::StepsError::StepFailed {
            step_id: "build".into(),
            stage: Stage::Build,
            phase: None,
            exit_code: Some(2),
            signal: None,
            output: output.into(),
            timed_out: false,
            completed: Vec::new(),
        };
        let mut state = RunState::new();
        let failure = classify_step_error(&backend, make_error("compiler said no\n"), &mut state);
        assert_eq!(failure.exit_code, Some(2));
        assert!(
            state
                .log
                .iter()
                .any(|line| line.contains("compiler said no")),
            "{:?}",
            state.log
        );
        let mut state = RunState::new();
        classify_step_error(&backend, make_error(""), &mut state);
        assert!(state.log.is_empty(), "{:?}", state.log);
    }

    fn mutants_plan(
        staging: Vec<StagingEntry>,
        config_files: Vec<ConfigFile>,
        directories: Vec<PathBuf>,
    ) -> BuildPlan {
        BuildPlan::new(
            Declaration {
                inputs: Vec::new(),
                dependencies: Vec::new(),
                outputs: vec![Output {
                    name: "pkg".into(),
                    kind: "fake-artifact".into(),
                    name_is_placeholder: false,
                }],
                ..Default::default()
            },
            ExecutionMode::EngineRoot,
        )
        .with_staging(staging)
        .with_config_files(config_files)
        .with_directories(directories)
    }

    fn mutants_staging(destination: &str) -> StagingEntry {
        StagingEntry {
            label: "input".into(),
            source: StagingSource::File(PathBuf::from("pkg.fake")),
            destination: PathBuf::from(destination),
        }
    }

    fn mutants_config(path: &str) -> ConfigFile {
        ConfigFile {
            path: PathBuf::from(path),
            contents: "key=value\n".into(),
            mode: 0o644,
        }
    }

    #[test]
    fn mutants_validate_plan_materialized_mismatch() {
        // A materialized input no declared URL names refuses.
        let fixture = make_fixture();
        let extra = fixture.dir.path().join("extra.txt");
        fs::write(&extra, "extra\n").unwrap();
        let request = fixture
            .request
            .clone()
            .with_materialized_inputs(vec![
                MaterializedInput::new(URL, fixture.dir.path().join("input.txt")).unwrap(),
                MaterializedInput::new("https://example.org/other.txt", extra).unwrap(),
            ])
            .unwrap();
        let mut executor = make_executor(&fixture, Behavior::Success);
        let verdict = run(
            &request,
            &registry(FakeBackend::new(Behavior::Success)),
            &mut executor,
        );
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert!(
            verdict
                .diagnostic()
                .unwrap()
                .contains("does not match any declared URL"),
            "{verdict:?}"
        );
        assert!(executor.ran.is_empty());
    }

    #[test]
    fn mutants_staging_reserved_sccache_paths_refuse() {
        let fixture = make_fixture();
        let reserved = [
            crate::sccache::STAGED_ARCHIVE.to_owned(),
            crate::sccache::VALID_SENTINEL.to_owned(),
            crate::sccache::NAMES_TMP.to_owned(),
            format!("OTHER/{}", crate::sccache::ARCHIVE_NAME),
            format!("OTHER/{}.tmp", crate::sccache::ARCHIVE_NAME),
        ];
        for path in &reserved {
            // Exact, under, and ancestor destinations all refuse
            // for staging and for config files.
            for destination in [
                path.clone(),
                format!("{path}/child"),
                Path::new(path)
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .map(|parent| parent.to_string_lossy().into_owned())
                    .unwrap_or_else(|| ".sccache".to_owned()),
            ] {
                if destination == ".sccache" && !path.contains('/') {
                    // Ancestor of a top-level reserved name is the
                    // root itself, not representable here; the
                    // OTHER/ archive covers the ancestor shape.
                    continue;
                }
                let plan = mutants_plan(vec![mutants_staging(&destination)], vec![], vec![]);
                let error = validate_staging_destinations(&fixture.request, &plan).unwrap_err();
                assert!(
                    error.diagnostic.contains("reserved sccache"),
                    "{destination}: {error:?}"
                );
                let plan = mutants_plan(vec![], vec![mutants_config(&destination)], vec![]);
                let error = validate_staging_destinations(&fixture.request, &plan).unwrap_err();
                assert!(
                    error.diagnostic.contains("reserved sccache"),
                    "config {destination}: {error:?}"
                );
            }
            // A plan directory at or under a reserved name refuses;
            // an ancestor directory is ordinary.
            for directory in [path.clone(), format!("{path}/child")] {
                let plan = mutants_plan(vec![], vec![], vec![PathBuf::from(&directory)]);
                let error = validate_staging_destinations(&fixture.request, &plan).unwrap_err();
                assert!(
                    error.diagnostic.contains("reserved sccache"),
                    "directory {directory}: {error:?}"
                );
            }
        }
        let plan = mutants_plan(vec![], vec![], vec![PathBuf::from("OTHER")]);
        assert!(validate_staging_destinations(&fixture.request, &plan).is_ok());
        let plan = mutants_plan(
            vec![mutants_staging("etc/input.txt")],
            vec![mutants_config("etc/fake.conf")],
            vec![PathBuf::from("etc")],
        );
        assert!(validate_staging_destinations(&fixture.request, &plan).is_ok());
    }

    #[test]
    fn mutants_staging_source_tree_reserved_destinations() {
        // Layout other nested under sources: a source file whose
        // staged destination sits under the reserved archive
        // name refuses; the exact reserved file shape is allowed.
        let make_request = |fixture: &Fixture| {
            let layout = RootLayout::new(fixture.request.root_layout().root())
                .unwrap()
                .with_other("SOURCES/other")
                .unwrap();
            BuildRequest::new(
                None,
                "pkg.fake",
                fixture.request.sources(),
                "x86_64",
                DistroConfig::new("example").unwrap(),
                layout,
            )
            .unwrap()
        };
        let archive = crate::sccache::ARCHIVE_NAME;
        // Under the reserved name.
        let fixture = make_fixture();
        let nested = fixture.request.sources().join(format!("other/{archive}"));
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("child"), "x").unwrap();
        let error = validate_staging_destinations(
            &make_request(&fixture),
            &mutants_plan(vec![], vec![], vec![]),
        )
        .unwrap_err();
        assert!(error.diagnostic.contains("reserved"), "{error:?}");
        // Exact reserved name as a plain file: allowed.
        let fixture = make_fixture();
        let other = fixture.request.sources().join("other");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join(archive), "x").unwrap();
        assert!(
            validate_staging_destinations(
                &make_request(&fixture),
                &mutants_plan(vec![], vec![], vec![])
            )
            .is_ok()
        );
        // Exact reserved name as a directory: refused.
        let fixture = make_fixture();
        fs::create_dir_all(fixture.request.sources().join(format!("other/{archive}"))).unwrap();
        let error = validate_staging_destinations(
            &make_request(&fixture),
            &mutants_plan(vec![], vec![], vec![]),
        )
        .unwrap_err();
        assert!(error.diagnostic.contains("reserved"), "{error:?}");
        // Disjoint sources/other: the same source shape is not
        // scanned for reserved destinations.
        let fixture = make_fixture();
        let nested = fixture.request.sources().join(format!("other/{archive}"));
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("child"), "x").unwrap();
        assert!(
            validate_staging_destinations(&fixture.request, &mutants_plan(vec![], vec![], vec![]))
                .is_ok()
        );
    }

    #[cfg(unix)]
    #[test]
    fn mutants_staging_source_tree_unreadable_subtree_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = make_fixture();
        let locked = fixture.request.sources().join("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let layout = RootLayout::new(fixture.request.root_layout().root())
            .unwrap()
            .with_other("SOURCES/other")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "pkg.fake",
            fixture.request.sources(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap();
        let result = validate_staging_destinations(&request, &mutants_plan(vec![], vec![], vec![]));
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        // A privileged process reads a mode-000 directory,
        // so the refusal is permission-dependent.
        if !running_as_root(fixture.dir.path()) {
            let error = result.unwrap_err();
            assert!(error.diagnostic.contains("locked"), "{error:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn mutants_staging_source_tree_reserved_symlink_refuses() {
        let fixture = make_fixture();
        let other = fixture.request.sources().join("other");
        fs::create_dir_all(&other).unwrap();
        let target = fixture.dir.path().join("target");
        fs::write(&target, "x").unwrap();
        std::os::unix::fs::symlink(&target, other.join(crate::sccache::ARCHIVE_NAME)).unwrap();
        let layout = RootLayout::new(fixture.request.root_layout().root())
            .unwrap()
            .with_other("SOURCES/other")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "pkg.fake",
            fixture.request.sources(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap();
        let error = validate_staging_destinations(&request, &mutants_plan(vec![], vec![], vec![]))
            .unwrap_err();
        assert!(error.diagnostic.contains("reserved"), "{error:?}");
    }

    #[test]
    fn mutants_staging_destination_collisions() {
        let fixture = make_fixture();
        let check = |plan: &BuildPlan| validate_staging_destinations(&fixture.request, plan);
        // Layout directory exact and ancestor destinations.
        for destination in ["SOURCES", "BUILD", "OTHER", "RPMS", "SRPMS", "home/abuild"] {
            let plan = mutants_plan(vec![mutants_staging(destination)], vec![], vec![]);
            assert!(check(&plan).is_err(), "{destination}");
        }
        // A destination under a layout directory is ordinary.
        let plan = mutants_plan(vec![mutants_staging("BUILD/output.txt")], vec![], vec![]);
        assert!(check(&plan).is_ok());
        // Dependency staging tree and the dependency path itself,
        // under it, and its ancestor.
        for destination in [
            "deps",
            "deps/child",
            "deps/0-compiler.pkg",
            "deps/0-compiler.pkg/child",
        ] {
            let plan = mutants_plan(vec![mutants_staging(destination)], vec![], vec![]);
            let error = check(&plan).unwrap_err();
            assert!(
                error.diagnostic.contains("dependency"),
                "{destination}: {error:?}"
            );
        }
        // Config destinations get the same checks.
        let plan = mutants_plan(vec![], vec![mutants_config("deps/evil")], vec![]);
        assert!(check(&plan).is_err());
        let plan = mutants_plan(vec![], vec![mutants_config("SOURCES")], vec![]);
        assert!(check(&plan).is_err());
        // Staging over a staged source file refuses unless the
        // staging source is that same file.
        let plan = mutants_plan(vec![mutants_staging("SOURCES/pkg.fake")], vec![], vec![]);
        assert!(check(&plan).is_ok(), "identity staging is allowed");
        let mut entry = mutants_staging("SOURCES/pkg.fake");
        entry.source = StagingSource::Materialized(URL.into());
        let plan = mutants_plan(vec![entry], vec![], vec![]);
        let error = check(&plan).unwrap_err();
        assert!(error.diagnostic.contains("overwrite"), "{error:?}");
        let plan = mutants_plan(vec![], vec![mutants_config("SOURCES/pkg.fake")], vec![]);
        assert!(check(&plan).is_err());
        // A destination under an existing source file refuses
        // (config destinations have no identity exception).
        let plan = mutants_plan(
            vec![],
            vec![mutants_config("SOURCES/pkg.fake/child")],
            vec![],
        );
        assert!(check(&plan).is_err());
        // A destination naming an existing source directory
        // refuses for staging; under it is ordinary.
        fs::create_dir_all(fixture.request.sources().join("subdir")).unwrap();
        let plan = mutants_plan(vec![mutants_staging("SOURCES/subdir")], vec![], vec![]);
        assert!(check(&plan).is_err());
        let plan = mutants_plan(
            vec![mutants_staging("SOURCES/subdir/new.txt")],
            vec![],
            vec![],
        );
        assert!(check(&plan).is_ok());
        // An ancestor of a nested layout directory refuses.
        let nested_layout = RootLayout::new(fixture.request.root_layout().root())
            .unwrap()
            .with_sources("tree/sources")
            .unwrap()
            .with_build("tree/build")
            .unwrap();
        let nested_request = BuildRequest::new(
            None,
            "pkg.fake",
            fixture.request.sources(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            nested_layout,
        )
        .unwrap();
        let plan = mutants_plan(vec![mutants_staging("tree")], vec![], vec![]);
        assert!(validate_staging_destinations(&nested_request, &plan).is_err());
        let plan = mutants_plan(vec![mutants_staging("tree/other.txt")], vec![], vec![]);
        assert!(validate_staging_destinations(&nested_request, &plan).is_ok());
        // Caller log path inside the root collides by host path.
        let root = fixture.request.root_layout().root().to_owned();
        let request = fixture
            .request
            .clone()
            .with_log_path(root.join("etc/fake.conf"))
            .unwrap();
        let plan = mutants_plan(vec![], vec![mutants_config("etc/fake.conf")], vec![]);
        let error = validate_staging_destinations(&request, &plan).unwrap_err();
        assert!(error.diagnostic.contains("log path"), "{error:?}");
        let plan = mutants_plan(vec![], vec![mutants_config("etc/other.conf")], vec![]);
        assert!(validate_staging_destinations(&request, &plan).is_ok());
    }

    #[test]
    fn mutants_plan_directory_collisions() {
        let fixture = make_fixture();
        let check = |directories: Vec<PathBuf>| {
            validate_staging_destinations(
                &fixture.request,
                &mutants_plan(vec![], vec![], directories),
            )
        };
        // The deps directory itself is allowed, under it refuses.
        assert!(check(vec![PathBuf::from("deps")]).is_ok());
        assert!(check(vec![PathBuf::from("deps/child")]).is_err());
        // The dependency staging path and under it refuse; an
        // ancestor of it (deps) is the allowed case above.
        assert!(check(vec![PathBuf::from("deps/0-compiler.pkg")]).is_err());
        assert!(check(vec![PathBuf::from("deps/0-compiler.pkg/child")]).is_err());
        // A plan directory naming an existing source directory is
        // the same directory; naming a source file refuses, as
        // does sitting under a source file.
        fs::create_dir_all(fixture.request.sources().join("subdir")).unwrap();
        assert!(check(vec![PathBuf::from("SOURCES/subdir")]).is_ok());
        assert!(check(vec![PathBuf::from("SOURCES/pkg.fake")]).is_err());
        assert!(check(vec![PathBuf::from("SOURCES/pkg.fake/child")]).is_err());
        assert!(check(vec![PathBuf::from("SOURCES/newdir")]).is_ok());
        assert!(check(vec![PathBuf::from("etc")]).is_ok());
    }

    #[test]
    fn mutants_validate_caller_file_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "x").unwrap();
        assert!(validate_caller_file("dependency", &file).is_ok());
        let error = validate_caller_file("dependency", dir.path()).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidRequest);
        assert!(error.diagnostic.contains("not a regular file"), "{error:?}");
        let error = validate_caller_file("dependency", &dir.path().join("missing")).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidRequest);
        assert!(error.diagnostic.contains("does not exist"), "{error:?}");
        // A path through a regular file is a stat error, not a
        // missing file. Windows reports it as not-found instead.
        #[cfg(unix)]
        {
            let error = validate_caller_file("dependency", &file.join("child")).unwrap_err();
            assert_eq!(error.kind, ErrorKind::Engine);
            assert!(error.diagnostic.contains("cannot stat"), "{error:?}");
        }
    }

    fn mutants_valid_tar(path: &Path) {
        // One plain file entry: an empty archive refuses.
        let file = fs::File::create(path).unwrap();
        let mut builder = tar::Builder::new(file);
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "cache-entry", &b"data"[..])
            .unwrap();
        builder.finish().unwrap();
    }

    #[test]
    fn mutants_validate_paths_caller_file_areas() {
        // A dependency location inside the source tree is staged
        // like a source file; inside the root it refuses.
        let fixture = make_fixture();
        let inside_sources = fixture.request.sources().join("compiler.pkg");
        fs::write(&inside_sources, "compiler\n").unwrap();
        let mut deps = DepSet::new();
        deps.insert(
            DependencyRef::new("compiler")
                .unwrap()
                .with_location(&inside_sources)
                .unwrap(),
        );
        let request = fixture.request.clone().with_dependencies(deps).unwrap();
        assert!(validate_paths(&request).is_ok());
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(&root).unwrap();
        let inside_root = root.join("compiler.pkg");
        fs::write(&inside_root, "compiler\n").unwrap();
        let mut deps = DepSet::new();
        deps.insert(
            DependencyRef::new("compiler")
                .unwrap()
                .with_location(&inside_root)
                .unwrap(),
        );
        let request = fixture.request.clone().with_dependencies(deps).unwrap();
        let error = validate_paths(&request).unwrap_err();
        assert!(error.diagnostic.contains("overlaps"), "{error:?}");
    }

    #[cfg(unix)]
    #[test]
    fn validate_paths_refuses_root_aliased_onto_system_directory() {
        // The root as spelled is dedicated, but a symlinked
        // parent resolves it onto /tmp: Clean would wipe the
        // system directory, so the physical root refuses.
        let fixture = make_fixture();
        let link = fixture.dir.path().join("link");
        std::os::unix::fs::symlink("/", &link).unwrap();
        let request = BuildRequest::new(
            None,
            "pkg.fake",
            fixture.request.sources().to_owned(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(link.join("tmp")).unwrap(),
        )
        .unwrap();
        let error = validate_paths(&request).unwrap_err();
        assert!(
            error.diagnostic.contains("shallow system or home"),
            "{error:?}"
        );
        // The same physical root refuses again immediately
        // before preparation, and so does a nonexistent leaf
        // a symlinked parent aliases onto a home base:
        // preparation must not create it there.
        let error = ensure_root(&request).unwrap_err();
        assert!(
            error.diagnostic.contains("shallow system or home"),
            "{error:?}"
        );
        let request = BuildRequest::new(
            None,
            "pkg.fake",
            fixture.request.sources().to_owned(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(link.join("var/home/buildcrab-test-user")).unwrap(),
        )
        .unwrap();
        let error = ensure_root(&request).unwrap_err();
        assert!(
            error.diagnostic.contains("shallow system or home"),
            "{error:?}"
        );
    }

    #[test]
    fn mutants_validate_paths_sccache_store_areas() {
        // The store may ride in oldpackages or the source tree;
        // in the root it refuses.
        let fixture = make_fixture();
        let oldpackages = fixture.dir.path().join("oldpackages");
        fs::create_dir_all(&oldpackages).unwrap();
        let store = oldpackages.join("cache.tar");
        mutants_valid_tar(&store);
        let request = fixture
            .request
            .clone()
            .with_required_capabilities(vec![crate::sccache::CAPABILITY.into()])
            .unwrap()
            .with_oldpackages_dir(&oldpackages)
            .unwrap()
            .with_sccache_store(&store)
            .unwrap();
        assert!(validate_paths(&request).is_ok());
        let in_sources = fixture.request.sources().join("cache.tar");
        mutants_valid_tar(&in_sources);
        let request = fixture
            .request
            .clone()
            .with_required_capabilities(vec![crate::sccache::CAPABILITY.into()])
            .unwrap()
            .with_sccache_store(&in_sources)
            .unwrap();
        assert!(validate_paths(&request).is_ok());
        let root = fixture.request.root_layout().root().to_owned();
        fs::create_dir_all(&root).unwrap();
        let in_root = root.join("cache.tar");
        mutants_valid_tar(&in_root);
        let request = fixture
            .request
            .clone()
            .with_required_capabilities(vec![crate::sccache::CAPABILITY.into()])
            .unwrap()
            .with_sccache_store(&in_root)
            .unwrap();
        let error = validate_paths(&request).unwrap_err();
        assert!(error.diagnostic.contains("overlaps"), "{error:?}");
    }

    #[test]
    fn mutants_validate_created_sccache_archive_shapes() {
        let fixture = make_fixture();
        let root = fixture.request.root_layout().root().to_owned();
        let other = root.join("OTHER");
        fs::create_dir_all(&other).unwrap();
        let archive = other.join(crate::sccache::ARCHIVE_NAME);
        let enabled = |create: bool| {
            fixture
                .request
                .clone()
                .with_required_capabilities(vec![crate::sccache::CAPABILITY.into()])
                .unwrap()
                .with_sccache_create_archive(create)
        };
        // Missing archive, enabled and creating: fine.
        assert!(validate_created_sccache_archive(&enabled(true)).is_ok());
        // Invalid archive: refused and deleted.
        fs::write(&archive, b"not a tar").unwrap();
        let error = validate_created_sccache_archive(&enabled(true)).unwrap_err();
        assert!(error.diagnostic.contains("does not validate"), "{error:?}");
        assert!(!archive.exists(), "invalid archive is deleted");
        // Not creating: an invalid archive is not this check's.
        fs::write(&archive, b"not a tar").unwrap();
        assert!(validate_created_sccache_archive(&enabled(false)).is_ok());
        assert!(archive.exists());
        // Capability not required: also not this check's, even
        // with the create flag set on a bare request shape.
        let bare = fixture.request.clone().with_sccache_create_archive(true);
        assert!(validate_created_sccache_archive(&bare).is_ok());
        // Valid archive passes and stays.
        mutants_valid_tar(&archive);
        assert!(validate_created_sccache_archive(&enabled(true)).is_ok());
        assert!(archive.exists());
        // Other directory replaced by a file: the component walk
        // stops and the check passes over it.
        fs::remove_dir_all(&other).unwrap();
        fs::write(&other, "file").unwrap();
        assert!(validate_created_sccache_archive(&enabled(true)).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn mutants_validate_created_sccache_archive_symlinked_other() {
        let fixture = make_fixture();
        let root = fixture.request.root_layout().root().to_owned();
        let other = root.join("OTHER");
        fs::create_dir_all(&other).unwrap();
        let request = fixture
            .request
            .clone()
            .with_required_capabilities(vec![crate::sccache::CAPABILITY.into()])
            .unwrap()
            .with_sccache_create_archive(true);
        // Archive stat through a plain-file other component is
        // covered above; here other is a symlink to a directory,
        // which the plain-directory walk refuses to follow.
        fs::remove_dir(&other).unwrap();
        let target = fixture.dir.path().join("elsewhere");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join(crate::sccache::ARCHIVE_NAME), b"not a tar").unwrap();
        std::os::unix::fs::symlink(&target, &other).unwrap();
        assert!(validate_created_sccache_archive(&request).is_ok());
        assert!(target.join(crate::sccache::ARCHIVE_NAME).exists());
    }

    #[test]
    fn mutants_clear_sccache_leftovers_shapes() {
        let fixture = make_fixture();
        let root = fixture.dir.path().join("rootfs");
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::create_dir_all(root.join(crate::sccache::CACHE_DIR)).unwrap();
        let targets = [
            crate::sccache::STAGED_ARCHIVE.to_owned(),
            crate::sccache::VALID_SENTINEL.to_owned(),
            crate::sccache::NAMES_TMP.to_owned(),
            format!("OTHER/{}", crate::sccache::ARCHIVE_NAME),
            format!("OTHER/{}.tmp", crate::sccache::ARCHIVE_NAME),
        ];
        for target in &targets {
            fs::write(root.join(target), "stale").unwrap();
        }
        clear_sccache_leftovers(&fixture.request, &root).unwrap();
        for target in &targets {
            assert!(!root.join(target).exists(), "{target} cleared");
        }
        // Missing targets are fine.
        clear_sccache_leftovers(&fixture.request, &root).unwrap();
        // A directory at a reserved path refuses, naming it.
        fs::create_dir(root.join(crate::sccache::STAGED_ARCHIVE)).unwrap();
        let error = clear_sccache_leftovers(&fixture.request, &root).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Unsupported);
        assert!(error.diagnostic.contains("is a directory"), "{error:?}");
        fs::remove_dir(root.join(crate::sccache::STAGED_ARCHIVE)).unwrap();
        // Other directory as a plain file: its targets are not
        // cleared through it, and the clear still succeeds.
        fs::remove_dir(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER"), "file").unwrap();
        fs::write(root.join(crate::sccache::STAGED_ARCHIVE), "stale").unwrap();
        clear_sccache_leftovers(&fixture.request, &root).unwrap();
        assert!(!root.join(crate::sccache::STAGED_ARCHIVE).exists());
        assert_eq!(fs::read_to_string(root.join("OTHER")).unwrap(), "file");
    }

    #[cfg(unix)]
    #[test]
    fn mutants_clear_sccache_leftovers_symlinks() {
        let fixture = make_fixture();
        let root = fixture.dir.path().join("rootfs");
        fs::create_dir_all(root.join(crate::sccache::CACHE_DIR)).unwrap();
        // A symlink at a reserved path is unlinked, target kept.
        let target = fixture.dir.path().join("keep");
        fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, root.join(crate::sccache::VALID_SENTINEL)).unwrap();
        clear_sccache_leftovers(&fixture.request, &root).unwrap();
        assert!(!root.join(crate::sccache::VALID_SENTINEL).exists());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        // Other as a symlink: archive targets behind it are not
        // cleared through the link.
        let elsewhere = fixture.dir.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join(crate::sccache::ARCHIVE_NAME), "stale").unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("OTHER")).unwrap();
        clear_sccache_leftovers(&fixture.request, &root).unwrap();
        assert!(elsewhere.join(crate::sccache::ARCHIVE_NAME).exists());
        // Cache directory as a symlink: the sentinel/names
        // behind it are not cleared through the link (a
        // non-sccache build never ensure_dir's the cache dir
        // first, so the clear itself must guard the parent).
        let cache_outside = fixture.dir.path().join("cache-outside");
        std::fs::create_dir_all(&cache_outside).unwrap();
        std::fs::write(cache_outside.join(".buildcrab-valid"), "keep").unwrap();
        std::fs::write(cache_outside.join(".buildcrab-valid.names"), "keep").unwrap();
        let root2 = fixture.dir.path().join("rootfs2");
        std::fs::create_dir_all(&root2).unwrap();
        std::os::unix::fs::symlink(&cache_outside, root2.join(crate::sccache::CACHE_DIR)).unwrap();
        clear_sccache_leftovers(&fixture.request, &root2).unwrap();
        assert_eq!(
            std::fs::read_to_string(cache_outside.join(".buildcrab-valid")).unwrap(),
            "keep"
        );
        assert_eq!(
            std::fs::read_to_string(cache_outside.join(".buildcrab-valid.names")).unwrap(),
            "keep"
        );
        // Cache path as a plain file: nothing to clear, no error.
        let root3 = fixture.dir.path().join("rootfs3");
        std::fs::create_dir_all(&root3).unwrap();
        std::fs::write(root3.join(crate::sccache::CACHE_DIR), "file").unwrap();
        clear_sccache_leftovers(&fixture.request, &root3).unwrap();
    }

    #[test]
    fn mutants_ensure_root_shapes() {
        let fixture = make_fixture();
        let root = fixture.request.root_layout().root().to_owned();
        // Init preparation creates a missing root.
        let created = ensure_root(&fixture.request).unwrap();
        assert!(created.is_dir());
        // Clean preparation clears contents.
        fs::write(root.join("stale.txt"), "stale").unwrap();
        let clean = fixture
            .request
            .clone()
            .with_root_preparation(RootPreparation::Clean);
        ensure_root(&clean).unwrap();
        assert!(!root.join("stale.txt").exists());
        // Clean with the root as a plain file refuses as invalid.
        fs::remove_dir_all(&root).unwrap();
        fs::write(&root, "file").unwrap();
        let error = ensure_root(&clean).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidRequest);
        assert!(error.diagnostic.contains("not a directory"), "{error:?}");
        // Clean with a missing root creates it.
        fs::remove_file(&root).unwrap();
        ensure_root(&clean).unwrap();
        assert!(root.is_dir());
        // Clean with the root under a plain file is a stat error
        // on Unix; Windows reports it as not-found.
        #[cfg(unix)]
        {
            let blocker = fixture.dir.path().join("blocker");
            fs::write(&blocker, "file").unwrap();
            let request = BuildRequest::new(
                None,
                "pkg.fake",
                fixture.request.sources(),
                "x86_64",
                DistroConfig::new("example").unwrap(),
                RootLayout::new(blocker.join("root")).unwrap(),
            )
            .unwrap()
            .with_root_preparation(RootPreparation::Clean);
            let error = ensure_root(&request).unwrap_err();
            assert_eq!(error.kind, ErrorKind::Engine);
            assert!(error.diagnostic.contains("cannot stat"), "{error:?}");
        }
    }

    #[test]
    fn mutants_ensure_dir_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        // Missing nested directories are created.
        let created = ensure_dir(&root, Path::new("a/b")).unwrap();
        assert_eq!(created, root.join("a/b"));
        assert!(created.is_dir());
        // Existing plain directories pass.
        assert!(ensure_dir(&root, Path::new("a/b")).is_ok());
        // An existing file refuses.
        fs::write(root.join("plain"), "x").unwrap();
        let error = ensure_dir(&root, Path::new("plain")).unwrap_err();
        assert!(
            error.diagnostic.contains("not a plain directory"),
            "{error:?}"
        );
        // A root that is a plain file makes the component stat
        // fail with a non-NotFound error on Unix.
        #[cfg(unix)]
        {
            let error = ensure_dir(&root.join("plain"), Path::new("child")).unwrap_err();
            assert!(error.diagnostic.contains("cannot stat"), "{error:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn mutants_ensure_dir_refuses_symlink_component() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, root.join("link")).unwrap();
        let error = ensure_dir(&root, Path::new("link")).unwrap_err();
        assert!(
            error.diagnostic.contains("not a plain directory"),
            "{error:?}"
        );
    }

    #[test]
    fn mutants_stage_source_tree_stat_kinds() {
        let fixture = make_fixture();
        let make_request = |sources: PathBuf| {
            BuildRequest::new(
                None,
                "pkg.fake",
                sources,
                "x86_64",
                DistroConfig::new("example").unwrap(),
                fixture.request.root_layout().clone(),
            )
            .unwrap()
        };
        let root = fixture.dir.path().join("rootfs");
        fs::create_dir_all(root.join("SOURCES")).unwrap();
        let error = stage_source_tree(&make_request(fixture.dir.path().join("missing")), &root)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidRequest);
        assert!(error.diagnostic.contains("does not exist"), "{error:?}");
        let blocker = fixture.dir.path().join("blocker");
        fs::write(&blocker, "file").unwrap();
        #[cfg(unix)]
        {
            let error =
                stage_source_tree(&make_request(blocker.join("sources")), &root).unwrap_err();
            assert_eq!(error.kind, ErrorKind::Engine);
            assert!(error.diagnostic.contains("cannot stat"), "{error:?}");
        }
        let error = stage_source_tree(&make_request(blocker), &root).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidRequest);
        assert!(error.diagnostic.contains("not a directory"), "{error:?}");
    }

    #[test]
    fn mutants_copy_file_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.txt");
        fs::write(&source, "payload").unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        // Fresh copy, nested destination.
        copy_file(
            &source,
            &root,
            Path::new("etc/input.txt"),
            StagingMode::Copy,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(root.join("etc/input.txt")).unwrap(),
            "payload"
        );
        // Overwrite a plain file.
        fs::write(&source, "payload2").unwrap();
        copy_file(
            &source,
            &root,
            Path::new("etc/input.txt"),
            StagingMode::Copy,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(root.join("etc/input.txt")).unwrap(),
            "payload2"
        );
        // Directory and missing-source destinations refuse.
        fs::create_dir(root.join("adir")).unwrap();
        let error = copy_file(&source, &root, Path::new("adir"), StagingMode::Copy).unwrap_err();
        assert!(error.diagnostic.contains("not a plain file"), "{error:?}");
        // Stat error: root itself is a plain file (Unix; Windows
        // reports the destination as not-found).
        #[cfg(unix)]
        {
            let file_root = dir.path().join("file-root");
            fs::write(&file_root, "x").unwrap();
            let error = copy_file(
                &source,
                &file_root,
                Path::new("input.txt"),
                StagingMode::Copy,
            )
            .unwrap_err();
            assert!(
                error.diagnostic.contains("cannot stat staging destination"),
                "{error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn mutants_copy_file_link_mode_hardlinks() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.txt");
        fs::write(&source, "payload").unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        // Link mode hardlinks: same inode as the source.
        copy_file(&source, &root, Path::new("linked.txt"), StagingMode::Link).unwrap();
        assert_eq!(
            fs::metadata(root.join("linked.txt")).unwrap().ino(),
            fs::metadata(&source).unwrap().ino()
        );
        // Link mode over an existing plain file replaces it with
        // a hardlink, not a copy.
        fs::write(root.join("existing.txt"), "old").unwrap();
        copy_file(&source, &root, Path::new("existing.txt"), StagingMode::Link).unwrap();
        assert_eq!(
            fs::metadata(root.join("existing.txt")).unwrap().ino(),
            fs::metadata(&source).unwrap().ino()
        );
        // A materialized source that is a symlink to a
        // regular file copies its referent in Link mode:
        // hardlinking would link the symlink itself and a
        // relative link would dangle in the staging tree.
        let real = dir.path().join("real.txt");
        fs::write(&real, "referent").unwrap();
        let link_source = dir.path().join("link-source.txt");
        std::os::unix::fs::symlink("real.txt", &link_source).unwrap();
        copy_file(
            &link_source,
            &root,
            Path::new("from-link.txt"),
            StagingMode::Link,
        )
        .unwrap();
        let staged_meta = fs::symlink_metadata(root.join("from-link.txt")).unwrap();
        assert!(staged_meta.is_file() && !staged_meta.file_type().is_symlink());
        assert_eq!(
            fs::read_to_string(root.join("from-link.txt")).unwrap(),
            "referent"
        );
        // Copy mode never hardlinks.
        copy_file(&source, &root, Path::new("copied.txt"), StagingMode::Copy).unwrap();
        assert_ne!(
            fs::metadata(root.join("copied.txt")).unwrap().ino(),
            fs::metadata(&source).unwrap().ino()
        );
        // A symlinked destination refuses in both modes.
        std::os::unix::fs::symlink(&source, root.join("symlink.txt")).unwrap();
        for mode in [StagingMode::Copy, StagingMode::Link] {
            let error = copy_file(&source, &root, Path::new("symlink.txt"), mode).unwrap_err();
            assert!(
                error.diagnostic.contains("not a plain file"),
                "{mode:?} {error:?}"
            );
        }
        // A rejected source (missing or not a regular file)
        // leaves a pre-existing ordinary staged file standing
        // in every mode: replacement waits for validation.
        // A pre-existing special-bit file still clears early.
        use std::os::unix::fs::PermissionsExt;
        for mode in [StagingMode::Copy, StagingMode::CopyAsIs, StagingMode::Link] {
            for rejected in [dir.path().join("missing"), dir.path().to_owned()] {
                fs::write(root.join("staged.txt"), "old").unwrap();
                assert!(
                    copy_file(&rejected, &root, Path::new("staged.txt"), mode).is_err(),
                    "{mode:?} {rejected:?}"
                );
                assert_eq!(
                    fs::read_to_string(root.join("staged.txt")).unwrap(),
                    "old",
                    "{mode:?} {rejected:?}"
                );
            }
            fs::write(root.join("staged.txt"), "old").unwrap();
            fs::set_permissions(root.join("staged.txt"), fs::Permissions::from_mode(0o4755))
                .unwrap();
            assert!(
                copy_file(
                    &dir.path().join("missing"),
                    &root,
                    Path::new("staged.txt"),
                    mode,
                )
                .is_err(),
                "{mode:?}"
            );
            assert!(!root.join("staged.txt").exists(), "{mode:?}");
        }
        // An unreadable regular source passes validation
        // (stat plus regular-file check) and fails opening in
        // the masked copy: a multiply-linked ordinary
        // destination stands under both names.
        let unreadable = dir.path().join("unreadable.txt");
        fs::write(&unreadable, "new").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        // A privileged process reads mode-000 files, so the
        // copy-error half is permission-dependent; the Link
        // half below needs no read access and always runs.
        for mode in [StagingMode::Copy, StagingMode::CopyAsIs]
            .into_iter()
            .filter(|_| !running_as_root(dir.path()))
        {
            fs::write(root.join("staged.txt"), "old").unwrap();
            let alias = root.join("alias.txt");
            let _ = fs::remove_file(&alias);
            fs::hard_link(root.join("staged.txt"), &alias).unwrap();
            assert!(
                copy_file(&unreadable, &root, Path::new("staged.txt"), mode).is_err(),
                "{mode:?}"
            );
            assert_eq!(
                fs::read_to_string(root.join("staged.txt")).unwrap(),
                "old",
                "{mode:?}"
            );
            assert_eq!(fs::read_to_string(&alias).unwrap(), "old", "{mode:?}");
            assert_eq!(
                fs::metadata(root.join("staged.txt")).unwrap().ino(),
                fs::metadata(&alias).unwrap().ino(),
                "{mode:?}"
            );
        }
        // Link mode needs no read access: the hard link
        // publishes over the multiply-linked destination and
        // the other name keeps the old content.
        fs::write(root.join("staged.txt"), "old").unwrap();
        let alias = root.join("alias.txt");
        let _ = fs::remove_file(&alias);
        fs::hard_link(root.join("staged.txt"), &alias).unwrap();
        copy_file(
            &unreadable,
            &root,
            Path::new("staged.txt"),
            StagingMode::Link,
        )
        .unwrap();
        assert_eq!(
            fs::metadata(root.join("staged.txt")).unwrap().ino(),
            fs::metadata(&unreadable).unwrap().ino()
        );
        assert_eq!(fs::read_to_string(&alias).unwrap(), "old");
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn mutants_copy_file_link_unreadable_cross_device_keeps_destination() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        // Link mode with a failing hard link (cross-device
        // source) falls back to the masked copy; an unreadable
        // source then fails opening and the single-link
        // ordinary destination stands.
        let shm = Path::new("/dev/shm");
        if !running_as_root(dir.path())
            && shm.is_dir()
            && fs::metadata(shm).unwrap().dev() != fs::metadata(&root).unwrap().dev()
        {
            let cross = shm.join(format!("buildcrab-71-unreadable-{}", std::process::id()));
            let _ = fs::remove_file(&cross);
            fs::write(&cross, "new").unwrap();
            fs::set_permissions(&cross, fs::Permissions::from_mode(0o000)).unwrap();
            fs::write(root.join("staged.txt"), "old").unwrap();
            let result = copy_file(&cross, &root, Path::new("staged.txt"), StagingMode::Link);
            let standing = fs::read_to_string(root.join("staged.txt")).ok();
            fs::set_permissions(&cross, fs::Permissions::from_mode(0o644)).unwrap();
            fs::remove_file(&cross).unwrap();
            assert!(result.is_err(), "{result:?}");
            assert_eq!(standing.as_deref(), Some("old"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn mutants_copy_file_mode_from_input_not_stale_destination() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        // The published mode derives from the input and the
        // staging policy (strip special bits, keep plain rwx),
        // never from a stale destination: a fresh root and a
        // reused root publish the same mode.
        for (index, (source_mode, stale_mode, staging, expected)) in [
            (0o644, 0o666, StagingMode::Copy, 0o644),
            (0o700, 0o666, StagingMode::Copy, 0o700),
            (0o751, 0o640, StagingMode::Copy, 0o751),
            (0o644, 0o777, StagingMode::CopyAsIs, 0o644),
            (0o751, 0o640, StagingMode::CopyAsIs, 0o751),
            (0o644, 0o666, StagingMode::Link, 0o644),
            (0o4755, 0o666, StagingMode::Link, 0o755),
            (0o4755, 0o666, StagingMode::Copy, 0o755),
        ]
        .into_iter()
        .enumerate()
        {
            let source = dir.path().join(format!("source-{index}"));
            fs::write(&source, "x").unwrap();
            fs::set_permissions(&source, fs::Permissions::from_mode(source_mode)).unwrap();
            for reused in [false, true] {
                let root = dir.path().join(format!("root-{index}-{reused}"));
                fs::create_dir_all(&root).unwrap();
                if reused {
                    // A stale destination's bits must not
                    // leak into the published mode.
                    fs::write(root.join("staged.txt"), "old").unwrap();
                    fs::set_permissions(
                        root.join("staged.txt"),
                        fs::Permissions::from_mode(stale_mode),
                    )
                    .unwrap();
                }
                copy_file(&source, &root, Path::new("staged.txt"), staging).unwrap();
                assert_eq!(
                    mode_of(&root.join("staged.txt")),
                    expected,
                    "source {source_mode:o} stale {stale_mode:o} {staging:?} reused={reused}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn staging_strips_special_bits() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        for (name, staging) in [
            ("copy.txt", StagingMode::Copy),
            ("asis.txt", StagingMode::CopyAsIs),
            ("link.txt", StagingMode::Link),
        ] {
            let source = dir.path().join(name);
            fs::write(&source, "x").unwrap();
            fs::set_permissions(&source, fs::Permissions::from_mode(0o7777)).unwrap();
            copy_file(&source, &root, Path::new(name), staging).unwrap();
            assert_eq!(mode_of(&root.join(name)) & 0o7000, 0, "{staging:?}");
            // Link staging of a special-bit source copies, so
            // the source mode is untouched.
            assert_ne!(
                fs::metadata(root.join(name)).unwrap().ino(),
                fs::metadata(&source).unwrap().ino(),
                "{staging:?}"
            );
            assert_eq!(mode_of(&source), 0o7777);
        }
        // Ensured dirs pin 0o755 even under a setgid parent
        // and when pre-existing with special bits.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o2775)).unwrap();
        let created = ensure_dir(&root, Path::new("a/b")).unwrap();
        assert_eq!(mode_of(&root.join("a")), 0o755);
        assert_eq!(mode_of(&created), 0o755);
        fs::set_permissions(&created, fs::Permissions::from_mode(0o7777)).unwrap();
        ensure_dir(&root, Path::new("a/b")).unwrap();
        assert_eq!(mode_of(&created), 0o755);
        // An existing restrictive ancestor is never widened:
        // only directories the engine creates pin 0o755, and
        // an existing directory keeps its restrictive mode
        // with unsafe bits stripped.
        let private = root.join("private");
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        let child = ensure_dir(&root, Path::new("private/child")).unwrap();
        assert_eq!(mode_of(&private), 0o700);
        assert_eq!(mode_of(&child), 0o755);
        fs::set_permissions(&child, fs::Permissions::from_mode(0o750)).unwrap();
        ensure_dir(&root, Path::new("private/child")).unwrap();
        assert_eq!(mode_of(&child), 0o750);
        fs::set_permissions(&private, fs::Permissions::from_mode(0o2770)).unwrap();
        ensure_dir(&root, Path::new("private/child")).unwrap();
        assert_eq!(mode_of(&private), 0o750);
        // A pre-existing shared artifact directory is the
        // caller's: it stays exactly as it was (setgid group
        // write included) and only the published artifact
        // takes the masked mode.
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/pkg.fake"), b"artifact").unwrap();
        fs::set_permissions(
            root.join("OTHER/pkg.fake"),
            fs::Permissions::from_mode(0o4755),
        )
        .unwrap();
        let artifact_dir = dir.path().join("artifacts");
        fs::create_dir_all(&artifact_dir).unwrap();
        fs::set_permissions(&artifact_dir, fs::Permissions::from_mode(0o2775)).unwrap();
        let manifest = mutants_manifest(&[("OTHER/pkg.fake", b"artifact")]);
        copy_artifacts(&root, &artifact_dir, &manifest).unwrap();
        assert_eq!(mode_of(&artifact_dir), 0o2775);
        assert_eq!(mode_of(&artifact_dir.join("pkg.fake")), 0o755);
        // An empty manifest still validates the destination:
        // a symlink to a file (or dangling) is not a
        // directory and must not report success.
        let empty = mutants_manifest(&[]);
        let file_link = dir.path().join("artifact-file-link");
        std::os::unix::fs::symlink(root.join("OTHER/pkg.fake"), &file_link).unwrap();
        assert!(copy_artifacts(&root, &file_link, &empty).is_err());
        let dangling = dir.path().join("artifact-dangling");
        std::os::unix::fs::symlink(dir.path().join("gone"), &dangling).unwrap();
        assert!(copy_artifacts(&root, &dangling, &empty).is_err());
        // A newly created artifact directory takes the
        // container policy: setgid inheritance and group
        // write from a shared parent strip to 0o755.
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o2775)).unwrap();
        let fresh_artifacts = shared.join("artifacts");
        copy_artifacts(&root, &fresh_artifacts, &manifest).unwrap();
        assert_eq!(mode_of(&fresh_artifacts), 0o755);
        assert_eq!(mode_of(&fresh_artifacts.join("pkg.fake")), 0o755);
        // A failed staging copy over a pre-existing
        // special-bit target leaves no special-bit file at
        // the staged name, even when the source stat fails
        // first.
        let stale = root.join("stale.txt");
        fs::write(&stale, "old").unwrap();
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o4755)).unwrap();
        assert!(
            copy_file(
                &dir.path().join("missing"),
                &root,
                Path::new("stale.txt"),
                StagingMode::Copy,
            )
            .is_err()
        );
        assert!(!stale.exists());
        fs::write(artifact_dir.join("pkg.fake"), b"old").unwrap();
        fs::set_permissions(
            artifact_dir.join("pkg.fake"),
            fs::Permissions::from_mode(0o4755),
        )
        .unwrap();
        fs::remove_file(root.join("OTHER/pkg.fake")).unwrap();
        assert!(copy_artifacts(&root, &artifact_dir, &manifest).is_err());
        // Publication is all-or-nothing: the failed copy
        // leaves the caller's previous file standing whole
        // rather than clearing it before validation.
        assert_eq!(fs::read(artifact_dir.join("pkg.fake")).unwrap(), b"old");
        // A symlinked parent refuses without deleting the
        // special-bit file it points at outside the root.
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("file.txt"), "keep").unwrap();
        fs::set_permissions(outside.join("file.txt"), fs::Permissions::from_mode(0o4755)).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("linkdir")).unwrap();
        assert!(
            copy_file(
                &dir.path().join("copy.txt"),
                &root,
                Path::new("linkdir/file.txt"),
                StagingMode::Copy,
            )
            .is_err()
        );
        assert_eq!(mode_of(&outside.join("file.txt")), 0o4755);
        let mut config = mutants_config("special.conf");
        config.mode = 0o4755;
        write_config_file(&root, &config).unwrap();
        assert_eq!(mode_of(&root.join("special.conf")), 0o755);
    }

    #[test]
    fn mutants_write_config_file_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        write_config_file(&root, &mutants_config("etc/fake.conf")).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("etc/fake.conf")).unwrap(),
            "key=value\n"
        );
        // Overwrite a plain file.
        let mut updated = mutants_config("etc/fake.conf");
        updated.contents = "key=other\n".into();
        write_config_file(&root, &updated).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("etc/fake.conf")).unwrap(),
            "key=other\n"
        );
        // Directory destination refuses.
        fs::create_dir(root.join("adir")).unwrap();
        let error = write_config_file(&root, &mutants_config("adir")).unwrap_err();
        assert!(error.diagnostic.contains("not a plain file"), "{error:?}");
        // Stat error: root itself is a plain file (Unix; Windows
        // reports the destination as not-found).
        #[cfg(unix)]
        {
            let file_root = dir.path().join("file-root");
            fs::write(&file_root, "x").unwrap();
            let error = write_config_file(&file_root, &mutants_config("fake.conf")).unwrap_err();
            assert!(
                error.diagnostic.contains("cannot stat config file"),
                "{error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn mutants_write_config_file_refuses_symlink_and_sets_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, root.join("link.conf")).unwrap();
        let error = write_config_file(&root, &mutants_config("link.conf")).unwrap_err();
        assert!(error.diagnostic.contains("not a plain file"), "{error:?}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        let mut config = mutants_config("mode.conf");
        config.mode = 0o640;
        write_config_file(&root, &config).unwrap();
        assert_eq!(
            fs::metadata(root.join("mode.conf"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        // A multiply-linked config destination is replaced by
        // rename publish: the other name keeps the old bytes.
        fs::write(root.join("multi.conf"), "old").unwrap();
        fs::hard_link(root.join("multi.conf"), root.join("multi-alias.conf")).unwrap();
        write_config_file(&root, &mutants_config("multi.conf")).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("multi.conf")).unwrap(),
            "key=value\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("multi-alias.conf")).unwrap(),
            "old"
        );
        // A failed publish (read-only parent) leaves the
        // ordinary destination standing. A privileged
        // process publishes inside a 0o555 directory, so
        // this half is permission-dependent.
        if !running_as_root(dir.path()) {
            fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
            let mut updated = mutants_config("multi.conf");
            updated.contents = "key=other\n".into();
            let result = write_config_file(&root, &updated);
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(result.is_err(), "{result:?}");
            assert_eq!(
                fs::read_to_string(root.join("multi.conf")).unwrap(),
                "key=value\n"
            );
        }
    }

    /// Permission-dependent assertions (mode-000 unreadable,
    /// 0o555 unwritable) do not hold for a privileged test
    /// process, which bypasses mode checks; guard them like
    /// mutants_stat_permission_errors_are_not_missing_files.
    #[cfg(unix)]
    fn running_as_root(path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).unwrap().uid() == 0
    }

    fn mutants_manifest(entries: &[(&str, &[u8])]) -> crate::contract::ArtifactManifest {
        let artifacts = entries
            .iter()
            .map(|(path, bytes)| {
                let dir = tempfile::tempdir().unwrap();
                let file = dir.path().join("blob");
                fs::write(&file, bytes).unwrap();
                crate::contract::ArtifactRef::new("fake-artifact", *path)
                    .unwrap()
                    .with_size_bytes(bytes.len() as u64)
                    .with_sha256(hash_file(&file).unwrap())
                    .unwrap()
            })
            .collect();
        crate::contract::ArtifactManifest::new(artifacts, false).unwrap()
    }

    #[test]
    fn mutants_detect_unchanged_exact_set() {
        let fixture = make_fixture();
        let oldpackages = fixture.dir.path().join("oldpackages");
        fs::create_dir_all(oldpackages.join("sub")).unwrap();
        fs::write(oldpackages.join("pkg.fake"), b"artifact").unwrap();
        fs::write(oldpackages.join("sub/extra.fake"), b"extra").unwrap();
        let request = fixture
            .request
            .clone()
            .with_oldpackages_dir(&oldpackages)
            .unwrap();
        let exact = mutants_manifest(&[
            ("OTHER/pkg.fake", b"artifact"),
            ("OTHER/extra.fake", b"extra"),
        ]);
        assert!(detect_unchanged(&request, &exact).unwrap());
        // Subset, superset, and changed bytes all read changed.
        let subset = mutants_manifest(&[("OTHER/pkg.fake", b"artifact")]);
        assert!(!detect_unchanged(&request, &subset).unwrap());
        let superset = mutants_manifest(&[
            ("OTHER/pkg.fake", b"artifact"),
            ("OTHER/extra.fake", b"extra"),
            ("OTHER/more.fake", b"more"),
        ]);
        assert!(!detect_unchanged(&request, &superset).unwrap());
        let changed = mutants_manifest(&[
            ("OTHER/pkg.fake", b"changed"),
            ("OTHER/extra.fake", b"extra"),
        ]);
        assert!(!detect_unchanged(&request, &changed).unwrap());
        // No oldpackages directory: never unchanged.
        assert!(!detect_unchanged(&fixture.request, &exact).unwrap());
        // An artifact without a digest reads changed.
        let undigested = crate::contract::ArtifactManifest::new(
            vec![crate::contract::ArtifactRef::new("fake-artifact", "OTHER/pkg.fake").unwrap()],
            false,
        )
        .unwrap();
        assert!(!detect_unchanged(&request, &undigested).unwrap());
        // A repeated current file name reads changed.
        let repeated = mutants_manifest(&[
            ("OTHER/pkg.fake", b"artifact"),
            ("RPMS/pkg.fake", b"artifact"),
        ]);
        assert!(!detect_unchanged(&request, &repeated).unwrap());
    }

    #[test]
    fn mutants_detect_unchanged_repeated_previous() {
        let fixture = make_fixture();
        let oldpackages = fixture.dir.path().join("oldpackages");
        fs::create_dir_all(oldpackages.join("a")).unwrap();
        fs::create_dir_all(oldpackages.join("b")).unwrap();
        fs::write(oldpackages.join("a/pkg.fake"), b"artifact").unwrap();
        fs::write(oldpackages.join("b/pkg.fake"), b"artifact").unwrap();
        let request = fixture
            .request
            .clone()
            .with_oldpackages_dir(&oldpackages)
            .unwrap();
        let manifest = mutants_manifest(&[("OTHER/pkg.fake", b"artifact")]);
        assert!(!detect_unchanged(&request, &manifest).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn mutants_detect_unchanged_refuses_symlink_entries() {
        let fixture = make_fixture();
        let oldpackages = fixture.dir.path().join("oldpackages");
        fs::create_dir_all(&oldpackages).unwrap();
        fs::write(oldpackages.join("pkg.fake"), b"artifact").unwrap();
        let target = fixture.dir.path().join("target");
        fs::write(&target, b"artifact").unwrap();
        std::os::unix::fs::symlink(&target, oldpackages.join("link.fake")).unwrap();
        let request = fixture
            .request
            .clone()
            .with_oldpackages_dir(&oldpackages)
            .unwrap();
        let manifest = mutants_manifest(&[("OTHER/pkg.fake", b"artifact")]);
        let error = detect_unchanged(&request, &manifest).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Unsupported);
        // A symlinked directory entry refuses the same way.
        fs::remove_file(oldpackages.join("link.fake")).unwrap();
        let target_dir = fixture.dir.path().join("target-dir");
        fs::create_dir_all(&target_dir).unwrap();
        std::os::unix::fs::symlink(&target_dir, oldpackages.join("linkdir")).unwrap();
        let error = detect_unchanged(&request, &manifest).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Unsupported);
    }

    #[test]
    fn mutants_detect_unchanged_sccache_archive_skip() {
        let fixture = make_fixture();
        let oldpackages = fixture.dir.path().join("oldpackages");
        fs::create_dir_all(oldpackages.join("sub")).unwrap();
        fs::write(oldpackages.join("pkg.fake"), b"artifact").unwrap();
        fs::write(oldpackages.join(crate::sccache::ARCHIVE_NAME), b"cache").unwrap();
        let manifest = mutants_manifest(&[("OTHER/pkg.fake", b"artifact")]);
        // Capability enabled: the top-level archive is skipped.
        let enabled = fixture
            .request
            .clone()
            .with_required_capabilities(vec![crate::sccache::CAPABILITY.into()])
            .unwrap()
            .with_oldpackages_dir(&oldpackages)
            .unwrap();
        assert!(detect_unchanged(&enabled, &manifest).unwrap());
        // Capability absent: the archive counts as a previous
        // artifact and the sets differ.
        let plain = fixture
            .request
            .clone()
            .with_oldpackages_dir(&oldpackages)
            .unwrap();
        assert!(!detect_unchanged(&plain, &manifest).unwrap());
        // A nested archive is an ordinary previous artifact even
        // when the capability is enabled.
        fs::write(
            oldpackages.join("sub").join(crate::sccache::ARCHIVE_NAME),
            b"cache",
        )
        .unwrap();
        assert!(!detect_unchanged(&enabled, &manifest).unwrap());
        fs::remove_file(oldpackages.join("sub").join(crate::sccache::ARCHIVE_NAME)).unwrap();
        // The produced archive in the manifest is skipped only
        // at the reserved other-directory path.
        let with_archive = mutants_manifest(&[
            ("OTHER/pkg.fake", b"artifact"),
            (&format!("OTHER/{}", crate::sccache::ARCHIVE_NAME), b"cache"),
        ]);
        assert!(detect_unchanged(&enabled, &with_archive).unwrap());
        // Without the capability both archives are ordinary
        // artifacts and the sets match exactly.
        assert!(detect_unchanged(&plain, &with_archive).unwrap());
        let elsewhere = mutants_manifest(&[
            ("OTHER/pkg.fake", b"artifact"),
            (&format!("RPMS/{}", crate::sccache::ARCHIVE_NAME), b"cache"),
        ]);
        assert!(!detect_unchanged(&enabled, &elsewhere).unwrap());
    }

    #[test]
    fn mutants_hash_file_exact_digest() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("blob");
        fs::write(&file, b"artifact").unwrap();
        // SHA-256 of "artifact", computed independently.
        let expected = {
            use sha2::{Digest, Sha256};
            Sha256::digest(b"artifact")
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(hash_file(&file).unwrap(), expected);
        let large = dir.path().join("large");
        fs::write(&large, vec![b'x'; 200_000]).unwrap();
        let expected = {
            use sha2::{Digest, Sha256};
            Sha256::digest(vec![b'x'; 200_000])
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(hash_file(&large).unwrap(), expected);
        let error = hash_file(&dir.path().join("missing")).unwrap_err();
        assert!(error.diagnostic.contains("cannot open"), "{error:?}");
    }

    #[test]
    fn mutants_copy_artifacts_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/pkg.fake"), b"artifact").unwrap();
        let artifact_dir = dir.path().join("artifacts");
        let manifest = mutants_manifest(&[("OTHER/pkg.fake", b"artifact")]);
        copy_artifacts(&root, &artifact_dir, &manifest).unwrap();
        assert_eq!(
            fs::read(artifact_dir.join("pkg.fake")).unwrap(),
            b"artifact"
        );
        // Overwrite a plain file destination.
        fs::write(root.join("OTHER/pkg.fake"), b"newer").unwrap();
        copy_artifacts(&root, &artifact_dir, &manifest).unwrap();
        assert_eq!(fs::read(artifact_dir.join("pkg.fake")).unwrap(), b"newer");
        // Directory destination refuses.
        fs::remove_file(artifact_dir.join("pkg.fake")).unwrap();
        fs::create_dir(artifact_dir.join("pkg.fake")).unwrap();
        let error = copy_artifacts(&root, &artifact_dir, &manifest).unwrap_err();
        assert!(error.diagnostic.contains("not a plain file"), "{error:?}");
        // Repeated artifact file names refuse.
        let repeated = mutants_manifest(&[("OTHER/pkg.fake", b"a"), ("RPMS/pkg.fake", b"b")]);
        let error =
            copy_artifacts(&root, &dir.path().join("other-artifacts"), &repeated).unwrap_err();
        assert!(error.diagnostic.contains("repeat file name"), "{error:?}");
        // Directory-creation failure: the artifact directory path
        // is under a file, so create_dir_all fails before any
        // destination stat. The destination stat error itself is
        // covered by mutants_stat_permission_errors_are_not_missing_files.
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, "x").unwrap();
        let error = copy_artifacts(&root, &blocker.join("artifacts"), &manifest).unwrap_err();
        assert!(
            error
                .diagnostic
                .starts_with("cannot create artifact directory"),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mutants_copy_artifacts_refuses_symlink_destination() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("OTHER")).unwrap();
        fs::write(root.join("OTHER/pkg.fake"), b"artifact").unwrap();
        let artifact_dir = dir.path().join("artifacts");
        fs::create_dir_all(&artifact_dir).unwrap();
        let target = dir.path().join("keep");
        fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, artifact_dir.join("pkg.fake")).unwrap();
        let manifest = mutants_manifest(&[("OTHER/pkg.fake", b"artifact")]);
        let error = copy_artifacts(&root, &artifact_dir, &manifest).unwrap_err();
        assert!(error.diagnostic.contains("not a plain file"), "{error:?}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        // A hardlinked destination is replaced by rename
        // publish; the other name keeps its bytes.
        fs::remove_file(artifact_dir.join("pkg.fake")).unwrap();
        fs::hard_link(&target, artifact_dir.join("pkg.fake")).unwrap();
        copy_artifacts(&root, &artifact_dir, &manifest).unwrap();
        assert_eq!(
            fs::read(artifact_dir.join("pkg.fake")).unwrap(),
            b"artifact"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        // A missing or non-regular artifact source leaves a
        // pre-existing multiply-linked destination standing.
        for rejected_dir in [false, true] {
            fs::remove_file(artifact_dir.join("pkg.fake")).unwrap();
            fs::hard_link(&target, artifact_dir.join("pkg.fake")).unwrap();
            fs::remove_file(root.join("OTHER/pkg.fake")).unwrap();
            if rejected_dir {
                fs::create_dir(root.join("OTHER/pkg.fake")).unwrap();
            }
            let error = copy_artifacts(&root, &artifact_dir, &manifest).unwrap_err();
            // Validation runs before the mode stat: a missing
            // source is InvalidRequest/does-not-exist, a
            // directory source not-a-regular-file, never an
            // Engine cannot-stat from masked_file_mode.
            if rejected_dir {
                assert!(error.diagnostic.contains("not a regular file"), "{error:?}");
            } else {
                assert!(error.diagnostic.contains("does not exist"), "{error:?}");
            }
            assert_eq!(
                fs::read_to_string(artifact_dir.join("pkg.fake")).unwrap(),
                "keep"
            );
            if rejected_dir {
                fs::remove_dir(root.join("OTHER/pkg.fake")).unwrap();
            }
            fs::write(root.join("OTHER/pkg.fake"), b"artifact").unwrap();
        }
        // An unreadable regular artifact source passes
        // validation and fails opening in the masked copy: a
        // multiply-linked ordinary destination stands. A
        // privileged process reads mode-000 files, so this
        // half is permission-dependent.
        if !running_as_root(dir.path()) {
            use std::os::unix::fs::PermissionsExt;
            fs::remove_file(artifact_dir.join("pkg.fake")).unwrap();
            fs::hard_link(&target, artifact_dir.join("pkg.fake")).unwrap();
            fs::set_permissions(
                root.join("OTHER/pkg.fake"),
                fs::Permissions::from_mode(0o000),
            )
            .unwrap();
            let result = copy_artifacts(&root, &artifact_dir, &manifest);
            fs::set_permissions(
                root.join("OTHER/pkg.fake"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            assert!(result.is_err(), "{result:?}");
            assert_eq!(
                fs::read_to_string(artifact_dir.join("pkg.fake")).unwrap(),
                "keep"
            );
            assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        }
    }

    #[test]
    fn mutants_mark_stages_before_scriptlet_only_plan() {
        let fixture = make_fixture();
        let backend = FakeBackend::new(Behavior::Success);
        let plan = backend
            .plan(&PlanContext::new(
                &fixture.request,
                ExecutionMode::EngineRoot,
            ))
            .unwrap()
            .with_install(
                InstallPlan::new(vec![Step::install(
                    "scriptlets",
                    InstallPhase::Scriptlet,
                    BuildCommand::new("scriptlet-tool", Vec::new()).unwrap(),
                )])
                .unwrap(),
            );
        let mut state = RunState::new();
        state.mark_stages_before(Stage::Scriptlet, &plan);
        assert_eq!(
            state.stages[&Stage::Install].outcome(),
            StageOutcome::Skipped
        );
        assert_eq!(
            state.stages[&Stage::Install].message(),
            Some("no bulk install steps")
        );
    }

    #[test]
    fn mutants_validate_plan_declared_file_outside_sources() {
        let fixture = make_fixture();
        let outside = fixture.dir.path().join("outside.txt");
        fs::write(&outside, "outside\n").unwrap();
        let plan_with_input = |path: PathBuf| {
            BuildPlan::new(
                Declaration {
                    inputs: vec![
                        Input {
                            name: "declared".into(),
                            source: InputSource::Url(URL.into()),
                        },
                        Input {
                            name: "input".into(),
                            source: InputSource::File(path),
                        },
                    ],
                    dependencies: Vec::new(),
                    outputs: vec![Output {
                        name: "pkg".into(),
                        kind: "fake-artifact".into(),
                        name_is_placeholder: false,
                    }],
                    ..Default::default()
                },
                ExecutionMode::EngineRoot,
            )
        };
        let error = validate_plan(&fixture.request, &plan_with_input(outside)).unwrap_err();
        assert!(
            error.diagnostic.contains("outside the source tree"),
            "{error:?}"
        );
        assert!(
            validate_plan(
                &fixture.request,
                &plan_with_input(PathBuf::from("pkg.fake"))
            )
            .is_ok()
        );
    }

    #[test]
    fn mutants_staging_materialized_identity_source() {
        // The materialized file is the staged source file itself:
        // staging it onto its own destination is identity, not
        // an overwrite.
        let fixture = make_fixture();
        let request = fixture
            .request
            .clone()
            .with_materialized_inputs(vec![
                MaterializedInput::new(URL, fixture.request.sources().join("pkg.fake")).unwrap(),
            ])
            .unwrap();
        let mut entry = mutants_staging("SOURCES/pkg.fake");
        entry.source = StagingSource::Materialized(URL.into());
        let plan = mutants_plan(vec![entry], vec![], vec![]);
        assert!(validate_staging_destinations(&request, &plan).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn mutants_stat_permission_errors_are_not_missing_files() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let fixture = make_fixture();
        if fs::metadata(fixture.dir.path()).unwrap().uid() == 0 {
            return;
        }
        // Created-archive stat under an unreadable other dir.
        let root = fixture.request.root_layout().root().to_owned();
        let other = root.join("OTHER");
        fs::create_dir_all(&other).unwrap();
        let request = fixture
            .request
            .clone()
            .with_required_capabilities(vec![crate::sccache::CAPABILITY.into()])
            .unwrap()
            .with_sccache_create_archive(true);
        fs::set_permissions(&other, fs::Permissions::from_mode(0o000)).unwrap();
        let created = validate_created_sccache_archive(&request);
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
        let error = created.unwrap_err();
        assert!(
            error
                .diagnostic
                .contains("cannot stat created sccache archive"),
            "{error:?}"
        );
        // Leftover clear stat under an unreadable root.
        let rootfs = fixture.dir.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o000)).unwrap();
        let cleared = clear_sccache_leftovers(&fixture.request, &rootfs);
        fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o755)).unwrap();
        let error = cleared.unwrap_err();
        assert!(
            error.diagnostic.contains("cannot stat sccache path"),
            "{error:?}"
        );
        // Artifact destination stat under an unreadable dir.
        let artifact_root = fixture.dir.path().join("artifact-root");
        fs::create_dir_all(artifact_root.join("OTHER")).unwrap();
        fs::write(artifact_root.join("OTHER/pkg.fake"), b"artifact").unwrap();
        let artifact_dir = fixture.dir.path().join("artifact-out");
        fs::create_dir_all(&artifact_dir).unwrap();
        let manifest = mutants_manifest(&[("OTHER/pkg.fake", b"artifact")]);
        fs::set_permissions(&artifact_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let copied = copy_artifacts(&artifact_root, &artifact_dir, &manifest);
        fs::set_permissions(&artifact_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let error = copied.unwrap_err();
        assert!(
            error
                .diagnostic
                .contains("cannot stat artifact destination"),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mutants_engine_plain_file_and_stat_guards() {
        let fixture = make_fixture();
        let dir = fixture.dir.path();
        // write_log: symlink and FIFO destinations refuse with
        // the plain-file diagnostic itself, not a publish error
        // from the masked write behind it.
        let mut state = RunState::new();
        state.log("line");
        let target = dir.join("target.log");
        fs::write(&target, "old").unwrap();
        let link_log = dir.join("link.log");
        std::os::unix::fs::symlink(&target, &link_log).unwrap();
        let fifo_log = dir.join("fifo.log");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo_log)
                .status()
                .unwrap()
                .success()
        );
        for log_path in [&link_log, &fifo_log] {
            let request = fixture.request.clone().with_log_path(log_path).unwrap();
            assert_eq!(
                state.write_log(&request).unwrap_err(),
                format!("cannot write log {}: not a plain file", log_path.display())
            );
        }
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
        // write_log: a stat failure other than absence
        // propagates as a stat error, never the new-log
        // default mode.
        let long_log = dir.join("a".repeat(300));
        let request = fixture.request.clone().with_log_path(&long_log).unwrap();
        let error = state.write_log(&request).unwrap_err();
        assert!(
            error.starts_with(&format!("cannot stat log {}:", long_log.display())),
            "{error}"
        );
        // ensure_root under Init: a plain-file root refuses as
        // invalid, a symlinked root naming a directory is the
        // root container, and a root under a plain file is a
        // stat error.
        let root = fixture.request.root_layout().root().to_owned();
        fs::write(&root, "file").unwrap();
        let error = ensure_root(&fixture.request).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidRequest);
        assert_eq!(
            error.diagnostic,
            format!("build root {} is not a directory", root.display())
        );
        fs::remove_file(&root).unwrap();
        let real_root = dir.join("real-root");
        fs::create_dir_all(&real_root).unwrap();
        std::os::unix::fs::symlink(&real_root, &root).unwrap();
        assert_eq!(
            ensure_root(&fixture.request).unwrap(),
            real_root.canonicalize().unwrap()
        );
        let blocker = dir.join("blocker");
        fs::write(&blocker, "file").unwrap();
        let request = BuildRequest::new(
            None,
            "pkg.fake",
            fixture.request.sources(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(blocker.join("root")).unwrap(),
        )
        .unwrap();
        let error = ensure_root(&request).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Engine);
        assert!(
            error.diagnostic.starts_with("cannot stat build root "),
            "{error:?}"
        );
        // copy_file: directory, symlink and FIFO destinations
        // refuse with the staging plain-file diagnostic
        // itself, not a publish error behind it.
        let source = dir.join("source.txt");
        fs::write(&source, "payload").unwrap();
        let stage_root = dir.join("stage-root");
        fs::create_dir_all(&stage_root).unwrap();
        fs::create_dir(stage_root.join("adir")).unwrap();
        std::os::unix::fs::symlink(&source, stage_root.join("link.txt")).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(stage_root.join("fifo.txt"))
                .status()
                .unwrap()
                .success()
        );
        for destination in ["adir", "link.txt", "fifo.txt"] {
            let error = copy_file(
                &source,
                &stage_root,
                Path::new(destination),
                StagingMode::Copy,
            )
            .unwrap_err();
            assert_eq!(
                error.diagnostic,
                format!(
                    "staging destination {} is not a plain file",
                    stage_root.join(destination).display()
                ),
                "{destination}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn mutants_detect_unchanged_refuses_socket_entry() {
        let fixture = make_fixture();
        let oldpackages = fixture.dir.path().join("oldpackages");
        fs::create_dir_all(&oldpackages).unwrap();
        fs::write(oldpackages.join("pkg.fake"), b"artifact").unwrap();
        let _listener =
            std::os::unix::net::UnixListener::bind(oldpackages.join("sock.fake")).unwrap();
        let request = fixture
            .request
            .clone()
            .with_oldpackages_dir(&oldpackages)
            .unwrap();
        let manifest = mutants_manifest(&[("OTHER/pkg.fake", b"artifact")]);
        let error = detect_unchanged(&request, &manifest).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Unsupported);
        assert!(
            error.diagnostic.contains("not a regular file or directory"),
            "{error:?}"
        );
    }
}
