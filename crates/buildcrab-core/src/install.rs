//! Dependency install plan execution.
//!
//! A backend declares the install mechanism as an ordered plan of
//! typed-argv steps; the core executes the plan inside the prepared
//! root through a [`StepExecutor`], times each phase, and reports
//! failures as typed stage errors instead of scraped exit codes.
//! The core does not know what any step's argv means.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::Stage;
use crate::backend::BuildCommand;
use crate::metrics::{Metrics, Timer, stage_metric};
use crate::runner::{PosixPath, RunAs, validate_env};

/// Install phase. Phases run in declaration order: preparation,
/// bulk install without scriptlets, the scriptlet pass, then
/// finalization. A plan that goes backwards is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InstallPhase {
    Prepare,
    Bulk,
    Scriptlet,
    Finalize,
}

impl InstallPhase {
    pub fn name(self) -> &'static str {
        match self {
            InstallPhase::Prepare => "prepare",
            InstallPhase::Bulk => "bulk",
            InstallPhase::Scriptlet => "scriptlet",
            InstallPhase::Finalize => "finalize",
        }
    }

    pub fn stage(self) -> Stage {
        match self {
            InstallPhase::Prepare => Stage::Init,
            InstallPhase::Bulk | InstallPhase::Finalize => Stage::Install,
            InstallPhase::Scriptlet => Stage::Scriptlet,
        }
    }
}

/// One install step: typed argv run inside the prepared root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallStep {
    pub id: String,
    pub phase: InstallPhase,
    pub command: BuildCommand,
    pub run_as: RunAs,
    pub env: BTreeMap<String, String>,
    /// Working directory inside the root.
    pub workdir: Option<PosixPath>,
    /// A failing step is recorded and execution continues.
    pub allow_failure: bool,
}

impl InstallStep {
    pub fn new(id: impl Into<String>, phase: InstallPhase, command: BuildCommand) -> Self {
        Self {
            id: id.into(),
            phase,
            command,
            run_as: RunAs::Root,
            env: BTreeMap::new(),
            workdir: None,
            allow_failure: false,
        }
    }

    pub fn with_run_as(mut self, run_as: RunAs) -> Self {
        self.run_as = run_as;
        self
    }

    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }

    pub fn with_workdir(mut self, workdir: PosixPath) -> Self {
        self.workdir = Some(workdir);
        self
    }

    pub fn with_allow_failure(mut self, allow_failure: bool) -> Self {
        self.allow_failure = allow_failure;
        self
    }
}

/// An ordered, validated install plan. An empty plan is valid: a
/// build with no dependencies installs nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    steps: Vec<InstallStep>,
}

impl InstallPlan {
    pub fn new(steps: Vec<InstallStep>) -> Result<Self, PlanError> {
        let mut ids = BTreeSet::new();
        let mut previous: Option<InstallPhase> = None;
        for step in &steps {
            if !valid_step_id(&step.id) {
                return Err(PlanError::InvalidStepId(step.id.clone()));
            }
            if !ids.insert(step.id.clone()) {
                return Err(PlanError::DuplicateStepId(step.id.clone()));
            }
            if let Some(previous) = previous
                && step.phase < previous
            {
                return Err(PlanError::PhaseOutOfOrder {
                    step_id: step.id.clone(),
                    phase: step.phase,
                    previous,
                });
            }
            previous = Some(step.phase);
            for (key, value) in &step.env {
                validate_env(key, value).map_err(|error| PlanError::InvalidEnv {
                    step_id: step.id.clone(),
                    detail: error.to_string(),
                })?;
            }
        }
        Ok(Self { steps })
    }

    pub fn steps(&self) -> &[InstallStep] {
        &self.steps
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
}

fn valid_step_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    InvalidStepId(String),
    DuplicateStepId(String),
    PhaseOutOfOrder {
        step_id: String,
        phase: InstallPhase,
        previous: InstallPhase,
    },
    InvalidEnv {
        step_id: String,
        detail: String,
    },
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanError::InvalidStepId(id) => write!(f, "invalid install step id {id:?}"),
            PlanError::DuplicateStepId(id) => write!(f, "duplicate install step id {id:?}"),
            PlanError::PhaseOutOfOrder {
                step_id,
                phase,
                previous,
            } => write!(
                f,
                "install step {step_id:?} is in phase {} after {}",
                phase.name(),
                previous.name()
            ),
            PlanError::InvalidEnv { step_id, detail } => {
                write!(f, "install step {step_id:?}: {detail}")
            }
        }
    }
}

impl std::error::Error for PlanError {}

/// Result of one executed step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepOutcome {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
}

impl StepOutcome {
    pub fn exited(exit_code: i32) -> Self {
        Self {
            exit_code: Some(exit_code),
            signal: None,
        }
    }

    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutorErrorKind {
    /// The step process could not be started.
    Spawn,
    /// The invocation for the step could not be constructed.
    Invocation,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutorError {
    pub kind: ExecutorErrorKind,
    pub message: String,
}

impl ExecutorError {
    pub fn spawn(message: String) -> Self {
        Self {
            kind: ExecutorErrorKind::Spawn,
            message,
        }
    }

    pub fn invocation(message: String) -> Self {
        Self {
            kind: ExecutorErrorKind::Invocation,
            message,
        }
    }

    pub fn other(message: String) -> Self {
        Self {
            kind: ExecutorErrorKind::Other,
            message,
        }
    }
}

impl std::fmt::Display for ExecutorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "executor error ({:?}): {}", self.kind, self.message)
    }
}

impl std::error::Error for ExecutorError {}

/// Runs one install step inside the prepared root. Implementations
/// own the mechanism (container invocation, in-root exec); the plan
/// executor owns ordering, timing, and failure typing.
pub trait StepExecutor {
    fn run_step(&mut self, step: &InstallStep) -> Result<StepOutcome, ExecutorError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    pub id: String,
    pub phase: InstallPhase,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// Executor failure for a step that could not run; set only on
    /// an allowed failure, where no exit code or signal exists.
    pub error: Option<ExecutorError>,
    pub duration: Duration,
    /// The step failed and the plan allowed continuing past it.
    pub allowed_failure: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    pub steps: Vec<StepReport>,
    pub duration: Duration,
}

/// Typed install failure. `completed` carries every step that ran
/// before the failure, including allowed failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    StepFailed {
        step_id: String,
        phase: InstallPhase,
        exit_code: Option<i32>,
        signal: Option<i32>,
        completed: Vec<StepReport>,
    },
    ExecutorFailed {
        step_id: String,
        phase: InstallPhase,
        error: ExecutorError,
        completed: Vec<StepReport>,
    },
}

impl InstallError {
    pub fn step_id(&self) -> &str {
        match self {
            InstallError::StepFailed { step_id, .. }
            | InstallError::ExecutorFailed { step_id, .. } => step_id,
        }
    }

    pub fn phase(&self) -> InstallPhase {
        match self {
            InstallError::StepFailed { phase, .. } | InstallError::ExecutorFailed { phase, .. } => {
                *phase
            }
        }
    }

    pub fn stage(&self) -> Stage {
        self.phase().stage()
    }

    pub fn completed(&self) -> &[StepReport] {
        match self {
            InstallError::StepFailed { completed, .. }
            | InstallError::ExecutorFailed { completed, .. } => completed,
        }
    }
}

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InstallError::StepFailed {
                step_id,
                phase,
                exit_code,
                signal,
                ..
            } => write!(
                f,
                "install step {step_id:?} ({}) failed: exit_code={exit_code:?} signal={signal:?}",
                phase.name()
            ),
            InstallError::ExecutorFailed {
                step_id,
                phase,
                error,
                ..
            } => write!(
                f,
                "install step {step_id:?} ({}) could not run: {error}",
                phase.name()
            ),
        }
    }
}

impl std::error::Error for InstallError {}

/// Execute a plan in order, failing fast on the first step that
/// fails without `allow_failure`. Each phase times itself through
/// the shared stage timer; step and plan results count by phase.
pub fn execute_plan(
    plan: &InstallPlan,
    executor: &mut dyn StepExecutor,
    metrics: &Arc<Metrics>,
) -> Result<InstallReport, InstallError> {
    let started = Instant::now();
    let mut completed: Vec<StepReport> = Vec::new();
    let mut stage_timer: Option<(Stage, Timer)> = None;

    for step in plan.steps() {
        if stage_timer.as_ref().map(|(stage, _)| *stage) != Some(step.phase.stage()) {
            // Dropping the previous guard records that stage segment.
            stage_timer = Some((
                step.phase.stage(),
                metrics.timer(&stage_metric(step.phase.stage())),
            ));
        }
        let step_started = Instant::now();
        let outcome = match executor.run_step(step) {
            Ok(outcome) => outcome,
            Err(error) => {
                metrics.increment(&format!(
                    "install.step.{}.executor_failed",
                    step.phase.name()
                ));
                if !step.allow_failure {
                    metrics.increment("install.plan.failed");
                    return Err(InstallError::ExecutorFailed {
                        step_id: step.id.clone(),
                        phase: step.phase,
                        error,
                        completed,
                    });
                }
                metrics.increment(&format!(
                    "install.step.{}.failed_allowed",
                    step.phase.name()
                ));
                completed.push(StepReport {
                    id: step.id.clone(),
                    phase: step.phase,
                    exit_code: None,
                    signal: None,
                    error: Some(error),
                    duration: step_started.elapsed(),
                    allowed_failure: true,
                });
                continue;
            }
        };
        let duration = step_started.elapsed();
        if outcome.success() {
            metrics.increment(&format!("install.step.{}.ok", step.phase.name()));
            completed.push(StepReport {
                id: step.id.clone(),
                phase: step.phase,
                exit_code: outcome.exit_code,
                signal: outcome.signal,
                error: None,
                duration,
                allowed_failure: false,
            });
        } else if step.allow_failure {
            metrics.increment(&format!(
                "install.step.{}.failed_allowed",
                step.phase.name()
            ));
            completed.push(StepReport {
                id: step.id.clone(),
                phase: step.phase,
                exit_code: outcome.exit_code,
                signal: outcome.signal,
                error: None,
                duration,
                allowed_failure: true,
            });
        } else {
            metrics.increment(&format!("install.step.{}.failed", step.phase.name()));
            metrics.increment("install.plan.failed");
            return Err(InstallError::StepFailed {
                step_id: step.id.clone(),
                phase: step.phase,
                exit_code: outcome.exit_code,
                signal: outcome.signal,
                completed,
            });
        }
    }

    drop(stage_timer);
    metrics.increment("install.plan.ok");
    Ok(InstallReport {
        steps: completed,
        duration: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(id: &str, phase: InstallPhase) -> InstallStep {
        InstallStep::new(
            id,
            phase,
            BuildCommand::new("install-tool", vec![id.to_owned()]).unwrap(),
        )
    }

    struct ScriptedExecutor {
        outcomes: std::collections::VecDeque<Result<StepOutcome, ExecutorError>>,
        ran: Vec<String>,
    }

    impl ScriptedExecutor {
        fn new(outcomes: Vec<Result<StepOutcome, ExecutorError>>) -> Self {
            Self {
                outcomes: outcomes.into(),
                ran: Vec::new(),
            }
        }
    }

    impl StepExecutor for ScriptedExecutor {
        fn run_step(&mut self, step: &InstallStep) -> Result<StepOutcome, ExecutorError> {
            self.ran.push(step.id.clone());
            self.outcomes
                .pop_front()
                .unwrap_or(Ok(StepOutcome::exited(0)))
        }
    }

    fn counter(metrics: &Arc<Metrics>, name: &str) -> u64 {
        metrics
            .snapshot()
            .iter()
            .find(|metric| metric.name == name)
            .map(|metric| metric.counter.count)
            .unwrap_or(0)
    }

    #[test]
    fn plan_validation_rejects_duplicates_order_and_env() {
        assert!(matches!(
            InstallPlan::new(vec![
                step("bulk", InstallPhase::Bulk),
                step("bulk", InstallPhase::Scriptlet),
            ]),
            Err(PlanError::DuplicateStepId(_))
        ));
        assert!(matches!(
            InstallPlan::new(vec![
                step("scriptlets", InstallPhase::Scriptlet),
                step("bulk", InstallPhase::Bulk),
            ]),
            Err(PlanError::PhaseOutOfOrder { .. })
        ));
        assert!(matches!(
            InstallPlan::new(vec![step("bad id", InstallPhase::Bulk)]),
            Err(PlanError::InvalidStepId(_))
        ));
        assert!(matches!(
            InstallPlan::new(vec![
                step("bulk", InstallPhase::Bulk)
                    .with_env(BTreeMap::from([("1BAD".to_owned(), "x".to_owned())])),
            ]),
            Err(PlanError::InvalidEnv { .. })
        ));
    }

    #[test]
    fn phases_map_to_stages() {
        assert_eq!(InstallPhase::Prepare.stage(), Stage::Init);
        assert_eq!(InstallPhase::Bulk.stage(), Stage::Install);
        assert_eq!(InstallPhase::Scriptlet.stage(), Stage::Scriptlet);
        assert_eq!(InstallPhase::Finalize.stage(), Stage::Install);
    }

    #[test]
    fn execute_plan_runs_in_order_and_records_metrics() {
        let plan = InstallPlan::new(vec![
            step("prepare", InstallPhase::Prepare),
            step("bulk", InstallPhase::Bulk),
            step("scriptlets", InstallPhase::Scriptlet),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![]);
        let metrics = Metrics::new();
        let report = execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert_eq!(
            executor.ran,
            vec!["prepare", "bulk", "scriptlets", "finalize"]
        );
        assert_eq!(report.steps.len(), 4);
        assert!(report.steps.iter().all(|step| !step.allowed_failure));
        assert_eq!(counter(&metrics, "install.plan.ok"), 1);
        assert_eq!(counter(&metrics, "install.step.bulk.ok"), 1);
        assert_eq!(counter(&metrics, "install.step.scriptlet.ok"), 1);
        // Prepare, bulk+finalize share the install stage timer with
        // the scriptlet phase between them: three timer records.
        assert_eq!(counter(&metrics, "stage.init"), 1);
        assert_eq!(counter(&metrics, "stage.install"), 2);
        assert_eq!(counter(&metrics, "stage.scriptlet"), 1);
    }

    #[test]
    fn empty_plan_installs_nothing_successfully() {
        let plan = InstallPlan::new(vec![]).unwrap();
        assert!(plan.is_empty());
        let mut executor = ScriptedExecutor::new(vec![]);
        let metrics = Metrics::new();
        let report = execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert!(report.steps.is_empty());
        assert_eq!(counter(&metrics, "install.plan.ok"), 1);
    }

    #[test]
    fn step_failure_is_typed_and_stops_the_plan() {
        let plan = InstallPlan::new(vec![
            step("bulk", InstallPhase::Bulk),
            step("scriptlets", InstallPhase::Scriptlet),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![
            Ok(StepOutcome::exited(0)),
            Ok(StepOutcome {
                exit_code: None,
                signal: Some(9),
            }),
        ]);
        let metrics = Metrics::new();
        let error = execute_plan(&plan, &mut executor, &metrics).unwrap_err();
        assert_eq!(executor.ran, vec!["bulk", "scriptlets"]);
        assert_eq!(error.step_id(), "scriptlets");
        assert_eq!(error.phase(), InstallPhase::Scriptlet);
        assert_eq!(error.stage(), Stage::Scriptlet);
        assert_eq!(error.completed().len(), 1);
        assert_eq!(error.completed()[0].id, "bulk");
        assert!(matches!(
            error,
            InstallError::StepFailed {
                exit_code: None,
                signal: Some(9),
                ..
            }
        ));
        assert_eq!(counter(&metrics, "install.step.scriptlet.failed"), 1);
        assert_eq!(counter(&metrics, "install.plan.failed"), 1);
        // The failing phase still records its stage timer.
        assert_eq!(counter(&metrics, "stage.scriptlet"), 1);
    }

    #[test]
    fn executor_failure_is_typed_with_completed_steps() {
        let plan = InstallPlan::new(vec![
            step("bulk", InstallPhase::Bulk),
            step("scriptlets", InstallPhase::Scriptlet),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![
            Ok(StepOutcome::exited(0)),
            Err(ExecutorError::spawn("engine not found".to_owned())),
        ]);
        let metrics = Metrics::new();
        let error = execute_plan(&plan, &mut executor, &metrics).unwrap_err();
        assert_eq!(error.stage(), Stage::Scriptlet);
        assert_eq!(error.completed().len(), 1);
        assert!(matches!(
            error,
            InstallError::ExecutorFailed {
                error: ExecutorError {
                    kind: ExecutorErrorKind::Spawn,
                    ..
                },
                ..
            }
        ));
        assert_eq!(
            counter(&metrics, "install.step.scriptlet.executor_failed"),
            1
        );
        assert_eq!(counter(&metrics, "install.plan.failed"), 1);
    }

    #[test]
    fn adjacent_install_phases_share_one_stage_timer() {
        let plan = InstallPlan::new(vec![
            step("bulk", InstallPhase::Bulk),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![]);
        let metrics = Metrics::new();
        execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert_eq!(counter(&metrics, "stage.install"), 1);
    }

    #[test]
    fn allowed_executor_failure_is_recorded_and_execution_continues() {
        let plan = InstallPlan::new(vec![
            step("optional", InstallPhase::Scriptlet).with_allow_failure(true),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![
            Err(ExecutorError::spawn("engine not found".to_owned())),
            Ok(StepOutcome::exited(0)),
        ]);
        let metrics = Metrics::new();
        let report = execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert_eq!(executor.ran, ["optional", "finalize"]);
        assert_eq!(report.steps.len(), 2);
        assert!(report.steps[0].allowed_failure);
        assert_eq!(report.steps[0].exit_code, None);
        assert_eq!(report.steps[0].signal, None);
        assert_eq!(
            report.steps[0].error,
            Some(ExecutorError::spawn("engine not found".to_owned()))
        );
        assert_eq!(report.steps[1].error, None);
        assert_eq!(
            counter(&metrics, "install.step.scriptlet.executor_failed"),
            1
        );
        assert_eq!(
            counter(&metrics, "install.step.scriptlet.failed_allowed"),
            1
        );
        assert_eq!(counter(&metrics, "install.plan.failed"), 0);
        assert_eq!(counter(&metrics, "install.plan.ok"), 1);
    }

    #[test]
    fn allowed_failure_is_recorded_and_execution_continues() {
        let plan = InstallPlan::new(vec![
            step("bulk", InstallPhase::Bulk),
            step("optional", InstallPhase::Scriptlet).with_allow_failure(true),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![
            Ok(StepOutcome::exited(0)),
            Ok(StepOutcome::exited(1)),
            Ok(StepOutcome::exited(0)),
        ]);
        let metrics = Metrics::new();
        let report = execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert_eq!(report.steps.len(), 3);
        assert!(report.steps[1].allowed_failure);
        assert_eq!(report.steps[1].exit_code, Some(1));
        assert_eq!(
            counter(&metrics, "install.step.scriptlet.failed_allowed"),
            1
        );
        assert_eq!(counter(&metrics, "install.plan.ok"), 1);
    }
}
