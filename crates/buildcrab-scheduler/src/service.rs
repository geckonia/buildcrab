//! In-process service loop over the decision core.
//!
//! The loop composes [`solve`], [`dispatch`], and
//! [`publish_decision`] with persisted state and a typed worker
//! protocol. Deployment is the caller's: the loop is a library value
//! the caller drives with [`ServiceLoop::step`], storage rides the
//! [`StateStore`] trait, and worker traffic rides the
//! [`WorkerTransport`] trait. No sockets, files, or signing keys live
//! here.
//!
//! Protocol contract: an assignment names a job, a worker, and an
//! attempt number. Attempts for a job count from one and only ever
//! increase. A worker that receives an assignment it has already
//! accepted (same job and attempt) treats the repeat as the same
//! assignment, because a crash between sending and persisting makes
//! the loop send that attempt again after a restart. That resend may
//! land on a different worker when the first holder is absent, so
//! two workers can hold the same job and attempt; only the holder
//! recorded in the persisted in-flight state is authoritative, and
//! a predecessor holder's report is refused (`WrongWorker` while
//! the successor is in flight, `Duplicate` or `ConflictingReplay`
//! once the attempt is settled). Job execution must therefore
//! tolerate running more than once for one attempt.
//!
//! An outcome report names the job, worker, and attempt it answers;
//! the loop records each attempt exactly once, deduplicates an
//! exact replay, and refuses a conflicting or stale report without
//! recording it. Conflicting reports for one job, attempt, and
//! worker in a single poll resolve `Failed` first, so a success
//! claim never wins over a failure claim for the same attempt.
//! Delivery is at-least-once: the transport retains every report
//! until the loop acknowledges it with
//! [`WorkerTransport::acknowledge_outcomes`], which the loop does
//! only after the intake judgement is durably persisted. A crash
//! between polling and persisting therefore redelivers the report
//! instead of losing it, and the recorded history makes the
//! redelivery judge `Duplicate`. A refused report is a final
//! judgement, not a retry request: once acknowledged it is not
//! redelivered, and recovery from a refused or never-arriving
//! report is [`ServiceLoop::abandon_in_flight`], the caller's
//! lease-expiry action for a stuck assignment. The loop owns no
//! clock; the caller judges when a worker is dead or its lease has
//! expired and abandons the assignment, which settles that attempt
//! as failed under the retry policy and frees the worker.
//!
//! The recorded history is retained whole, because exact replay
//! judgement needs it, and intake scans it per report; state size
//! and per-step intake cost therefore grow with the total attempts
//! the loop has ever recorded. That bound suits a loop whose graph
//! is one build round; a caller running unbounded rounds starts a
//! fresh loop per round instead of growing one history forever.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::dispatch::{Assignment, UnassignedReason, WorkerSpec, dispatch, validate_workers};
use crate::graph::{JobId, JobOutcome, JobSpec, Schedule, solve};
use crate::publish::{PublishDecision, PublishSet, publish_decision};
use crate::{SchedulerError, validate_name};

/// The only [`ServiceState`] version this build reads or writes.
pub const SERVICE_STATE_VERSION: u32 = 1;

/// Bounded retry policy owned by the loop: a failed job re-enters
/// the graph until it has used `max_attempts` attempts in total
/// (the first attempt counts), then its outcome is terminal
/// `Failed` and dependents stay blocked on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryPolicy {
    /// Total attempts per job, at least one.
    pub max_attempts: u32,
}

impl RetryPolicy {
    /// Build a policy, refusing a zero attempt cap.
    pub fn new(max_attempts: u32) -> Result<Self, SchedulerError> {
        let policy = Self { max_attempts };
        policy.validate()?;
        Ok(policy)
    }

    fn validate(&self) -> Result<(), SchedulerError> {
        if self.max_attempts == 0 {
            return Err(SchedulerError::InvalidField {
                field: "max_attempts",
                reason: "must be at least 1",
            });
        }
        Ok(())
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self { max_attempts: 3 }
    }
}

/// One assignment sent to a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentMessage {
    /// The job dispatched.
    pub job: JobId,
    /// The worker it goes to.
    pub worker: String,
    /// Attempt number for this job, counting from one.
    pub attempt: u32,
}

/// One outcome a worker reports for an assignment it received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeReport {
    /// The job that ran.
    pub job: JobId,
    /// The worker that ran it.
    pub worker: String,
    /// The attempt this report answers.
    pub attempt: u32,
    /// How that attempt ended.
    pub outcome: JobOutcome,
}

/// A recorded outcome: one entry per completed attempt, in intake
/// order. The history is what makes replay judgement exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeRecord {
    /// The job that ran.
    pub job: JobId,
    /// The worker that ran it.
    pub worker: String,
    /// The attempt that completed.
    pub attempt: u32,
    /// How that attempt ended.
    pub outcome: JobOutcome,
}

/// An assignment sent and not yet answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InFlight {
    /// The worker holding the assignment.
    pub worker: String,
    /// The attempt in flight.
    pub attempt: u32,
}

/// Persisted loop state. Serializes as one self-describing value;
/// `version` gates reading, and unknown versions are refused rather
/// than guessed at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceState {
    /// State format version; must equal [`SERVICE_STATE_VERSION`].
    pub version: u32,
    /// Every job the loop knows, in submission order.
    pub jobs: Vec<JobSpec>,
    /// Terminal outcomes only. A failed job with attempts left is
    /// absent here and re-enters the graph.
    pub outcomes: BTreeMap<JobId, JobOutcome>,
    /// Completed attempts per job; absent means none completed.
    pub attempts: BTreeMap<JobId, u32>,
    /// Assignments sent and not yet answered, by job.
    pub in_flight: BTreeMap<JobId, InFlight>,
    /// Every recorded outcome, in intake order.
    pub history: Vec<OutcomeRecord>,
    /// The publish set the caller last confirmed published.
    #[serde(default)]
    pub published: Option<PublishSet>,
}

impl ServiceState {
    /// Empty state at the current version.
    pub fn new() -> Self {
        Self {
            version: SERVICE_STATE_VERSION,
            jobs: Vec::new(),
            outcomes: BTreeMap::new(),
            attempts: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            history: Vec::new(),
            published: None,
        }
    }

    /// Check the version and every cross-field invariant, so a
    /// restored state is judged whole before the loop trusts it.
    pub fn validate(&self) -> Result<(), StateError> {
        if self.version != SERVICE_STATE_VERSION {
            return Err(StateError::UnsupportedVersion {
                found: self.version,
                supported: SERVICE_STATE_VERSION,
            });
        }
        let mut known: BTreeSet<&JobId> = BTreeSet::new();
        for job in &self.jobs {
            job.validate()?;
            if !known.insert(&job.id) {
                return Err(SchedulerError::DuplicateJob {
                    job: job.id.clone(),
                }
                .into());
            }
        }
        for job in self
            .outcomes
            .keys()
            .chain(self.attempts.keys())
            .chain(self.in_flight.keys())
        {
            if !known.contains(job) {
                return Err(StateError::Inconsistent {
                    reason: "state names a job outside the graph",
                });
            }
        }
        // History is the ground truth for attempts: per job the
        // recorded attempts are exactly 1..=attempts, in order.
        let mut recorded: BTreeMap<&JobId, Vec<&OutcomeRecord>> = BTreeMap::new();
        for record in &self.history {
            if !known.contains(&record.job) {
                return Err(StateError::Inconsistent {
                    reason: "history names a job outside the graph",
                });
            }
            validate_name("worker", &record.worker)?;
            recorded.entry(&record.job).or_default().push(record);
        }
        for (job, records) in &recorded {
            let completed = self.attempts.get(*job).copied().unwrap_or(0);
            if completed as usize != records.len() {
                return Err(StateError::Inconsistent {
                    reason: "attempts disagree with recorded history",
                });
            }
            for (index, record) in records.iter().enumerate() {
                if record.attempt as usize != index + 1 {
                    return Err(StateError::Inconsistent {
                        reason: "recorded attempts are not sequential from one",
                    });
                }
            }
            let succeeded = records
                .iter()
                .any(|record| record.outcome == JobOutcome::Succeeded);
            if records[..records.len() - 1]
                .iter()
                .any(|record| record.outcome == JobOutcome::Succeeded)
            {
                return Err(StateError::Inconsistent {
                    reason: "succeeded attempt is not the job's last recorded attempt",
                });
            }
            match self.outcomes.get(*job) {
                Some(JobOutcome::Succeeded) => {
                    if records.last().map(|r| r.outcome) != Some(JobOutcome::Succeeded) {
                        return Err(StateError::Inconsistent {
                            reason: "succeeded outcome without a succeeded last attempt",
                        });
                    }
                }
                Some(JobOutcome::Failed) => {
                    if succeeded || records.last().map(|r| r.outcome) != Some(JobOutcome::Failed) {
                        return Err(StateError::Inconsistent {
                            reason: "failed outcome disagrees with recorded history",
                        });
                    }
                }
                None => {
                    if succeeded {
                        return Err(StateError::Inconsistent {
                            reason: "succeeded attempt without a terminal outcome",
                        });
                    }
                }
            }
        }
        for (job, completed) in &self.attempts {
            if *completed == 0 || !recorded.contains_key(job) {
                return Err(StateError::Inconsistent {
                    reason: "attempts disagree with recorded history",
                });
            }
        }
        for job in self.outcomes.keys() {
            if !recorded.contains_key(job) {
                return Err(StateError::Inconsistent {
                    reason: "terminal outcome without recorded history",
                });
            }
        }
        for (job, flight) in &self.in_flight {
            validate_name("worker", &flight.worker)?;
            if self.outcomes.contains_key(job) {
                return Err(StateError::Inconsistent {
                    reason: "terminal job is still in flight",
                });
            }
            let completed = self.attempts.get(job).copied().unwrap_or(0);
            if flight.attempt != completed + 1 {
                return Err(StateError::Inconsistent {
                    reason: "in-flight attempt is not the next attempt",
                });
            }
        }
        // A job only ever runs once every dependency has succeeded,
        // so recorded attempts and in-flight assignments exist only
        // for dependency-satisfied jobs, and a dependency's success
        // is recorded before the dependent's first attempt.
        let by_id: BTreeMap<&JobId, &JobSpec> =
            self.jobs.iter().map(|job| (&job.id, job)).collect();
        let succeeded_at: BTreeMap<&JobId, usize> = self
            .history
            .iter()
            .enumerate()
            .filter(|(_, record)| record.outcome == JobOutcome::Succeeded)
            .map(|(index, record)| (&record.job, index))
            .collect();
        let deps_succeeded = |job: &JobId| {
            by_id[job]
                .depends_on
                .iter()
                .all(|dep| self.outcomes.get(dep) == Some(&JobOutcome::Succeeded))
        };
        for (index, record) in self.history.iter().enumerate() {
            if !deps_succeeded(&record.job) {
                return Err(StateError::Inconsistent {
                    reason: "recorded attempt for a job whose dependencies have not all succeeded",
                });
            }
            let recorded_before = by_id[&record.job]
                .depends_on
                .iter()
                .all(|dep| succeeded_at.get(dep).is_some_and(|at| *at < index));
            if !recorded_before {
                return Err(StateError::Inconsistent {
                    reason: "recorded attempt precedes a dependency's recorded success",
                });
            }
        }
        let mut flight_workers: BTreeSet<&str> = BTreeSet::new();
        for (job, flight) in &self.in_flight {
            if !flight_workers.insert(flight.worker.as_str()) {
                return Err(StateError::Inconsistent {
                    reason: "one worker holds two in-flight assignments",
                });
            }
            if !deps_succeeded(job) {
                return Err(StateError::Inconsistent {
                    reason: "in-flight job whose dependencies have not all succeeded",
                });
            }
        }
        if let Some(published) = &self.published {
            published.validate()?;
        }
        Ok(())
    }

    fn completed_attempts(&self, job: &JobId) -> u32 {
        self.attempts.get(job).copied().unwrap_or(0)
    }
}

impl Default for ServiceState {
    fn default() -> Self {
        Self::new()
    }
}

/// A persisted state the loop refuses to run on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    /// The state version is not one this build reads.
    UnsupportedVersion {
        /// Version found in the state.
        found: u32,
        /// Version this build supports.
        supported: u32,
    },
    /// Fields disagree with each other.
    Inconsistent {
        /// Which invariant broke.
        reason: &'static str,
    },
    /// A job or publish set inside the state is invalid.
    Scheduler(SchedulerError),
}

impl From<SchedulerError> for StateError {
    fn from(error: SchedulerError) -> Self {
        StateError::Scheduler(error)
    }
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StateError::UnsupportedVersion { found, supported } => {
                write!(
                    f,
                    "state version {found} is not supported (expected {supported})"
                )
            }
            StateError::Inconsistent { reason } => write!(f, "inconsistent state: {reason}"),
            StateError::Scheduler(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for StateError {}

/// Persistence the caller owns: load the whole state, save the
/// whole state.
///
/// `save` replaces the stored state wholesale and atomically: the
/// stored value is always either the previous state or the new
/// state, whole, never a torn mix of the two. An error return does
/// not say which of the two is stored; the loop's in-memory state
/// stays authoritative for its process, stays marked unsaved, and
/// a later step or mutation saves it whole again, converging the
/// store. The loop saves only when a step or mutation changed the
/// state, so an idle step writes nothing. A restart resumes the
/// last state a save durably landed; a mutation whose save never
/// landed is not in the stored state, and each such mutation has
/// its recovery: unacknowledged outcome reports redeliver,
/// assignments resend as the same attempt, an abandoned assignment
/// is still in flight and can be abandoned again, added jobs are
/// absent and can be added again, and an unconfirmed publish
/// baseline re-decides `Publish`.
pub trait StateStore {
    /// Storage failure type.
    type Error;
    /// The stored state, or `None` when nothing was ever saved.
    fn load(&mut self) -> Result<Option<ServiceState>, Self::Error>;
    /// Replace the stored state wholesale and atomically: either
    /// the new state is stored whole or the previous state remains,
    /// never a torn mix.
    fn save(&mut self, state: &ServiceState) -> Result<(), Self::Error>;
}

/// Worker traffic the caller owns: assignments out, outcome reports
/// in.
///
/// Outcome delivery is at-least-once and may repeat or reorder
/// reports. Polling does not acknowledge: the transport retains
/// every report it has delivered until the loop acknowledges it
/// with [`acknowledge_outcomes`](WorkerTransport::acknowledge_outcomes),
/// and redelivers unacknowledged reports on later polls, including
/// after a loop restart over the same transport. The loop
/// acknowledges only after the intake judgement is durably
/// persisted, so a crash between polling and persisting loses no
/// report; the loop deduplicates and judges each report against
/// recorded history, so the transport owes no exactly-once
/// guarantee. An acknowledged report is finally judged, recorded
/// or refused, and is not redelivered.
pub trait WorkerTransport {
    /// Transport failure type.
    type Error;
    /// Send one assignment to its worker. An error means the loop
    /// treats the assignment as not sent and may send the same
    /// attempt again, possibly to a different worker; a worker that
    /// did receive it despite the error is a predecessor holder
    /// under the module protocol contract.
    fn send_assignment(&mut self, message: &AssignmentMessage) -> Result<(), Self::Error>;
    /// The outcome reports not yet acknowledged, in any order.
    /// Polling acknowledges nothing; an error delivers nothing and
    /// retains every report for a later poll.
    fn poll_outcomes(&mut self) -> Result<Vec<OutcomeReport>, Self::Error>;
    /// The loop has durably judged these reports; the transport
    /// stops redelivering them. An error leaves them unacknowledged
    /// and they redeliver, judging `Duplicate` or refused again.
    fn acknowledge_outcomes(&mut self, results: &[IntakeResult]) -> Result<(), Self::Error>;
}

/// In-memory [`StateStore`] for tests and single-process callers
/// that keep durability elsewhere.
#[derive(Debug, Clone, Default)]
pub struct MemoryStore {
    /// The last saved state.
    pub state: Option<ServiceState>,
    /// How many saves landed.
    pub saves: u64,
}

impl StateStore for MemoryStore {
    type Error = std::convert::Infallible;

    fn load(&mut self) -> Result<Option<ServiceState>, Self::Error> {
        Ok(self.state.clone())
    }

    fn save(&mut self, state: &ServiceState) -> Result<(), Self::Error> {
        self.state = Some(state.clone());
        self.saves += 1;
        Ok(())
    }
}

/// In-memory [`WorkerTransport`] for tests: sent assignments are
/// collected, outcome reports are queued by the caller and retained
/// until the loop acknowledges them.
#[derive(Debug, Clone, Default)]
pub struct MemoryTransport {
    /// Assignments sent, in send order.
    pub sent: Vec<AssignmentMessage>,
    /// Outcome reports queued and not yet acknowledged, in queue
    /// order. Polling returns them without draining; acknowledging
    /// removes them.
    pub inbox: Vec<OutcomeReport>,
}

impl MemoryTransport {
    /// Queue one outcome report for the next poll.
    pub fn push_outcome(&mut self, report: OutcomeReport) {
        self.inbox.push(report);
    }
}

impl WorkerTransport for MemoryTransport {
    type Error = std::convert::Infallible;

    fn send_assignment(&mut self, message: &AssignmentMessage) -> Result<(), Self::Error> {
        self.sent.push(message.clone());
        Ok(())
    }

    fn poll_outcomes(&mut self) -> Result<Vec<OutcomeReport>, Self::Error> {
        Ok(self.inbox.clone())
    }

    fn acknowledge_outcomes(&mut self, results: &[IntakeResult]) -> Result<(), Self::Error> {
        for result in results {
            if let Some(index) = self
                .inbox
                .iter()
                .position(|report| report == &result.report)
            {
                self.inbox.remove(index);
            }
        }
        Ok(())
    }
}

/// Why an outcome report was refused without being recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// The report names a job outside the graph.
    UnknownJob,
    /// The worker name is empty or carries whitespace/control.
    InvalidWorker,
    /// That attempt is already recorded with a different worker or
    /// outcome; the recorded entry stands.
    ConflictingReplay,
    /// The job has no assignment in flight for that attempt: it was
    /// never dispatched, already answered under another attempt, or
    /// the attempt is ahead of the one in flight.
    NotInFlight,
    /// The attempt is in flight on a different worker than the one
    /// reporting.
    WrongWorker {
        /// Worker holding the assignment.
        expected: String,
    },
}

/// What intake did with one outcome report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntakeVerdict {
    /// Recorded. `terminal` carries the job's terminal outcome when
    /// this attempt settled it; `None` means the job re-enters the
    /// graph for another attempt.
    Recorded {
        /// Terminal outcome, when this attempt settled the job.
        terminal: Option<JobOutcome>,
    },
    /// An exact replay of a recorded attempt; nothing changed.
    Duplicate,
    /// Refused; nothing changed.
    Refused(RefusalReason),
}

/// One outcome report and its intake verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntakeResult {
    /// The report as received.
    pub report: OutcomeReport,
    /// What intake did with it.
    pub verdict: IntakeVerdict,
}

/// An in-flight assignment the caller abandoned as stuck, settled
/// as a failed attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbandonedAssignment {
    /// The job whose assignment was abandoned.
    pub job: JobId,
    /// The worker that held the assignment.
    pub worker: String,
    /// The attempt settled as failed.
    pub attempt: u32,
    /// Terminal outcome when that attempt used up the retry cap;
    /// `None` means the job re-enters the graph and the next step
    /// may dispatch it as the next attempt.
    pub terminal: Option<JobOutcome>,
}

/// What [`ServiceLoop::abandon_in_flight`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbandonOutcome {
    /// The assignment was in flight and is now settled as a failed
    /// attempt; its worker is free.
    Abandoned(AbandonedAssignment),
    /// The job has no assignment in flight (unknown, pending, or
    /// already settled); nothing changed.
    NotInFlight,
}

/// What one [`ServiceLoop::step`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    /// Intake verdicts, in deterministic report order (job, attempt,
    /// worker, outcome), independent of transport delivery order.
    pub intake: Vec<IntakeResult>,
    /// Jobs that became terminal in this step, sorted.
    pub newly_terminal: Vec<JobId>,
    /// The solved graph after intake. Ready includes jobs already
    /// in flight; `assignments` and `unassigned` cover only jobs
    /// dispatched or judged in this step.
    pub schedule: Schedule,
    /// Assignments sent in this step, in dispatch order.
    pub assignments: Vec<AssignmentMessage>,
    /// Ready jobs that got no worker in this step, with reasons.
    pub unassigned: BTreeMap<JobId, UnassignedReason>,
    /// Publish decision for the candidate the caller supplied, or
    /// `None` when no candidate was supplied.
    pub publish: Option<PublishDecision>,
    /// Every job is terminal.
    pub complete: bool,
}

/// A loop step or construction failure. Intake refusals are not
/// errors; they ride [`StepReport::intake`].
#[derive(Debug)]
pub enum ServiceError<StoreError, TransportError> {
    /// The decision core refused an input.
    Scheduler(SchedulerError),
    /// Persisted state was refused.
    State(StateError),
    /// Storage failed. The mutation that triggered the save is
    /// applied in the loop's in-memory state, which stays ahead of
    /// the store and authoritative for this process; read it with
    /// [`ServiceLoop::state`] instead of blindly retrying the same
    /// mutation, and a later step or mutation saves it whole
    /// again.
    Store(StoreError),
    /// Transport failed. A poll failure delivers and mutates
    /// nothing. A send failure mid-dispatch returns after the
    /// assignments already sent are recorded in flight, the step's
    /// intake is persisted and acknowledged, when storage allows;
    /// an acknowledge failure returns after the intake is durable
    /// and the reports redeliver as duplicates. Either way the
    /// step report is lost and [`ServiceLoop::state`] is the
    /// recovery read.
    Transport(TransportError),
}

impl<StoreError: std::fmt::Display, TransportError: std::fmt::Display> std::fmt::Display
    for ServiceError<StoreError, TransportError>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::Scheduler(error) => write!(f, "{error}"),
            ServiceError::State(error) => write!(f, "{error}"),
            ServiceError::Store(error) => write!(f, "state store: {error}"),
            ServiceError::Transport(error) => write!(f, "worker transport: {error}"),
        }
    }
}

impl<
    StoreError: std::fmt::Debug + std::fmt::Display,
    TransportError: std::fmt::Debug + std::fmt::Display,
> std::error::Error for ServiceError<StoreError, TransportError>
{
}

impl<StoreError, TransportError> From<SchedulerError> for ServiceError<StoreError, TransportError> {
    fn from(error: SchedulerError) -> Self {
        ServiceError::Scheduler(error)
    }
}

impl<StoreError, TransportError> From<StateError> for ServiceError<StoreError, TransportError> {
    fn from(error: StateError) -> Self {
        ServiceError::State(error)
    }
}

/// The in-process service loop. The caller owns deployment: drive
/// [`step`](ServiceLoop::step) on whatever cadence and runtime the
/// deployment uses, supply the current worker set each step, build
/// a publish candidate from the completion set when
/// `newly_terminal` is non-empty or an abandonment settles a job
/// terminally, and abandon in-flight assignments whose worker is
/// dead or whose lease has expired.
#[derive(Debug)]
pub struct ServiceLoop<Store: StateStore, Transport: WorkerTransport> {
    state: ServiceState,
    policy: RetryPolicy,
    store: Store,
    transport: Transport,
    /// In-memory state is ahead of the store after a failed save.
    unsaved: bool,
}

impl<Store: StateStore, Transport: WorkerTransport> ServiceLoop<Store, Transport> {
    /// Start a fresh loop over `jobs` and persist the initial state,
    /// so a restart before the first step still resumes this graph.
    /// This replaces whatever the store held; use
    /// [`restore`](ServiceLoop::restore) to resume stored state. If
    /// persisting fails, the initial state may or may not be the
    /// stored state; `restore` reads whichever landed.
    pub fn new(
        jobs: Vec<JobSpec>,
        policy: RetryPolicy,
        mut store: Store,
        transport: Transport,
    ) -> Result<Self, ServiceError<Store::Error, Transport::Error>> {
        policy.validate()?;
        let mut state = ServiceState::new();
        state.jobs = jobs;
        state.validate()?;
        // Solving once judges duplicate ids and dependency shape the
        // same way every later step will.
        solve(&state.jobs, &state.outcomes)?;
        store.save(&state).map_err(ServiceError::Store)?;
        Ok(Self {
            state,
            policy,
            store,
            transport,
            unsaved: false,
        })
    }

    /// Resume from stored state. `Ok(None)` means the store held
    /// nothing; the caller decides whether that is a fresh start.
    /// Unknown state versions and inconsistent state are refused.
    pub fn restore(
        policy: RetryPolicy,
        mut store: Store,
        transport: Transport,
    ) -> Result<Option<Self>, ServiceError<Store::Error, Transport::Error>> {
        policy.validate()?;
        let Some(state) = store.load().map_err(ServiceError::Store)? else {
            return Ok(None);
        };
        state.validate()?;
        Ok(Some(Self {
            state,
            policy,
            store,
            transport,
            unsaved: false,
        }))
    }

    /// The current in-memory state, authoritative for this process.
    /// After a save failure it is ahead of the store until the next
    /// successful save.
    pub fn state(&self) -> &ServiceState {
        &self.state
    }

    /// The store, for caller inspection.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// The transport, for caller inspection.
    pub fn transport(&self) -> &Transport {
        &self.transport
    }

    /// Mutable transport access, so an in-memory caller can queue
    /// outcome reports between steps.
    pub fn transport_mut(&mut self) -> &mut Transport {
        &mut self.transport
    }

    /// Every job is terminal.
    pub fn is_complete(&self) -> bool {
        self.state.outcomes.len() == self.state.jobs.len()
    }

    /// Add jobs to the graph and persist. Ids already known are
    /// refused whole: either every job lands or none does. A save
    /// failure leaves the jobs added in memory; see
    /// [`ServiceError::Store`].
    pub fn add_jobs(
        &mut self,
        jobs: Vec<JobSpec>,
    ) -> Result<(), ServiceError<Store::Error, Transport::Error>> {
        let mut candidate = self.state.clone();
        candidate.jobs.extend(jobs);
        candidate.validate()?;
        solve(&candidate.jobs, &candidate.outcomes)?;
        if candidate != self.state {
            self.state = candidate;
            self.unsaved = true;
        }
        self.persist()
    }

    /// Confirm a publish set is published and persist it as the
    /// baseline for later decisions. The loop never advances the
    /// baseline on its own: a decision to publish stays pending
    /// until the caller confirms, so a crash mid-publish re-decides
    /// `Publish` rather than skipping work that never landed. The
    /// confirmed set is trusted as-is: confirm only a set actually
    /// published, for the target it was published to, because every
    /// later candidate for a different target fails
    /// `MismatchedPublishTarget` until the baseline is re-marked. A
    /// save failure leaves the baseline advanced in memory; see
    /// [`ServiceError::Store`].
    pub fn mark_published(
        &mut self,
        published: PublishSet,
    ) -> Result<(), ServiceError<Store::Error, Transport::Error>> {
        published.validate()?;
        if self.state.published.as_ref() != Some(&published) {
            self.state.published = Some(published);
            self.unsaved = true;
        }
        self.persist()
    }

    /// Abandon a stuck in-flight assignment: the caller's
    /// lease-expiry action when a worker is dead, unreachable, or
    /// past the caller's deadline for the job. The loop owns no
    /// clock and cannot tell a dead worker from a slow one, so the
    /// caller judges expiry; abandoning a live worker duplicates
    /// execution, which the protocol already requires jobs to
    /// tolerate.
    ///
    /// The abandoned attempt is settled as `Failed` in the recorded
    /// history under its holder, so it counts against the retry
    /// cap exactly like a reported failure: with attempts left the
    /// job re-enters the graph and the next step may dispatch it as
    /// the next attempt, to any eligible worker; at the cap it is
    /// terminal `Failed` and dependents stay in
    /// `failed_dependencies`. The holder's late report then judges
    /// `Duplicate` when it reports that failure exactly, and
    /// `ConflictingReplay` otherwise; the recorded settlement
    /// stands either way. Abandoning a job with nothing in flight
    /// changes nothing, so the caller may retry after a crash: an
    /// abandonment whose save never landed leaves the assignment in
    /// flight in the stored state, ready to abandon again. A save
    /// failure leaves the abandonment applied in memory; see
    /// [`ServiceError::Store`].
    pub fn abandon_in_flight(
        &mut self,
        job: &JobId,
    ) -> Result<AbandonOutcome, ServiceError<Store::Error, Transport::Error>> {
        let Some(flight) = self.state.in_flight.get(job).cloned() else {
            self.persist()?;
            return Ok(AbandonOutcome::NotInFlight);
        };
        let terminal = self.record_attempt(job, &flight.worker, flight.attempt, JobOutcome::Failed);
        let outcome = AbandonOutcome::Abandoned(AbandonedAssignment {
            job: job.clone(),
            worker: flight.worker,
            attempt: flight.attempt,
            terminal,
        });
        self.persist()?;
        Ok(outcome)
    }

    /// Save the in-memory state whole when a mutation left it ahead
    /// of the store; a clean state writes nothing.
    fn persist(&mut self) -> Result<(), ServiceError<Store::Error, Transport::Error>> {
        if !self.unsaved {
            return Ok(());
        }
        self.store.save(&self.state).map_err(ServiceError::Store)?;
        self.unsaved = false;
        Ok(())
    }

    /// Settle one attempt in the recorded history and return its
    /// terminal outcome, when it settles the job.
    fn record_attempt(
        &mut self,
        job: &JobId,
        worker: &str,
        attempt: u32,
        outcome: JobOutcome,
    ) -> Option<JobOutcome> {
        self.state.in_flight.remove(job);
        *self.state.attempts.entry(job.clone()).or_insert(0) += 1;
        self.state.history.push(OutcomeRecord {
            job: job.clone(),
            worker: worker.to_owned(),
            attempt,
            outcome,
        });
        let terminal = match outcome {
            JobOutcome::Succeeded => Some(JobOutcome::Succeeded),
            JobOutcome::Failed if attempt >= self.policy.max_attempts => Some(JobOutcome::Failed),
            JobOutcome::Failed => None,
        };
        if let Some(terminal) = terminal {
            self.state.outcomes.insert(job.clone(), terminal);
        }
        self.unsaved = true;
        terminal
    }

    /// One loop step: judge the worker specs and the publish
    /// candidate, poll and record outcomes under the retry policy,
    /// solve the graph, dispatch ready jobs that are not already in
    /// flight, persist any mutation, and acknowledge the polled
    /// reports once their judgement is durable.
    ///
    /// Worker-spec and publish-candidate errors are judged before
    /// polling, so they mutate nothing and leave every report
    /// unacknowledged for a corrected step. A step that changes
    /// nothing saves nothing, unless an earlier save failure left
    /// the state unsaved, in which case the step retries that save
    /// whole. If persisting fails, the error surfaces, the
    /// in-memory state stays ahead of the store, and the polled
    /// reports stay unacknowledged, so they redeliver instead of
    /// being lost. A transport failure after
    /// intake loses the step report but not the intake; see
    /// [`ServiceError::Transport`].
    ///
    /// Workers holding an in-flight assignment from this loop are
    /// treated as busy whatever `workers` says about them, so one
    /// worker never holds two of this loop's jobs. A ready job whose
    /// dependency failed terminally is not dispatched; it stays in
    /// `schedule.failed_dependencies`.
    pub fn step(
        &mut self,
        workers: &[WorkerSpec],
        publish_candidate: Option<&PublishSet>,
    ) -> Result<StepReport, ServiceError<Store::Error, Transport::Error>> {
        validate_workers(workers)?;
        let publish = match publish_candidate {
            Some(candidate) => Some(publish_decision(self.state.published.as_ref(), candidate)?),
            None => None,
        };
        self.persist()?;
        let mut reports = self
            .transport
            .poll_outcomes()
            .map_err(ServiceError::Transport)?;
        // Delivery order is transport noise; intake order is fixed.
        reports.sort_by(|a, b| {
            a.job
                .cmp(&b.job)
                .then_with(|| a.attempt.cmp(&b.attempt))
                .then_with(|| a.worker.cmp(&b.worker))
                .then_with(|| outcome_rank(a.outcome).cmp(&outcome_rank(b.outcome)))
        });
        let mut intake = Vec::with_capacity(reports.len());
        let mut newly_terminal: BTreeSet<JobId> = BTreeSet::new();
        for report in reports {
            let verdict = self.intake(&report);
            if let IntakeVerdict::Recorded { terminal: Some(_) } = verdict {
                newly_terminal.insert(report.job.clone());
            }
            intake.push(IntakeResult { report, verdict });
        }
        // A policy that shrank across a restart can leave a failed
        // job at or past the cap without a terminal outcome; settle
        // it here instead of dispatching past the cap.
        let exhausted: Vec<JobId> = self
            .state
            .jobs
            .iter()
            .map(|job| &job.id)
            .filter(|id| {
                !self.state.outcomes.contains_key(*id) && !self.state.in_flight.contains_key(*id)
            })
            .filter(|id| {
                let completed = self.state.completed_attempts(id);
                completed >= self.policy.max_attempts && completed > 0
            })
            .cloned()
            .collect();
        for id in exhausted {
            self.state.outcomes.insert(id.clone(), JobOutcome::Failed);
            self.unsaved = true;
            newly_terminal.insert(id);
        }

        let outcome = self.dispatch_ready(workers);
        // Recorded outcomes and sent assignments persist even when
        // dispatch failed partway; losing them would re-run settled
        // work. Acknowledging waits for that save, so a crash or a
        // failed save redelivers the reports instead of losing them.
        self.persist()?;
        if !intake.is_empty() {
            self.transport
                .acknowledge_outcomes(&intake)
                .map_err(ServiceError::Transport)?;
        }
        let dispatched = outcome?;
        let (schedule, assignments, unassigned) = (
            dispatched.schedule,
            dispatched.assignments,
            dispatched.unassigned,
        );
        Ok(StepReport {
            intake,
            newly_terminal: newly_terminal.into_iter().collect(),
            schedule,
            assignments,
            unassigned,
            publish,
            complete: self.is_complete(),
        })
    }

    fn dispatch_ready(
        &mut self,
        workers: &[WorkerSpec],
    ) -> Result<DispatchOutcome, ServiceError<Store::Error, Transport::Error>> {
        let schedule = solve(&self.state.jobs, &self.state.outcomes)?;
        let by_id: BTreeMap<&JobId, &JobSpec> =
            self.state.jobs.iter().map(|job| (&job.id, job)).collect();
        let ready: Vec<JobSpec> = schedule
            .ready
            .iter()
            .filter(|id| !self.state.in_flight.contains_key(*id))
            .map(|id| by_id[id].clone())
            .collect();
        let busy: BTreeSet<&str> = self
            .state
            .in_flight
            .values()
            .map(|flight| flight.worker.as_str())
            .collect();
        let adjusted: Vec<WorkerSpec> = workers
            .iter()
            .map(|worker| {
                let mut worker = worker.clone();
                if busy.contains(worker.id.as_str()) {
                    worker.busy = true;
                }
                worker
            })
            .collect();
        let plan = dispatch(&ready, &adjusted)?;
        let mut assignments = Vec::with_capacity(plan.assignments.len());
        for Assignment { job, worker } in plan.assignments {
            let message = AssignmentMessage {
                attempt: self.state.completed_attempts(&job) + 1,
                job,
                worker,
            };
            self.transport
                .send_assignment(&message)
                .map_err(ServiceError::Transport)?;
            self.state.in_flight.insert(
                message.job.clone(),
                InFlight {
                    worker: message.worker.clone(),
                    attempt: message.attempt,
                },
            );
            self.unsaved = true;
            assignments.push(message);
        }
        Ok(DispatchOutcome {
            schedule,
            assignments,
            unassigned: plan.unassigned,
        })
    }

    fn intake(&mut self, report: &OutcomeReport) -> IntakeVerdict {
        if !self.state.jobs.iter().any(|job| job.id == report.job) {
            return IntakeVerdict::Refused(RefusalReason::UnknownJob);
        }
        if validate_name("worker", &report.worker).is_err() {
            return IntakeVerdict::Refused(RefusalReason::InvalidWorker);
        }
        if let Some(record) = self
            .state
            .history
            .iter()
            .find(|record| record.job == report.job && record.attempt == report.attempt)
        {
            if record.worker == report.worker && record.outcome == report.outcome {
                return IntakeVerdict::Duplicate;
            }
            return IntakeVerdict::Refused(RefusalReason::ConflictingReplay);
        }
        let Some(flight) = self.state.in_flight.get(&report.job) else {
            return IntakeVerdict::Refused(RefusalReason::NotInFlight);
        };
        if flight.attempt != report.attempt {
            return IntakeVerdict::Refused(RefusalReason::NotInFlight);
        }
        if flight.worker != report.worker {
            return IntakeVerdict::Refused(RefusalReason::WrongWorker {
                expected: flight.worker.clone(),
            });
        }
        let terminal =
            self.record_attempt(&report.job, &report.worker, report.attempt, report.outcome);
        IntakeVerdict::Recorded { terminal }
    }
}

fn outcome_rank(outcome: JobOutcome) -> u8 {
    match outcome {
        JobOutcome::Failed => 0,
        JobOutcome::Succeeded => 1,
    }
}

/// The dispatch half of a step, before the step report wraps it.
struct DispatchOutcome {
    schedule: Schedule,
    assignments: Vec<AssignmentMessage>,
    unassigned: BTreeMap<JobId, UnassignedReason>,
}
