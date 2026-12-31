use std::collections::{BTreeMap, BTreeSet};

use buildcrab_scheduler::{
    AbandonOutcome, AbandonedAssignment, Artifact, AssignmentMessage, Constraints, IntakeResult,
    IntakeVerdict, JobId, JobOutcome, JobSpec, MemoryStore, MemoryTransport, OutcomeRecord,
    OutcomeReport, PublishDecision, PublishSet, RefusalReason, RetryPolicy, SERVICE_STATE_VERSION,
    ServiceError, ServiceLoop, ServiceState, StateError, StateStore, UnassignedReason, WorkerSpec,
    WorkerTransport,
};

fn job(id: &str, deps: &[&str]) -> JobSpec {
    JobSpec {
        id: JobId::new(id).unwrap(),
        arch: "x86_64".to_owned(),
        priority: 0,
        depends_on: deps.iter().map(|d| JobId::new(d).unwrap()).collect(),
        constraints: Constraints::default(),
    }
}

fn worker(id: &str) -> WorkerSpec {
    WorkerSpec {
        id: id.to_owned(),
        arch: "x86_64".to_owned(),
        capabilities: BTreeSet::new(),
        memory_mib: 4096,
        disk_mib: 4096,
        busy: false,
    }
}

fn report(job: &str, worker: &str, attempt: u32, outcome: JobOutcome) -> OutcomeReport {
    OutcomeReport {
        job: JobId::new(job).unwrap(),
        worker: worker.to_owned(),
        attempt,
        outcome,
    }
}

fn id(value: &str) -> JobId {
    JobId::new(value).unwrap()
}

type Loop = ServiceLoop<MemoryStore, MemoryTransport>;

fn make_loop(jobs: Vec<JobSpec>, max_attempts: u32) -> Loop {
    ServiceLoop::new(
        jobs,
        RetryPolicy::new(max_attempts).unwrap(),
        MemoryStore::default(),
        MemoryTransport::default(),
    )
    .unwrap()
}

fn publish_set(file_name: &str) -> PublishSet {
    PublishSet {
        project: "proj".to_owned(),
        repository: "repo".to_owned(),
        arch: "x86_64".to_owned(),
        artifacts: vec![Artifact {
            file_name: file_name.to_owned(),
            kind: "rpm".to_owned(),
            size_bytes: 10,
            sha256: "a".repeat(64),
        }],
    }
}

#[test]
fn step_dispatches_ready_jobs_and_holds_dependents_until_success() {
    let mut service = make_loop(vec![job("lib", &[]), job("app", &["lib"])], 2);
    let workers = vec![worker("w1"), worker("w2")];

    let first = service.step(&workers, None).unwrap();
    assert_eq!(
        first.assignments,
        vec![AssignmentMessage {
            job: id("lib"),
            worker: "w1".to_owned(),
            attempt: 1,
        }]
    );
    assert_eq!(
        first.schedule.blocked[&id("app")],
        BTreeSet::from([id("lib")])
    );
    assert!(first.newly_terminal.is_empty());
    assert!(!first.complete);
    assert_eq!(service.transport().sent.len(), 1);
    assert_eq!(service.store().state.as_ref().unwrap(), service.state());

    // In flight: a second step dispatches nothing again, and the
    // worker holding the job counts as busy.
    let second = service.step(&workers, None).unwrap();
    assert!(second.assignments.is_empty());
    assert!(second.unassigned.is_empty());

    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Succeeded));
    let third = service.step(&workers, None).unwrap();
    assert_eq!(
        third.intake[0].verdict,
        IntakeVerdict::Recorded {
            terminal: Some(JobOutcome::Succeeded)
        }
    );
    assert_eq!(third.newly_terminal, vec![id("lib")]);
    assert_eq!(third.assignments.len(), 1);
    assert_eq!(third.assignments[0].job, id("app"));
    assert_eq!(third.assignments[0].attempt, 1);

    let worker = third.assignments[0].worker.clone();
    service
        .transport_mut()
        .push_outcome(report("app", &worker, 1, JobOutcome::Succeeded));
    let fourth = service.step(&workers, None).unwrap();
    assert!(fourth.complete);
    assert!(service.is_complete());
    assert_eq!(fourth.newly_terminal, vec![id("app")]);
}

#[test]
fn failed_job_retries_until_the_attempt_cap_then_dependents_stay_blocked() {
    let mut service = make_loop(vec![job("lib", &[]), job("app", &["lib"])], 2);
    let workers = vec![worker("w1")];
    service.step(&workers, None).unwrap();

    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Failed));
    let retry = service.step(&workers, None).unwrap();
    assert_eq!(
        retry.intake[0].verdict,
        IntakeVerdict::Recorded { terminal: None }
    );
    assert!(retry.newly_terminal.is_empty());
    // The retry dispatches in the same step, as attempt two.
    assert_eq!(retry.assignments.len(), 1);
    assert_eq!(retry.assignments[0].attempt, 2);
    assert_eq!(service.state().attempts[&id("lib")], 1);
    assert!(!service.state().outcomes.contains_key(&id("lib")));

    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 2, JobOutcome::Failed));
    let settled = service.step(&workers, None).unwrap();
    assert_eq!(
        settled.intake[0].verdict,
        IntakeVerdict::Recorded {
            terminal: Some(JobOutcome::Failed)
        }
    );
    assert_eq!(settled.newly_terminal, vec![id("lib")]);
    assert!(settled.assignments.is_empty());
    assert_eq!(
        settled.schedule.failed_dependencies[&id("app")],
        BTreeSet::from([id("lib")])
    );
    assert!(!settled.complete);
    assert_eq!(service.state().history.len(), 2);
}

#[test]
fn replayed_outcomes_deduplicate_and_conflicts_are_refused() {
    let mut service = make_loop(vec![job("lib", &[])], 3);
    let workers = vec![worker("w1"), worker("w2")];
    service.step(&workers, None).unwrap();

    // Exact replay in the same batch records once.
    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Failed));
    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Failed));
    let step = service.step(&workers, None).unwrap();
    let verdicts: Vec<_> = step.intake.iter().map(|r| &r.verdict).collect();
    assert_eq!(
        verdicts,
        vec![
            &IntakeVerdict::Recorded { terminal: None },
            &IntakeVerdict::Duplicate,
        ]
    );
    assert_eq!(service.state().history.len(), 1);

    // A conflicting replay of the recorded attempt is refused; the
    // recorded entry stands.
    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Succeeded));
    service
        .transport_mut()
        .push_outcome(report("lib", "w2", 1, JobOutcome::Failed));
    let step = service.step(&[], None).unwrap();
    assert!(
        step.intake
            .iter()
            .all(|r| { r.verdict == IntakeVerdict::Refused(RefusalReason::ConflictingReplay) })
    );
    assert_eq!(service.state().history.len(), 1);
    assert!(!service.state().outcomes.contains_key(&id("lib")));
}

#[test]
fn stale_unknown_and_misaddressed_reports_are_refused() {
    let mut service = make_loop(vec![job("lib", &[]), job("app", &["lib"])], 2);
    service.step(&[worker("w1")], None).unwrap();

    for queued in [
        report("ghost", "w1", 1, JobOutcome::Succeeded),
        report("app", "w1", 1, JobOutcome::Succeeded),
        report("lib", "w1", 2, JobOutcome::Succeeded),
        report("lib", "w2", 1, JobOutcome::Succeeded),
        report("lib", "bad worker", 1, JobOutcome::Succeeded),
    ] {
        service.transport_mut().push_outcome(queued);
    }
    let step = service.step(&[], None).unwrap();
    let by_job: BTreeMap<_, _> = step
        .intake
        .iter()
        .map(|r| ((r.report.job.clone(), r.report.worker.clone()), &r.verdict))
        .collect();
    assert_eq!(
        by_job[&(id("ghost"), "w1".to_owned())],
        &IntakeVerdict::Refused(RefusalReason::UnknownJob)
    );
    assert_eq!(
        by_job[&(id("app"), "w1".to_owned())],
        &IntakeVerdict::Refused(RefusalReason::NotInFlight)
    );
    // Attempt two is ahead of the attempt in flight.
    assert_eq!(
        step.intake
            .iter()
            .find(|r| r.report.attempt == 2)
            .unwrap()
            .verdict,
        IntakeVerdict::Refused(RefusalReason::NotInFlight)
    );
    assert_eq!(
        by_job[&(id("lib"), "w2".to_owned())],
        &IntakeVerdict::Refused(RefusalReason::WrongWorker {
            expected: "w1".to_owned()
        })
    );
    assert_eq!(
        by_job[&(id("lib"), "bad worker".to_owned())],
        &IntakeVerdict::Refused(RefusalReason::InvalidWorker)
    );
    assert!(service.state().history.is_empty());
    assert!(service.state().in_flight.contains_key(&id("lib")));
}

#[test]
fn intake_order_is_deterministic_regardless_of_delivery_order() {
    let run = |order: Vec<OutcomeReport>| {
        let mut service = make_loop(vec![job("a", &[]), job("b", &[])], 1);
        service.step(&[worker("w1"), worker("w2")], None).unwrap();
        for queued in order {
            service.transport_mut().push_outcome(queued);
        }
        let step = service.step(&[], None).unwrap();
        (step.intake, service.state().clone())
    };
    let forward = vec![
        report("a", "w1", 1, JobOutcome::Succeeded),
        report("b", "w2", 1, JobOutcome::Failed),
    ];
    let mut reversed = forward.clone();
    reversed.reverse();
    assert_eq!(run(forward), run(reversed));
}

#[test]
fn state_round_trips_through_serde_and_restore_resumes_in_flight() {
    let mut service = make_loop(vec![job("lib", &[]), job("app", &["lib"])], 2);
    service.step(&[worker("w1")], None).unwrap();

    let json = serde_json::to_string(service.state()).unwrap();
    assert!(json.contains(&format!("\"version\":{SERVICE_STATE_VERSION}")));
    let decoded: ServiceState = serde_json::from_str(&json).unwrap();
    assert_eq!(&decoded, service.state());
    decoded.validate().unwrap();

    // A fresh loop over the stored state does not re-dispatch the
    // in-flight job and accepts its outcome.
    let store = service.store().clone();
    let mut restored = ServiceLoop::restore(
        RetryPolicy::new(2).unwrap(),
        store,
        MemoryTransport::default(),
    )
    .unwrap()
    .unwrap();
    let step = restored.step(&[worker("w1")], None).unwrap();
    assert!(step.assignments.is_empty());
    restored
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Succeeded));
    let step = restored.step(&[worker("w1")], None).unwrap();
    assert_eq!(step.assignments[0].job, id("app"));
}

#[test]
fn unknown_state_version_and_inconsistent_state_are_refused() {
    let mut state = ServiceState::new();
    state.version = SERVICE_STATE_VERSION + 1;
    assert_eq!(
        state.validate(),
        Err(StateError::UnsupportedVersion {
            found: SERVICE_STATE_VERSION + 1,
            supported: SERVICE_STATE_VERSION,
        })
    );
    let store = MemoryStore {
        state: Some(state),
        saves: 0,
    };
    let refused = ServiceLoop::restore(RetryPolicy::default(), store, MemoryTransport::default());
    assert!(matches!(
        refused,
        Err(ServiceError::State(StateError::UnsupportedVersion { .. }))
    ));

    // Attempts with no recorded history.
    let mut state = ServiceState::new();
    state.jobs = vec![job("lib", &[])];
    state.attempts.insert(id("lib"), 1);
    assert!(matches!(
        state.validate(),
        Err(StateError::Inconsistent { .. })
    ));

    // A terminal job still in flight.
    let mut service = make_loop(vec![job("lib", &[])], 1);
    service.step(&[worker("w1")], None).unwrap();
    let mut state = service.state().clone();
    state.outcomes.insert(id("lib"), JobOutcome::Failed);
    state.attempts.insert(id("lib"), 1);
    state.history.push(buildcrab_scheduler::OutcomeRecord {
        job: id("lib"),
        worker: "w1".to_owned(),
        attempt: 1,
        outcome: JobOutcome::Failed,
    });
    assert!(matches!(
        state.validate(),
        Err(StateError::Inconsistent { .. })
    ));

    // State naming a job outside the graph.
    let mut state = ServiceState::new();
    state.outcomes.insert(id("ghost"), JobOutcome::Succeeded);
    assert!(matches!(
        state.validate(),
        Err(StateError::Inconsistent { .. })
    ));
}

#[test]
fn restore_of_an_empty_store_is_none_and_construction_validates() {
    let restored = ServiceLoop::restore(
        RetryPolicy::default(),
        MemoryStore::default(),
        MemoryTransport::default(),
    )
    .unwrap();
    assert!(restored.is_none());

    assert!(RetryPolicy::new(0).is_err());
    let zero = ServiceLoop::new(
        vec![job("lib", &[])],
        RetryPolicy { max_attempts: 0 },
        MemoryStore::default(),
        MemoryTransport::default(),
    );
    assert!(matches!(zero, Err(ServiceError::Scheduler(_))));

    let duplicate = ServiceLoop::new(
        vec![job("lib", &[]), job("lib", &[])],
        RetryPolicy::default(),
        MemoryStore::default(),
        MemoryTransport::default(),
    );
    assert!(matches!(duplicate, Err(ServiceError::State(_))));

    // Construction persists the initial graph.
    let service = make_loop(vec![job("lib", &[])], 1);
    assert_eq!(service.store().saves, 1);
    assert_eq!(service.store().state.as_ref().unwrap().jobs.len(), 1);
}

#[test]
fn add_jobs_lands_whole_or_not_at_all() {
    let mut service = make_loop(vec![job("lib", &[])], 1);
    service.add_jobs(vec![job("app", &["lib"])]).unwrap();
    assert_eq!(service.state().jobs.len(), 2);
    assert_eq!(service.store().state.as_ref().unwrap().jobs.len(), 2);

    let refused = service.add_jobs(vec![job("tool", &[]), job("lib", &[])]);
    assert!(refused.is_err());
    assert_eq!(service.state().jobs.len(), 2);
}

#[test]
fn publish_decision_stays_pending_until_the_caller_confirms() {
    let mut service = make_loop(vec![job("lib", &[])], 1);
    let candidate = publish_set("lib.rpm");

    let step = service.step(&[], Some(&candidate)).unwrap();
    assert!(matches!(step.publish, Some(PublishDecision::Publish(_))));
    // Unconfirmed: the next step decides Publish again.
    let step = service.step(&[], Some(&candidate)).unwrap();
    assert!(matches!(step.publish, Some(PublishDecision::Publish(_))));

    service.mark_published(candidate.clone()).unwrap();
    let step = service.step(&[], Some(&candidate)).unwrap();
    assert_eq!(step.publish, Some(PublishDecision::SkipUnchanged));

    let changed = publish_set("lib2.rpm");
    let step = service.step(&[], Some(&changed)).unwrap();
    match step.publish {
        Some(PublishDecision::Publish(diff)) => {
            assert_eq!(diff.added, vec!["lib2.rpm".to_owned()]);
            assert_eq!(diff.removed, vec!["lib.rpm".to_owned()]);
        }
        other => panic!("expected publish, got {other:?}"),
    }
    // No candidate, no decision.
    let step = service.step(&[], None).unwrap();
    assert_eq!(step.publish, None);
}

#[test]
fn invalid_publish_candidate_fails_the_step_before_dispatch() {
    let mut service = make_loop(vec![job("lib", &[])], 1);
    let mut candidate = publish_set("lib.rpm");
    candidate.artifacts[0].sha256 = "not-hex".to_owned();
    let refused = service.step(&[worker("w1")], Some(&candidate));
    assert!(matches!(refused, Err(ServiceError::Scheduler(_))));
    assert!(service.transport().sent.is_empty());
    assert!(service.state().in_flight.is_empty());
}

#[test]
fn unassigned_ready_jobs_name_their_reason() {
    let mut service = make_loop(vec![job("lib", &[])], 1);
    let mut foreign = worker("w1");
    foreign.arch = "aarch64".to_owned();
    let step = service.step(&[foreign], None).unwrap();
    assert!(step.assignments.is_empty());
    assert_eq!(
        step.unassigned[&id("lib")],
        UnassignedReason::NoWorkerForArch
    );
}

#[test]
fn a_shrunken_retry_policy_settles_exhausted_jobs_on_the_next_step() {
    let mut service = make_loop(vec![job("lib", &[]), job("app", &["lib"])], 3);
    service.step(&[worker("w1")], None).unwrap();
    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Failed));
    // No workers: the retry cannot dispatch, so the job sits
    // pending with one completed attempt.
    service.step(&[], None).unwrap();
    assert!(!service.state().outcomes.contains_key(&id("lib")));

    let store = service.store().clone();
    let mut restored = ServiceLoop::restore(
        RetryPolicy::new(1).unwrap(),
        store,
        MemoryTransport::default(),
    )
    .unwrap()
    .unwrap();
    let step = restored.step(&[worker("w1")], None).unwrap();
    assert_eq!(step.newly_terminal, vec![id("lib")]);
    assert!(step.assignments.is_empty());
    assert_eq!(
        step.schedule.failed_dependencies[&id("app")],
        BTreeSet::from([id("lib")])
    );
}

#[derive(Debug)]
struct FailingTransport {
    sent: Vec<AssignmentMessage>,
    inbox: Vec<OutcomeReport>,
    acked: Vec<OutcomeReport>,
    fail_on_send: usize,
    fail_poll: bool,
}

impl WorkerTransport for FailingTransport {
    type Error = String;

    fn send_assignment(&mut self, message: &AssignmentMessage) -> Result<(), Self::Error> {
        if self.sent.len() + 1 == self.fail_on_send {
            return Err("send refused".to_owned());
        }
        self.sent.push(message.clone());
        Ok(())
    }

    fn poll_outcomes(&mut self) -> Result<Vec<OutcomeReport>, Self::Error> {
        if self.fail_poll {
            return Err("poll refused".to_owned());
        }
        Ok(self.inbox.clone())
    }

    fn acknowledge_outcomes(&mut self, results: &[IntakeResult]) -> Result<(), Self::Error> {
        for result in results {
            self.acked.push(result.report.clone());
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

#[test]
fn transport_failure_mid_dispatch_keeps_sent_assignments_recorded() {
    let transport = FailingTransport {
        sent: Vec::new(),
        inbox: Vec::new(),
        acked: Vec::new(),
        fail_on_send: 2,
        fail_poll: false,
    };
    let mut service = ServiceLoop::new(
        vec![job("a", &[]), job("b", &[])],
        RetryPolicy::default(),
        MemoryStore::default(),
        transport,
    )
    .unwrap();
    let refused = service.step(&[worker("w1"), worker("w2")], None);
    assert!(matches!(refused, Err(ServiceError::Transport(_))));
    // The assignment that landed is in flight and persisted; the
    // one that failed is neither.
    assert_eq!(service.state().in_flight.len(), 1);
    assert_eq!(service.store().state.as_ref().unwrap().in_flight.len(), 1);
    assert_eq!(service.transport().sent.len(), 1);
}

#[test]
fn poll_failure_is_an_error_and_mutates_nothing() {
    let transport = FailingTransport {
        sent: Vec::new(),
        inbox: Vec::new(),
        acked: Vec::new(),
        fail_on_send: usize::MAX,
        fail_poll: true,
    };
    let mut service = ServiceLoop::new(
        vec![job("a", &[])],
        RetryPolicy::default(),
        MemoryStore::default(),
        transport,
    )
    .unwrap();
    let before = service.state().clone();
    assert!(matches!(
        service.step(&[worker("w1")], None),
        Err(ServiceError::Transport(_))
    ));
    assert_eq!(service.state(), &before);
}

#[derive(Debug, Default)]
struct FailingStore {
    state: Option<ServiceState>,
    fail_saves: bool,
}

impl StateStore for FailingStore {
    type Error = String;

    fn load(&mut self) -> Result<Option<ServiceState>, Self::Error> {
        Ok(self.state.clone())
    }

    fn save(&mut self, state: &ServiceState) -> Result<(), Self::Error> {
        if self.fail_saves {
            return Err("save refused".to_owned());
        }
        self.state = Some(state.clone());
        Ok(())
    }
}

#[test]
fn store_failure_surfaces_and_the_loop_state_stays_ahead() {
    let mut service = ServiceLoop::new(
        vec![job("a", &[])],
        RetryPolicy::default(),
        FailingStore::default(),
        MemoryTransport::default(),
    )
    .unwrap();
    service.step(&[worker("w1")], None).unwrap();

    // Resume over a store whose saves fail: the recorded outcome
    // stays in the loop state so a later step can persist it.
    let store = FailingStore {
        state: Some(service.state().clone()),
        fail_saves: true,
    };
    let mut restored =
        ServiceLoop::restore(RetryPolicy::default(), store, MemoryTransport::default())
            .unwrap()
            .unwrap();
    restored
        .transport_mut()
        .push_outcome(report("a", "w1", 1, JobOutcome::Succeeded));
    let refused = restored.step(&[], None);
    assert!(matches!(refused, Err(ServiceError::Store(_))));
    assert_eq!(
        restored.state().outcomes.get(&id("a")),
        Some(&JobOutcome::Succeeded)
    );
}

#[test]
fn crash_after_poll_redelivers_the_unacknowledged_report() {
    let mut service = make_loop(vec![job("lib", &[])], 2);
    service.step(&[worker("w1")], None).unwrap();
    let saved = service.store().state.clone().unwrap();

    // Intake is recorded in memory, the save fails, and the report
    // stays unacknowledged in the transport.
    let store = FailingStore {
        state: Some(saved.clone()),
        fail_saves: true,
    };
    let mut crashed = ServiceLoop::restore(
        RetryPolicy::new(2).unwrap(),
        store,
        MemoryTransport::default(),
    )
    .unwrap()
    .unwrap();
    crashed
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Succeeded));
    assert!(matches!(
        crashed.step(&[], None),
        Err(ServiceError::Store(_))
    ));
    assert_eq!(crashed.transport().inbox.len(), 1);

    // Restart from the last durable state over the same transport:
    // the report redelivers and records exactly once.
    let transport = crashed.transport().clone();
    let store = MemoryStore {
        state: Some(saved),
        saves: 0,
    };
    let mut restarted = ServiceLoop::restore(RetryPolicy::new(2).unwrap(), store, transport)
        .unwrap()
        .unwrap();
    let step = restarted.step(&[], None).unwrap();
    assert_eq!(
        step.intake[0].verdict,
        IntakeVerdict::Recorded {
            terminal: Some(JobOutcome::Succeeded)
        }
    );
    assert_eq!(restarted.state().history.len(), 1);
    assert!(restarted.transport().inbox.is_empty());
    assert!(step.complete);
}

#[derive(Debug, Default)]
struct AckFailTransport {
    sent: Vec<AssignmentMessage>,
    inbox: Vec<OutcomeReport>,
    fail_ack: bool,
}

impl WorkerTransport for AckFailTransport {
    type Error = String;

    fn send_assignment(&mut self, message: &AssignmentMessage) -> Result<(), Self::Error> {
        self.sent.push(message.clone());
        Ok(())
    }

    fn poll_outcomes(&mut self) -> Result<Vec<OutcomeReport>, Self::Error> {
        Ok(self.inbox.clone())
    }

    fn acknowledge_outcomes(&mut self, results: &[IntakeResult]) -> Result<(), Self::Error> {
        if self.fail_ack {
            return Err("ack refused".to_owned());
        }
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

#[test]
fn acknowledge_failure_redelivers_as_duplicate() {
    let transport = AckFailTransport {
        fail_ack: true,
        ..AckFailTransport::default()
    };
    let mut service = ServiceLoop::new(
        vec![job("lib", &[])],
        RetryPolicy::new(1).unwrap(),
        MemoryStore::default(),
        transport,
    )
    .unwrap();
    service.step(&[worker("w1")], None).unwrap();
    service
        .transport_mut()
        .inbox
        .push(report("lib", "w1", 1, JobOutcome::Succeeded));

    // The intake persists, the acknowledgement fails, and the
    // report stays queued for redelivery.
    assert!(matches!(
        service.step(&[], None),
        Err(ServiceError::Transport(_))
    ));
    assert_eq!(
        service
            .store()
            .state
            .as_ref()
            .unwrap()
            .outcomes
            .get(&id("lib")),
        Some(&JobOutcome::Succeeded)
    );
    assert_eq!(service.transport().inbox.len(), 1);

    service.transport_mut().fail_ack = false;
    let step = service.step(&[], None).unwrap();
    assert_eq!(step.intake[0].verdict, IntakeVerdict::Duplicate);
    assert!(step.newly_terminal.is_empty());
    assert_eq!(service.state().history.len(), 1);
    assert!(service.transport().inbox.is_empty());
    assert!(step.complete);
}

#[test]
fn abandoning_a_stuck_assignment_frees_the_worker_and_retries_next_attempt() {
    let mut service = make_loop(
        vec![job("lib", &[]), job("other", &[]), job("app", &["lib"])],
        2,
    );
    let step = service.step(&[worker("w1")], None).unwrap();
    assert_eq!(step.assignments[0].job, id("lib"));
    assert_eq!(
        step.unassigned[&id("other")],
        UnassignedReason::AllEligibleWorkersBusy
    );
    // Without recovery the dead worker wedges both ready jobs.
    let step = service.step(&[worker("w1")], None).unwrap();
    assert!(step.assignments.is_empty());
    assert_eq!(
        step.unassigned[&id("other")],
        UnassignedReason::AllEligibleWorkersBusy
    );

    assert_eq!(
        service.abandon_in_flight(&id("ghost")).unwrap(),
        AbandonOutcome::NotInFlight
    );
    assert_eq!(
        service.abandon_in_flight(&id("other")).unwrap(),
        AbandonOutcome::NotInFlight
    );
    assert_eq!(
        service.abandon_in_flight(&id("lib")).unwrap(),
        AbandonOutcome::Abandoned(AbandonedAssignment {
            job: id("lib"),
            worker: "w1".to_owned(),
            attempt: 1,
            terminal: None,
        })
    );
    assert_eq!(
        service.abandon_in_flight(&id("lib")).unwrap(),
        AbandonOutcome::NotInFlight
    );
    assert_eq!(service.state().history.len(), 1);
    assert_eq!(service.state().history[0].outcome, JobOutcome::Failed);
    assert_eq!(service.store().state.as_ref().unwrap(), service.state());

    // The retry is the next attempt and the freed worker takes work.
    let step = service.step(&[worker("w1"), worker("w2")], None).unwrap();
    assert_eq!(
        step.assignments,
        vec![
            AssignmentMessage {
                job: id("lib"),
                worker: "w1".to_owned(),
                attempt: 2,
            },
            AssignmentMessage {
                job: id("other"),
                worker: "w2".to_owned(),
                attempt: 1,
            },
        ]
    );

    // The abandoned holder's late reports settle nothing new.
    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Succeeded));
    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Failed));
    let step = service.step(&[], None).unwrap();
    let verdicts: Vec<_> = step.intake.iter().map(|r| &r.verdict).collect();
    assert_eq!(
        verdicts,
        vec![
            &IntakeVerdict::Duplicate,
            &IntakeVerdict::Refused(RefusalReason::ConflictingReplay),
        ]
    );
    assert_eq!(service.state().history.len(), 1);

    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 2, JobOutcome::Succeeded));
    service
        .transport_mut()
        .push_outcome(report("other", "w2", 1, JobOutcome::Succeeded));
    let step = service.step(&[worker("w1")], None).unwrap();
    assert_eq!(step.newly_terminal, vec![id("lib"), id("other")]);
    assert_eq!(step.assignments[0].job, id("app"));
    assert_eq!(step.assignments[0].attempt, 1);
}

#[test]
fn abandoning_at_the_attempt_cap_settles_terminal_failed() {
    let mut service = make_loop(vec![job("lib", &[]), job("app", &["lib"])], 1);
    service.step(&[worker("w1")], None).unwrap();
    assert_eq!(
        service.abandon_in_flight(&id("lib")).unwrap(),
        AbandonOutcome::Abandoned(AbandonedAssignment {
            job: id("lib"),
            worker: "w1".to_owned(),
            attempt: 1,
            terminal: Some(JobOutcome::Failed),
        })
    );
    let step = service.step(&[worker("w1")], None).unwrap();
    assert!(step.assignments.is_empty());
    assert_eq!(
        step.schedule.failed_dependencies[&id("app")],
        BTreeSet::from([id("lib")])
    );
    assert!(!step.complete);
}

#[test]
fn crash_before_persist_resends_same_attempt_and_predecessor_report_is_refused() {
    let mut service = make_loop(vec![job("lib", &[])], 2);
    let before_dispatch = service.store().state.clone().unwrap();
    let sent = service.step(&[worker("w1")], None).unwrap().assignments;
    assert_eq!(sent[0].worker, "w1");

    // The assignment reached w1 but its in-flight record never
    // persisted; after the restart w1 is absent and the same
    // attempt goes to w2.
    let store = MemoryStore {
        state: Some(before_dispatch.clone()),
        saves: 0,
    };
    let mut restarted = ServiceLoop::restore(
        RetryPolicy::new(2).unwrap(),
        store,
        MemoryTransport::default(),
    )
    .unwrap()
    .unwrap();
    let step = restarted.step(&[worker("w2")], None).unwrap();
    assert_eq!(
        step.assignments,
        vec![AssignmentMessage {
            job: id("lib"),
            worker: "w2".to_owned(),
            attempt: 1,
        }]
    );

    // The predecessor holder's report is refused; the recorded
    // holder's report settles the attempt.
    restarted
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Succeeded));
    let step = restarted.step(&[], None).unwrap();
    assert_eq!(
        step.intake[0].verdict,
        IntakeVerdict::Refused(RefusalReason::WrongWorker {
            expected: "w2".to_owned()
        })
    );
    assert!(restarted.state().history.is_empty());
    restarted
        .transport_mut()
        .push_outcome(report("lib", "w2", 1, JobOutcome::Succeeded));
    let step = restarted.step(&[], None).unwrap();
    assert_eq!(
        step.intake[0].verdict,
        IntakeVerdict::Recorded {
            terminal: Some(JobOutcome::Succeeded)
        }
    );
    assert!(step.complete);

    // Resending to the same worker repeats the identical assignment.
    let store = MemoryStore {
        state: Some(before_dispatch),
        saves: 0,
    };
    let mut restarted = ServiceLoop::restore(
        RetryPolicy::new(2).unwrap(),
        store,
        MemoryTransport::default(),
    )
    .unwrap()
    .unwrap();
    let step = restarted.step(&[worker("w1")], None).unwrap();
    assert_eq!(step.assignments, sent);
}

#[test]
fn invalid_candidate_and_duplicate_workers_are_judged_before_polling() {
    let mut service = make_loop(vec![job("lib", &[])], 1);
    service.step(&[worker("w1")], None).unwrap();
    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Succeeded));

    let mut candidate = publish_set("lib.rpm");
    candidate.artifacts[0].sha256 = "not-hex".to_owned();
    assert!(matches!(
        service.step(&[worker("w1")], Some(&candidate)),
        Err(ServiceError::Scheduler(_))
    ));
    assert_eq!(service.transport().inbox.len(), 1);
    assert!(service.state().history.is_empty());

    assert!(matches!(
        service.step(&[worker("w1"), worker("w1")], None),
        Err(ServiceError::Scheduler(_))
    ));
    assert_eq!(service.transport().inbox.len(), 1);
    assert!(service.state().history.is_empty());
    assert_eq!(service.transport().sent.len(), 1);

    // The retained report records on the corrected step.
    let step = service.step(&[], None).unwrap();
    assert_eq!(step.newly_terminal, vec![id("lib")]);
    assert!(service.transport().inbox.is_empty());
    assert!(step.complete);
}

#[test]
fn idle_and_refused_steps_save_nothing() {
    let mut service = make_loop(vec![job("lib", &[])], 2);
    assert_eq!(service.store().saves, 1);
    service.step(&[], None).unwrap();
    service.step(&[], None).unwrap();
    assert_eq!(service.store().saves, 1);

    service.step(&[worker("w1")], None).unwrap();
    assert_eq!(service.store().saves, 2);
    service.step(&[worker("w1")], None).unwrap();
    assert_eq!(service.store().saves, 2);

    // A refused report is acknowledged without a save.
    service
        .transport_mut()
        .push_outcome(report("lib", "w2", 1, JobOutcome::Succeeded));
    service.step(&[], None).unwrap();
    assert_eq!(service.store().saves, 2);
    assert!(service.transport().inbox.is_empty());

    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Failed));
    service.step(&[], None).unwrap();
    assert_eq!(service.store().saves, 3);

    // A duplicate report likewise.
    service
        .transport_mut()
        .push_outcome(report("lib", "w1", 1, JobOutcome::Failed));
    let step = service.step(&[], None).unwrap();
    assert_eq!(step.intake[0].verdict, IntakeVerdict::Duplicate);
    assert_eq!(service.store().saves, 3);

    service.add_jobs(Vec::new()).unwrap();
    assert_eq!(service.store().saves, 3);
    let candidate = publish_set("lib.rpm");
    service.mark_published(candidate.clone()).unwrap();
    assert_eq!(service.store().saves, 4);
    service.mark_published(candidate).unwrap();
    assert_eq!(service.store().saves, 4);
}

#[derive(Debug, Default)]
struct FlakyStore {
    state: Option<ServiceState>,
    fail: std::rc::Rc<std::cell::Cell<bool>>,
}

impl StateStore for FlakyStore {
    type Error = String;

    fn load(&mut self) -> Result<Option<ServiceState>, Self::Error> {
        Ok(self.state.clone())
    }

    fn save(&mut self, state: &ServiceState) -> Result<(), Self::Error> {
        if self.fail.get() {
            return Err("save refused".to_owned());
        }
        self.state = Some(state.clone());
        Ok(())
    }
}

#[test]
fn save_failure_semantics_are_uniform_and_recover_on_the_next_save() {
    let fail = std::rc::Rc::new(std::cell::Cell::new(false));
    let store = FlakyStore {
        state: None,
        fail: fail.clone(),
    };
    let mut service = ServiceLoop::new(
        vec![job("lib", &[])],
        RetryPolicy::new(2).unwrap(),
        store,
        MemoryTransport::default(),
    )
    .unwrap();
    service.step(&[worker("w1")], None).unwrap();

    fail.set(true);
    // Every mutation applies in memory and surfaces the store error;
    // none is silently dropped or half-applied.
    assert!(matches!(
        service.add_jobs(vec![job("app", &["lib"])]),
        Err(ServiceError::Store(_))
    ));
    assert_eq!(service.state().jobs.len(), 2);
    assert_eq!(service.store().state.as_ref().unwrap().jobs.len(), 1);

    assert!(matches!(
        service.mark_published(publish_set("lib.rpm")),
        Err(ServiceError::Store(_))
    ));
    assert!(service.state().published.is_some());
    assert!(service.store().state.as_ref().unwrap().published.is_none());

    assert!(matches!(
        service.abandon_in_flight(&id("lib")),
        Err(ServiceError::Store(_))
    ));
    assert_eq!(service.state().history.len(), 1);
    assert!(service.state().in_flight.is_empty());
    assert_eq!(service.store().state.as_ref().unwrap().in_flight.len(), 1);

    // Retrying the abandonment does not settle the attempt twice;
    // it retries the pending save and surfaces its failure.
    assert!(matches!(
        service.abandon_in_flight(&id("lib")),
        Err(ServiceError::Store(_))
    ));
    assert_eq!(service.state().history.len(), 1);

    // The next successful save converges the store whole.
    fail.set(false);
    service.step(&[], None).unwrap();
    assert_eq!(service.store().state.as_ref().unwrap(), service.state());
    assert_eq!(
        service.abandon_in_flight(&id("lib")).unwrap(),
        AbandonOutcome::NotInFlight
    );
    // The added job is really there; blindly retrying the refused
    // add is a duplicate, which is why state() is the recovery read.
    assert!(matches!(
        service.add_jobs(vec![job("app", &["lib"])]),
        Err(ServiceError::State(_))
    ));
}

#[test]
fn validate_refuses_cross_field_invariant_breaks() {
    let record = |job_name: &str, attempt: u32, outcome: JobOutcome| OutcomeRecord {
        job: id(job_name),
        worker: "w1".to_owned(),
        attempt,
        outcome,
    };
    let flight = |worker_name: &str| buildcrab_scheduler::InFlight {
        worker: worker_name.to_owned(),
        attempt: 1,
    };
    let inconsistent = |state: &ServiceState| {
        assert!(
            matches!(state.validate(), Err(StateError::Inconsistent { .. })),
            "expected inconsistent state, got {:?}",
            state.validate()
        )
    };

    // Two in-flight jobs on one worker.
    let mut state = ServiceState::new();
    state.jobs = vec![job("a", &[]), job("b", &[])];
    state.in_flight.insert(id("a"), flight("w1"));
    state.in_flight.insert(id("b"), flight("w1"));
    inconsistent(&state);

    // In flight with a terminally failed dependency.
    let mut state = ServiceState::new();
    state.jobs = vec![job("lib", &[]), job("app", &["lib"])];
    state.outcomes.insert(id("lib"), JobOutcome::Failed);
    state.attempts.insert(id("lib"), 1);
    state.history.push(record("lib", 1, JobOutcome::Failed));
    state.in_flight.insert(id("app"), flight("w1"));
    inconsistent(&state);

    // In flight with a dependency that has not succeeded.
    let mut state = ServiceState::new();
    state.jobs = vec![job("lib", &[]), job("app", &["lib"])];
    state.in_flight.insert(id("app"), flight("w1"));
    inconsistent(&state);

    // Recorded attempt for a job whose dependency never succeeded.
    let mut state = ServiceState::new();
    state.jobs = vec![job("lib", &[]), job("app", &["lib"])];
    state.outcomes.insert(id("app"), JobOutcome::Succeeded);
    state.attempts.insert(id("app"), 1);
    state.history.push(record("app", 1, JobOutcome::Succeeded));
    inconsistent(&state);

    // Dependencies all succeeded, but the dependent's attempt is
    // recorded before the dependency's success.
    let mut state = ServiceState::new();
    state.jobs = vec![job("lib", &[]), job("app", &["lib"])];
    state.outcomes.insert(id("lib"), JobOutcome::Succeeded);
    state.outcomes.insert(id("app"), JobOutcome::Succeeded);
    state.attempts.insert(id("lib"), 1);
    state.attempts.insert(id("app"), 1);
    state.history.push(record("app", 1, JobOutcome::Succeeded));
    state.history.push(record("lib", 1, JobOutcome::Succeeded));
    inconsistent(&state);

    // A succeeded attempt that is not the job's last recorded one.
    let mut state = ServiceState::new();
    state.jobs = vec![job("lib", &[])];
    state.outcomes.insert(id("lib"), JobOutcome::Succeeded);
    state.attempts.insert(id("lib"), 2);
    state.history.push(record("lib", 1, JobOutcome::Succeeded));
    state.history.push(record("lib", 2, JobOutcome::Succeeded));
    inconsistent(&state);

    // The shapes the loop itself produces validate clean.
    let mut state = ServiceState::new();
    state.jobs = vec![job("lib", &[]), job("app", &["lib"])];
    state.outcomes.insert(id("lib"), JobOutcome::Succeeded);
    state.attempts.insert(id("lib"), 1);
    state.history.push(record("lib", 1, JobOutcome::Succeeded));
    state.in_flight.insert(id("app"), flight("w1"));
    state.validate().unwrap();
}

#[test]
fn conflicting_same_batch_reports_resolve_failed_first() {
    for order in [
        [JobOutcome::Succeeded, JobOutcome::Failed],
        [JobOutcome::Failed, JobOutcome::Succeeded],
    ] {
        let mut service = make_loop(vec![job("lib", &[])], 2);
        service.step(&[worker("w1")], None).unwrap();
        for outcome in order {
            service
                .transport_mut()
                .push_outcome(report("lib", "w1", 1, outcome));
        }
        let step = service.step(&[], None).unwrap();
        let verdicts: Vec<_> = step.intake.iter().map(|r| &r.verdict).collect();
        assert_eq!(
            verdicts,
            vec![
                &IntakeVerdict::Recorded { terminal: None },
                &IntakeVerdict::Refused(RefusalReason::ConflictingReplay),
            ]
        );
        assert_eq!(service.state().history[0].outcome, JobOutcome::Failed);
    }
}

#[test]
fn send_failure_after_intake_persists_and_acknowledges_intake() {
    let transport = FailingTransport {
        sent: Vec::new(),
        inbox: Vec::new(),
        acked: Vec::new(),
        fail_on_send: 2,
        fail_poll: false,
    };
    let mut service = ServiceLoop::new(
        vec![job("a", &[]), job("b", &[])],
        RetryPolicy::new(1).unwrap(),
        MemoryStore::default(),
        transport,
    )
    .unwrap();
    service.step(&[worker("w1")], None).unwrap();
    service
        .transport_mut()
        .inbox
        .push(report("a", "w1", 1, JobOutcome::Succeeded));

    // Dispatching b fails to send; a's intake is still persisted
    // and acknowledged, and b is not recorded in flight.
    assert!(matches!(
        service.step(&[worker("w1")], None),
        Err(ServiceError::Transport(_))
    ));
    assert_eq!(
        service.state().outcomes.get(&id("a")),
        Some(&JobOutcome::Succeeded)
    );
    assert_eq!(
        service
            .store()
            .state
            .as_ref()
            .unwrap()
            .outcomes
            .get(&id("a")),
        Some(&JobOutcome::Succeeded)
    );
    assert_eq!(service.transport().acked.len(), 1);
    assert!(service.transport().inbox.is_empty());
    assert!(service.state().in_flight.is_empty());
}
