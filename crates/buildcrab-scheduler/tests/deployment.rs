use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use buildcrab_scheduler::{
    Artifact, AssignmentMessage, Clock, Constraints, DeploymentError, DirectoryWorkerTransport,
    DriverConfig, DriverError, DriverHooks, DriverReport, FileStateStore, IntakeResult,
    IntakeVerdict, JobId, JobOutcome, JobSpec, OutcomeReport, PublishDecision, PublishDiff,
    PublishSet, RefusalReason, RetryPolicy, ServiceDriver, ServiceError, ServiceLoop, ServiceState,
    Sleeper, StateError, StateStore, StopFlag, StopReason, SystemClock, ThreadSleeper,
    WorkerDirectory, WorkerSpec, WorkerTransport,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "buildcrab-deployment-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn job(id: &str, deps: &[&str]) -> JobSpec {
    JobSpec {
        id: JobId::new(id).unwrap(),
        arch: "x86_64".to_owned(),
        priority: 0,
        depends_on: deps.iter().map(|dep| JobId::new(dep).unwrap()).collect(),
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

fn id(value: &str) -> JobId {
    JobId::new(value).unwrap()
}

fn report(job: &str, worker: &str, attempt: u32, outcome: JobOutcome) -> OutcomeReport {
    OutcomeReport {
        job: id(job),
        worker: worker.to_owned(),
        attempt,
        outcome,
    }
}

fn assignment(job: &str, worker: &str, attempt: u32) -> AssignmentMessage {
    AssignmentMessage {
        job: id(job),
        worker: worker.to_owned(),
        attempt,
    }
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

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    files
}

fn all_entries(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
}

type FileLoop = ServiceLoop<FileStateStore, DirectoryWorkerTransport>;

fn file_loop(dir: &TempDir, jobs: Vec<JobSpec>, max_attempts: u32) -> FileLoop {
    ServiceLoop::new(
        jobs,
        RetryPolicy::new(max_attempts).unwrap(),
        FileStateStore::new(dir.join("state.json")).unwrap(),
        DirectoryWorkerTransport::open(dir.join("transport")).unwrap(),
    )
    .unwrap()
}

fn restore_file_loop(dir: &TempDir, max_attempts: u32) -> FileLoop {
    ServiceLoop::restore(
        RetryPolicy::new(max_attempts).unwrap(),
        FileStateStore::new(dir.join("state.json")).unwrap(),
        DirectoryWorkerTransport::open(dir.join("transport")).unwrap(),
    )
    .unwrap()
    .unwrap()
}

#[test]
fn file_store_round_trips_and_restart_resumes_state() {
    let dir = TempDir::new("round-trip");
    let mut service = file_loop(&dir, vec![job("lib", &[]), job("app", &["lib"])], 2);
    let step = service.step(&[worker("w1")], None).unwrap();
    assert_eq!(step.assignments, vec![assignment("lib", "w1", 1)]);
    let saved = service.state().clone();
    drop(service);

    // The stored file is complete JSON naming the version, with
    // no temporary file left beside it.
    let bytes = fs::read(dir.join("state.json")).unwrap();
    let decoded: ServiceState = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded, saved);
    assert_eq!(
        all_entries(&dir.path).len(),
        2,
        "state file and transport root"
    );

    let mut restored = restore_file_loop(&dir, 2);
    assert_eq!(restored.state(), &saved);
    // In flight across the restart: no redispatch.
    let step = restored.step(&[worker("w1")], None).unwrap();
    assert!(step.assignments.is_empty());
}

#[cfg(unix)]
#[test]
fn file_store_permissions_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("permissions");
    let state_path = dir.join("nested/state.json");
    let mut store = FileStateStore::new(&state_path).unwrap();
    assert_eq!(store.load().unwrap(), None);
    store.save(&ServiceState::new()).unwrap();
    let file_mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);
    let parent_mode = fs::metadata(dir.join("nested"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(parent_mode, 0o700);
}

#[test]
fn file_store_missing_is_none_and_corrupt_is_refused_untouched() {
    let dir = TempDir::new("corrupt");
    let state_path = dir.join("state.json");
    let mut store = FileStateStore::new(&state_path).unwrap();
    assert_eq!(store.load().unwrap(), None);

    let valid = serde_json::to_string(&ServiceState::new()).unwrap();
    let unknown_version = valid.replace("\"version\":1", "\"version\":999");
    let unknown_field = valid.replace("\"version\":1", "\"version\":1,\"surprise\":true");
    let mut inconsistent = ServiceState::new();
    inconsistent.jobs = vec![job("lib", &[])];
    inconsistent.attempts.insert(id("lib"), 1);
    let inconsistent = serde_json::to_string(&inconsistent).unwrap();

    for (label, contents, invalid_state) in [
        ("garbage", "not json".to_owned(), false),
        ("empty", String::new(), false),
        ("truncated", valid[..valid.len() / 2].to_owned(), false),
        ("unknown-field", unknown_field, false),
        ("unknown-version", unknown_version, true),
        ("inconsistent", inconsistent, true),
    ] {
        fs::write(&state_path, &contents).unwrap();
        let error = store.load().unwrap_err();
        if invalid_state {
            assert!(
                matches!(error, DeploymentError::InvalidState { .. }),
                "{label}: {error}"
            );
        } else {
            assert!(
                matches!(error, DeploymentError::Corrupt { .. }),
                "{label}: {error}"
            );
        }
        assert_eq!(
            fs::read_to_string(&state_path).unwrap(),
            contents,
            "{label}: load must not modify the file"
        );
    }

    // The unknown version surfaces its version numbers.
    fs::write(
        &state_path,
        valid.replace("\"version\":1", "\"version\":999"),
    )
    .unwrap();
    match store.load().unwrap_err() {
        DeploymentError::InvalidState {
            source: StateError::UnsupportedVersion { found, supported },
            ..
        } => {
            assert_eq!(found, 999);
            assert_eq!(supported, 1);
        }
        other => panic!("expected unsupported version, got {other}"),
    }
}

#[test]
fn file_store_save_refuses_invalid_state_and_keeps_previous() {
    let dir = TempDir::new("save-invalid");
    let mut store = FileStateStore::new(dir.join("state.json")).unwrap();
    let good = ServiceState::new();
    store.save(&good).unwrap();

    let mut bad = ServiceState::new();
    bad.version = 999;
    let error = store.save(&bad).unwrap_err();
    assert!(matches!(error, DeploymentError::InvalidState { .. }));
    assert_eq!(store.load().unwrap(), Some(good));
    // No temporary file is left beside the state file.
    assert_eq!(all_entries(&dir.path), vec![dir.join("state.json")]);
}

#[cfg(unix)]
#[test]
fn file_store_refuses_a_symlinked_state_file() {
    let dir = TempDir::new("symlink-state");
    let target = dir.join("elsewhere.json");
    fs::write(
        &target,
        serde_json::to_string(&ServiceState::new()).unwrap(),
    )
    .unwrap();
    std::os::unix::fs::symlink(&target, dir.join("state.json")).unwrap();
    let mut store = FileStateStore::new(dir.join("state.json")).unwrap();
    assert!(matches!(
        store.load().unwrap_err(),
        DeploymentError::Corrupt { .. }
    ));
    assert!(matches!(
        store.save(&ServiceState::new()).unwrap_err(),
        DeploymentError::Corrupt { .. }
    ));
}

#[test]
fn assignment_delivery_is_idempotent_and_conflicts_are_refused() {
    let dir = TempDir::new("assignment-idempotent");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let message = assignment("proj/lib/x86_64", "w1", 1);
    transport.send_assignment(&message).unwrap();
    transport.send_assignment(&message).unwrap();
    let files = json_files(&transport.assignments_dir());
    assert_eq!(files.len(), 1, "redelivery lands on the same file");
    assert_eq!(
        transport.pending_assignments().unwrap(),
        vec![message.clone()]
    );

    // A different attempt is a different delivery file.
    transport
        .send_assignment(&assignment("proj/lib/x86_64", "w1", 2))
        .unwrap();
    assert_eq!(json_files(&transport.assignments_dir()).len(), 2);

    // A malformed file at the delivery name is refused, not
    // overwritten.
    fs::write(&files[0], "garbage").unwrap();
    let error = transport.send_assignment(&message).unwrap_err();
    assert!(matches!(error, DeploymentError::Corrupt { .. }), "{error}");
    assert_eq!(fs::read_to_string(&files[0]).unwrap(), "garbage");

    // A different valid message at the delivery name conflicts.
    let other = assignment("other", "w2", 1);
    fs::write(&files[0], serde_json::to_string(&other).unwrap()).unwrap();
    let error = transport.send_assignment(&message).unwrap_err();
    assert!(matches!(error, DeploymentError::Conflict { .. }), "{error}");

    // Invalid messages write nothing.
    let before = json_files(&transport.assignments_dir()).len();
    assert!(matches!(
        transport
            .send_assignment(&assignment("lib", "bad worker", 1))
            .unwrap_err(),
        DeploymentError::InvalidMessage { .. }
    ));
    assert!(matches!(
        transport
            .send_assignment(&assignment("lib", "w1", 0))
            .unwrap_err(),
        DeploymentError::InvalidMessage { .. }
    ));
    assert_eq!(json_files(&transport.assignments_dir()).len(), before);

    // A message serializing past the intake bound is refused
    // before anything is written, so the transport never
    // publishes a file its own scan would refuse.
    let huge_worker = "w".repeat(70 * 1024);
    assert!(matches!(
        transport
            .send_assignment(&assignment("lib", &huge_worker, 1))
            .unwrap_err(),
        DeploymentError::InvalidMessage { .. }
    ));
    assert_eq!(json_files(&transport.assignments_dir()).len(), before);
}

#[test]
fn outcome_delivery_is_at_least_once_until_acknowledged() {
    let dir = TempDir::new("at-least-once");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    transport
        .send_assignment(&assignment("lib", "w1", 1))
        .unwrap();
    let outcome = report("lib", "w1", 1, JobOutcome::Succeeded);
    worker_dir.report_outcome(&outcome).unwrap();
    // An exact worker retry collapses onto the same file.
    worker_dir.report_outcome(&outcome).unwrap();
    assert_eq!(json_files(&transport.outcomes_dir()).len(), 1);

    // Polling acknowledges nothing: the report redelivers,
    // including to a fresh transport instance (a restart).
    assert_eq!(transport.poll_outcomes().unwrap(), vec![outcome.clone()]);
    assert_eq!(transport.poll_outcomes().unwrap(), vec![outcome.clone()]);
    let mut restarted = DirectoryWorkerTransport::open(&root).unwrap();
    assert_eq!(restarted.poll_outcomes().unwrap(), vec![outcome.clone()]);

    // Acknowledgement deletes the outcome and prunes the
    // assignment; acknowledging again is a no-op.
    let results = vec![IntakeResult {
        report: outcome,
        verdict: IntakeVerdict::Recorded {
            terminal: Some(JobOutcome::Succeeded),
        },
    }];
    restarted.acknowledge_outcomes(&results).unwrap();
    assert!(json_files(&restarted.outcomes_dir()).is_empty());
    assert!(json_files(&restarted.assignments_dir()).is_empty());
    assert!(restarted.poll_outcomes().unwrap().is_empty());
    restarted.acknowledge_outcomes(&results).unwrap();
}

#[test]
fn malformed_outcomes_are_quarantined_and_valid_ones_delivered() {
    let dir = TempDir::new("quarantine");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    let valid = report("lib", "w1", 1, JobOutcome::Succeeded);
    worker_dir.report_outcome(&valid).unwrap();

    let outcomes = transport.outcomes_dir();
    fs::write(outcomes.join("garbage.json"), b"not json").unwrap();
    fs::write(
        outcomes.join("unknown-field.json"),
        br#"{"job":"lib","worker":"w1","attempt":1,"outcome":"succeeded","extra":1}"#,
    )
    .unwrap();
    fs::write(outcomes.join("oversized.json"), vec![b'x'; 70 * 1024]).unwrap();
    fs::create_dir(outcomes.join("a-directory.json")).unwrap();
    fs::write(outcomes.join("notes.txt"), b"not intake").unwrap();

    let delivered = transport.poll_outcomes().unwrap();
    assert_eq!(delivered, vec![valid]);
    let quarantined = transport.take_quarantined();
    assert_eq!(quarantined.len(), 4);
    assert!(transport.quarantined().is_empty());
    // Bytes are preserved in quarantine; intake is clean and a
    // second poll redelivers only the unacknowledged valid file.
    let preserved: Vec<Vec<u8>> = quarantined
        .iter()
        .filter(|file| file.quarantine_path.is_file())
        .map(|file| fs::read(&file.quarantine_path).unwrap())
        .collect();
    assert!(
        quarantined.iter().any(|file| file.quarantine_path.is_dir()),
        "the directory entry is quarantined whole"
    );
    assert!(preserved.contains(&b"not json".to_vec()));
    // Diagnostics render with single spaces throughout.
    for file in &quarantined {
        assert!(!file.reason.contains("  "), "{}", file.reason);
    }
    assert!(
        quarantined
            .iter()
            .any(|file| file.reason.contains("over the 65536 byte bound")),
        "{quarantined:?}"
    );
    assert_eq!(json_files(&outcomes).len(), 1);
    assert!(outcomes.join("notes.txt").exists(), "non-intake is ignored");
    assert_eq!(transport.poll_outcomes().unwrap().len(), 1);
    assert!(transport.quarantined().is_empty());
}

#[cfg(unix)]
#[test]
fn symlinked_outcome_is_quarantined_not_followed() {
    let dir = TempDir::new("quarantine-symlink");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let secret = dir.join("secret.json");
    fs::write(
        &secret,
        serde_json::to_string(&report("lib", "w1", 1, JobOutcome::Succeeded)).unwrap(),
    )
    .unwrap();
    std::os::unix::fs::symlink(&secret, transport.outcomes_dir().join("linked.json")).unwrap();
    assert!(transport.poll_outcomes().unwrap().is_empty());
    assert_eq!(transport.quarantined().len(), 1);
    assert!(secret.exists(), "the link target is untouched");
}

#[test]
fn worker_directory_reads_assignments_and_reports_conflicts() {
    let dir = TempDir::new("worker-directory");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    transport
        .send_assignment(&assignment("lib", "w1", 1))
        .unwrap();
    transport
        .send_assignment(&assignment("app", "w2", 1))
        .unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    assert_eq!(worker_dir.assignments().unwrap().len(), 2);
    assert_eq!(
        worker_dir.assignments_for("w2").unwrap(),
        vec![assignment("app", "w2", 1)]
    );

    // Conflicting reports for one attempt are distinct files;
    // both deliver for the loop to judge Failed first.
    worker_dir
        .report_outcome(&report("lib", "w1", 1, JobOutcome::Succeeded))
        .unwrap();
    worker_dir
        .report_outcome(&report("lib", "w1", 1, JobOutcome::Failed))
        .unwrap();
    assert_eq!(json_files(&transport.outcomes_dir()).len(), 2);
    assert_eq!(transport.poll_outcomes().unwrap().len(), 2);

    // Removing an assignment after reporting works once.
    assert!(
        worker_dir
            .remove_assignment(&assignment("lib", "w1", 1))
            .unwrap()
    );
    assert!(
        !worker_dir
            .remove_assignment(&assignment("lib", "w1", 1))
            .unwrap()
    );
    assert_eq!(worker_dir.assignments().unwrap().len(), 1);
}

#[test]
fn malformed_assignment_file_is_refused_by_the_worker_scan() {
    let dir = TempDir::new("malformed-assignment");
    let root = dir.join("transport");
    let transport = DirectoryWorkerTransport::open(&root).unwrap();
    fs::write(transport.assignments_dir().join("broken.json"), "garbage").unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    let error = worker_dir.assignments().unwrap_err();
    assert!(matches!(error, DeploymentError::Corrupt { .. }), "{error}");
    assert!(transport.assignments_dir().join("broken.json").exists());
}

#[test]
fn restart_persistence_covers_in_flight_outcome_and_publish_baseline() {
    let dir = TempDir::new("restart-persistence");
    let root = dir.join("transport");
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    let workers = vec![worker("w1"), worker("w2")];

    let mut service = file_loop(&dir, vec![job("lib", &[]), job("app", &["lib"])], 2);
    service.step(&workers, None).unwrap();
    drop(service);

    // Restart with lib in flight: its outcome is accepted and
    // app dispatches.
    let mut service = restore_file_loop(&dir, 2);
    let lib = worker_dir.assignments_for("w1").unwrap();
    assert_eq!(lib, vec![assignment("lib", "w1", 1)]);
    worker_dir
        .report_outcome(&report("lib", "w1", 1, JobOutcome::Succeeded))
        .unwrap();
    let step = service.step(&workers, None).unwrap();
    assert_eq!(step.newly_terminal, vec![id("lib")]);
    assert_eq!(step.assignments.len(), 1);
    assert_eq!(step.assignments[0].job, id("app"));
    let app_worker = step.assignments[0].worker.clone();
    worker_dir
        .report_outcome(&report("app", &app_worker, 1, JobOutcome::Succeeded))
        .unwrap();
    let candidate = publish_set("app.rpm");
    let step = service.step(&workers, Some(&candidate)).unwrap();
    assert!(step.complete);
    assert!(matches!(step.publish, Some(PublishDecision::Publish(_))));
    service.mark_published(candidate.clone()).unwrap();
    drop(service);

    // Restart again: the publish baseline survived, so the same
    // candidate decides SkipUnchanged and nothing redispatches.
    let mut service = restore_file_loop(&dir, 2);
    assert!(service.is_complete());
    assert_eq!(service.state().published, Some(candidate.clone()));
    let step = service.step(&workers, Some(&candidate)).unwrap();
    assert_eq!(step.publish, Some(PublishDecision::SkipUnchanged));
    assert!(step.assignments.is_empty());
    assert!(step.intake.is_empty(), "acknowledged outcomes stay gone");
}

/// A store whose saves can be made to fail on demand, to stand
/// in for a crash at the persist point.
struct FailStore {
    inner: FileStateStore,
    fail: Arc<AtomicBool>,
}

impl StateStore for FailStore {
    type Error = DeploymentError;

    fn load(&mut self) -> Result<Option<ServiceState>, Self::Error> {
        self.inner.load()
    }

    fn save(&mut self, state: &ServiceState) -> Result<(), Self::Error> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(DeploymentError::Io {
                path: self.inner.path().to_path_buf(),
                source: std::io::Error::other("injected save failure"),
            });
        }
        self.inner.save(state)
    }
}

#[test]
fn crash_between_send_and_persist_redelivers_the_same_attempt() {
    let dir = TempDir::new("crash-send-persist");
    let root = dir.join("transport");
    let fail = Arc::new(AtomicBool::new(false));
    let mut service = ServiceLoop::new(
        vec![job("lib", &[])],
        RetryPolicy::new(2).unwrap(),
        FailStore {
            inner: FileStateStore::new(dir.join("state.json")).unwrap(),
            fail: Arc::clone(&fail),
        },
        DirectoryWorkerTransport::open(&root).unwrap(),
    )
    .unwrap();

    // The assignment file lands durably, then persisting the
    // in-flight state fails: the crash window.
    fail.store(true, Ordering::SeqCst);
    let error = service.step(&[worker("w1")], None).unwrap_err();
    assert!(matches!(error, ServiceError::Store(_)), "{error}");
    let assignments_dir = root.join("assignments");
    assert_eq!(json_files(&assignments_dir).len(), 1);
    let delivered_bytes = fs::read(&json_files(&assignments_dir)[0]).unwrap();
    drop(service);

    // The stored state never saw the assignment, so the restored
    // loop resends the same job, worker, and attempt — onto the
    // same delivery file, byte for byte.
    let mut restored = restore_file_loop(&dir, 2);
    assert!(restored.state().in_flight.is_empty());
    let step = restored.step(&[worker("w1")], None).unwrap();
    assert_eq!(step.assignments, vec![assignment("lib", "w1", 1)]);
    assert_eq!(json_files(&assignments_dir).len(), 1);
    assert_eq!(
        fs::read(&json_files(&assignments_dir)[0]).unwrap(),
        delivered_bytes
    );

    // And the outcome for that attempt records exactly once.
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    worker_dir
        .report_outcome(&report("lib", "w1", 1, JobOutcome::Succeeded))
        .unwrap();
    let step = restored.step(&[worker("w1")], None).unwrap();
    assert!(step.complete);
    assert_eq!(restored.state().history.len(), 1);
}

#[test]
fn outcome_is_acknowledged_only_after_the_judgement_persists() {
    let dir = TempDir::new("ack-after-persist");
    let root = dir.join("transport");
    let fail = Arc::new(AtomicBool::new(false));
    let mut service = ServiceLoop::new(
        vec![job("lib", &[])],
        RetryPolicy::new(2).unwrap(),
        FailStore {
            inner: FileStateStore::new(dir.join("state.json")).unwrap(),
            fail: Arc::clone(&fail),
        },
        DirectoryWorkerTransport::open(&root).unwrap(),
    )
    .unwrap();
    service.step(&[worker("w1")], None).unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    worker_dir
        .report_outcome(&report("lib", "w1", 1, JobOutcome::Succeeded))
        .unwrap();

    // Intake happens in memory but persisting fails, so the
    // outcome file must not be acknowledged away.
    fail.store(true, Ordering::SeqCst);
    let error = service.step(&[worker("w1")], None).unwrap_err();
    assert!(matches!(error, ServiceError::Store(_)), "{error}");
    assert_eq!(json_files(&root.join("outcomes")).len(), 1);
    drop(service);

    // The stored history never recorded it; the redelivered
    // report records once after the restart and only then is
    // the outcome file deleted.
    let mut restored = restore_file_loop(&dir, 2);
    assert!(restored.state().history.is_empty());
    let step = restored.step(&[worker("w1")], None).unwrap();
    assert_eq!(
        step.intake[0].verdict,
        IntakeVerdict::Recorded {
            terminal: Some(JobOutcome::Succeeded)
        }
    );
    assert!(json_files(&root.join("outcomes")).is_empty());
    assert_eq!(restored.state().history.len(), 1);
}

#[test]
fn duplicate_outcome_files_deduplicate_and_acknowledge_per_result() {
    let dir = TempDir::new("duplicate-outcomes");
    let root = dir.join("transport");
    let mut service = file_loop(&dir, vec![job("lib", &[])], 2);
    service.step(&[worker("w1")], None).unwrap();
    // A foreign writer drops the same report under two names.
    let outcome = report("lib", "w1", 1, JobOutcome::Failed);
    let bytes = serde_json::to_string(&outcome).unwrap();
    fs::write(root.join("outcomes/first.json"), &bytes).unwrap();
    fs::write(root.join("outcomes/second.json"), &bytes).unwrap();

    let step = service.step(&[], None).unwrap();
    let verdicts: Vec<_> = step.intake.iter().map(|result| &result.verdict).collect();
    assert_eq!(
        verdicts,
        vec![
            &IntakeVerdict::Recorded { terminal: None },
            &IntakeVerdict::Duplicate,
        ]
    );
    assert!(
        json_files(&root.join("outcomes")).is_empty(),
        "both files are acknowledged, one per result"
    );
    assert_eq!(service.state().history.len(), 1);
}

#[test]
fn refused_predecessor_outcome_prunes_only_its_own_assignment() {
    let dir = TempDir::new("predecessor-prune");
    let root = dir.join("transport");
    let mut service = file_loop(&dir, vec![job("lib", &[])], 2);
    service.step(&[worker("w1")], None).unwrap();
    // The same attempt was also delivered to w2 before a crash;
    // w1 is the recorded holder.
    service
        .transport_mut()
        .send_assignment(&assignment("lib", "w2", 1))
        .unwrap();
    assert_eq!(json_files(&root.join("assignments")).len(), 2);
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    worker_dir
        .report_outcome(&report("lib", "w2", 1, JobOutcome::Succeeded))
        .unwrap();
    let step = service.step(&[worker("w1"), worker("w2")], None).unwrap();
    assert_eq!(
        step.intake[0].verdict,
        IntakeVerdict::Refused(RefusalReason::WrongWorker {
            expected: "w1".to_owned()
        })
    );
    // w2's delivery is pruned by the acknowledgement; the
    // holder's file stands.
    assert_eq!(
        worker_dir.assignments().unwrap(),
        vec![assignment("lib", "w1", 1)]
    );
}

/// Hooks that play the worker through the files and record the
/// publish execution to a marker file.
struct FileHooks {
    worker_dir: WorkerDirectory,
    candidate: PublishSet,
    published_marker: PathBuf,
    publish_calls: usize,
}

impl DriverHooks for FileHooks {
    type Error = String;

    fn workers(&mut self, _state: &ServiceState) -> Result<Vec<WorkerSpec>, String> {
        for message in self
            .worker_dir
            .assignments()
            .map_err(|error| error.to_string())?
        {
            self.worker_dir
                .report_outcome(&OutcomeReport {
                    job: message.job,
                    worker: message.worker,
                    attempt: message.attempt,
                    outcome: JobOutcome::Succeeded,
                })
                .map_err(|error| error.to_string())?;
        }
        Ok(vec![worker("w1"), worker("w2")])
    }

    fn publish_candidate(&mut self, state: &ServiceState) -> Result<Option<PublishSet>, String> {
        if !state.jobs.is_empty() && state.outcomes.len() == state.jobs.len() {
            Ok(Some(self.candidate.clone()))
        } else {
            Ok(None)
        }
    }

    fn publish(&mut self, set: &PublishSet, _diff: &PublishDiff) -> Result<(), String> {
        self.publish_calls += 1;
        let bytes = serde_json::to_vec(set).map_err(|error| error.to_string())?;
        fs::write(&self.published_marker, bytes).map_err(|error| error.to_string())
    }
}

#[test]
fn full_dispatch_outcome_publish_cycle_through_files() {
    let dir = TempDir::new("full-cycle");
    let root = dir.join("transport");
    let candidate = publish_set("app.rpm");
    let config = DriverConfig::new(Duration::from_millis(1)).unwrap();
    let mut driver = ServiceDriver::create_deployment(
        dir.join("state.json"),
        &root,
        vec![job("lib", &[]), job("app", &["lib"])],
        RetryPolicy::new(2).unwrap(),
        config,
        StopFlag::new(),
    )
    .unwrap();
    let mut hooks = FileHooks {
        worker_dir: WorkerDirectory::open(&root).unwrap(),
        candidate: candidate.clone(),
        published_marker: dir.join("published.json"),
        publish_calls: 0,
    };
    let report: DriverReport = driver.run(&mut hooks).unwrap();
    assert_eq!(report.stop_reason, StopReason::Complete);
    assert!(report.complete);
    assert_eq!(report.assignments_sent, 2);
    assert_eq!(report.recorded, 2);
    assert_eq!(report.published, 1);
    assert_eq!(report.last_published, Some(candidate.clone()));
    assert_eq!(hooks.publish_calls, 1);
    let marker: PublishSet =
        serde_json::from_slice(&fs::read(dir.join("published.json")).unwrap()).unwrap();
    assert_eq!(marker, candidate);
    // Every delivery and intake file was pruned by acknowledgement.
    assert!(json_files(&root.join("assignments")).is_empty());
    assert!(json_files(&root.join("outcomes")).is_empty());
    drop(driver);

    // A restarted deployment sees the marked baseline: the same
    // candidate skips, the publish hook is not called again, and
    // the driver stops complete after the confirming step.
    let mut driver = ServiceDriver::restore_deployment(
        dir.join("state.json"),
        &root,
        RetryPolicy::new(2).unwrap(),
        config,
        StopFlag::new(),
    )
    .unwrap()
    .unwrap();
    let report = driver.run(&mut hooks).unwrap();
    assert_eq!(report.stop_reason, StopReason::Complete);
    assert_eq!(report.steps, 1);
    assert_eq!(report.published, 0);
    assert_eq!(hooks.publish_calls, 1);
}

struct FakeTime {
    now: Instant,
    sleeps: Vec<Duration>,
    stop_after_sleeps: Option<usize>,
    stop: StopFlag,
}

#[derive(Clone)]
struct FakeClock(Rc<RefCell<FakeTime>>);

impl Clock for FakeClock {
    fn now(&self) -> Instant {
        self.0.borrow().now
    }
}

#[derive(Clone)]
struct FakeSleeper(Rc<RefCell<FakeTime>>);

impl Sleeper for FakeSleeper {
    fn sleep(&mut self, duration: Duration, _stop: &StopFlag) {
        let mut time = self.0.borrow_mut();
        time.now += duration;
        time.sleeps.push(duration);
        if time.stop_after_sleeps == Some(time.sleeps.len()) {
            time.stop.stop();
        }
    }
}

struct IdleHooks {
    advance: Duration,
    clock: Option<Rc<RefCell<FakeTime>>>,
}

impl DriverHooks for IdleHooks {
    type Error = String;

    fn workers(&mut self, _state: &ServiceState) -> Result<Vec<WorkerSpec>, String> {
        if let Some(clock) = &self.clock {
            clock.borrow_mut().now += self.advance;
        }
        Ok(Vec::new())
    }

    fn publish_candidate(&mut self, _state: &ServiceState) -> Result<Option<PublishSet>, String> {
        Ok(None)
    }

    fn publish(&mut self, _set: &PublishSet, _diff: &PublishDiff) -> Result<(), String> {
        Err("no publish decision is expected".to_owned())
    }
}

fn idle_driver(
    dir: &TempDir,
    config: DriverConfig,
    stop: StopFlag,
    time: &Rc<RefCell<FakeTime>>,
) -> ServiceDriver<FileStateStore, DirectoryWorkerTransport, FakeClock, FakeSleeper> {
    let service = file_loop(dir, vec![job("lib", &[])], 1);
    ServiceDriver::new(
        service,
        config,
        FakeClock(Rc::clone(time)),
        FakeSleeper(Rc::clone(time)),
        stop,
    )
}

#[test]
fn driver_cadence_stop_flag_and_max_steps() {
    let dir = TempDir::new("driver-cadence");
    let stop = StopFlag::new();
    let time = Rc::new(RefCell::new(FakeTime {
        now: Instant::now(),
        sleeps: Vec::new(),
        stop_after_sleeps: Some(2),
        stop: stop.clone(),
    }));
    let config = DriverConfig::new(Duration::from_secs(5)).unwrap();
    let mut driver = idle_driver(&dir, config, stop.clone(), &time);
    let mut hooks = IdleHooks {
        advance: Duration::ZERO,
        clock: None,
    };
    let report = driver.run(&mut hooks).unwrap();
    assert_eq!(report.stop_reason, StopReason::StopFlag);
    assert_eq!(report.steps, 2);
    assert_eq!(
        time.borrow().sleeps,
        vec![Duration::from_secs(5), Duration::from_secs(5)]
    );

    // A stopped flag runs no step at all; reset and a step bound
    // runs exactly that many.
    let report = driver.run(&mut hooks).unwrap();
    assert_eq!(report.steps, 0);
    assert_eq!(report.stop_reason, StopReason::StopFlag);
    stop.reset();
    time.borrow_mut().stop_after_sleeps = None;
    let bounded = DriverConfig::new(Duration::from_secs(5))
        .unwrap()
        .with_max_steps(3)
        .unwrap();
    let service = driver.into_service_loop();
    let mut driver = ServiceDriver::new(
        service,
        bounded,
        FakeClock(Rc::clone(&time)),
        FakeSleeper(Rc::clone(&time)),
        stop,
    );
    let report = driver.run(&mut hooks).unwrap();
    assert_eq!(report.stop_reason, StopReason::MaxSteps);
    assert_eq!(report.steps, 3);
}

#[test]
fn driver_sleep_accounts_for_step_elapsed_time() {
    let dir = TempDir::new("driver-elapsed");
    let stop = StopFlag::new();
    let time = Rc::new(RefCell::new(FakeTime {
        now: Instant::now(),
        sleeps: Vec::new(),
        stop_after_sleeps: None,
        stop: stop.clone(),
    }));
    let config = DriverConfig::new(Duration::from_secs(1))
        .unwrap()
        .with_max_steps(2)
        .unwrap();
    let mut driver = idle_driver(&dir, config, stop, &time);
    // Each step's hook work takes 400ms of clock time, so the
    // sleeper is asked only for the 600ms remainder.
    let mut hooks = IdleHooks {
        advance: Duration::from_millis(400),
        clock: Some(Rc::clone(&time)),
    };
    let report = driver.run(&mut hooks).unwrap();
    assert_eq!(report.steps, 2);
    assert_eq!(time.borrow().sleeps, vec![Duration::from_millis(600)]);

    // A step overrunning the interval sleeps not at all.
    time.borrow_mut().sleeps.clear();
    let mut hooks = IdleHooks {
        advance: Duration::from_secs(2),
        clock: Some(Rc::clone(&time)),
    };
    let report = driver.run(&mut hooks).unwrap();
    assert_eq!(report.steps, 2);
    assert!(time.borrow().sleeps.is_empty());
}

struct FlakyPublishHooks {
    candidate: PublishSet,
    failures_left: usize,
    publish_calls: usize,
}

impl DriverHooks for FlakyPublishHooks {
    type Error = String;

    fn workers(&mut self, _state: &ServiceState) -> Result<Vec<WorkerSpec>, String> {
        Ok(Vec::new())
    }

    fn publish_candidate(&mut self, _state: &ServiceState) -> Result<Option<PublishSet>, String> {
        Ok(Some(self.candidate.clone()))
    }

    fn publish(&mut self, _set: &PublishSet, _diff: &PublishDiff) -> Result<(), String> {
        self.publish_calls += 1;
        if self.failures_left > 0 {
            self.failures_left -= 1;
            return Err("publish target unavailable".to_owned());
        }
        Ok(())
    }
}

#[test]
fn driver_publish_failure_retries_without_advancing_the_baseline() {
    let dir = TempDir::new("driver-publish-retry");
    let root = dir.join("transport");
    let candidate = publish_set("app.rpm");
    let mut driver = ServiceDriver::create_deployment(
        dir.join("state.json"),
        &root,
        Vec::new(),
        RetryPolicy::new(1).unwrap(),
        DriverConfig::new(Duration::from_millis(1)).unwrap(),
        StopFlag::new(),
    )
    .unwrap();
    let mut hooks = FlakyPublishHooks {
        candidate: candidate.clone(),
        failures_left: 1,
        publish_calls: 0,
    };
    let failure = driver.run(&mut hooks).unwrap_err();
    assert!(matches!(failure.error, DriverError::Publish(_)));
    assert_eq!(failure.report.stop_reason, StopReason::Failed);
    assert_eq!(failure.report.published, 0);
    assert_eq!(
        driver.service_loop().state().published,
        None,
        "a failed publish must not advance the baseline"
    );

    // The next run re-decides Publish, executes, and marks.
    let report = driver.run(&mut hooks).unwrap();
    assert_eq!(report.stop_reason, StopReason::Complete);
    assert_eq!(report.published, 1);
    assert_eq!(hooks.publish_calls, 2);
    assert_eq!(driver.service_loop().state().published, Some(candidate));
}

struct FailingHooks {
    phase: &'static str,
}

impl DriverHooks for FailingHooks {
    type Error = String;

    fn workers(&mut self, _state: &ServiceState) -> Result<Vec<WorkerSpec>, String> {
        if self.phase == "workers" {
            Err("worker discovery down".to_owned())
        } else {
            Ok(Vec::new())
        }
    }

    fn publish_candidate(&mut self, _state: &ServiceState) -> Result<Option<PublishSet>, String> {
        if self.phase == "candidate" {
            Err("candidate build down".to_owned())
        } else {
            Ok(None)
        }
    }

    fn publish(&mut self, _set: &PublishSet, _diff: &PublishDiff) -> Result<(), String> {
        Ok(())
    }
}

#[test]
fn driver_hook_failures_name_their_phase_and_step_nothing() {
    let dir = TempDir::new("driver-hook-phases");
    let time = Rc::new(RefCell::new(FakeTime {
        now: Instant::now(),
        sleeps: Vec::new(),
        stop_after_sleeps: None,
        stop: StopFlag::new(),
    }));
    let config = DriverConfig::new(Duration::from_secs(1)).unwrap();
    let mut driver = idle_driver(&dir, config, StopFlag::new(), &time);
    let failure = driver
        .run(&mut FailingHooks { phase: "workers" })
        .unwrap_err();
    assert!(matches!(failure.error, DriverError::Workers(_)));
    assert_eq!(failure.report.steps, 0);
    let failure = driver
        .run(&mut FailingHooks { phase: "candidate" })
        .unwrap_err();
    assert!(matches!(failure.error, DriverError::PublishCandidate(_)));
    assert_eq!(failure.report.steps, 0);
}

#[test]
fn driver_config_refuses_zero_interval_and_zero_max_steps() {
    assert!(matches!(
        DriverConfig::new(Duration::ZERO).unwrap_err(),
        DeploymentError::InvalidConfig { .. }
    ));
    assert!(matches!(
        DriverConfig::new(Duration::from_secs(1))
            .unwrap()
            .with_max_steps(0)
            .unwrap_err(),
        DeploymentError::InvalidConfig { .. }
    ));
    let config = DriverConfig::default();
    assert_eq!(config.interval(), Duration::from_secs(1));
    assert_eq!(config.max_steps(), None);
    assert!(config.stop_when_complete());
}

#[test]
fn system_clock_and_thread_sleeper_honour_the_stop_flag() {
    let clock = SystemClock;
    let _ = clock.now();
    let stop = StopFlag::new();
    stop.stop();
    let started = Instant::now();
    ThreadSleeper.sleep(Duration::from_secs(30), &stop);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[cfg(unix)]
#[test]
fn acknowledge_refuses_unreadable_intake_instead_of_claiming_success() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("ack-unreadable");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    let outcome = report("lib", "w1", 1, JobOutcome::Succeeded);
    worker_dir.report_outcome(&outcome).unwrap();
    let outcome_file = json_files(&transport.outcomes_dir())[0].clone();
    fs::set_permissions(&outcome_file, fs::Permissions::from_mode(0o000)).unwrap();

    let results = vec![IntakeResult {
        report: outcome,
        verdict: IntakeVerdict::Recorded {
            terminal: Some(JobOutcome::Succeeded),
        },
    }];
    let error = transport.acknowledge_outcomes(&results).unwrap_err();
    assert!(matches!(error, DeploymentError::Io { .. }), "{error}");
    assert!(outcome_file.exists(), "unacknowledged intake stays");
    assert_eq!(transport.quarantine_failures().len(), 1);

    fs::set_permissions(&outcome_file, fs::Permissions::from_mode(0o644)).unwrap();
    transport.acknowledge_outcomes(&results).unwrap();
    assert!(!outcome_file.exists());
    assert!(
        transport.quarantine_failures().is_empty(),
        "an acknowledged file leaves no standing failure record"
    );
}

#[cfg(unix)]
#[test]
fn quarantine_failure_still_delivers_parseable_reports() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("quarantine-failure");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    let valid = report("lib", "w1", 1, JobOutcome::Succeeded);
    worker_dir.report_outcome(&valid).unwrap();
    fs::write(transport.outcomes_dir().join("garbage.json"), b"not json").unwrap();

    // Quarantine cannot accept the malformed file: the parseable
    // report must still deliver instead of being discarded with
    // the error, and intake must not wedge on the garbage.
    fs::set_permissions(
        transport.quarantine_dir(),
        fs::Permissions::from_mode(0o500),
    )
    .unwrap();
    let delivered = transport.poll_outcomes().unwrap();
    assert_eq!(delivered, vec![valid.clone()]);
    // The failure is surfaced, naming the malformed file, once
    // per standing file however often the poll retries it.
    assert_eq!(transport.quarantine_failures().len(), 1);
    assert!(
        transport.quarantine_failures()[0]
            .to_string()
            .contains("garbage.json"),
        "{}",
        transport.quarantine_failures()[0]
    );
    assert_eq!(transport.poll_outcomes().unwrap(), vec![valid]);
    assert_eq!(transport.quarantine_failures().len(), 1);

    fs::set_permissions(
        transport.quarantine_dir(),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert_eq!(transport.poll_outcomes().unwrap().len(), 1);
    assert_eq!(transport.quarantined().len(), 1);
    assert!(
        transport.quarantine_failures().is_empty(),
        "a landed quarantine clears its failure"
    );
    assert_eq!(json_files(&transport.outcomes_dir()).len(), 1);
}

#[cfg(unix)]
#[test]
fn unreadable_outcome_is_quarantined_and_valid_ones_delivered() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("unreadable-outcome");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    let valid = report("lib", "w1", 1, JobOutcome::Succeeded);
    worker_dir.report_outcome(&valid).unwrap();
    let unreadable = transport.outcomes_dir().join("unreadable.json");
    fs::write(
        &unreadable,
        serde_json::to_string(&report("app", "w1", 1, JobOutcome::Failed)).unwrap(),
    )
    .unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

    assert_eq!(transport.poll_outcomes().unwrap(), vec![valid]);
    assert_eq!(transport.quarantined().len(), 1);
    let preserved = &transport.quarantined()[0].quarantine_path;
    fs::set_permissions(preserved, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(fs::read_to_string(preserved).unwrap().contains("\"app\""));
}

#[test]
fn intake_file_cap_batches_one_poll() {
    let dir = TempDir::new("intake-file-cap");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    for index in 0..1025 {
        let outcome = report(&format!("job-{index:04}"), "w1", 1, JobOutcome::Succeeded);
        fs::write(
            transport.outcomes_dir().join(format!("f{index:04}.json")),
            serde_json::to_string(&outcome).unwrap(),
        )
        .unwrap();
    }

    // One poll is capped; the remainder stays for the next poll
    // instead of the whole intake loading unbounded or wedging.
    let delivered = transport.poll_outcomes().unwrap();
    assert_eq!(delivered.len(), 1024);
    assert!(matches!(
        transport.intake_refusal(),
        Some(DeploymentError::ScanLimit {
            files: 1024,
            file_limit: 1024,
            ..
        })
    ));
    let results: Vec<IntakeResult> = delivered
        .into_iter()
        .map(|report| IntakeResult {
            report,
            verdict: IntakeVerdict::Recorded {
                terminal: Some(JobOutcome::Succeeded),
            },
        })
        .collect();
    transport.acknowledge_outcomes(&results).unwrap();
    let remaining = transport.poll_outcomes().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].job.as_str(), "job-1024");
    assert!(transport.intake_refusal().is_none());
}

#[test]
fn intake_byte_cap_batches_one_poll() {
    let dir = TempDir::new("intake-byte-cap");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    for index in 0..257 {
        let outcome = report(&format!("job-{index:04}"), "w1", 1, JobOutcome::Succeeded);
        let mut bytes = serde_json::to_string(&outcome).unwrap().into_bytes();
        bytes.resize(64 * 1024, b' ');
        fs::write(
            transport.outcomes_dir().join(format!("f{index:04}.json")),
            bytes,
        )
        .unwrap();
    }

    // 256 files of 64 KiB reach the 16 MiB per-poll byte cap;
    // the 257th is deferred, not read into the same poll.
    let delivered = transport.poll_outcomes().unwrap();
    assert_eq!(delivered.len(), 256);
    assert!(matches!(
        transport.intake_refusal(),
        Some(DeploymentError::ScanLimit {
            bytes: 16_777_216,
            byte_limit: 16_777_216,
            ..
        })
    ));
    assert_eq!(json_files(&transport.outcomes_dir()).len(), 257);
    assert!(transport.quarantined().is_empty());
}

#[cfg(unix)]
#[test]
fn stale_temp_files_are_swept_on_open_and_fresh_ones_kept() {
    let dir = TempDir::new("stale-temp-sweep");
    let root = dir.join("transport");
    let transport = DirectoryWorkerTransport::open(&root).unwrap();
    let stale = transport.outcomes_dir().join(".tmp-stale");
    let fresh = transport.outcomes_dir().join(".tmp-fresh");
    fs::write(&stale, b"left by a crashed writer").unwrap();
    fs::write(&fresh, b"in flight").unwrap();
    let status = std::process::Command::new("touch")
        .args(["-t", "202001010000"])
        .arg(&stale)
        .status()
        .unwrap();
    assert!(status.success());
    drop(transport);

    let mut reopened = DirectoryWorkerTransport::open(&root).unwrap();
    assert!(!stale.exists(), "stale temporary file is swept");
    assert!(fresh.exists(), "fresh temporary file is left alone");
    assert!(reopened.poll_outcomes().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn fifo_and_symlink_entries_are_refused_without_hanging_or_following() {
    let dir = TempDir::new("fifo-symlink-entries");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();

    // A FIFO outcome is quarantined whole, never opened for
    // reading; a FIFO assignment refuses the worker scan.
    let fifo_outcome = transport.outcomes_dir().join("fifo.json");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo_outcome)
            .status()
            .unwrap()
            .success()
    );
    assert!(transport.poll_outcomes().unwrap().is_empty());
    assert_eq!(transport.quarantined().len(), 1);
    assert!(!fifo_outcome.exists());

    let fifo_assignment = transport.assignments_dir().join("fifo.json");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo_assignment)
            .status()
            .unwrap()
            .success()
    );
    assert!(matches!(
        worker_dir.assignments().unwrap_err(),
        DeploymentError::Corrupt { .. }
    ));
    fs::remove_file(&fifo_assignment).unwrap();

    // A delivery name occupied by a FIFO or a link conflicts;
    // the link target is never synced through or overwritten.
    let message = assignment("lib", "w1", 1);
    transport.send_assignment(&message).unwrap();
    let delivery = json_files(&transport.assignments_dir())[0].clone();
    fs::remove_file(&delivery).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&delivery)
            .status()
            .unwrap()
            .success()
    );
    assert!(matches!(
        transport.send_assignment(&message).unwrap_err(),
        DeploymentError::Conflict { .. }
    ));
    fs::remove_file(&delivery).unwrap();
    let elsewhere = dir.join("elsewhere.json");
    fs::write(&elsewhere, "untouched").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &delivery).unwrap();
    assert!(matches!(
        transport.send_assignment(&message).unwrap_err(),
        DeploymentError::Conflict { .. }
    ));
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "untouched");
    assert!(matches!(
        worker_dir.remove_assignment(&message).unwrap_err(),
        DeploymentError::Corrupt { .. }
    ));
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "untouched");

    // A FIFO at the state path refuses load and save.
    let state_fifo = dir.join("state.fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&state_fifo)
            .status()
            .unwrap()
            .success()
    );
    let mut store = FileStateStore::new(&state_fifo).unwrap();
    assert!(matches!(
        store.load().unwrap_err(),
        DeploymentError::Corrupt { .. }
    ));
    assert!(matches!(
        store.save(&ServiceState::new()).unwrap_err(),
        DeploymentError::Corrupt { .. }
    ));
}

#[test]
fn near_limit_outcome_name_is_quarantined_under_a_bounded_name() {
    let dir = TempDir::new("quarantine-near-limit");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    // A 240-byte stem plus `.json` fits a 255-byte component
    // limit; appending the quarantine suffix to the whole stem
    // would not, and every poll would retry the same
    // impossible rename.
    let ascii = transport
        .outcomes_dir()
        .join(format!("{}.json", "a".repeat(240)));
    fs::write(&ascii, b"not json").unwrap();
    // The same byte length in multibyte characters: the
    // bounded prefix must not split a character.
    let multibyte = transport
        .outcomes_dir()
        .join(format!("{}.json", "é".repeat(120)));
    fs::write(&multibyte, b"also not json").unwrap();

    assert!(transport.poll_outcomes().unwrap().is_empty());
    assert_eq!(transport.quarantined().len(), 2);
    assert!(transport.quarantine_failures().is_empty());
    assert!(!ascii.exists());
    assert!(!multibyte.exists());
    for file in transport.quarantined() {
        let name = file.quarantine_path.file_name().unwrap();
        assert!(
            name.len() <= 255,
            "quarantine name exceeds the component limit: {} bytes",
            name.len()
        );
        assert!(file.quarantine_path.is_file());
    }
    // A second poll has nothing left to retry.
    assert!(transport.poll_outcomes().unwrap().is_empty());
    assert_eq!(transport.quarantined().len(), 2);
}

#[cfg(unix)]
#[test]
fn unreadable_entry_left_in_outcomes_does_not_wedge_the_loop() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("ack-beside-unreadable");
    let mut service = file_loop(&dir, vec![job("lib", &[])], 2);
    let step = service.step(&[worker("w1")], None).unwrap();
    assert_eq!(step.assignments, vec![assignment("lib", "w1", 1)]);

    let root = dir.join("transport");
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    worker_dir
        .report_outcome(&report("lib", "w1", 1, JobOutcome::Succeeded))
        .unwrap();
    // An unreadable entry beside the valid report, with
    // quarantine unable to accept it, so it remains in
    // outcomes/ through the acknowledgement scan.
    let unreadable = root.join("outcomes/unreadable.json");
    fs::write(
        &unreadable,
        serde_json::to_string(&report("app", "w1", 1, JobOutcome::Failed)).unwrap(),
    )
    .unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(root.join("quarantine"), fs::Permissions::from_mode(0o500)).unwrap();

    // The step delivers, records, and acknowledges the valid
    // report; the unreadable neighbour is recorded, not fatal.
    let step = service.step(&[worker("w1")], None).unwrap();
    assert_eq!(step.intake.len(), 1);
    assert!(step.complete);
    assert!(unreadable.exists(), "the unreadable entry remains");
    assert_eq!(
        json_files(&root.join("outcomes")),
        vec![unreadable.clone()],
        "the valid report was acknowledged away"
    );
    let transport = service.transport();
    assert_eq!(transport.quarantine_failures().len(), 1);
    assert!(
        transport.quarantine_failures()[0]
            .to_string()
            .contains("unreadable.json"),
        "{}",
        transport.quarantine_failures()[0]
    );

    // Once quarantine can accept it, the next poll moves it
    // and clears the standing failure.
    fs::set_permissions(root.join("quarantine"), fs::Permissions::from_mode(0o700)).unwrap();
    let step = service.step(&[worker("w1")], None).unwrap();
    assert!(step.intake.is_empty());
    assert!(!unreadable.exists());
    assert_eq!(service.transport().quarantined().len(), 1);
    assert!(service.transport().quarantine_failures().is_empty());
    fs::set_permissions(
        &service.transport().quarantined()[0].quarantine_path,
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
}

#[cfg(unix)]
#[test]
fn vanished_intake_clears_its_standing_failure_on_poll() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("vanished-poll");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let garbage = transport.outcomes_dir().join("garbage.json");
    fs::write(&garbage, b"not json").unwrap();
    fs::set_permissions(
        transport.quarantine_dir(),
        fs::Permissions::from_mode(0o500),
    )
    .unwrap();
    assert!(transport.poll_outcomes().unwrap().is_empty());
    assert_eq!(transport.quarantine_failures().len(), 1);

    // The malformed file disappears before the next poll can
    // retry it: it may never be enumerated again, so the
    // standing failure must clear instead of promising a retry
    // that can never happen.
    fs::remove_file(&garbage).unwrap();
    fs::set_permissions(
        transport.quarantine_dir(),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert!(transport.poll_outcomes().unwrap().is_empty());
    assert!(
        transport.quarantine_failures().is_empty(),
        "a vanished intake file leaves no standing failure: {:?}",
        transport.quarantine_failures()
    );
}

#[cfg(unix)]
#[test]
fn vanished_intake_clears_its_standing_failure_on_acknowledge() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("vanished-ack");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    let outcome = report("lib", "w1", 1, JobOutcome::Succeeded);
    worker_dir.report_outcome(&outcome).unwrap();
    let outcome_file = json_files(&transport.outcomes_dir())[0].clone();
    fs::set_permissions(&outcome_file, fs::Permissions::from_mode(0o000)).unwrap();
    let results = vec![IntakeResult {
        report: outcome,
        verdict: IntakeVerdict::Recorded {
            terminal: Some(JobOutcome::Succeeded),
        },
    }];
    assert!(transport.acknowledge_outcomes(&results).is_err());
    assert_eq!(transport.quarantine_failures().len(), 1);

    fs::set_permissions(&outcome_file, fs::Permissions::from_mode(0o644)).unwrap();
    fs::remove_file(&outcome_file).unwrap();
    transport.acknowledge_outcomes(&results).unwrap();
    assert!(
        transport.quarantine_failures().is_empty(),
        "a vanished intake file leaves no standing failure: {:?}",
        transport.quarantine_failures()
    );
}

#[cfg(unix)]
#[test]
fn vanished_intake_clears_its_standing_failure_on_empty_acknowledge() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("vanished-empty-ack");
    let root = dir.join("transport");
    let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
    let worker_dir = WorkerDirectory::open(&root).unwrap();
    let outcome = report("lib", "w1", 1, JobOutcome::Succeeded);
    worker_dir.report_outcome(&outcome).unwrap();
    let outcome_file = json_files(&transport.outcomes_dir())[0].clone();
    fs::set_permissions(&outcome_file, fs::Permissions::from_mode(0o000)).unwrap();
    let results = vec![IntakeResult {
        report: outcome,
        verdict: IntakeVerdict::Recorded {
            terminal: Some(JobOutcome::Succeeded),
        },
    }];
    assert!(transport.acknowledge_outcomes(&results).is_err());
    assert_eq!(transport.quarantine_failures().len(), 1);

    // An empty acknowledgement while the file still stands
    // confirms nothing about it: the standing failure stays
    // for the poll that can retry it.
    transport.acknowledge_outcomes(&[]).unwrap();
    assert_eq!(transport.quarantine_failures().len(), 1);

    // Once the file has vanished, the empty acknowledgement's
    // complete listing confirms the disappearance and clears
    // the standing failure without waiting for a poll.
    fs::set_permissions(&outcome_file, fs::Permissions::from_mode(0o644)).unwrap();
    fs::remove_file(&outcome_file).unwrap();
    transport.acknowledge_outcomes(&[]).unwrap();
    assert!(
        transport.quarantine_failures().is_empty(),
        "a vanished intake file leaves no standing failure: {:?}",
        transport.quarantine_failures()
    );
}
