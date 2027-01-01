use std::collections::{BTreeMap, BTreeSet};

use buildcrab_scheduler::{
    Artifact, Assignment, Constraints, DispatchPlan, JobId, JobOutcome, JobSpec, PublishDecision,
    PublishDiff, PublishSet, Schedule, SchedulerError, UnassignedReason, WorkerSpec, dispatch,
    publish_decision, solve,
};

fn job(id: &str, priority: i32, deps: &[&str]) -> JobSpec {
    JobSpec {
        id: JobId::new(id).unwrap(),
        arch: "x86_64".to_owned(),
        priority,
        depends_on: deps.iter().map(|d| JobId::new(d).unwrap()).collect(),
        constraints: Constraints::default(),
    }
}

fn ids(jobs: &[JobSpec]) -> Vec<String> {
    jobs.iter().map(|j| j.id.to_string()).collect()
}

#[test]
fn ready_jobs_are_priority_ordered_and_blocked_jobs_name_unsatisfied_deps() {
    let jobs = vec![
        job("low", 1, &[]),
        job("high", 10, &[]),
        job("app", 5, &["lib"]),
        job("lib", 5, &[]),
        job("done", 99, &[]),
    ];
    let outcomes = BTreeMap::from([(JobId::new("done").unwrap(), JobOutcome::Succeeded)]);
    let schedule = solve(&jobs, &outcomes).unwrap();
    assert_eq!(
        schedule
            .ready
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["high", "lib", "low"]
    );
    assert_eq!(
        schedule.blocked[&JobId::new("app").unwrap()],
        BTreeSet::from([JobId::new("lib").unwrap()])
    );
    assert!(schedule.cyclic.is_empty());
    assert!(schedule.unresolvable.is_empty());
}

#[test]
fn failed_and_unknown_dependencies_are_distinguished_from_blocked() {
    let jobs = vec![
        job("bad", 1, &[]),
        job("child", 1, &["bad"]),
        job("grandchild", 1, &["child"]),
        job("orphan", 1, &["ghost"]),
        job("orphan-child", 1, &["orphan"]),
    ];
    let outcomes = BTreeMap::from([(JobId::new("bad").unwrap(), JobOutcome::Failed)]);
    let schedule = solve(&jobs, &outcomes).unwrap();
    assert!(schedule.ready.is_empty());
    assert_eq!(
        schedule.failed_dependencies[&JobId::new("child").unwrap()],
        BTreeSet::from([JobId::new("bad").unwrap()])
    );
    assert_eq!(
        schedule.unresolvable[&JobId::new("orphan").unwrap()],
        BTreeSet::from([JobId::new("ghost").unwrap()])
    );
    // Downstream of a failed/unresolvable job is blocked on that job,
    // not itself failed or unresolvable.
    assert_eq!(
        schedule.blocked[&JobId::new("grandchild").unwrap()],
        BTreeSet::from([JobId::new("child").unwrap()])
    );
    assert_eq!(
        schedule.blocked[&JobId::new("orphan-child").unwrap()],
        BTreeSet::from([JobId::new("orphan").unwrap()])
    );
}

#[test]
fn cycles_are_reported_and_downstream_jobs_stay_blocked() {
    let jobs = vec![
        job("a", 1, &["b"]),
        job("b", 1, &["a"]),
        job("selfish", 1, &["selfish"]),
        job("downstream", 1, &["a"]),
        job("free", 1, &[]),
    ];
    let schedule = solve(&jobs, &BTreeMap::new()).unwrap();
    assert_eq!(
        schedule.cyclic,
        BTreeSet::from([
            JobId::new("a").unwrap(),
            JobId::new("b").unwrap(),
            JobId::new("selfish").unwrap(),
        ])
    );
    assert_eq!(
        schedule.blocked[&JobId::new("downstream").unwrap()],
        BTreeSet::from([JobId::new("a").unwrap()])
    );
    assert_eq!(schedule.ready, vec![JobId::new("free").unwrap()]);
}

#[test]
fn duplicate_jobs_and_empty_fields_are_refused() {
    let jobs = vec![job("a", 1, &[]), job("a", 2, &[])];
    assert!(matches!(
        solve(&jobs, &BTreeMap::new()),
        Err(SchedulerError::DuplicateJob { .. })
    ));
    assert!(JobId::new("").is_err());
    assert!(JobId::new("has space").is_err());
    let mut bad = job("a", 1, &[]);
    bad.arch = String::new();
    assert!(solve(&[bad], &BTreeMap::new()).is_err());
}

fn worker(id: &str, arch: &str, memory_mib: u64, busy: bool) -> WorkerSpec {
    WorkerSpec {
        id: id.to_owned(),
        arch: arch.to_owned(),
        capabilities: BTreeSet::new(),
        memory_mib,
        disk_mib: 100_000,
        busy,
    }
}

#[test]
fn dispatch_is_best_fit_and_one_job_per_worker() {
    let mut big = job("big", 10, &[]);
    big.constraints.min_memory_mib = 8192;
    let small = job("small", 1, &[]);
    let ready = vec![big, small];
    assert_eq!(ids(&ready), vec!["big", "small"]);
    let workers = vec![
        worker("huge", "x86_64", 65_536, false),
        worker("snug", "x86_64", 8192, false),
    ];
    let plan = dispatch(&ready, &workers).unwrap();
    assert_eq!(plan.assignments.len(), 2);
    assert_eq!(plan.assignments[0].job, JobId::new("big").unwrap());
    assert_eq!(plan.assignments[0].worker, "snug");
    assert_eq!(plan.assignments[1].worker, "huge");
    assert!(plan.unassigned.is_empty());
}

#[test]
fn dispatch_names_why_a_job_cannot_run() {
    let mut needs_gpu = job("gpu-job", 3, &[]);
    needs_gpu.constraints.capabilities = BTreeSet::from(["gpu".to_owned()]);
    let mut needs_ram = job("ram-job", 2, &[]);
    needs_ram.constraints.min_memory_mib = 1_000_000;
    let mut arm = job("arm-job", 4, &[]);
    arm.arch = "aarch64".to_owned();
    let plain = job("plain", 1, &[]);
    let ready = vec![arm, needs_gpu, needs_ram, plain];
    let workers = vec![worker("only", "x86_64", 8192, true)];
    let plan = dispatch(&ready, &workers).unwrap();
    assert!(plan.assignments.is_empty());
    assert_eq!(
        plan.unassigned[&JobId::new("arm-job").unwrap()],
        UnassignedReason::NoWorkerForArch
    );
    assert_eq!(
        plan.unassigned[&JobId::new("gpu-job").unwrap()],
        UnassignedReason::MissingCapability(BTreeSet::from(["gpu".to_owned()]))
    );
    assert_eq!(
        plan.unassigned[&JobId::new("ram-job").unwrap()],
        UnassignedReason::InsufficientResources
    );
    assert_eq!(
        plan.unassigned[&JobId::new("plain").unwrap()],
        UnassignedReason::AllEligibleWorkersBusy
    );
}

#[test]
fn dispatch_missing_capability_names_smallest_missing_set_across_workers() {
    let mut needs = job("needs", 1, &[]);
    needs.constraints.capabilities =
        BTreeSet::from(["gpu".to_owned(), "nvme".to_owned(), "rdma".to_owned()]);
    let mut gpu_only = worker("gpu-only", "x86_64", 8192, false);
    gpu_only.capabilities = BTreeSet::from(["gpu".to_owned()]);
    let mut most = worker("most", "x86_64", 8192, false);
    most.capabilities = BTreeSet::from(["gpu".to_owned(), "nvme".to_owned()]);
    // The worker missing the fewest capabilities is listed last, so
    // the reason cannot be the first worker's missing set.
    let workers = vec![worker("none", "x86_64", 8192, false), gpu_only, most];
    let plan = dispatch(&[needs], &workers).unwrap();
    assert!(plan.assignments.is_empty());
    assert_eq!(
        plan.unassigned[&JobId::new("needs").unwrap()],
        UnassignedReason::MissingCapability(BTreeSet::from(["rdma".to_owned()]))
    );

    // Equal-size missing sets resolve deterministically to the
    // lexicographically smallest set.
    let mut tie = job("tie", 1, &[]);
    tie.constraints.capabilities = BTreeSet::from(["cuda".to_owned(), "gpu".to_owned()]);
    let mut has_cuda = worker("has-cuda", "x86_64", 8192, false);
    has_cuda.capabilities = BTreeSet::from(["cuda".to_owned()]);
    let mut has_gpu = worker("has-gpu", "x86_64", 8192, false);
    has_gpu.capabilities = BTreeSet::from(["gpu".to_owned()]);
    let plan = dispatch(&[tie], &[has_cuda, has_gpu]).unwrap();
    assert_eq!(
        plan.unassigned[&JobId::new("tie").unwrap()],
        UnassignedReason::MissingCapability(BTreeSet::from(["cuda".to_owned()]))
    );
}

#[test]
fn dispatch_all_eligible_workers_busy_when_taken_this_round() {
    let ready = vec![job("first", 2, &[]), job("second", 1, &[])];
    // The only eligible worker starts free; it is busy for the
    // second job solely because it took the first job this round.
    let workers = vec![worker("only", "x86_64", 8192, false)];
    let plan = dispatch(&ready, &workers).unwrap();
    assert_eq!(plan.assignments.len(), 1);
    assert_eq!(plan.assignments[0].job, JobId::new("first").unwrap());
    assert_eq!(plan.assignments[0].worker, "only");
    assert_eq!(
        plan.unassigned[&JobId::new("second").unwrap()],
        UnassignedReason::AllEligibleWorkersBusy
    );
}

#[test]
fn dispatch_best_fit_breaks_memory_ties_by_disk() {
    let mut roomy = worker("aaa-roomy", "x86_64", 8192, false);
    roomy.disk_mib = 200_000;
    let mut snug = worker("zzz-snug", "x86_64", 8192, false);
    snug.disk_mib = 50_000;
    // Equal memory: the smaller-disk worker wins despite being
    // listed second and sorting later by id.
    let plan = dispatch(&[job("plain", 1, &[])], &[roomy, snug]).unwrap();
    assert_eq!(plan.assignments.len(), 1);
    assert_eq!(plan.assignments[0].worker, "zzz-snug");
    assert!(plan.unassigned.is_empty());
}

fn artifact(name: &str, size: u64, sha: &str) -> Artifact {
    Artifact {
        file_name: name.to_owned(),
        kind: "rpm".to_owned(),
        size_bytes: size,
        sha256: sha.to_owned(),
    }
}

fn publish_set(artifacts: Vec<Artifact>) -> PublishSet {
    PublishSet {
        project: "home:example".to_owned(),
        repository: "standard".to_owned(),
        arch: "x86_64".to_owned(),
        artifacts,
    }
}

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHA_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

#[test]
fn publish_diff_separates_added_removed_changed_and_unchanged() {
    let previous = publish_set(vec![
        artifact("keep.rpm", 10, SHA_A),
        artifact("change.rpm", 10, SHA_A),
        artifact("drop.rpm", 10, SHA_B),
    ]);
    let next = publish_set(vec![
        artifact("keep.rpm", 10, SHA_A),
        artifact("change.rpm", 11, SHA_C),
        artifact("new.rpm", 10, SHA_B),
    ]);
    let decision = publish_decision(Some(&previous), &next).unwrap();
    let PublishDecision::Publish(diff) = decision else {
        panic!("expected Publish, got {decision:?}");
    };
    assert_eq!(diff.added, vec!["new.rpm"]);
    assert_eq!(diff.removed, vec!["drop.rpm"]);
    assert_eq!(diff.changed, vec!["change.rpm"]);
    assert_eq!(diff.unchanged, vec!["keep.rpm"]);
}

#[test]
fn unchanged_publish_set_is_skipped_and_index_is_deterministic() {
    let first = publish_set(vec![
        artifact("b.rpm", 2, SHA_B),
        artifact("a.rpm", 1, SHA_A),
    ]);
    let reordered = publish_set(vec![
        artifact("a.rpm", 1, SHA_A),
        artifact("b.rpm", 2, SHA_B),
    ]);
    assert_eq!(
        publish_decision(Some(&first), &reordered).unwrap(),
        PublishDecision::SkipUnchanged
    );
    assert_eq!(
        first.canonical_index().unwrap(),
        reordered.canonical_index().unwrap()
    );
    let index = first.canonical_index().unwrap();
    assert!(index.find("a.rpm").unwrap() < index.find("b.rpm").unwrap());
    // A first publish (no previous set) always publishes.
    assert!(matches!(
        publish_decision(None, &first).unwrap(),
        PublishDecision::Publish(_)
    ));
}

#[test]
fn publish_model_refuses_unsafe_or_malformed_artifacts() {
    for bad in [
        artifact("../escape.rpm", 1, SHA_A),
        artifact("dir/file.rpm", 1, SHA_A),
        artifact("ok.rpm", 1, "not-hex"),
        artifact("ok.rpm", 1, &SHA_A.to_uppercase()),
        artifact("", 1, SHA_A),
    ] {
        assert!(
            publish_set(vec![bad]).validate().is_err(),
            "expected refusal"
        );
    }
    let duplicates = publish_set(vec![
        artifact("a.rpm", 1, SHA_A),
        artifact("a.rpm", 2, SHA_B),
    ]);
    assert!(matches!(
        duplicates.validate(),
        Err(SchedulerError::DuplicateArtifact { .. })
    ));
    let mut other = publish_set(vec![artifact("a.rpm", 1, SHA_A)]);
    other.repository = "other".to_owned();
    assert!(publish_decision(Some(&publish_set(vec![])), &other).is_err());
}

#[test]
fn deserialized_job_ids_and_publish_targets_are_validated() {
    assert!(serde_json::from_str::<JobId>("\"has space\"").is_err());
    assert_eq!(
        serde_json::from_str::<JobId>("\"pkg.x86_64\"").unwrap(),
        JobId::new("pkg.x86_64").unwrap()
    );
    let mut bad = publish_set(vec![artifact("a.rpm", 1, SHA_A)]);
    bad.project = "home/example".to_owned();
    assert!(bad.validate().is_err());
}

#[test]
fn publish_target_fields_refuse_dot_components() {
    for field in ["project", "repository", "arch"] {
        for bad in [".", ".."] {
            let mut set = publish_set(vec![artifact("a.rpm", 1, SHA_A)]);
            match field {
                "project" => set.project = bad.to_owned(),
                "repository" => set.repository = bad.to_owned(),
                _ => set.arch = bad.to_owned(),
            }
            assert!(
                matches!(
                    set.validate(),
                    Err(SchedulerError::InvalidField { field: f, .. }) if f == field
                ),
                "{field}={bad:?} must be refused"
            );
            assert!(set.canonical_index().is_err());
            assert!(publish_decision(None, &set).is_err());
        }
    }
}

#[test]
fn output_records_refuse_unknown_fields() {
    assert!(serde_json::from_str::<Schedule>(
        r#"{"ready":[],"blocked":{},"failed_dependencies":{},"unresolvable":{},"cyclic":[],"bogus":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<Assignment>(r#"{"job":"a","worker":"w","bogus":1}"#).is_err());
    assert!(
        serde_json::from_str::<DispatchPlan>(r#"{"assignments":[],"unassigned":{},"bogus":1}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<PublishDiff>(
            r#"{"added":[],"removed":[],"changed":[],"unchanged":[],"bogus":1}"#
        )
        .is_err()
    );
}

#[test]
fn id_diagnostics_name_the_serialized_field() {
    assert!(matches!(
        JobId::new("has space"),
        Err(SchedulerError::InvalidField { field: "id", .. })
    ));
    let worker = WorkerSpec {
        id: "has space".to_owned(),
        arch: "x86_64".to_owned(),
        capabilities: BTreeSet::new(),
        memory_mib: 1,
        disk_mib: 1,
        busy: false,
    };
    assert!(matches!(
        dispatch(&[], &[worker]),
        Err(SchedulerError::InvalidField { field: "id", .. })
    ));
}

#[test]
fn job_id_as_str_returns_the_id() {
    assert_eq!(JobId::new("pkg.x86_64").unwrap().as_str(), "pkg.x86_64");
}

#[test]
fn artifact_file_names_refuse_dot_components() {
    for bad in [".", ".."] {
        assert!(
            matches!(
                publish_set(vec![artifact(bad, 1, SHA_A)]).validate(),
                Err(SchedulerError::InvalidField {
                    field: "file_name",
                    ..
                })
            ),
            "file_name={bad:?} must be refused"
        );
    }
}

#[test]
fn publish_diff_is_empty_only_when_nothing_changed() {
    assert!(PublishDiff::default().is_empty());
    assert!(
        PublishDiff {
            unchanged: vec!["keep.rpm".to_owned()],
            ..PublishDiff::default()
        }
        .is_empty()
    );
    for diff in [
        PublishDiff {
            added: vec!["new.rpm".to_owned()],
            ..PublishDiff::default()
        },
        PublishDiff {
            removed: vec!["drop.rpm".to_owned()],
            ..PublishDiff::default()
        },
        PublishDiff {
            changed: vec!["change.rpm".to_owned()],
            ..PublishDiff::default()
        },
    ] {
        assert!(!diff.is_empty(), "{diff:?} must not be empty");
    }
}

#[test]
fn first_publish_diff_names_every_artifact_as_added() {
    let set = publish_set(vec![
        artifact("b.rpm", 2, SHA_B),
        artifact("a.rpm", 1, SHA_A),
    ]);
    let decision = publish_decision(None, &set).unwrap();
    let PublishDecision::Publish(diff) = decision else {
        panic!("expected Publish, got {decision:?}");
    };
    assert_eq!(diff.added, vec!["a.rpm", "b.rpm"]);
    assert!(diff.removed.is_empty());
    assert!(diff.changed.is_empty());
    assert!(diff.unchanged.is_empty());
}
