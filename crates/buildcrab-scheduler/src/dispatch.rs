//! Dispatch decision: ready jobs onto workers, with named reasons
//! for jobs that cannot run.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::graph::{JobId, JobSpec};
use crate::{SchedulerError, validate_name};

/// One worker a job can be dispatched to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerSpec {
    /// Unique worker id.
    pub id: String,
    /// Architecture name, opaque to the core.
    pub arch: String,
    /// Capabilities this worker declares.
    #[serde(default)]
    pub capabilities: BTreeSet<String>,
    /// Total memory, MiB.
    pub memory_mib: u64,
    /// Total disk, MiB.
    pub disk_mib: u64,
    /// Already running a job; not eligible this round.
    #[serde(default)]
    pub busy: bool,
}

/// One dispatch decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    /// The job dispatched.
    pub job: JobId,
    /// The worker it goes to.
    pub worker: String,
}

/// Why a ready job got no worker this round. Reasons are checked in
/// declaration order, so the reason names the first wall the job
/// hits rather than a downstream symptom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnassignedReason {
    /// No worker declares the job's architecture.
    NoWorkerForArch,
    /// Workers for the architecture exist, but none declares every
    /// required capability. Names the smallest missing set.
    MissingCapability(BTreeSet<String>),
    /// Capable workers exist, but none has the memory or disk.
    InsufficientResources,
    /// Eligible workers exist, but all are busy or took an earlier
    /// job this round.
    AllEligibleWorkersBusy,
}

/// The dispatch decision for one round.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchPlan {
    /// Assignments in the input job order.
    pub assignments: Vec<Assignment>,
    /// Ready jobs that got no worker, with the reason.
    pub unassigned: BTreeMap<JobId, UnassignedReason>,
}

/// Assign ready jobs to workers.
///
/// Jobs are considered in input order (the caller passes
/// [`crate::Schedule::ready`] order), one job per worker. Among free
/// eligible workers the best fit wins: smallest memory, then
/// smallest disk, then worker id, so large workers stay available
/// for large jobs later in the round.
pub fn dispatch(ready: &[JobSpec], workers: &[WorkerSpec]) -> Result<DispatchPlan, SchedulerError> {
    let mut seen_jobs = BTreeSet::new();
    for job in ready {
        job.validate()?;
        if !seen_jobs.insert(&job.id) {
            return Err(SchedulerError::DuplicateJob {
                job: job.id.clone(),
            });
        }
    }
    validate_workers(workers)?;

    let mut taken: BTreeSet<&str> = BTreeSet::new();
    let mut plan = DispatchPlan::default();
    for job in ready {
        let eligible = |worker: &WorkerSpec| {
            worker.arch == job.arch
                && job.constraints.capabilities.is_subset(&worker.capabilities)
                && worker.memory_mib >= job.constraints.min_memory_mib
                && worker.disk_mib >= job.constraints.min_disk_mib
        };
        let choice = workers
            .iter()
            .filter(|worker| !worker.busy && !taken.contains(worker.id.as_str()))
            .filter(|worker| eligible(worker))
            .min_by(|a, b| {
                a.memory_mib
                    .cmp(&b.memory_mib)
                    .then_with(|| a.disk_mib.cmp(&b.disk_mib))
                    .then_with(|| a.id.cmp(&b.id))
            });
        match choice {
            Some(worker) => {
                taken.insert(worker.id.as_str());
                plan.assignments.push(Assignment {
                    job: job.id.clone(),
                    worker: worker.id.clone(),
                });
            }
            None => {
                plan.unassigned
                    .insert(job.id.clone(), unassigned_reason(job, workers));
            }
        }
    }
    Ok(plan)
}

fn unassigned_reason(job: &JobSpec, workers: &[WorkerSpec]) -> UnassignedReason {
    let for_arch: Vec<&WorkerSpec> = workers.iter().filter(|w| w.arch == job.arch).collect();
    if for_arch.is_empty() {
        return UnassignedReason::NoWorkerForArch;
    }
    let capable: Vec<&WorkerSpec> = for_arch
        .iter()
        .copied()
        .filter(|w| job.constraints.capabilities.is_subset(&w.capabilities))
        .collect();
    if capable.is_empty() {
        let missing = for_arch
            .iter()
            .map(|w| {
                job.constraints
                    .capabilities
                    .difference(&w.capabilities)
                    .cloned()
                    .collect::<BTreeSet<_>>()
            })
            .min_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)))
            .expect("for_arch is non-empty");
        return UnassignedReason::MissingCapability(missing);
    }
    let resourced = capable.iter().any(|w| {
        w.memory_mib >= job.constraints.min_memory_mib && w.disk_mib >= job.constraints.min_disk_mib
    });
    if !resourced {
        return UnassignedReason::InsufficientResources;
    }
    UnassignedReason::AllEligibleWorkersBusy
}

/// Judge worker specs alone, so a caller can refuse duplicate or
/// malformed workers before acting on them.
pub(crate) fn validate_workers(workers: &[WorkerSpec]) -> Result<(), SchedulerError> {
    let mut seen_workers = BTreeSet::new();
    for worker in workers {
        validate_name("id", &worker.id)?;
        validate_name("arch", &worker.arch)?;
        for capability in &worker.capabilities {
            validate_name("capabilities", capability)?;
        }
        if !seen_workers.insert(&worker.id) {
            return Err(SchedulerError::DuplicateWorker {
                worker: worker.id.clone(),
            });
        }
    }
    Ok(())
}
