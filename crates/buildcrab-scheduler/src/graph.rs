//! Job graph solving: ready, blocked, failed, unresolvable, cyclic.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{SchedulerError, validate_name};

/// Identifier of one job in a graph. Opaque; the caller composes it
/// (project/package/arch/flavor) and the core never parses it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct JobId(String);

impl<'de> Deserialize<'de> for JobId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

impl JobId {
    /// Build a job id, refusing empty or whitespace-bearing values.
    pub fn new(value: &str) -> Result<Self, SchedulerError> {
        validate_name("id", value)?;
        Ok(Self(value.to_owned()))
    }

    /// The id as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for JobId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a job needs from a worker. Capability names are opaque.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Constraints {
    /// Capabilities the worker must declare.
    #[serde(default)]
    pub capabilities: BTreeSet<String>,
    /// Minimum worker memory, MiB. Zero means unconstrained.
    #[serde(default)]
    pub min_memory_mib: u64,
    /// Minimum worker disk, MiB. Zero means unconstrained.
    #[serde(default)]
    pub min_disk_mib: u64,
}

/// One job in the graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobSpec {
    /// Unique id within the graph.
    pub id: JobId,
    /// Build architecture a worker must declare to take
    /// this job, opaque to the core. Expansion emits the
    /// round build arch even for a noarch recipe, whose
    /// output arch lives on its buildinfo.
    pub arch: String,
    /// Higher dispatches first; ties break by job id.
    #[serde(default)]
    pub priority: i32,
    /// Jobs that must succeed before this job can run.
    #[serde(default)]
    pub depends_on: BTreeSet<JobId>,
    /// Worker requirements.
    #[serde(default)]
    pub constraints: Constraints,
}

impl JobSpec {
    pub(crate) fn validate(&self) -> Result<(), SchedulerError> {
        validate_name("id", self.id.as_str())?;
        validate_name("arch", &self.arch)?;
        for capability in &self.constraints.capabilities {
            validate_name("capabilities", capability)?;
        }
        Ok(())
    }
}

/// Terminal outcome of a job from an earlier round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobOutcome {
    /// The job built; dependents may proceed.
    Succeeded,
    /// The job failed; dependents do not run.
    Failed,
}

/// The solved state of a job graph. Every pending job appears in
/// exactly one of `ready`, `blocked`, `failed_dependencies`,
/// `unresolvable`, or `cyclic`; jobs with a terminal outcome appear
/// in none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    /// Jobs whose dependencies all succeeded, in dispatch order
    /// (priority descending, then job id).
    pub ready: Vec<JobId>,
    /// Jobs waiting on pending dependencies, naming the unsatisfied
    /// ones.
    pub blocked: BTreeMap<JobId, BTreeSet<JobId>>,
    /// Jobs with at least one failed dependency, naming the failed
    /// ones. These do not run unless the failed job is retried and
    /// succeeds.
    pub failed_dependencies: BTreeMap<JobId, BTreeSet<JobId>>,
    /// Jobs naming a dependency that is neither in the graph nor in
    /// the outcomes, naming the unknown ones.
    pub unresolvable: BTreeMap<JobId, BTreeSet<JobId>>,
    /// Jobs on a dependency cycle, including self-dependencies.
    pub cyclic: BTreeSet<JobId>,
}

/// Solve a job graph against terminal outcomes from earlier rounds.
///
/// Classification precedence for a pending job is unresolvable, then
/// failed-dependency, then cyclic, then blocked, then ready, so a
/// job downstream of a cycle or of a failed job is `blocked` on its
/// immediate dependency rather than mislabelled with the root cause.
pub fn solve(
    jobs: &[JobSpec],
    outcomes: &BTreeMap<JobId, JobOutcome>,
) -> Result<Schedule, SchedulerError> {
    let mut by_id: BTreeMap<&JobId, &JobSpec> = BTreeMap::new();
    for job in jobs {
        job.validate()?;
        if by_id.insert(&job.id, job).is_some() {
            return Err(SchedulerError::DuplicateJob {
                job: job.id.clone(),
            });
        }
    }

    let pending: BTreeSet<&JobId> = by_id
        .keys()
        .copied()
        .filter(|id| !outcomes.contains_key(*id))
        .collect();
    let cyclic = cyclic_jobs(&by_id, &pending);

    let mut schedule = Schedule::default();
    for id in &pending {
        let job = by_id[id];
        let mut unknown = BTreeSet::new();
        let mut failed = BTreeSet::new();
        let mut unsatisfied = BTreeSet::new();
        for dep in &job.depends_on {
            match outcomes.get(dep) {
                Some(JobOutcome::Succeeded) => {}
                Some(JobOutcome::Failed) => {
                    failed.insert(dep.clone());
                }
                None if by_id.contains_key(dep) => {
                    unsatisfied.insert(dep.clone());
                }
                None => {
                    unknown.insert(dep.clone());
                }
            }
        }
        if !unknown.is_empty() {
            schedule.unresolvable.insert((*id).clone(), unknown);
        } else if !failed.is_empty() {
            schedule.failed_dependencies.insert((*id).clone(), failed);
        } else if cyclic.contains(*id) {
            schedule.cyclic.insert((*id).clone());
        } else if !unsatisfied.is_empty() {
            schedule.blocked.insert((*id).clone(), unsatisfied);
        } else {
            schedule.ready.push((*id).clone());
        }
    }
    schedule.ready.sort_by(|a, b| {
        by_id[b]
            .priority
            .cmp(&by_id[a].priority)
            .then_with(|| a.cmp(b))
    });
    Ok(schedule)
}

/// Jobs on a dependency cycle among pending jobs: a strongly
/// connected component of more than one job, or a self-dependency.
/// Iterative Kosaraju, so graph depth never bounds the stack.
fn cyclic_jobs(by_id: &BTreeMap<&JobId, &JobSpec>, pending: &BTreeSet<&JobId>) -> BTreeSet<JobId> {
    // Pass 1: finishing order over dependency edges.
    let mut visited: BTreeSet<&JobId> = BTreeSet::new();
    let mut finish_order: Vec<&JobId> = Vec::new();
    for root in pending {
        if visited.contains(root) {
            continue;
        }
        let mut stack: Vec<(&JobId, bool)> = vec![(root, false)];
        while let Some((node, expanded)) = stack.pop() {
            if expanded {
                finish_order.push(node);
                continue;
            }
            if !visited.insert(node) {
                continue;
            }
            stack.push((node, true));
            for dep in &by_id[node].depends_on {
                if pending.contains(dep) && !visited.contains(dep) {
                    stack.push((dep, false));
                }
            }
        }
    }
    // Reverse edges among pending jobs.
    let mut dependents: BTreeMap<&JobId, Vec<&JobId>> = BTreeMap::new();
    for id in pending {
        for dep in &by_id[id].depends_on {
            if pending.contains(dep) {
                dependents.entry(dep).or_default().push(id);
            }
        }
    }
    // Pass 2: components in reverse finishing order.
    let mut assigned: BTreeSet<&JobId> = BTreeSet::new();
    let mut cyclic = BTreeSet::new();
    for root in finish_order.iter().rev() {
        if assigned.contains(root) {
            continue;
        }
        let mut component = Vec::new();
        let mut stack = vec![*root];
        assigned.insert(root);
        while let Some(node) = stack.pop() {
            component.push(node);
            for dependent in dependents.get(node).into_iter().flatten() {
                if assigned.insert(dependent) {
                    stack.push(dependent);
                }
            }
        }
        if component.len() > 1 || by_id[root].depends_on.contains(*root) {
            cyclic.extend(component.into_iter().map(|id| (*id).clone()));
        }
    }
    cyclic
}
