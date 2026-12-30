//! Scheduler and publisher decision core.
//!
//! Pure, deterministic decisions over typed inputs: which jobs in a
//! dependency graph can run, which worker a ready job goes to, and
//! whether a repository publish set changed. No I/O, no transport, no
//! signing keys, and no repository-format writing live here; callers
//! own those. Architecture names, capability names, and artifact
//! kinds are opaque strings owned by the caller, matching the core
//! crate's rule. See `docs/scheduler-publisher.md`.

mod dispatch;
mod graph;
mod publish;

pub use dispatch::{Assignment, DispatchPlan, UnassignedReason, WorkerSpec, dispatch};
pub use graph::{Constraints, JobId, JobOutcome, JobSpec, Schedule, solve};
pub use publish::{Artifact, PublishDecision, PublishDiff, PublishSet, publish_decision};

/// A scheduler or publisher value that cannot be represented, or a
/// decision input that is inconsistent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedulerError {
    /// A required field is empty.
    EmptyField {
        /// Field name, as serialized.
        field: &'static str,
    },
    /// A field value breaks its format rule.
    InvalidField {
        /// Field name, as serialized.
        field: &'static str,
        /// The rule the value breaks.
        reason: &'static str,
    },
    /// Two jobs carry the same id.
    DuplicateJob {
        /// The id named twice.
        job: JobId,
    },
    /// Two workers carry the same id.
    DuplicateWorker {
        /// The id named twice.
        worker: String,
    },
    /// Two artifacts in one publish set carry the same file name.
    DuplicateArtifact {
        /// The file name named twice.
        file_name: String,
    },
    /// A publish diff was asked across different targets.
    MismatchedPublishTarget,
}

impl std::fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchedulerError::EmptyField { field } => write!(f, "{field} must not be empty"),
            SchedulerError::InvalidField { field, reason } => {
                write!(f, "{field} {reason}")
            }
            SchedulerError::DuplicateJob { job } => write!(f, "job {job} is named twice"),
            SchedulerError::DuplicateWorker { worker } => {
                write!(f, "worker {worker} is named twice")
            }
            SchedulerError::DuplicateArtifact { file_name } => {
                write!(f, "artifact {file_name} is named twice")
            }
            SchedulerError::MismatchedPublishTarget => {
                write!(f, "publish sets name different project/repository/arch")
            }
        }
    }
}

impl std::error::Error for SchedulerError {}

/// Opaque caller-owned name: non-empty, no whitespace or control
/// characters, so it can ride in logs and index lines unescaped.
pub(crate) fn validate_name(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    if value.is_empty() {
        return Err(SchedulerError::EmptyField { field });
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SchedulerError::InvalidField {
            field,
            reason: "must not contain whitespace or control characters",
        });
    }
    Ok(())
}
