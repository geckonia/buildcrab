//! Scheduler and publisher decision core.
//!
//! Pure, deterministic decisions over typed inputs: how typed
//! recipe and buildconfig inputs expand into a job graph with
//! per-job buildinfo, which jobs in that graph can run, which
//! worker a ready job goes to, whether a repository publish
//! set changed, the repository-format metadata written from
//! a publish set with typed header inputs, and whether a
//! signature over its canonical index counts as valid. The
//! service loop composes those decisions with persisted
//! state and a typed worker protocol; deployment, storage,
//! transport, and signing keys stay with the caller, key
//! custody included. Architecture names and artifact kinds
//! are opaque strings owned by the caller, matching the core
//! crate's rule; capability names and EVRs are judged by the
//! shared spec-model grammar. See
//! `docs/scheduler-publisher.md`.
mod dispatch;
mod expand;
mod graph;
mod publish;
mod rpmmd;
mod service;
mod signer;

pub use dispatch::{Assignment, DispatchPlan, UnassignedReason, WorkerSpec, dispatch};
pub use expand::{
    BuildDependency, BuildInfo, CapabilityRef, Expansion, ExpansionHints, ExpansionInput,
    RecipePackage, RepositoryPackage, Substitute, UnsatisfiableReason, UnsatisfiableRequirement,
    VersionOp, expand,
};
pub use graph::{Constraints, JobId, JobOutcome, JobSpec, Schedule, solve};
pub use publish::{Artifact, PublishDecision, PublishDiff, PublishSet, publish_decision};
pub use rpmmd::{
    RpmmdDependency, RpmmdDependencyFlags, RpmmdHeaderRange, RpmmdInput, RpmmdMetadata,
    RpmmdPackage, write_rpmmd,
};
pub use service::{
    AbandonOutcome, AbandonedAssignment, AssignmentMessage, InFlight, IntakeResult, IntakeVerdict,
    MemoryStore, MemoryTransport, OutcomeRecord, OutcomeReport, RefusalReason, RetryPolicy,
    SERVICE_STATE_VERSION, ServiceError, ServiceLoop, ServiceState, StateError, StateStore,
    StepReport, WorkerTransport,
};
pub use signer::{
    KeyValidity, SignatureRecord, Signer, SigningError, Verifier, publish_index_digest,
    sign_publish_set, verify_publish_set,
};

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
    /// Two recipes or two repository packages carry the
    /// same name and arch at one EVR identity (EVR
    /// spelling variants of one EVR duplicate), or two
    /// build dependencies carry the same name and arch
    /// at any EVR.
    DuplicatePackage {
        /// The package name named twice.
        name: String,
        /// The EVR named twice.
        evr: String,
        /// The arch named twice.
        arch: String,
    },
    /// Two substitutes rewrite the same package name.
    DuplicateSubstitute {
        /// The package name rewritten twice.
        package: String,
    },
    /// One job's provider search passed its node bound; expansion
    /// refuses instead of searching without bound.
    ExpansionSearchExhausted {
        /// The job whose search was refused.
        job: JobId,
    },
    /// Rpmmd header inputs and the publish set disagree.
    RpmmdMismatch {
        /// The file name the disagreement is about.
        file_name: String,
        /// How the header input and the publish set disagree.
        reason: &'static str,
    },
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
            SchedulerError::DuplicatePackage { name, evr, arch } => {
                write!(f, "package {name} {evr} {arch} is named twice")
            }
            SchedulerError::DuplicateSubstitute { package } => {
                write!(f, "substitute for {package} is named twice")
            }
            SchedulerError::ExpansionSearchExhausted { job } => {
                write!(f, "provider search for job {job} passed its node bound")
            }
            SchedulerError::RpmmdMismatch { file_name, reason } => {
                write!(f, "rpmmd package {file_name} {reason}")
            }
        }
    }
}

impl std::error::Error for SchedulerError {}

/// Opaque caller-owned name: non-empty, no whitespace, control
/// characters, or XML-illegal noncharacters, so it can ride in logs
/// and index lines unescaped.
pub(crate) fn validate_name(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    if value.is_empty() {
        return Err(SchedulerError::EmptyField { field });
    }
    if value
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\u{fffe}' || c == '\u{ffff}')
    {
        return Err(SchedulerError::InvalidField {
            field,
            reason: "must not contain whitespace, control characters, \
                     or XML-illegal noncharacters",
        });
    }
    Ok(())
}
