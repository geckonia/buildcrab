//! Scheduler and publisher implementation.
//!
//! Deterministic decisions over typed inputs: dependency expansion
//! (rich dependencies and transitive closure included), job graph
//! solving, dispatch, publish decisions, repository-format metadata
//! writers, and publish signing. The service loop composes those
//! decisions with persisted state and a typed worker protocol; the
//! deployment module provides the concrete file store, directory
//! worker transport, and cadence driver, and the keyring module
//! provides Ed25519 file custody and legacy OpenPGP GnuPG custody with rotation and revocation.
//! Architecture names and artifact kinds are opaque strings owned
//! by the caller, matching the core crate's rule; capability names
//! and EVRs are judged by the shared spec-model grammar. See
//! `docs/scheduler-publisher.md`.
mod deployment;
mod dispatch;
mod expand;
mod formats;
mod graph;
mod keyring;
mod publish;
mod rpmmd;
mod service;
mod signer;

pub use deployment::{
    Clock, DeploymentError, DirectoryWorkerTransport, DriverConfig, DriverError, DriverFailure,
    DriverHooks, DriverReport, DriverResult, FileStateStore, MAX_MESSAGE_FILE_BYTES,
    MAX_STATE_FILE_BYTES, QuarantinedFile, ServiceDriver, Sleeper, StopFlag, StopReason,
    SystemClock, ThreadSleeper, WorkerDirectory,
};
pub use dispatch::{Assignment, DispatchPlan, UnassignedReason, WorkerSpec, dispatch};
pub use expand::{
    BuildDependency, BuildInfo, CapabilityRef, DependencyExpr, Expansion, ExpansionHints,
    ExpansionInput, RecipePackage, RepositoryPackage, Substitute, SubstituteReplacement,
    UnsatisfiableReason, UnsatisfiableRequirement, VersionOp, expand,
};
pub use formats::{
    ApkPackage, ApkrepoInput, ApkrepoMetadata, ArchDependency, ArchOperator, ArchPackage,
    ArchrepoEntry, ArchrepoInput, ArchrepoMetadata, DebDependency, DebMultiArch, DebOperator,
    DebPackage, DebPackageRef, DebPriority, DebrepoInput, DebrepoMetadata, ModulemdArtifact,
    ModulemdComponent, ModulemdDefaultProfiles, ModulemdDefaults, ModulemdDependencySet,
    ModulemdInput, ModulemdMetadata, ModulemdModule, ModulemdProfile, ModulemdProfileTranslation,
    ModulemdReferences, ModulemdServiceLevel, ModulemdStreamRef, ModulemdTranslation,
    ModulemdTranslations, SusetagsDependency, SusetagsDiskUsage, SusetagsInput, SusetagsMetadata,
    SusetagsOperator, SusetagsPackage, SusetagsSource, ZyppDistro, ZyppInput, ZyppKey,
    ZyppMetadata, write_apkrepo, write_archrepo, write_debrepo, write_modulemd, write_susetags,
    write_zypp,
};
pub use graph::{Constraints, JobId, JobOutcome, JobSpec, Schedule, solve};
pub use keyring::{
    ED25519_ALGORITHM, Ed25519FileSigner, GeneratedEd25519Key, GeneratedKeyFile, KeyFileSigner,
    KeyringError, OPENPGP_DSA_ALGORITHM, OPENPGP_RSA_ALGORITHM, OpenPgpGpgSigner, PublicKeyEntry,
    PublicKeyring, SUPPORTED_KEY_ALGORITHMS, generate_ed25519_key_file, generate_key_file,
};
/// The parsed rich dependency [`DependencyExpr`] converts
/// from, re-exported so a caller holding spec-model text
/// needs no second dependency to name the conversion.
pub use opensuse_spec_model::capability::RichDependency;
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
    KeyValidity, SignatureRecord, Signer, SigningAlgorithmFamily, SigningError, Verifier,
    algorithm_allowed_for_publish_target, algorithm_family_allowed_for_publish_target,
    publish_index_digest, sign_publish_set, verify_publish_set,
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

/// Whether a parsed rich dependency is a boolean tree over
/// plain capability leaves: macro-bearing, negated,
/// depreferred, namespace, locale, split-provides, and
/// other-provider leaves are recorded grammar the metadata
/// writers do not judge, never boolean leaves here. A colon
/// inside a bracketed capability name (`perl(Net::FTP)`) is
/// part of that name; a colon outside brackets is a
/// namespace spelling, refused as a boolean leaf.
pub(crate) fn boolean_shape(rich: &RichDependency) -> bool {
    fn plain_leaf(name: &str) -> bool {
        let mut depth = 0usize;
        for c in name.chars() {
            match c {
                '(' => depth += 1,
                ')' => {
                    let Some(next) = depth.checked_sub(1) else {
                        return false;
                    };
                    depth = next;
                }
                ':' if depth == 0 => return false,
                _ => {}
            }
        }
        depth == 0
    }
    match rich {
        RichDependency::Capability(capability) => plain_leaf(&capability.name),
        RichDependency::Group(inner) => boolean_shape(inner),
        RichDependency::And(sides) | RichDependency::Or(sides) | RichDependency::With(sides) => {
            sides.iter().all(boolean_shape)
        }
        RichDependency::Without(left, right) => boolean_shape(left) && boolean_shape(right),
        RichDependency::If {
            required,
            trigger,
            else_required,
        }
        | RichDependency::Unless {
            required,
            trigger,
            else_required,
        } => {
            boolean_shape(required)
                && boolean_shape(trigger)
                && else_required.as_deref().is_none_or(boolean_shape)
        }
        _ => false,
    }
}
