//! Concrete file deployment for the service loop.
//!
//! [`FileStateStore`] persists [`ServiceState`] as one JSON file,
//! [`DirectoryWorkerTransport`] exchanges assignment and outcome
//! files through a directory tree, [`WorkerDirectory`] is the
//! worker side of that tree, and [`ServiceDriver`] runs a
//! [`ServiceLoop`] on a cadence with an injected clock and sleeper.
//! Together they are the runnable deployment the decision core
//! leaves to the caller: one scheduler process owns one state file
//! and one transport root, workers read assignment files and drop
//! outcome files, and the publish hook executes a publish decision
//! before the driver confirms it with
//! [`ServiceLoop::mark_published`].
//!
//! Directory layout under the transport root:
//!
//! - `assignments/` — one durable file per assignment delivery,
//!   written by the scheduler. The file name is a digest of the
//!   job, worker, and attempt, so a redelivery of the same
//!   assignment lands on the same file with the same bytes and is
//!   idempotent; a different or malformed file at that name is
//!   refused, never overwritten. A worker reads these files (see
//!   [`WorkerDirectory::assignments`]) and treats a repeated job
//!   and attempt as the same assignment, per the service-loop
//!   protocol contract. The file stays until the outcome for that
//!   job, worker, and attempt is acknowledged, when the transport
//!   prunes it, or until the worker removes it after reporting
//!   the outcome.
//! - `outcomes/` — outcome intake. A worker reports by placing a
//!   `*.json` file holding one [`OutcomeReport`] here, atomically
//!   (write a temporary file in the same directory, then rename),
//!   which [`WorkerDirectory::report_outcome`] does with a digest
//!   file name over job, worker, attempt, and outcome: an exact
//!   retry collapses onto the same file, while a conflicting
//!   report for the same attempt is a second file the loop judges
//!   `Failed` first. Foreign writers may use any `*.json` name;
//!   only `*.json` files are intake, anything else is ignored.
//!   Polling delivers every parseable report and acknowledges
//!   nothing; a report file is deleted only by
//!   [`WorkerTransport::acknowledge_outcomes`], which the loop
//!   calls after the intake judgement is durably persisted, so an
//!   unacknowledged report redelivers after a crash and judges
//!   `Duplicate` against the recorded history.
//! - `quarantine/` — malformed outcome files (unparseable, unknown
//!   fields, oversized, a symbolic link, or not a regular
//!   file) are moved here with
//!   their bytes preserved instead of being delivered or dropped,
//!   and recorded in [`DirectoryWorkerTransport::quarantined`] for
//!   the operator. A parseable report the loop refuses (unknown
//!   job, wrong worker, conflicting replay) is not malformed: it
//!   is delivered, judged, and acknowledged like any other.
//!
//! Durability: every file this module publishes is written to a
//! private temporary file in the destination directory, fsynced,
//! renamed over the destination, and the directory is fsynced, so
//! a crash leaves either the previous file whole or the new file
//! whole, never a torn mix. Deletions and quarantine moves fsync
//! the affected directories before returning. Directory fsync
//! uses a directory handle on Unix and on Windows
//! (`FILE_FLAG_BACKUP_SEMANTICS`); the state file is mode `0600`
//! on Unix, and a state parent directory this module creates is
//! mode `0700`. Transport directories and files follow the
//! process umask and existing directory permissions are never
//! changed, because workers may run as another user: the operator
//! pre-creates shared directories with the group or ACL the
//! deployment needs. Job and worker names never become path
//! components — file names are hex digests — so names carrying
//! `/`, `:`, or other platform-illegal characters are safe on
//! Unix and Windows alike.
//!
//! One scheduler process per state file and transport root: the
//! atomic replace keeps the stored state whole even if that rule
//! is broken, but concurrent loops would lose each other's
//! updates, and no lock file is taken because a stale lock after
//! a crash would brick the restart the state file exists for.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::dispatch::WorkerSpec;
use crate::graph::{JobId, JobOutcome, JobSpec};
use crate::publish::{PublishDecision, PublishDiff, PublishSet};
use crate::service::{
    AssignmentMessage, IntakeResult, IntakeVerdict, OutcomeReport, RetryPolicy, ServiceError,
    ServiceLoop, ServiceState, StateError, StateStore, StepReport, WorkerTransport,
};
use crate::validate_name;

/// Largest state file [`FileStateStore::load`] reads. The recorded
/// history grows with total attempts, so the bound is generous;
/// a larger file is refused whole rather than read into memory.
pub const MAX_STATE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Largest assignment or outcome file the directory transport
/// reads. One message is a few hundred bytes; a larger file is
/// malformed intake and is quarantined, or refused on the
/// assignment side.
pub const MAX_MESSAGE_FILE_BYTES: u64 = 64 * 1024;

/// A deployment storage, transport, or configuration failure.
#[derive(Debug)]
pub enum DeploymentError {
    /// A filesystem operation failed.
    Io {
        /// Path the operation was about.
        path: PathBuf,
        /// The underlying failure.
        source: io::Error,
    },
    /// A stored file is not the value it must hold: unparseable,
    /// unknown fields, empty, a symbolic link, or not a regular
    /// file. The file is left untouched, or quarantined when it
    /// is outcome intake.
    Corrupt {
        /// Path of the refused file.
        path: PathBuf,
        /// Why it was refused.
        reason: String,
    },
    /// A state value broke the service-state invariants or carries
    /// an unsupported version. On save nothing was written; on
    /// load the stored file is left untouched.
    InvalidState {
        /// Path of the state file.
        path: PathBuf,
        /// The invariant or version failure.
        source: StateError,
    },
    /// A message handed to the transport is not a valid assignment
    /// or outcome (attempt zero, invalid worker name). Nothing
    /// was written.
    InvalidMessage {
        /// Why the message was refused.
        reason: String,
    },
    /// A delivery file already holds a different message than the
    /// one being delivered under the same identity. The existing
    /// file is left untouched.
    Conflict {
        /// Path of the existing file.
        path: PathBuf,
        /// Why the delivery was refused.
        reason: String,
    },
    /// A stored file exceeds its size bound and was not read.
    TooLarge {
        /// Path of the oversized file.
        path: PathBuf,
        /// Size found, in bytes.
        size: u64,
        /// Bound it exceeded, in bytes.
        limit: u64,
    },
    /// A deployment value was configured invalidly.
    InvalidConfig {
        /// Why the configuration was refused.
        reason: &'static str,
    },
}

impl DeploymentError {
    fn io(path: &Path, source: io::Error) -> Self {
        DeploymentError::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    fn corrupt(path: &Path, reason: impl Into<String>) -> Self {
        DeploymentError::Corrupt {
            path: path.to_path_buf(),
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for DeploymentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeploymentError::Io { path, source } => {
                write!(f, "{}: {source}", path.display())
            }
            DeploymentError::Corrupt { path, reason } => {
                write!(f, "{}: corrupt: {reason}", path.display())
            }
            DeploymentError::InvalidState { path, source } => {
                write!(f, "{}: {source}", path.display())
            }
            DeploymentError::InvalidMessage { reason } => {
                write!(f, "invalid message: {reason}")
            }
            DeploymentError::Conflict { path, reason } => {
                write!(f, "{}: conflict: {reason}", path.display())
            }
            DeploymentError::TooLarge { path, size, limit } => {
                write!(
                    f,
                    "{}: {size} bytes exceeds the {limit} byte bound",
                    path.display()
                )
            }
            DeploymentError::InvalidConfig { reason } => {
                write!(f, "invalid deployment configuration: {reason}")
            }
        }
    }
}

impl std::error::Error for DeploymentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DeploymentError::Io { source, .. } => Some(source),
            DeploymentError::InvalidState { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// [`StateStore`] over one JSON file.
///
/// `save` validates the state, writes it to a private temporary
/// file in the same directory (mode `0600` on Unix), fsyncs the
/// file, renames it over the state file, and fsyncs the
/// directory: the stored state is always the previous state whole
/// or the new state whole. A failure before the rename leaves the
/// previous state and removes the temporary file; a failure
/// fsyncing the directory after the rename reports an error with
/// the new state possibly stored, which is the [`StateStore`]
/// contract's ambiguous case the loop converges by saving again.
/// A parent directory created by `save` is mode `0700` on Unix;
/// an existing parent is left as the operator set it.
///
/// `load` returns `None` only when the file does not exist. An
/// empty, unparseable, unknown-field, oversized, symbolic-link,
/// or non-regular state file is refused as
/// [`DeploymentError::Corrupt`] or [`DeploymentError::TooLarge`],
/// and a parseable state with an unknown version or broken
/// invariants as [`DeploymentError::InvalidState`]; the file is
/// never modified by loading, and no partial state is returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStateStore {
    path: PathBuf,
}

impl FileStateStore {
    /// A store over `path`. The path must name a file; nothing is
    /// read or created until `load` or `save`.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, DeploymentError> {
        let path = path.into();
        if path.file_name().is_none()
            || path
                .as_os_str()
                .to_str()
                .is_some_and(|path| path.ends_with('/') || path.ends_with('\\'))
        {
            return Err(DeploymentError::InvalidConfig {
                reason: "state path must name a file",
            });
        }
        Ok(Self { path })
    }

    /// The state file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn parent(&self) -> &Path {
        match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        }
    }
}

impl StateStore for FileStateStore {
    type Error = DeploymentError;

    fn load(&mut self) -> Result<Option<ServiceState>, Self::Error> {
        let metadata = match fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(DeploymentError::io(&self.path, error)),
        };
        if metadata.file_type().is_symlink() {
            return Err(DeploymentError::corrupt(
                &self.path,
                "state file is a symbolic link",
            ));
        }
        if !metadata.is_file() {
            return Err(DeploymentError::corrupt(
                &self.path,
                "state path is not a regular file",
            ));
        }
        if metadata.len() > MAX_STATE_FILE_BYTES {
            return Err(DeploymentError::TooLarge {
                path: self.path.clone(),
                size: metadata.len(),
                limit: MAX_STATE_FILE_BYTES,
            });
        }
        let bytes = read_bounded(&self.path, MAX_STATE_FILE_BYTES)?;
        if bytes.is_empty() {
            return Err(DeploymentError::corrupt(&self.path, "state file is empty"));
        }
        let state: ServiceState = serde_json::from_slice(&bytes).map_err(|error| {
            DeploymentError::corrupt(&self.path, format!("state does not parse: {error}"))
        })?;
        state
            .validate()
            .map_err(|source| DeploymentError::InvalidState {
                path: self.path.clone(),
                source,
            })?;
        Ok(Some(state))
    }

    fn save(&mut self, state: &ServiceState) -> Result<(), Self::Error> {
        state
            .validate()
            .map_err(|source| DeploymentError::InvalidState {
                path: self.path.clone(),
                source,
            })?;
        ensure_dir(self.parent(), true, true)?;
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(DeploymentError::corrupt(
                        &self.path,
                        "state file is a symbolic link",
                    ));
                }
                if !metadata.is_file() {
                    return Err(DeploymentError::corrupt(
                        &self.path,
                        "state path is not a regular file",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(DeploymentError::io(&self.path, error)),
        }
        let bytes = serialize_json(&self.path, state)?;
        if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
            // Refuse here rather than store a state the next
            // load would refuse as oversized.
            return Err(DeploymentError::TooLarge {
                path: self.path.clone(),
                size: bytes.len() as u64,
                limit: MAX_STATE_FILE_BYTES,
            });
        }
        write_atomically(&self.path, &bytes, true)
    }
}

/// One malformed outcome file moved to quarantine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedFile {
    /// Where the file was found in `outcomes/`.
    pub original_path: PathBuf,
    /// Where its bytes are preserved in `quarantine/`.
    pub quarantine_path: PathBuf,
    /// Why it was refused as intake.
    pub reason: String,
}

/// [`WorkerTransport`] over a directory tree; see the module
/// documentation for the layout and protocol.
///
/// Sending an assignment is durable before it returns and
/// idempotent for the same job, worker, and attempt, so the
/// crash-between-send-and-persist resend recreates nothing and
/// duplicates nothing. Polling delivers every parseable outcome
/// report in file-name order (the loop reorders intake
/// deterministically) and quarantines malformed intake instead
/// of delivering or dropping it. Acknowledging deletes exactly
/// one outcome file per acknowledged report and prunes the
/// matching assignment file when it still holds that assignment,
/// fsyncing both directories; acknowledging a report with no
/// file left is a no-op, so an acknowledgement retry after a
/// crash converges.
#[derive(Debug)]
pub struct DirectoryWorkerTransport {
    root: PathBuf,
    quarantined: Vec<QuarantinedFile>,
}

impl DirectoryWorkerTransport {
    /// Open the transport root, creating the root and its
    /// `assignments/`, `outcomes/`, and `quarantine/`
    /// subdirectories when missing. An existing sub-directory
    /// that is a symbolic link or not a directory is refused;
    /// the root itself may be a link to a directory.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, DeploymentError> {
        let root = root.into();
        if root.as_os_str().is_empty() {
            return Err(DeploymentError::InvalidConfig {
                reason: "transport root must not be empty",
            });
        }
        let transport = Self {
            root,
            quarantined: Vec::new(),
        };
        transport.ensure_layout()?;
        Ok(transport)
    }

    /// The transport root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Directory holding assignment delivery files.
    pub fn assignments_dir(&self) -> PathBuf {
        self.root.join("assignments")
    }

    /// Directory holding outcome intake files.
    pub fn outcomes_dir(&self) -> PathBuf {
        self.root.join("outcomes")
    }

    /// Directory holding quarantined malformed intake.
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join("quarantine")
    }

    /// Malformed outcome files quarantined by this transport
    /// instance, in quarantine order.
    pub fn quarantined(&self) -> &[QuarantinedFile] {
        &self.quarantined
    }

    /// Drain the quarantine record, for an operator report that
    /// surfaces each quarantined file once.
    pub fn take_quarantined(&mut self) -> Vec<QuarantinedFile> {
        std::mem::take(&mut self.quarantined)
    }

    /// Assignment deliveries currently in `assignments/`, in
    /// job, worker, attempt order. A malformed assignment file
    /// is an error naming it, never silently skipped.
    pub fn pending_assignments(&self) -> Result<Vec<AssignmentMessage>, DeploymentError> {
        scan_assignments(&self.assignments_dir())
    }

    fn ensure_layout(&self) -> Result<(), DeploymentError> {
        ensure_dir(&self.root, false, true)?;
        ensure_dir(&self.assignments_dir(), false, false)?;
        ensure_dir(&self.outcomes_dir(), false, false)?;
        ensure_dir(&self.quarantine_dir(), false, false)
    }

    fn quarantine(&mut self, original: &Path, reason: String) -> Result<(), DeploymentError> {
        let quarantine_dir = self.quarantine_dir();
        ensure_dir(&quarantine_dir, false, false)?;
        let file_name = original
            .file_name()
            .ok_or_else(|| DeploymentError::corrupt(original, "outcome entry has no file name"))?
            .to_os_string();
        let mut target = quarantine_dir.join(&file_name);
        if fs::symlink_metadata(&target).is_ok() {
            let stem = original
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_else(|| "outcome".to_owned());
            loop {
                let candidate = quarantine_dir.join(format!(
                    "{stem}-{}-{}.json",
                    std::process::id(),
                    next_counter()
                ));
                if fs::symlink_metadata(&candidate).is_err() {
                    target = candidate;
                    break;
                }
            }
        }
        fs::rename(original, &target).map_err(|error| DeploymentError::io(original, error))?;
        self.quarantined.push(QuarantinedFile {
            original_path: original.to_path_buf(),
            quarantine_path: target,
            reason,
        });
        sync_dir(&self.outcomes_dir())?;
        sync_dir(&quarantine_dir)
    }
}

impl WorkerTransport for DirectoryWorkerTransport {
    type Error = DeploymentError;

    fn send_assignment(&mut self, message: &AssignmentMessage) -> Result<(), Self::Error> {
        validate_assignment(message)?;
        ensure_dir(&self.root, false, true)?;
        ensure_dir(&self.assignments_dir(), false, false)?;
        let target = self.assignments_dir().join(assignment_file_name(message));
        write_idempotent(&target, message)
    }

    fn poll_outcomes(&mut self) -> Result<Vec<OutcomeReport>, Self::Error> {
        self.ensure_layout()?;
        let mut reports = Vec::new();
        for entry in list_json_entries(&self.outcomes_dir())? {
            let metadata = match fs::symlink_metadata(&entry) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(DeploymentError::io(&entry, error)),
            };
            if metadata.file_type().is_symlink() {
                self.quarantine(&entry, "outcome entry is a symbolic link".to_owned())?;
                continue;
            }
            if !metadata.is_file() {
                self.quarantine(&entry, "outcome entry is not a regular file".to_owned())?;
                continue;
            }
            if metadata.len() > MAX_MESSAGE_FILE_BYTES {
                self.quarantine(
                    &entry,
                    format!(
                        "outcome file is {} bytes, over the {MAX_MESSAGE_FILE_BYTES} byte bound",
                        metadata.len()
                    ),
                )?;
                continue;
            }
            let bytes = match read_bounded(&entry, MAX_MESSAGE_FILE_BYTES) {
                Ok(bytes) => bytes,
                Err(DeploymentError::TooLarge { size, .. }) => {
                    self.quarantine(
                        &entry,
                        format!(
                            "outcome file grew to {size} bytes, over the \
                             {MAX_MESSAGE_FILE_BYTES} byte bound"
                        ),
                    )?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            match serde_json::from_slice::<OutcomeReport>(&bytes) {
                Ok(report) => reports.push(report),
                Err(error) => {
                    self.quarantine(&entry, format!("outcome does not parse: {error}"))?;
                }
            }
        }
        Ok(reports)
    }

    fn acknowledge_outcomes(&mut self, results: &[IntakeResult]) -> Result<(), Self::Error> {
        if results.is_empty() {
            return Ok(());
        }
        self.ensure_layout()?;
        // One scan up front: each acknowledged report removes
        // exactly one matching file, so foreign duplicate files
        // for one report are removed one per acknowledgement,
        // matching the in-memory transport.
        let mut candidates: Vec<(PathBuf, OutcomeReport)> = Vec::new();
        for entry in list_json_entries(&self.outcomes_dir())? {
            let metadata = match fs::symlink_metadata(&entry) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(DeploymentError::io(&entry, error)),
            };
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() > MAX_MESSAGE_FILE_BYTES
            {
                // Not acknowledgeable intake; the next poll
                // quarantines it honestly.
                continue;
            }
            match read_bounded(&entry, MAX_MESSAGE_FILE_BYTES) {
                Ok(bytes) => {
                    if let Ok(report) = serde_json::from_slice::<OutcomeReport>(&bytes) {
                        candidates.push((entry, report));
                    }
                    // Unparseable intake is the next poll's to
                    // quarantine; it cannot be the report being
                    // acknowledged.
                }
                Err(DeploymentError::TooLarge { .. }) => {
                    // Grew past the bound under the scan; the
                    // next poll quarantines it.
                }
                Err(error) => return Err(error),
            }
        }
        let mut first_error: Option<DeploymentError> = None;
        for result in results {
            // Prune the assignment before deleting the outcome:
            // a crash between the two redelivers the outcome as
            // a duplicate and the retry converges, while the
            // reverse order could strand the assignment file.
            let assignment = AssignmentMessage {
                job: result.report.job.clone(),
                worker: result.report.worker.clone(),
                attempt: result.report.attempt,
            };
            if let Err(error) = self.prune_assignment(&assignment) {
                first_error.get_or_insert(error);
                continue;
            }
            if let Some(index) = candidates
                .iter()
                .position(|(_, report)| report == &result.report)
            {
                let (path, _) = candidates.remove(index);
                if let Err(error) = remove_file_if_present(&path) {
                    first_error.get_or_insert(error);
                }
            }
        }
        // Directory syncs run even after a removal failure, so
        // the removals that did land are durable; the first
        // failure is the one reported.
        for dir in [self.assignments_dir(), self.outcomes_dir()] {
            if let Err(error) = sync_dir(&dir) {
                first_error.get_or_insert(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl DirectoryWorkerTransport {
    /// Remove the assignment delivery file when it still holds
    /// exactly this assignment. A missing, malformed, or
    /// different file is left standing: acknowledgement never
    /// destroys evidence it cannot identify.
    fn prune_assignment(&self, assignment: &AssignmentMessage) -> Result<(), DeploymentError> {
        let target = self
            .assignments_dir()
            .join(assignment_file_name(assignment));
        let metadata = match fs::symlink_metadata(&target) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(DeploymentError::io(&target, error)),
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_MESSAGE_FILE_BYTES
        {
            return Ok(());
        }
        let bytes = match read_bounded(&target, MAX_MESSAGE_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(DeploymentError::TooLarge { .. }) => return Ok(()),
            Err(error) => return Err(error),
        };
        match serde_json::from_slice::<AssignmentMessage>(&bytes) {
            Ok(existing) if existing == *assignment => remove_file_if_present(&target),
            _ => Ok(()),
        }
    }
}

/// The worker side of a [`DirectoryWorkerTransport`] root.
///
/// A worker polls [`assignments`](WorkerDirectory::assignments)
/// (or [`assignments_for`](WorkerDirectory::assignments_for) for
/// its own id), executes each job and attempt at most once per
/// acceptance — a repeated file for the same job and attempt is
/// the same assignment — and reports with
/// [`report_outcome`](WorkerDirectory::report_outcome), which is
/// durable and idempotent for an exact retry. The assignment
/// file is the worker's record until the outcome is reported;
/// removing it earlier with
/// [`remove_assignment`](WorkerDirectory::remove_assignment)
/// leaves recovery to the scheduler's lease-expiry abandonment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerDirectory {
    root: PathBuf,
}

impl WorkerDirectory {
    /// Open the worker side of `root`, creating the root and its
    /// `assignments/` and `outcomes/` subdirectories when
    /// missing.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, DeploymentError> {
        let root = root.into();
        if root.as_os_str().is_empty() {
            return Err(DeploymentError::InvalidConfig {
                reason: "transport root must not be empty",
            });
        }
        let directory = Self { root };
        directory.ensure_layout()?;
        Ok(directory)
    }

    /// The transport root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Every assignment delivery currently standing, in job,
    /// worker, attempt order, deduplicated by exact message. A
    /// malformed or invalid assignment file is an error naming
    /// it; the worker executes nothing from a refused scan.
    pub fn assignments(&self) -> Result<Vec<AssignmentMessage>, DeploymentError> {
        scan_assignments(&self.root.join("assignments"))
    }

    /// The standing assignments addressed to one worker.
    pub fn assignments_for(&self, worker: &str) -> Result<Vec<AssignmentMessage>, DeploymentError> {
        Ok(self
            .assignments()?
            .into_iter()
            .filter(|message| message.worker == worker)
            .collect())
    }

    /// Durably report one outcome. An exact retry lands on the
    /// same file and succeeds without duplicating; a conflicting
    /// report for the same attempt is a second file for the loop
    /// to judge. Attempt zero and an invalid worker name are
    /// refused before anything is written.
    pub fn report_outcome(&self, report: &OutcomeReport) -> Result<(), DeploymentError> {
        validate_outcome(report)?;
        self.ensure_layout()?;
        let target = self.root.join("outcomes").join(outcome_file_name(report));
        write_idempotent(&target, report)
    }

    /// Remove one assignment delivery file after its outcome is
    /// reported. Returns whether a file was removed; a file
    /// holding a different or malformed message is refused and
    /// left standing.
    pub fn remove_assignment(&self, message: &AssignmentMessage) -> Result<bool, DeploymentError> {
        validate_assignment(message)?;
        let target = self
            .root
            .join("assignments")
            .join(assignment_file_name(message));
        let metadata = match fs::symlink_metadata(&target) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(DeploymentError::io(&target, error)),
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(DeploymentError::corrupt(
                &target,
                "assignment entry is not a regular file",
            ));
        }
        if metadata.len() > MAX_MESSAGE_FILE_BYTES {
            return Err(DeploymentError::TooLarge {
                path: target,
                size: metadata.len(),
                limit: MAX_MESSAGE_FILE_BYTES,
            });
        }
        let bytes = read_bounded(&target, MAX_MESSAGE_FILE_BYTES)?;
        let existing: AssignmentMessage = serde_json::from_slice(&bytes).map_err(|error| {
            DeploymentError::corrupt(&target, format!("assignment does not parse: {error}"))
        })?;
        if existing != *message {
            return Err(DeploymentError::Conflict {
                path: target,
                reason: "assignment file holds a different message".to_owned(),
            });
        }
        remove_file_if_present(&target)?;
        sync_dir(&self.root.join("assignments"))?;
        Ok(true)
    }

    fn ensure_layout(&self) -> Result<(), DeploymentError> {
        ensure_dir(&self.root, false, true)?;
        ensure_dir(&self.root.join("assignments"), false, false)?;
        ensure_dir(&self.root.join("outcomes"), false, false)
    }
}

/// A clock the driver reads for cadence accounting.
pub trait Clock {
    /// The current instant.
    fn now(&self) -> Instant;
}

/// The system monotonic clock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A sleeper the driver waits on between steps. Implementations
/// return early when `stop` is set, so a graceful stop is not
/// delayed by a whole cadence interval.
pub trait Sleeper {
    /// Sleep for `duration`, returning early once `stop` is set.
    fn sleep(&mut self, duration: Duration, stop: &StopFlag);
}

/// Sleeps the current thread in short slices, checking the stop
/// flag between slices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ThreadSleeper;

impl Sleeper for ThreadSleeper {
    fn sleep(&mut self, duration: Duration, stop: &StopFlag) {
        let Some(deadline) = Instant::now().checked_add(duration) else {
            // A duration past the representable deadline sleeps
            // in slices until stopped; the cadence configuration
            // refuses zero but a huge interval is the caller's.
            while !stop.is_stopped() {
                std::thread::sleep(Duration::from_millis(25));
            }
            return;
        };
        loop {
            if stop.is_stopped() {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(25)));
        }
    }
}

/// A cloneable graceful-stop flag shared between the driver and
/// whoever asks it to stop (a signal handler, a supervisor, a
/// test). The driver checks it before every step and the sleeper
/// checks it while waiting; a step already running finishes,
/// including its persist and acknowledgement, before the driver
/// stops.
#[derive(Debug, Clone, Default)]
pub struct StopFlag {
    stopped: Arc<AtomicBool>,
}

impl StopFlag {
    /// A flag that is not stopped.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask the driver to stop at the next check.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    /// Whether a stop was requested.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Clear a stop request so the driver can run again.
    pub fn reset(&self) {
        self.stopped.store(false, Ordering::SeqCst);
    }
}

/// Driver cadence and termination configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverConfig {
    interval: Duration,
    max_steps: Option<u64>,
    stop_when_complete: bool,
}

impl DriverConfig {
    /// A driver stepping every `interval`, stopping when the
    /// graph completes. A zero interval is refused: it would
    /// spin polling the transport with no wait.
    pub fn new(interval: Duration) -> Result<Self, DeploymentError> {
        if interval.is_zero() {
            return Err(DeploymentError::InvalidConfig {
                reason: "driver interval must not be zero",
            });
        }
        Ok(Self {
            interval,
            max_steps: None,
            stop_when_complete: true,
        })
    }

    /// Bound one `run` to at most `max_steps` steps. Zero is
    /// refused; a run that should not step is a stopped flag.
    pub fn with_max_steps(mut self, max_steps: u64) -> Result<Self, DeploymentError> {
        if max_steps == 0 {
            return Err(DeploymentError::InvalidConfig {
                reason: "driver max_steps must be at least 1",
            });
        }
        self.max_steps = Some(max_steps);
        Ok(self)
    }

    /// Whether the driver stops once every job is terminal and
    /// a confirming step has judged the publish candidate for
    /// the completed graph. With this off, the driver runs until
    /// the stop flag or `max_steps`, for a deployment that adds
    /// jobs between runs.
    pub fn with_stop_when_complete(mut self, stop_when_complete: bool) -> Self {
        self.stop_when_complete = stop_when_complete;
        self
    }

    /// The step cadence interval.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// The per-run step bound, when set.
    pub fn max_steps(&self) -> Option<u64> {
        self.max_steps
    }

    /// Whether completion stops the driver.
    pub fn stop_when_complete(&self) -> bool {
        self.stop_when_complete
    }
}

impl Default for DriverConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(1),
            max_steps: None,
            stop_when_complete: true,
        }
    }
}

/// The deployment inputs a driver run needs each step.
///
/// `workers` and `publish_candidate` are asked every step with
/// the loop state at the start of the step, so the candidate
/// reflects the completion set as of the previous step: build it
/// from the state, returning the current desired publish set or
/// `None` when there is nothing to publish yet. `publish` is
/// called only on a `Publish` decision, with the candidate and
/// its diff; returning `Ok` asserts the set is actually
/// published, and only then does the driver confirm it with
/// [`ServiceLoop::mark_published`]. A publish error leaves the
/// baseline unadvanced, so the next run re-decides `Publish` and
/// retries instead of skipping work that never landed.
pub trait DriverHooks {
    /// Hook failure type.
    type Error;
    /// The current worker set for this step.
    fn workers(&mut self, state: &ServiceState) -> Result<Vec<WorkerSpec>, Self::Error>;
    /// The publish candidate for this step, when one exists.
    fn publish_candidate(
        &mut self,
        state: &ServiceState,
    ) -> Result<Option<PublishSet>, Self::Error>;
    /// Publish `set` for real. `Ok` means published; the driver
    /// then marks it as the baseline.
    fn publish(&mut self, set: &PublishSet, diff: &PublishDiff) -> Result<(), Self::Error>;
}

/// Why a driver run stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// Every job is terminal and the publish candidate for the
    /// completed graph was judged and, on a `Publish` decision,
    /// executed and marked.
    Complete,
    /// The stop flag was set.
    StopFlag,
    /// The configured per-run step bound was reached.
    MaxSteps,
    /// The run failed; see the accompanying error. A successful
    /// run never reports this.
    Failed,
}

/// What one driver run did. Counts aggregate the whole run; only
/// the last step report and last published set are retained, so
/// a long run does not grow with its step count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverReport {
    /// Steps executed.
    pub steps: u64,
    /// Assignments sent across the run.
    pub assignments_sent: u64,
    /// Outcome reports judged across the run.
    pub intake: u64,
    /// Outcome reports recorded across the run.
    pub recorded: u64,
    /// Publish decisions executed and marked across the run.
    pub published: u64,
    /// The last set published and marked, when any.
    pub last_published: Option<PublishSet>,
    /// The last step report, when a step ran.
    pub last_step: Option<StepReport>,
    /// Every job is terminal at the end of the run.
    pub complete: bool,
    /// Why the run stopped.
    pub stop_reason: StopReason,
}

/// A driver run failure, by phase.
#[derive(Debug)]
pub enum DriverError<StoreError, TransportError, HookError> {
    /// The workers hook failed; no step ran for that iteration.
    Workers(HookError),
    /// The publish-candidate hook failed; no step ran for that
    /// iteration.
    PublishCandidate(HookError),
    /// The publish hook failed; the baseline was not advanced
    /// and the next run re-decides `Publish`.
    Publish(HookError),
    /// The service loop failed (step or mark-published). The
    /// loop state is the recovery read, per [`ServiceError`].
    Service(ServiceError<StoreError, TransportError>),
}

impl<StoreError, TransportError, HookError> std::fmt::Display
    for DriverError<StoreError, TransportError, HookError>
where
    StoreError: std::fmt::Display,
    TransportError: std::fmt::Display,
    HookError: std::fmt::Display,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DriverError::Workers(error) => write!(f, "workers hook: {error}"),
            DriverError::PublishCandidate(error) => {
                write!(f, "publish candidate hook: {error}")
            }
            DriverError::Publish(error) => write!(f, "publish hook: {error}"),
            DriverError::Service(error) => write!(f, "{error}"),
        }
    }
}

impl<StoreError, TransportError, HookError> std::error::Error
    for DriverError<StoreError, TransportError, HookError>
where
    StoreError: std::fmt::Debug + std::fmt::Display,
    TransportError: std::fmt::Debug + std::fmt::Display,
    HookError: std::fmt::Debug + std::fmt::Display,
{
}

/// A failed driver run with the report of what it did before
/// failing (`stop_reason` is [`StopReason::Failed`]).
#[derive(Debug)]
pub struct DriverFailure<StoreError, TransportError, HookError> {
    /// Progress before the failure.
    pub report: Box<DriverReport>,
    /// The failure.
    pub error: DriverError<StoreError, TransportError, HookError>,
}

impl<StoreError, TransportError, HookError> std::fmt::Display
    for DriverFailure<StoreError, TransportError, HookError>
where
    StoreError: std::fmt::Display,
    TransportError: std::fmt::Display,
    HookError: std::fmt::Display,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)
    }
}

impl<StoreError, TransportError, HookError> std::error::Error
    for DriverFailure<StoreError, TransportError, HookError>
where
    StoreError: std::fmt::Debug + std::fmt::Display,
    TransportError: std::fmt::Debug + std::fmt::Display,
    HookError: std::fmt::Debug + std::fmt::Display,
{
}

/// The result of one [`ServiceDriver::run`].
pub type DriverResult<StoreError, TransportError, HookError> =
    Result<DriverReport, DriverFailure<StoreError, TransportError, HookError>>;

/// A runnable service driver: a [`ServiceLoop`] stepped on a
/// cadence with an injected [`Clock`] and [`Sleeper`], publish
/// candidate and mark-published wiring through [`DriverHooks`],
/// and a graceful [`StopFlag`].
///
/// Each iteration asks the hooks for workers and a publish
/// candidate, steps the loop, executes and marks a `Publish`
/// decision, then sleeps the remainder of the interval after
/// accounting for the step's elapsed time on the injected clock
/// (an overrunning step sleeps not at all). The run stops on the
/// stop flag, on the per-run step bound, or — with
/// `stop_when_complete` — once the graph is complete and a
/// confirming step has judged the candidate built from the
/// completed state, so a publish that only becomes decidable
/// after the final outcome is never skipped by stopping early.
/// A hook or loop failure stops the run and reports the progress
/// made; running again resumes from the loop state, which is
/// also how a failed publish retries.
#[derive(Debug)]
pub struct ServiceDriver<Store: StateStore, Transport: WorkerTransport, C: Clock, S: Sleeper> {
    service: ServiceLoop<Store, Transport>,
    config: DriverConfig,
    clock: C,
    sleeper: S,
    stop: StopFlag,
}

impl<Store: StateStore, Transport: WorkerTransport, C: Clock, S: Sleeper>
    ServiceDriver<Store, Transport, C, S>
{
    /// A driver over an existing loop.
    pub fn new(
        service: ServiceLoop<Store, Transport>,
        config: DriverConfig,
        clock: C,
        sleeper: S,
        stop: StopFlag,
    ) -> Self {
        Self {
            service,
            config,
            clock,
            sleeper,
            stop,
        }
    }

    /// The loop, for state and transport inspection (including
    /// the directory transport's quarantine record).
    pub fn service_loop(&self) -> &ServiceLoop<Store, Transport> {
        &self.service
    }

    /// Mutable loop access, for adding jobs or abandoning a
    /// stuck assignment between runs.
    pub fn service_loop_mut(&mut self) -> &mut ServiceLoop<Store, Transport> {
        &mut self.service
    }

    /// The driver configuration.
    pub fn config(&self) -> DriverConfig {
        self.config
    }

    /// The stop flag this driver checks.
    pub fn stop_flag(&self) -> &StopFlag {
        &self.stop
    }

    /// Consume the driver, returning the loop.
    pub fn into_service_loop(self) -> ServiceLoop<Store, Transport> {
        self.service
    }

    /// Run until completion, the stop flag, the step bound, or
    /// a failure.
    pub fn run<H: DriverHooks>(
        &mut self,
        hooks: &mut H,
    ) -> DriverResult<Store::Error, Transport::Error, H::Error> {
        let mut progress = Progress::default();
        macro_rules! fail {
            ($error:expr) => {
                return Err(DriverFailure {
                    report: Box::new(
                        progress.report(self.service.is_complete(), StopReason::Failed),
                    ),
                    error: $error,
                })
            };
        }
        let stop_reason = loop {
            if self.stop.is_stopped() {
                break StopReason::StopFlag;
            }
            if let Some(max_steps) = self.config.max_steps
                && progress.steps >= max_steps
            {
                break StopReason::MaxSteps;
            }
            let complete_at_start = self.service.is_complete();
            let started = self.clock.now();
            let workers = match hooks.workers(self.service.state()) {
                Ok(workers) => workers,
                Err(error) => fail!(DriverError::Workers(error)),
            };
            let candidate = match hooks.publish_candidate(self.service.state()) {
                Ok(candidate) => candidate,
                Err(error) => fail!(DriverError::PublishCandidate(error)),
            };
            let step = match self.service.step(&workers, candidate.as_ref()) {
                Ok(step) => step,
                Err(error) => fail!(DriverError::Service(error)),
            };
            progress.steps += 1;
            progress.assignments_sent += step.assignments.len() as u64;
            progress.intake += step.intake.len() as u64;
            progress.recorded += step
                .intake
                .iter()
                .filter(|result| matches!(result.verdict, IntakeVerdict::Recorded { .. }))
                .count() as u64;
            let complete = step.complete;
            let publish = step.publish.clone();
            progress.last_step = Some(step);
            if let (Some(PublishDecision::Publish(diff)), Some(set)) = (publish, candidate) {
                if let Err(error) = hooks.publish(&set, &diff) {
                    fail!(DriverError::Publish(error));
                }
                if let Err(error) = self.service.mark_published(set.clone()) {
                    fail!(DriverError::Service(error));
                }
                progress.published += 1;
                progress.last_published = Some(set);
            }
            if self.config.stop_when_complete && complete && complete_at_start {
                break StopReason::Complete;
            }
            if let Some(max_steps) = self.config.max_steps
                && progress.steps >= max_steps
            {
                break StopReason::MaxSteps;
            }
            if self.stop.is_stopped() {
                break StopReason::StopFlag;
            }
            let elapsed = self.clock.now().saturating_duration_since(started);
            if let Some(remainder) = self.config.interval.checked_sub(elapsed)
                && !remainder.is_zero()
            {
                self.sleeper.sleep(remainder, &self.stop);
            }
        };
        Ok(progress.report(self.service.is_complete(), stop_reason))
    }
}

impl ServiceDriver<FileStateStore, DirectoryWorkerTransport, SystemClock, ThreadSleeper> {
    /// A fresh file deployment: a new loop over `jobs` persisted
    /// to `state_path`, exchanging files under `transport_root`,
    /// driven on the system clock. This replaces whatever state
    /// the file held; use
    /// [`restore_deployment`](ServiceDriver::restore_deployment)
    /// to resume.
    pub fn create_deployment(
        state_path: impl Into<PathBuf>,
        transport_root: impl Into<PathBuf>,
        jobs: Vec<JobSpec>,
        policy: RetryPolicy,
        config: DriverConfig,
        stop: StopFlag,
    ) -> Result<Self, ServiceError<DeploymentError, DeploymentError>> {
        let store = FileStateStore::new(state_path).map_err(ServiceError::Store)?;
        let transport =
            DirectoryWorkerTransport::open(transport_root).map_err(ServiceError::Transport)?;
        let service = ServiceLoop::new(jobs, policy, store, transport)?;
        Ok(Self::new(service, config, SystemClock, ThreadSleeper, stop))
    }

    /// Resume a file deployment from its state file. `Ok(None)`
    /// means no state was ever saved; the caller decides whether
    /// that is a fresh start. Corrupt or unknown-version state
    /// is refused, never guessed at.
    pub fn restore_deployment(
        state_path: impl Into<PathBuf>,
        transport_root: impl Into<PathBuf>,
        policy: RetryPolicy,
        config: DriverConfig,
        stop: StopFlag,
    ) -> Result<Option<Self>, ServiceError<DeploymentError, DeploymentError>> {
        let store = FileStateStore::new(state_path).map_err(ServiceError::Store)?;
        let transport =
            DirectoryWorkerTransport::open(transport_root).map_err(ServiceError::Transport)?;
        let Some(service) = ServiceLoop::restore(policy, store, transport)? else {
            return Ok(None);
        };
        Ok(Some(Self::new(
            service,
            config,
            SystemClock,
            ThreadSleeper,
            stop,
        )))
    }
}

/// Run counters behind [`DriverReport`].
#[derive(Default)]
struct Progress {
    steps: u64,
    assignments_sent: u64,
    intake: u64,
    recorded: u64,
    published: u64,
    last_published: Option<PublishSet>,
    last_step: Option<StepReport>,
}

impl Progress {
    fn report(self, complete: bool, stop_reason: StopReason) -> DriverReport {
        DriverReport {
            steps: self.steps,
            assignments_sent: self.assignments_sent,
            intake: self.intake,
            recorded: self.recorded,
            published: self.published,
            last_published: self.last_published,
            last_step: self.last_step,
            complete,
            stop_reason,
        }
    }
}

fn validate_assignment(message: &AssignmentMessage) -> Result<(), DeploymentError> {
    if message.attempt == 0 {
        return Err(DeploymentError::InvalidMessage {
            reason: "assignment attempt must count from one".to_owned(),
        });
    }
    validate_name("worker", &message.worker).map_err(|error| DeploymentError::InvalidMessage {
        reason: error.to_string(),
    })?;
    JobId::new(message.job.as_str()).map_err(|error| DeploymentError::InvalidMessage {
        reason: error.to_string(),
    })?;
    Ok(())
}

fn validate_outcome(report: &OutcomeReport) -> Result<(), DeploymentError> {
    if report.attempt == 0 {
        return Err(DeploymentError::InvalidMessage {
            reason: "outcome attempt must count from one".to_owned(),
        });
    }
    validate_name("worker", &report.worker).map_err(|error| DeploymentError::InvalidMessage {
        reason: error.to_string(),
    })?;
    JobId::new(report.job.as_str()).map_err(|error| DeploymentError::InvalidMessage {
        reason: error.to_string(),
    })?;
    Ok(())
}

/// Digest file name for one assignment delivery. Length-prefixed
/// fields keep the identity unambiguous whatever the job and
/// worker names contain.
fn assignment_file_name(message: &AssignmentMessage) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"buildcrab-assignment");
    hash_field(&mut hasher, message.job.as_str().as_bytes());
    hash_field(&mut hasher, message.worker.as_bytes());
    hasher.update(message.attempt.to_le_bytes());
    format!("{}.json", hex_digest(hasher))
}

/// Digest file name for one outcome report, outcome included so
/// a conflicting report is a distinct file.
fn outcome_file_name(report: &OutcomeReport) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"buildcrab-outcome");
    hash_field(&mut hasher, report.job.as_str().as_bytes());
    hash_field(&mut hasher, report.worker.as_bytes());
    hasher.update(report.attempt.to_le_bytes());
    hasher.update([match report.outcome {
        JobOutcome::Succeeded => 1,
        JobOutcome::Failed => 0,
    }]);
    format!("{}.json", hex_digest(hasher))
}

fn hash_field(hasher: &mut Sha256, field: &[u8]) {
    hasher.update((field.len() as u64).to_le_bytes());
    hasher.update(field);
}

fn hex_digest(hasher: Sha256) -> String {
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn serialize_json<T: Serialize>(path: &Path, value: &T) -> Result<Vec<u8>, DeploymentError> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| {
        DeploymentError::corrupt(path, format!("value does not serialize: {error}"))
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Publish `value` at `target` idempotently: an existing file
/// holding the same value (any JSON formatting) is synced and
/// accepted, a different or malformed existing file is refused
/// untouched, and a missing file is written atomically.
fn write_idempotent<T>(target: &Path, value: &T) -> Result<(), DeploymentError>
where
    T: Serialize + DeserializeOwned + PartialEq,
{
    let bytes = serialize_json(target, value)?;
    if bytes.len() as u64 > MAX_MESSAGE_FILE_BYTES {
        return Err(DeploymentError::InvalidMessage {
            reason: format!(
                "message serializes to {} bytes, over the {MAX_MESSAGE_FILE_BYTES} byte bound",
                bytes.len()
            ),
        });
    }
    match fs::symlink_metadata(target) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(DeploymentError::Conflict {
                    path: target.to_path_buf(),
                    reason: "delivery path is not a regular file".to_owned(),
                });
            }
            if metadata.len() > MAX_MESSAGE_FILE_BYTES {
                return Err(DeploymentError::corrupt(
                    target,
                    "existing delivery file exceeds the message bound",
                ));
            }
            let existing = read_bounded(target, MAX_MESSAGE_FILE_BYTES)?;
            if existing == bytes {
                sync_file(target)?;
                return sync_parent(target);
            }
            match serde_json::from_slice::<T>(&existing) {
                Ok(parsed) if parsed == *value => {
                    sync_file(target)?;
                    sync_parent(target)
                }
                Ok(_) => Err(DeploymentError::Conflict {
                    path: target.to_path_buf(),
                    reason: "delivery file already holds a different message".to_owned(),
                }),
                Err(error) => Err(DeploymentError::corrupt(
                    target,
                    format!("existing delivery file does not parse: {error}"),
                )),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            write_atomically(target, &bytes, false)
        }
        Err(error) => Err(DeploymentError::io(target, error)),
    }
}

/// Write `bytes` to `target` whole or not at all: private
/// temporary file in the same directory, fsync, rename over the
/// target, fsync the directory. A failure before the rename
/// removes the temporary file and leaves the target untouched.
fn write_atomically(target: &Path, bytes: &[u8], private: bool) -> Result<(), DeploymentError> {
    let dir = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    for _ in 0..128 {
        let temp = dir.join(format!(".tmp-{}-{}", std::process::id(), next_counter()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if private { 0o600 } else { 0o666 });
        }
        let mut file = match options.open(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(DeploymentError::io(&temp, error)),
        };
        let publish = (|| -> Result<(), DeploymentError> {
            file.write_all(bytes)
                .map_err(|error| DeploymentError::io(&temp, error))?;
            #[cfg(unix)]
            if private {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|error| DeploymentError::io(&temp, error))?;
            }
            #[cfg(not(unix))]
            let _ = private;
            file.sync_all()
                .map_err(|error| DeploymentError::io(&temp, error))?;
            drop(file);
            fs::rename(&temp, target).map_err(|error| DeploymentError::io(target, error))?;
            sync_dir(dir)
        })();
        if publish.is_err() {
            // Best effort: after a landed rename this removes
            // nothing, before it removes the temporary file.
            let _ = fs::remove_file(&temp);
        }
        return publish;
    }
    Err(DeploymentError::io(
        target,
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary file name beside the target",
        ),
    ))
}

/// Ensure `path` is a directory, creating it (and parents) when
/// missing. A created private directory is mode `0700` on Unix;
/// an existing directory's permissions are never changed. A
/// symbolic link is accepted only where `allow_symlink` says the
/// operator may link the directory into place.
fn ensure_dir(path: &Path, private: bool, allow_symlink: bool) -> Result<(), DeploymentError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                if !allow_symlink {
                    return Err(DeploymentError::corrupt(
                        path,
                        "directory is a symbolic link",
                    ));
                }
                let followed =
                    fs::metadata(path).map_err(|error| DeploymentError::io(path, error))?;
                if !followed.is_dir() {
                    return Err(DeploymentError::corrupt(path, "path is not a directory"));
                }
                return Ok(());
            }
            if !metadata.is_dir() {
                return Err(DeploymentError::corrupt(path, "path is not a directory"));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|error| DeploymentError::io(path, error))?;
            #[cfg(unix)]
            if private {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|error| DeploymentError::io(path, error))?;
            }
            #[cfg(not(unix))]
            let _ = private;
            Ok(())
        }
        Err(error) => Err(DeploymentError::io(path, error)),
    }
}

/// Fsync a directory so a rename or deletion inside it is
/// durable.
fn sync_dir(path: &Path) -> Result<(), DeploymentError> {
    #[cfg(unix)]
    {
        let dir = File::open(path).map_err(|error| DeploymentError::io(path, error))?;
        dir.sync_all()
            .map_err(|error| DeploymentError::io(path, error))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_BACKUP_SEMANTICS: the flag that lets a
        // directory be opened as a handle at all on Windows.
        let dir = OpenOptions::new()
            .write(true)
            .custom_flags(0x0200_0000)
            .open(path)
            .map_err(|error| DeploymentError::io(path, error))?;
        dir.sync_all()
            .map_err(|error| DeploymentError::io(path, error))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

fn sync_file(path: &Path) -> Result<(), DeploymentError> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| DeploymentError::io(path, error))?;
    file.sync_all()
        .map_err(|error| DeploymentError::io(path, error))
}

fn sync_parent(path: &Path) -> Result<(), DeploymentError> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent),
        _ => sync_dir(Path::new(".")),
    }
}

/// Read a whole file, refusing past `limit` bytes. The metadata
/// bound is checked by callers first; the read itself is capped
/// so a file growing under the reader is still refused.
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, DeploymentError> {
    let file = File::open(path).map_err(|error| DeploymentError::io(path, error))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| DeploymentError::io(path, error))?;
    if bytes.len() as u64 > limit {
        return Err(DeploymentError::TooLarge {
            path: path.to_path_buf(),
            size: bytes.len() as u64,
            limit,
        });
    }
    Ok(bytes)
}

fn remove_file_if_present(path: &Path) -> Result<(), DeploymentError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(DeploymentError::io(path, error)),
    }
}

/// `*.json` entries of a directory, in file-name order. Other
/// names (temporary files, operator notes) are not intake and
/// are ignored.
fn list_json_entries(dir: &Path) -> Result<Vec<PathBuf>, DeploymentError> {
    let entries = fs::read_dir(dir).map_err(|error| DeploymentError::io(dir, error))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| DeploymentError::io(dir, error))?;
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            paths.push(path);
        }
    }
    paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(paths)
}

/// Every assignment delivery standing in `dir`, validated and
/// deduplicated, in job, worker, attempt order.
fn scan_assignments(dir: &Path) -> Result<Vec<AssignmentMessage>, DeploymentError> {
    let mut messages: Vec<AssignmentMessage> = Vec::new();
    for entry in list_json_entries(dir)? {
        let metadata = match fs::symlink_metadata(&entry) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(DeploymentError::io(&entry, error)),
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(DeploymentError::corrupt(
                &entry,
                "assignment entry is not a regular file",
            ));
        }
        if metadata.len() > MAX_MESSAGE_FILE_BYTES {
            return Err(DeploymentError::TooLarge {
                path: entry,
                size: metadata.len(),
                limit: MAX_MESSAGE_FILE_BYTES,
            });
        }
        let bytes = read_bounded(&entry, MAX_MESSAGE_FILE_BYTES)?;
        let message: AssignmentMessage = serde_json::from_slice(&bytes).map_err(|error| {
            DeploymentError::corrupt(&entry, format!("assignment does not parse: {error}"))
        })?;
        validate_assignment(&message).map_err(|error| match error {
            DeploymentError::InvalidMessage { reason } => {
                DeploymentError::corrupt(&entry, format!("invalid assignment: {reason}"))
            }
            other => other,
        })?;
        if !messages.contains(&message) {
            messages.push(message);
        }
    }
    messages.sort_by(|a, b| {
        a.job
            .cmp(&b.job)
            .then_with(|| a.worker.cmp(&b.worker))
            .then_with(|| a.attempt.cmp(&b.attempt))
    });
    Ok(messages)
}

fn next_counter() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}
