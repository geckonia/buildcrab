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
//!   Polling delivers parseable reports — at most 1024 intake
//!   files and 16 MiB of intake bytes per poll, in file-name
//!   order, the remainder deferred to the next poll with the cap
//!   refusal recorded in
//!   [`DirectoryWorkerTransport::intake_refusal`] — and
//!   acknowledges nothing; a report file is deleted only by
//!   [`WorkerTransport::acknowledge_outcomes`], which the loop
//!   calls after the intake judgement is durably persisted, so an
//!   unacknowledged report redelivers after a crash and judges
//!   `Duplicate` against the recorded history.
//! - `quarantine/` — malformed outcome files (unparsable, unknown
//!   fields, oversized, unreadable, a symbolic link, or not a
//!   regular file) are moved here with
//!   their bytes preserved instead of being delivered or dropped,
//!   and recorded in [`DirectoryWorkerTransport::quarantined`] for
//!   the operator. A quarantine move that fails does not discard
//!   the poll's parseable reports or wedge intake: the failure
//!   is recorded in
//!   [`DirectoryWorkerTransport::quarantine_failures`], the
//!   malformed file stays for the next poll to retry, and the
//!   parseable reports deliver. A directory sync that fails
//!   after the quarantine rename has landed is not a failed
//!   move: the file is quarantined, and the durability failure
//!   is recorded separately in
//!   [`DirectoryWorkerTransport::durability_failures`]. A
//!   parseable report the loop refuses (unknown job, wrong worker, conflicting replay) is
//!   not malformed: it is delivered, judged, and acknowledged
//!   like any other.
//!
//! Durability: every file this module publishes is written to a
//! private temporary file with an unpredictable name in the
//! destination directory, fsynced, renamed over the destination,
//! and the directory is fsynced, so a crash leaves either the
//! previous file whole or the new file whole, never a torn mix.
//! Creating a directory fsyncs its parent. Deletions and
//! quarantine moves fsync the affected directories before
//! returning. A sync that fails after its rename, write,
//! creation, or deletion has landed is a typed
//! [`DeploymentError::Durability`] failure, never corruption
//! or a failed operation: quarantine records it in
//! [`DirectoryWorkerTransport::durability_failures`], other
//! operations return it, and an idempotent retry converges.
//! Opening a transport sweeps temporary files older
//! than an hour from its directories, so a crashed writer's
//! leavings do not accumulate; a fresh temporary file is an
//! in-flight write and is left alone.
//!
//! The transport directories are shared with workers, so no
//! path is trusted from a metadata check alone: every file is
//! opened once — non-blocking and without following a final
//! symbolic link on Unix and Windows — judged
//! regular and within its size bound on the opened handle, and
//! read or synced through that handle, so a FIFO can neither
//! hang a poll nor a swapped-in link redirect a read or a sync.
//! Deletions and quarantine renames first verify, where the
//! platform exposes it, that the path still names the judged
//! file's device and inode. Directory components above the
//! final one remain the operator's custody: the root may be a
//! link the operator placed, and its subdirectories are refused
//! as links at every layout check. Directory fsync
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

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

/// Most intake files one outcome poll processes. Further intake
/// is deferred to the next poll, never loaded unbounded and
/// never wedged: acknowledging the delivered batch drains the
/// directory a batch at a time.
const MAX_INTAKE_FILES_PER_POLL: usize = 1024;

/// Most intake bytes one outcome poll reads, across all files
/// it processes. The file that would cross the bound is
/// deferred whole to the next poll.
const MAX_INTAKE_BYTES_PER_POLL: u64 = 16 * 1024 * 1024;

/// Most `*.json` entries one directory listing collects. A
/// listing past this is truncated and surfaced as a scan-limit
/// refusal rather than collecting paths without bound.
const MAX_SCAN_ENTRIES: usize = 4096;

/// Most assignment files one assignment scan reads, and most
/// bytes across them. Past either bound the scan refuses with
/// [`DeploymentError::ScanLimit`] instead of reading without
/// bound; a deployment with more standing assignments than
/// this is outside the directory transport's shape.
const MAX_ASSIGNMENT_SCAN_FILES: usize = 4096;
const MAX_ASSIGNMENT_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// Age after which a `.tmp-*` file in a transport directory is
/// a crashed writer's leaving and is swept on open. A younger
/// one may be a write in flight.
const STALE_TEMP_AGE: Duration = Duration::from_secs(60 * 60);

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
    /// A stored file is not the value it must hold: unparsable,
    /// unknown fields, empty, a symbolic link, or not a regular
    /// file. The file is left untouched, or quarantined when it
    /// is outcome intake.
    Corrupt {
        /// Path of the refused file.
        path: PathBuf,
        /// Why it was refused.
        reason: String,
    },
    /// A filesystem sync failed after the operation it was
    /// making durable had already landed, so only durability
    /// is in doubt: the stored value is not corrupt, the
    /// operation did not fail, and an idempotent retry
    /// converges on the landed state.
    Durability {
        /// Path whose move, write, creation, or deletion landed.
        path: PathBuf,
        /// What landed and which sync failed.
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
    /// A directory scan reached its file or byte cap. On an
    /// outcome poll the reports inside the cap still deliver
    /// and this refusal is recorded on the transport, with the
    /// remaining intake deferred to the next poll; an
    /// assignment scan or an acknowledgement that could not
    /// reach every file it needed returns it as the error.
    ScanLimit {
        /// Directory whose scan was capped.
        path: PathBuf,
        /// Intake files processed before the cap stopped it.
        files: usize,
        /// File cap in force.
        file_limit: usize,
        /// Intake bytes read before the cap stopped it.
        bytes: u64,
        /// Byte cap in force.
        byte_limit: u64,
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

/// A directory sync, injectable in tests so a post-landing
/// sync failure can be judged without a failing filesystem.
type DirSync<'a> = &'a mut dyn FnMut(&Path, bool) -> Result<(), DeploymentError>;

/// The typed durability failure for a sync that failed after
/// `landed` had already happened at `path`: only the landed
/// state's durability is in doubt, so this is never rendered
/// as corruption or as the operation having failed. The sync
/// error's own detail is retained without its path prefix,
/// which the reason already names.
fn post_landing_durability(
    path: &Path,
    landed: &str,
    sync_target: &Path,
    error: DeploymentError,
) -> DeploymentError {
    let detail = match &error {
        DeploymentError::Io { source, .. } => source.to_string(),
        DeploymentError::Corrupt { reason, .. } => reason.clone(),
        other => other.to_string(),
    };
    DeploymentError::Durability {
        path: path.to_path_buf(),
        reason: format!(
            "{landed} but syncing {} failed: {detail}",
            sync_target.display()
        ),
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
            DeploymentError::Durability { path, reason } => {
                write!(f, "{}: durability: {reason}", path.display())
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
            DeploymentError::ScanLimit {
                path,
                files,
                file_limit,
                bytes,
                byte_limit,
            } => write!(
                f,
                "{}: scan capped at {files} of {file_limit} files, {bytes} of {byte_limit} bytes; remaining intake deferred",
                path.display()
            ),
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
/// fsyncing the directory after the rename is a typed
/// [`DeploymentError::Durability`] failure with the new state
/// stored, which is the [`StateStore`] contract's ambiguous
/// case the loop converges by saving again.
/// A parent directory created by `save` is mode `0700` on Unix;
/// an existing parent is left as the operator set it.
///
/// `load` returns `None` only when the file does not exist. An
/// empty, unparsable, unknown-field, oversized, symbolic-link,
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
        // Opened once, non-blocking and without following a
        // link, and judged on the handle: a FIFO or link at the
        // state path is refused, never hung on or followed.
        let mut file = match open_regular(&self.path, MAX_STATE_FILE_BYTES)? {
            RegularOpen::Missing => return Ok(None),
            RegularOpen::Symlink { .. } => {
                return Err(DeploymentError::corrupt(
                    &self.path,
                    "state file is a symbolic link",
                ));
            }
            RegularOpen::NotRegular { .. } => {
                return Err(DeploymentError::corrupt(
                    &self.path,
                    "state path is not a regular file",
                ));
            }
            RegularOpen::TooLarge { size, .. } => {
                return Err(DeploymentError::TooLarge {
                    path: self.path.clone(),
                    size,
                    limit: MAX_STATE_FILE_BYTES,
                });
            }
            RegularOpen::Opened { file, .. } => file,
        };
        let bytes = read_opened(&mut file, &self.path, MAX_STATE_FILE_BYTES)?;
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
        // The standing entry is judged on the link itself and
        // never opened: the publish rename replaces the entry,
        // so a link swapped in after this check is replaced,
        // never followed, and a directory or FIFO swapped in
        // makes the rename fail rather than redirect it.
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
        write_atomically(&self.path, &bytes, true, false)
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
/// duplicates nothing. Polling delivers parseable outcome
/// reports in file-name order (the loop reorders intake
/// deterministically), capped per poll in files and bytes with
/// the remainder deferred and the refusal recorded, and
/// quarantines malformed intake instead of delivering or
/// dropping it; a failed quarantine move is recorded and
/// retried on the next poll, never discarding the parseable
/// reports beside it. Acknowledging deletes exactly
/// one outcome file per acknowledged report and prunes the
/// matching assignment file when it still holds that assignment,
/// fsyncing both directories; acknowledging a report with no
/// file left is a no-op, so an acknowledgement retry after a
/// crash converges.
#[derive(Debug)]
pub struct DirectoryWorkerTransport {
    root: PathBuf,
    quarantined: Vec<QuarantinedFile>,
    quarantine_failures: Vec<DeploymentError>,
    durability_failures: Vec<DeploymentError>,
    intake_refusal: Option<DeploymentError>,
}

impl DirectoryWorkerTransport {
    /// Open the transport root, creating the root and its
    /// `assignments/`, `outcomes/`, and `quarantine/`
    /// subdirectories when missing, and sweeping stale
    /// temporary files from them. An existing sub-directory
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
            quarantine_failures: Vec::new(),
            durability_failures: Vec::new(),
            intake_refusal: None,
        };
        transport.ensure_layout()?;
        sweep_stale_temps(&transport.assignments_dir());
        sweep_stale_temps(&transport.outcomes_dir());
        sweep_stale_temps(&transport.quarantine_dir());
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

    /// Malformed outcome files whose quarantine move failed, in
    /// first-failure order, one entry per standing file. The
    /// parseable reports beside them still delivered; the
    /// malformed file stays in `outcomes/` and the move is
    /// retried on every poll, clearing its entry when it lands.
    /// An operator surfaces these so a full or read-only
    /// quarantine directory is fixed instead of silently
    /// accumulating malformed intake.
    pub fn quarantine_failures(&self) -> &[DeploymentError] {
        &self.quarantine_failures
    }

    /// Drain the quarantine-failure record. A file still
    /// standing malformed records a fresh failure on the next
    /// poll that retries it.
    pub fn take_quarantine_failures(&mut self) -> Vec<DeploymentError> {
        std::mem::take(&mut self.quarantine_failures)
    }

    /// Directory syncs that failed after a quarantine rename
    /// had already landed, in failure order. The malformed file
    /// is in `quarantine/` and recorded in
    /// [`quarantined`](DirectoryWorkerTransport::quarantined);
    /// only the move's durability is in doubt, so these are
    /// reported separately from
    /// [`quarantine_failures`](DirectoryWorkerTransport::quarantine_failures),
    /// whose files still stand in `outcomes/` for the next poll
    /// to retry. An operator surfaces these so a failing
    /// filesystem is fixed; nothing here is retried by polling,
    /// because the renamed file is no longer intake. Other
    /// post-landing sync failures (a published write, an
    /// acknowledgement deletion) return the same typed
    /// [`DeploymentError::Durability`] to their caller instead
    /// of recording it here, because those operations have a
    /// caller to report to and polling does not.
    pub fn durability_failures(&self) -> &[DeploymentError] {
        &self.durability_failures
    }

    /// Drain the durability-failure record.
    pub fn take_durability_failures(&mut self) -> Vec<DeploymentError> {
        std::mem::take(&mut self.durability_failures)
    }

    /// The scan-limit refusal of the most recent poll, when it
    /// deferred intake past the per-poll file or byte cap. The
    /// reports inside the cap delivered; acknowledging them
    /// lets the next poll reach the remainder. `None` when the
    /// last poll saw the whole intake.
    pub fn intake_refusal(&self) -> Option<&DeploymentError> {
        self.intake_refusal.as_ref()
    }

    /// Drain the recorded intake refusal.
    pub fn take_intake_refusal(&mut self) -> Option<DeploymentError> {
        self.intake_refusal.take()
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

    /// Move one judged malformed entry to quarantine under an
    /// unpredictable name, verifying the path still names the
    /// judged file first. A vanished entry is already gone and
    /// records nothing; a changed entry or a failed move is an
    /// error the caller records as a quarantine failure while
    /// still delivering the poll's parseable reports. A
    /// directory sync that fails after the rename has landed
    /// is recorded in
    /// [`durability_failures`](DirectoryWorkerTransport::durability_failures)
    /// instead: the move succeeded, so reporting it as a
    /// standing quarantine failure would promise a retry the
    /// renamed file can never receive.
    fn quarantine(
        &mut self,
        original: &Path,
        reason: String,
        identity: FileIdentity,
    ) -> Result<(), DeploymentError> {
        self.quarantine_with_sync(original, reason, identity, &mut |path, nofollow| {
            sync_dir(path, nofollow)
        })
    }

    fn quarantine_with_sync(
        &mut self,
        original: &Path,
        reason: String,
        identity: FileIdentity,
        sync: DirSync<'_>,
    ) -> Result<(), DeploymentError> {
        self.quarantine_with_hooks(original, reason, identity, sync, &mut |from, to| {
            fs::rename(from, to)
        })
    }

    fn quarantine_with_hooks(
        &mut self,
        original: &Path,
        reason: String,
        identity: FileIdentity,
        sync: DirSync<'_>,
        rename: &mut dyn FnMut(&Path, &Path) -> io::Result<()>,
    ) -> Result<(), DeploymentError> {
        let quarantine_dir = self.quarantine_dir();
        ensure_dir(&quarantine_dir, false, false)?;
        let stem = original
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| "outcome".to_owned());
        let mut target = None;
        for _ in 0..128 {
            let candidate =
                quarantine_dir.join(quarantine_file_name(&stem, &random_hex(original)?));
            if fs::symlink_metadata(&candidate).is_err() {
                target = Some(candidate);
                break;
            }
        }
        let Some(target) = target else {
            return Err(DeploymentError::io(
                original,
                io::Error::new(io::ErrorKind::AlreadyExists, "no free quarantine file name"),
            ));
        };
        match identity_state(original, identity)? {
            IdentityState::Vanished => {
                // Already gone: it may never be enumerated
                // again, so a standing failure recorded for it
                // clears here instead of promising a retry.
                self.clear_intake_failure(original);
                return Ok(());
            }
            IdentityState::Changed => {
                return Err(DeploymentError::Conflict {
                    path: original.to_path_buf(),
                    reason: "outcome entry changed identity before quarantine".to_owned(),
                });
            }
            IdentityState::Same => {}
        }
        match rename(original, &target) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // The rename lost a race: either the judged
                // entry vanished after the identity check, in
                // which case it is already gone and its
                // standing failure clears exactly as on the
                // pre-rename vanished path, or the quarantine
                // directory went away under a still-standing
                // entry, which is a genuine failed move the
                // next poll retries.
                if matches!(
                    fs::symlink_metadata(original),
                    Err(probe) if probe.kind() == io::ErrorKind::NotFound
                ) {
                    self.clear_intake_failure(original);
                    return Ok(());
                }
                return Err(DeploymentError::io(original, error));
            }
            Err(error) => return Err(DeploymentError::io(original, error)),
        }
        self.quarantined.push(QuarantinedFile {
            original_path: original.to_path_buf(),
            quarantine_path: target.clone(),
            reason,
        });
        self.clear_intake_failure(original);
        // Both directories are synced even when the first sync
        // fails, and each failure is a durability record, never
        // a quarantine failure: the rename already landed.
        for dir in [self.outcomes_dir(), quarantine_dir] {
            if let Err(error) = sync(&dir, true) {
                self.durability_failures.push(post_landing_durability(
                    original,
                    &format!("quarantined to {}", target.display()),
                    &dir,
                    error,
                ));
            }
        }
        Ok(())
    }

    /// Quarantine one malformed entry, recording a failure
    /// instead of discarding the poll: the entry stays for the
    /// next poll to retry, one failure entry per standing file.
    fn quarantine_or_record(&mut self, original: &Path, reason: String, identity: FileIdentity) {
        if let Err(error) = self.quarantine(original, reason.clone(), identity) {
            self.record_intake_failure(original, format!("{reason}; quarantine failed: {error}"));
        }
    }

    /// Drop a standing intake file's recorded failure once it
    /// no longer stands unjudged in `outcomes/`: quarantined,
    /// delivered parseable, or acknowledged away. A record left
    /// behind would promise a retry that can never clear it.
    fn clear_intake_failure(&mut self, original: &Path) {
        self.quarantine_failures.retain(
            |failure| !matches!(failure, DeploymentError::Corrupt { path, .. } if path == original),
        );
    }

    /// Drop recorded failures for paths a complete listing of
    /// `outcomes/` no longer enumerates: the file disappeared
    /// between polls and may never be enumerated again, so its
    /// failure would otherwise stand forever. Only a complete
    /// (untruncated) listing confirms disappearance; a capped
    /// listing proves nothing about the paths it did not reach.
    fn clear_vanished_intake_failures(&mut self, entries: &[PathBuf]) {
        if self.quarantine_failures.is_empty() {
            return;
        }
        let standing: std::collections::HashSet<&Path> =
            entries.iter().map(PathBuf::as_path).collect();
        self.quarantine_failures.retain(|failure| match failure {
            DeploymentError::Corrupt { path, .. } => standing.contains(path.as_path()),
            _ => true,
        });
    }

    /// Record one standing intake file's failure, once per
    /// file however often polls retry it.
    fn record_intake_failure(&mut self, original: &Path, reason: String) {
        if !self.quarantine_failures.iter().any(
            |failure| matches!(failure, DeploymentError::Corrupt { path, .. } if path == original),
        ) {
            self.quarantine_failures
                .push(DeploymentError::corrupt(original, reason));
        }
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
        self.intake_refusal = None;
        let outcomes_dir = self.outcomes_dir();
        let (entries, truncated) = list_json_entries(&outcomes_dir)?;
        if !truncated {
            self.clear_vanished_intake_failures(&entries);
        }
        let mut reports = Vec::new();
        let mut files = 0usize;
        let mut bytes_read = 0u64;
        let mut capped = truncated;
        for entry in entries {
            if files >= MAX_INTAKE_FILES_PER_POLL {
                capped = true;
                break;
            }
            // Each entry is opened once, non-blocking and
            // without following a link, and judged on the
            // handle; a per-entry failure quarantines or is
            // recorded, never discarding the parseable reports
            // already collected.
            let (mut file, size, identity) = match open_regular(&entry, MAX_MESSAGE_FILE_BYTES) {
                Ok(RegularOpen::Missing) => {
                    // Enumerated, then vanished before the open:
                    // disappearance is confirmed, so a standing
                    // failure for it clears.
                    self.clear_intake_failure(&entry);
                    continue;
                }
                Ok(RegularOpen::Symlink { identity }) => {
                    files += 1;
                    self.quarantine_or_record(
                        &entry,
                        "outcome entry is a symbolic link".to_owned(),
                        identity,
                    );
                    continue;
                }
                Ok(RegularOpen::NotRegular { identity }) => {
                    files += 1;
                    self.quarantine_or_record(
                        &entry,
                        "outcome entry is not a regular file".to_owned(),
                        identity,
                    );
                    continue;
                }
                Ok(RegularOpen::TooLarge { size, identity }) => {
                    files += 1;
                    self.quarantine_or_record(
                        &entry,
                        format!(
                            "outcome file is {size} bytes, over the {MAX_MESSAGE_FILE_BYTES} byte bound"
                        ),
                        identity,
                    );
                    continue;
                }
                Ok(RegularOpen::Opened {
                    file,
                    size,
                    identity,
                }) => (file, size, identity),
                Err(error) => {
                    files += 1;
                    if matches!(
                        &error,
                        DeploymentError::Io { source, .. }
                            if source.kind() == io::ErrorKind::PermissionDenied
                    ) {
                        // Unreadable intake is malformed intake:
                        // quarantine preserves its bytes for the
                        // operator instead of wedging every poll
                        // on it. Its identity comes from the link
                        // itself, for the rename verification.
                        let identity = fs::symlink_metadata(&entry)
                            .map(|metadata| identity_of(&metadata))
                            .unwrap_or(None);
                        self.quarantine_or_record(
                            &entry,
                            format!("outcome file cannot be read: {error}"),
                            identity,
                        );
                    } else {
                        // A transient failure (descriptor
                        // exhaustion, a device error) must not
                        // quarantine a possibly parseable report:
                        // record it, leave the file, and let the
                        // next poll retry it.
                        self.record_intake_failure(
                            &entry,
                            format!("outcome file cannot be read: {error}"),
                        );
                    }
                    continue;
                }
            };
            if files > 0 && bytes_read.saturating_add(size) > MAX_INTAKE_BYTES_PER_POLL {
                // Deferred whole to the next poll; the reports
                // inside the cap still deliver.
                capped = true;
                break;
            }
            files += 1;
            let bytes = match read_opened(&mut file, &entry, MAX_MESSAGE_FILE_BYTES) {
                Ok(bytes) => bytes,
                Err(DeploymentError::TooLarge { size, .. }) => {
                    self.quarantine_or_record(
                        &entry,
                        format!(
                            "outcome file grew to {size} bytes, over the {MAX_MESSAGE_FILE_BYTES} byte bound"
                        ),
                        identity,
                    );
                    continue;
                }
                Err(error) => {
                    // As with a transient open failure, a read
                    // failure leaves the file for the next poll
                    // rather than quarantining it unjudged.
                    self.record_intake_failure(
                        &entry,
                        format!("outcome file cannot be read: {error}"),
                    );
                    continue;
                }
            };
            bytes_read = bytes_read.saturating_add(bytes.len() as u64);
            match serde_json::from_slice::<OutcomeReport>(&bytes) {
                Ok(report) => {
                    self.clear_intake_failure(&entry);
                    reports.push(report);
                }
                Err(error) => {
                    self.quarantine_or_record(
                        &entry,
                        format!("outcome does not parse: {error}"),
                        identity,
                    );
                }
            }
        }
        if capped {
            self.intake_refusal = Some(DeploymentError::ScanLimit {
                path: outcomes_dir,
                files,
                file_limit: MAX_INTAKE_FILES_PER_POLL,
                bytes: bytes_read,
                byte_limit: MAX_INTAKE_BYTES_PER_POLL,
            });
        }
        Ok(reports)
    }

    fn acknowledge_outcomes(&mut self, results: &[IntakeResult]) -> Result<(), Self::Error> {
        self.acknowledge_outcomes_with_sync(results, &mut |path, nofollow| sync_dir(path, nofollow))
    }
}

impl DirectoryWorkerTransport {
    fn acknowledge_outcomes_with_sync(
        &mut self,
        results: &[IntakeResult],
        sync: DirSync<'_>,
    ) -> Result<(), DeploymentError> {
        if results.is_empty() {
            // Nothing to delete, but a standing intake failure
            // whose file has vanished must not survive an
            // acknowledgement just because it carried no
            // results: a complete listing confirms the
            // disappearance and clears it, exactly as a poll
            // or a non-empty acknowledgement does. With no
            // standing failure there is nothing to confirm
            // and the empty acknowledgement stays a no-op.
            if self.quarantine_failures.is_empty() {
                return Ok(());
            }
            self.ensure_layout()?;
            let (entries, truncated) = list_json_entries(&self.outcomes_dir())?;
            if !truncated {
                self.clear_vanished_intake_failures(&entries);
            }
            return Ok(());
        }
        self.ensure_layout()?;
        // One capped scan up front: each acknowledged report
        // removes exactly one matching file, so foreign
        // duplicate files for one report are removed one per
        // acknowledgement, matching the in-memory transport.
        // The scan reads at most one poll's worth of intake;
        // a report whose file the cap kept out of reach stays
        // unacknowledged, redelivers, and is acknowledged on a
        // later pass once the batch ahead of it has drained.
        let outcomes_dir = self.outcomes_dir();
        let (entries, truncated) = list_json_entries(&outcomes_dir)?;
        if !truncated {
            self.clear_vanished_intake_failures(&entries);
        }
        let mut candidates: Vec<(PathBuf, FileIdentity, OutcomeReport)> = Vec::new();
        let mut files = 0usize;
        let mut bytes_read = 0u64;
        let mut capped = truncated;
        // An unreadable entry the poll could not quarantine is
        // recorded and skipped, exactly as polling records and
        // skips it, so it cannot wedge every acknowledgement
        // beside it. Its error is retained only when a result
        // goes unmatched below: then the unreadable entry may
        // be that result's file, and claiming success would
        // lose the acknowledgement.
        let mut scan_error: Option<DeploymentError> = None;
        for entry in entries {
            if files >= MAX_INTAKE_FILES_PER_POLL {
                capped = true;
                break;
            }
            let (mut file, size, identity) = match open_regular(&entry, MAX_MESSAGE_FILE_BYTES) {
                Ok(RegularOpen::Missing) => {
                    self.clear_intake_failure(&entry);
                    continue;
                }
                Ok(RegularOpen::Symlink { .. })
                | Ok(RegularOpen::NotRegular { .. })
                | Ok(RegularOpen::TooLarge { .. }) => {
                    // Not acknowledgeable intake; the next poll
                    // quarantines it honestly.
                    files += 1;
                    continue;
                }
                Ok(RegularOpen::Opened {
                    file,
                    size,
                    identity,
                }) => (file, size, identity),
                Err(error) => {
                    files += 1;
                    self.record_intake_failure(
                        &entry,
                        format!("outcome file cannot be read: {error}"),
                    );
                    scan_error.get_or_insert(error);
                    continue;
                }
            };
            if files > 0 && bytes_read.saturating_add(size) > MAX_INTAKE_BYTES_PER_POLL {
                capped = true;
                break;
            }
            files += 1;
            match read_opened(&mut file, &entry, MAX_MESSAGE_FILE_BYTES) {
                Ok(bytes) => {
                    bytes_read = bytes_read.saturating_add(bytes.len() as u64);
                    if let Ok(report) = serde_json::from_slice::<OutcomeReport>(&bytes) {
                        candidates.push((entry, identity, report));
                    }
                    // Unparsable intake is the next poll's to
                    // quarantine; it cannot be the report being
                    // acknowledged.
                }
                Err(DeploymentError::TooLarge { .. }) => {
                    // Grew past the bound under the scan; the
                    // next poll quarantines it.
                }
                Err(error) => {
                    self.record_intake_failure(
                        &entry,
                        format!("outcome file cannot be read: {error}"),
                    );
                    scan_error.get_or_insert(error);
                }
            }
        }
        let mut first_error: Option<DeploymentError> = None;
        let mut unmatched = 0usize;
        let mut landed: Option<PathBuf> = None;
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
            match self.prune_assignment(&assignment) {
                Ok(removed) => {
                    if let Some(path) = removed {
                        landed.get_or_insert(path);
                    }
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            }
            if let Some(index) = candidates
                .iter()
                .position(|(_, _, report)| report == &result.report)
            {
                let (path, identity, _) = candidates.remove(index);
                match delete_verified(&path, identity) {
                    Ok(_) => {
                        // Removed, or already vanished: either
                        // way the acknowledged file is gone and
                        // only the directory syncs below make
                        // that removal durable.
                        landed.get_or_insert_with(|| path.clone());
                        self.clear_intake_failure(&path);
                    }
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
            } else {
                unmatched += 1;
            }
        }
        if unmatched > 0
            && let Some(error) = scan_error
        {
            first_error.get_or_insert(error);
        }
        if capped && unmatched > 0 {
            first_error.get_or_insert(DeploymentError::ScanLimit {
                path: outcomes_dir,
                files,
                file_limit: MAX_INTAKE_FILES_PER_POLL,
                bytes: bytes_read,
                byte_limit: MAX_INTAKE_BYTES_PER_POLL,
            });
        }
        // Directory syncs run even after a removal failure, so
        // the removals that did land are durable; the first
        // failure is the one reported. A sync that fails when
        // every removal landed is a typed durability failure,
        // never a failed acknowledgement: the files are gone
        // and a repeated acknowledgement converges.
        for dir in [self.assignments_dir(), self.outcomes_dir()] {
            if let Err(error) = sync(&dir, true) {
                let path = landed.clone().unwrap_or_else(|| self.outcomes_dir());
                first_error.get_or_insert_with(|| {
                    post_landing_durability(&path, "acknowledged removals landed", &dir, error)
                });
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
    /// destroys evidence it cannot identify. The file is
    /// judged on its opened handle and its identity verified
    /// before deletion, so a replacement swapped in under the
    /// delivery name is never deleted unjudged.
    fn prune_assignment(
        &self,
        assignment: &AssignmentMessage,
    ) -> Result<Option<PathBuf>, DeploymentError> {
        let target = self
            .assignments_dir()
            .join(assignment_file_name(assignment));
        let (mut file, identity) = match open_regular(&target, MAX_MESSAGE_FILE_BYTES)? {
            RegularOpen::Opened { file, identity, .. } => (file, identity),
            RegularOpen::Missing
            | RegularOpen::Symlink { .. }
            | RegularOpen::NotRegular { .. }
            | RegularOpen::TooLarge { .. } => return Ok(None),
        };
        let bytes = match read_opened(&mut file, &target, MAX_MESSAGE_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(DeploymentError::TooLarge { .. }) => return Ok(None),
            Err(error) => return Err(error),
        };
        match serde_json::from_slice::<AssignmentMessage>(&bytes) {
            Ok(existing) if existing == *assignment => {
                // The removed path, or the target itself when
                // the file vanished under the deletion: either
                // way the assignment is gone and the caller's
                // directory sync makes that durable.
                delete_verified(&target, identity).map(|_| Some(target))
            }
            _ => Ok(None),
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
    /// missing, and sweeping stale temporary files from them.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, DeploymentError> {
        let root = root.into();
        if root.as_os_str().is_empty() {
            return Err(DeploymentError::InvalidConfig {
                reason: "transport root must not be empty",
            });
        }
        let directory = Self { root };
        directory.ensure_layout()?;
        sweep_stale_temps(&directory.root.join("assignments"));
        sweep_stale_temps(&directory.root.join("outcomes"));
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
    /// left standing. The file is judged on its opened handle
    /// and its identity verified before deletion, so a
    /// replacement swapped in under the delivery name is never
    /// deleted unjudged.
    pub fn remove_assignment(&self, message: &AssignmentMessage) -> Result<bool, DeploymentError> {
        self.remove_assignment_with_sync(message, &mut |path, nofollow| sync_dir(path, nofollow))
    }

    fn remove_assignment_with_sync(
        &self,
        message: &AssignmentMessage,
        sync: DirSync<'_>,
    ) -> Result<bool, DeploymentError> {
        validate_assignment(message)?;
        let target = self
            .root
            .join("assignments")
            .join(assignment_file_name(message));
        let (mut file, identity) = match open_regular(&target, MAX_MESSAGE_FILE_BYTES)? {
            RegularOpen::Missing => return Ok(false),
            RegularOpen::Symlink { .. } | RegularOpen::NotRegular { .. } => {
                return Err(DeploymentError::corrupt(
                    &target,
                    "assignment entry is not a regular file",
                ));
            }
            RegularOpen::TooLarge { size, .. } => {
                return Err(DeploymentError::TooLarge {
                    path: target,
                    size,
                    limit: MAX_MESSAGE_FILE_BYTES,
                });
            }
            RegularOpen::Opened { file, identity, .. } => (file, identity),
        };
        let bytes = read_opened(&mut file, &target, MAX_MESSAGE_FILE_BYTES)?;
        let existing: AssignmentMessage = serde_json::from_slice(&bytes).map_err(|error| {
            DeploymentError::corrupt(&target, format!("assignment does not parse: {error}"))
        })?;
        if existing != *message {
            return Err(DeploymentError::Conflict {
                path: target,
                reason: "assignment file holds a different message".to_owned(),
            });
        }
        let removed = delete_verified(&target, identity)?;
        // The assignment is gone (removed here, or vanished
        // under the deletion): a sync failure now doubts only
        // that removal's durability, never the removal itself.
        let assignments_dir = self.root.join("assignments");
        sync(&assignments_dir, true).map_err(|error| {
            post_landing_durability(
                &target,
                if removed {
                    "assignment removed"
                } else {
                    "assignment already absent"
                },
                &assignments_dir,
                error,
            )
        })?;
        Ok(removed)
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
///
/// `publish` must therefore be idempotent for the same set:
/// it can be called again with a set it already published —
/// after its own error part-way through, after a crash or a
/// mark-published failure between publishing and confirming,
/// or on a later run that re-decides the same `Publish` — and
/// republishing the identical set must converge on the same
/// published state, not duplicate or corrupt it. The diff is
/// against the last confirmed baseline, so a retry after a
/// partially landed publish sees the same diff again.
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
    /// Publish `set` for real, idempotently: the same set can
    /// be offered again after an error, a crash, or a failed
    /// confirmation, and republishing it must converge.
    /// `Ok` means published; the driver then marks it as the
    /// baseline.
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
/// holding the same value (any JSON formatting) is synced
/// through its opened handle and accepted, a different or
/// malformed existing file is refused untouched, and a missing
/// file is written atomically. The existing file is opened
/// once, without following a link, and judged on the handle,
/// so a swapped-in FIFO or link can neither hang the delivery
/// nor redirect its sync.
fn write_idempotent<T>(target: &Path, value: &T) -> Result<(), DeploymentError>
where
    T: Serialize + DeserializeOwned + PartialEq,
{
    write_idempotent_with_sync(target, value, &mut |path, nofollow| {
        sync_dir(path, nofollow)
    })
}

fn write_idempotent_with_sync<T>(
    target: &Path,
    value: &T,
    sync: DirSync<'_>,
) -> Result<(), DeploymentError>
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
    match open_regular(target, MAX_MESSAGE_FILE_BYTES)? {
        RegularOpen::Missing => write_atomically(target, &bytes, false, true),
        RegularOpen::Symlink { .. } | RegularOpen::NotRegular { .. } => {
            Err(DeploymentError::Conflict {
                path: target.to_path_buf(),
                reason: "delivery path is not a regular file".to_owned(),
            })
        }
        RegularOpen::TooLarge { .. } => Err(DeploymentError::corrupt(
            target,
            "existing delivery file exceeds the message bound",
        )),
        RegularOpen::Opened {
            mut file, identity, ..
        } => {
            let existing = match read_opened(&mut file, target, MAX_MESSAGE_FILE_BYTES) {
                Ok(existing) => existing,
                Err(DeploymentError::TooLarge { .. }) => {
                    return Err(DeploymentError::corrupt(
                        target,
                        "existing delivery file exceeds the message bound",
                    ));
                }
                Err(error) => return Err(error),
            };
            let same = existing == bytes
                || matches!(serde_json::from_slice::<T>(&existing), Ok(parsed) if parsed == *value);
            if same {
                // The delivery already stands: syncing the
                // file and its directory only makes that
                // standing delivery durable, so a sync failure
                // is typed durability, never a failed or
                // corrupt delivery. Both syncs are attempted;
                // a changed-identity refusal from the file
                // sync stays the conflict it is.
                let parent = match target.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
                    _ => PathBuf::from("."),
                };
                let mut first_error: Option<DeploymentError> = None;
                if let Err(error) = sync_opened_file(&file, target, identity) {
                    match error {
                        DeploymentError::Conflict { .. } => return Err(error),
                        error => {
                            first_error.get_or_insert_with(|| {
                                post_landing_durability(
                                    target,
                                    "delivery file already stands",
                                    target,
                                    error,
                                )
                            });
                        }
                    }
                }
                if let Err(error) = sync(&parent, true) {
                    first_error.get_or_insert_with(|| {
                        post_landing_durability(
                            target,
                            "delivery file already stands",
                            &parent,
                            error,
                        )
                    });
                }
                return match first_error {
                    Some(error) => Err(error),
                    None => Ok(()),
                };
            }
            match serde_json::from_slice::<T>(&existing) {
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
    }
}

/// Write `bytes` to `target` whole or not at all: a temporary
/// file with an unpredictable name in the same directory,
/// written and fsynced through its handle, verified still to
/// be the file at the temporary path, renamed over the target,
/// and the directory fsynced. A failure before the rename
/// removes the temporary file — only while it is still the
/// file this call created — and leaves the target untouched.
/// The rename replaces a link at the target itself, never its
/// target.
fn write_atomically(
    target: &Path,
    bytes: &[u8],
    private: bool,
    dir_nofollow: bool,
) -> Result<(), DeploymentError> {
    write_atomically_with_sync(
        target,
        bytes,
        private,
        dir_nofollow,
        &mut |path, nofollow| sync_dir(path, nofollow),
    )
}

fn write_atomically_with_sync(
    target: &Path,
    bytes: &[u8],
    private: bool,
    dir_nofollow: bool,
    sync: DirSync<'_>,
) -> Result<(), DeploymentError> {
    let dir = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    for _ in 0..128 {
        let temp = dir.join(format!(".tmp-{}", random_hex(target)?));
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
        let identity = identity_of(
            &file
                .metadata()
                .map_err(|error| DeploymentError::io(&temp, error))?,
        );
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
            if identity_state(&temp, identity)? != IdentityState::Same {
                return Err(DeploymentError::Conflict {
                    path: temp.clone(),
                    reason: "temporary file was replaced before publishing".to_owned(),
                });
            }
            fs::rename(&temp, target).map_err(|error| DeploymentError::io(target, error))?;
            // The rename has landed: a directory sync failure
            // doubts only the published file's durability,
            // never the write itself, and a retry converges
            // on the landed bytes.
            sync(dir, dir_nofollow).map_err(|error| {
                post_landing_durability(
                    target,
                    &format!("published {}", target.display()),
                    dir,
                    error,
                )
            })
        })();
        if publish.is_err() {
            // Best effort, and only our own file: after a landed
            // rename this removes nothing, before it removes
            // the temporary file, and a swapped-in replacement
            // is left standing.
            let _ = delete_verified(&temp, identity);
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

/// Create `path` and any missing parents, requesting mode
/// `0700` at creation on Unix when the directory is private,
/// so no created level stands traversable under the process
/// umask before the post-creation pin (the pin still runs:
/// creation mode is umask-filtered and a setgid parent would
/// otherwise be inherited). Non-private creation is the
/// plain `create_dir_all` it always was.
fn create_missing_dir(path: &Path, private: bool) -> io::Result<()> {
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::DirBuilderExt;
        return fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path);
    }
    #[cfg(not(unix))]
    let _ = private;
    fs::create_dir_all(path)
}

/// Ensure `path` is a directory, creating it (and parents) when
/// missing, and fsyncing the parent of every directory created
/// so the creation itself is durable. A created private
/// directory is mode `0700` on Unix from creation, pinned on
/// its opened handle; an existing directory's permissions are
/// never changed. A
/// symbolic link is accepted only where `allow_symlink` says
/// the operator may link the directory into place, and the
/// judgement is made on an opened directory handle, never on
/// a metadata check alone.
fn ensure_dir(path: &Path, private: bool, allow_symlink: bool) -> Result<(), DeploymentError> {
    ensure_dir_with_sync(path, private, allow_symlink, &mut |path, nofollow| {
        sync_dir(path, nofollow)
    })
}

fn ensure_dir_with_sync(
    path: &Path,
    private: bool,
    allow_symlink: bool,
    sync: DirSync<'_>,
) -> Result<(), DeploymentError> {
    match open_dir(path, !allow_symlink) {
        Ok(dir) => {
            let metadata = dir
                .metadata()
                .map_err(|error| DeploymentError::io(path, error))?;
            if metadata.file_type().is_symlink() {
                return Err(DeploymentError::corrupt(
                    path,
                    "directory is a symbolic link",
                ));
            }
            if !metadata.is_dir() {
                return Err(DeploymentError::corrupt(path, "path is not a directory"));
            }
            return Ok(());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            // Classify on the link itself: a refused link and a
            // non-directory are shape refusals, anything else
            // (permissions, a dangling operator link) is the
            // I/O failure it is.
            if let Ok(metadata) = fs::symlink_metadata(path) {
                if metadata.file_type().is_symlink() && !allow_symlink {
                    return Err(DeploymentError::corrupt(
                        path,
                        "directory is a symbolic link",
                    ));
                }
                if !metadata.file_type().is_symlink() && !metadata.is_dir() {
                    return Err(DeploymentError::corrupt(path, "path is not a directory"));
                }
            }
            return Err(DeploymentError::io(path, error));
        }
    }

    // Missing: remember every ancestor being created so each
    // creation can be made durable in its parent.
    let mut created: Vec<PathBuf> = Vec::new();
    let mut cursor = Some(path);
    while let Some(dir) = cursor {
        match fs::symlink_metadata(dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                created.push(dir.to_path_buf());
                cursor = dir.parent().filter(|parent| !parent.as_os_str().is_empty());
            }
            _ => break,
        }
    }
    create_missing_dir(path, private).map_err(|error| DeploymentError::io(path, error))?;
    // Judge what now stands there on a handle: a link swapped
    // in during creation is refused where links are refused.
    let dir = open_dir(path, !allow_symlink).map_err(|error| {
        if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
            && !allow_symlink
        {
            DeploymentError::corrupt(path, "directory is a symbolic link")
        } else {
            DeploymentError::io(path, error)
        }
    })?;
    let metadata = dir
        .metadata()
        .map_err(|error| DeploymentError::io(path, error))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(DeploymentError::corrupt(path, "path is not a directory"));
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        for created_dir in &created {
            let handle =
                open_dir(created_dir, true).map_err(|error| DeploymentError::io(path, error))?;
            handle
                .set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(|error| DeploymentError::io(created_dir, error))?;
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    // Every created directory's parent is synced even when
    // an earlier sync fails; a failure is typed durability,
    // because the directory creation itself has landed and
    // only its durability is in doubt.
    let mut first_error: Option<DeploymentError> = None;
    for created_dir in &created {
        let parent = match created_dir.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        // The parent may be an operator-placed link (the
        // transport root, a state directory), so it is
        // followed; the directory open still refuses a FIFO
        // or device swapped into its place.
        if let Err(error) = sync(&parent, false) {
            first_error.get_or_insert_with(|| {
                post_landing_durability(created_dir, "directory created", &parent, error)
            });
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Open a directory as a handle. On Unix `O_DIRECTORY` refuses
/// a non-directory without blocking and `O_NOFOLLOW` (when
/// `nofollow`) refuses a final link; on Windows
/// `FILE_FLAG_BACKUP_SEMANTICS` opens the directory at all and
/// the reparse-point flag opens a link itself for judgement.
fn open_dir(path: &Path, nofollow: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.read(true);
        options.custom_flags(if nofollow {
            DIR_NOFOLLOW_FLAGS
        } else {
            DIR_FOLLOW_FLAGS
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Write access is what FlushFileBuffers requires;
        // FILE_FLAG_BACKUP_SEMANTICS lets a directory be opened,
        // FILE_FLAG_OPEN_REPARSE_POINT opens a link itself.
        options.write(true);
        options.custom_flags(0x0200_0000 | if nofollow { 0x0020_0000 } else { 0 });
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = nofollow;
        options.read(true);
    }
    options.open(path)
}

/// Fsync a directory so a rename, creation, or deletion inside
/// it is durable. Transport subdirectories are synced without
/// following a link; an operator-placed root or state parent
/// may be a link and is followed.
fn sync_dir(path: &Path, nofollow: bool) -> Result<(), DeploymentError> {
    #[cfg(any(unix, windows))]
    {
        let dir = open_dir(path, nofollow).map_err(|error| DeploymentError::io(path, error))?;
        let metadata = dir
            .metadata()
            .map_err(|error| DeploymentError::io(path, error))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(DeploymentError::corrupt(path, "path is not a directory"));
        }
        dir.sync_all()
            .map_err(|error| DeploymentError::io(path, error))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, nofollow);
        Ok(())
    }
}

/// Fsync an already-opened, already-judged file through its
/// handle. Where the platform refuses to flush a read handle
/// (Windows), the file is reopened for writing without
/// following a link and its identity verified against the
/// judged handle before syncing, so a swapped-in target is
/// never synced in the judged file's place.
fn sync_opened_file(
    file: &File,
    path: &Path,
    identity: FileIdentity,
) -> Result<(), DeploymentError> {
    match file.sync_all() {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let writable =
                open_no_follow(path, true).map_err(|error| DeploymentError::io(path, error))?;
            let metadata = writable
                .metadata()
                .map_err(|error| DeploymentError::io(path, error))?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(DeploymentError::Conflict {
                    path: path.to_path_buf(),
                    reason: "delivery path is not a regular file".to_owned(),
                });
            }
            if let (Some(judged), Some(reopened)) = (identity, identity_of(&metadata))
                && judged != reopened
            {
                return Err(DeploymentError::Conflict {
                    path: path.to_path_buf(),
                    reason: "delivery file changed identity before sync".to_owned(),
                });
            }
            writable
                .sync_all()
                .map_err(|error| DeploymentError::io(path, error))
        }
        Err(error) => Err(DeploymentError::io(path, error)),
    }
}

/// Device and inode of a file on Unix; `None` where `std`
/// exposes no stable identity, and identity verification is
/// then skipped rather than faked.
type FileIdentity = Option<(u64, u64)>;

fn identity_of(metadata: &fs::Metadata) -> FileIdentity {
    #[cfg(unix)]
    {
        Some((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityState {
    /// The path still names the judged file (or identity is
    /// unavailable on this platform).
    Same,
    /// Nothing stands at the path any more.
    Vanished,
    /// A different file stands at the path.
    Changed,
}

/// Whether `path` still names the file `identity` was taken
/// from, judged on the link itself so a swapped-in symbolic
/// link is a change, never a match.
fn identity_state(path: &Path, identity: FileIdentity) -> Result<IdentityState, DeploymentError> {
    let Some(judged) = identity else {
        return Ok(IdentityState::Same);
    };
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(if identity_of(&metadata) == Some(judged) {
            IdentityState::Same
        } else {
            IdentityState::Changed
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(IdentityState::Vanished),
        Err(error) => Err(DeploymentError::io(path, error)),
    }
}

/// Delete `path` only while it still names the judged file.
/// Returns whether a file was removed; a vanished file is a
/// no-op and a changed one is left standing as a conflict, so
/// acknowledgement and cleanup never delete a replacement
/// they did not judge.
fn delete_verified(path: &Path, identity: FileIdentity) -> Result<bool, DeploymentError> {
    match identity_state(path, identity)? {
        IdentityState::Vanished => Ok(false),
        IdentityState::Changed => Err(DeploymentError::Conflict {
            path: path.to_path_buf(),
            reason: "file changed identity before deletion".to_owned(),
        }),
        IdentityState::Same => match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(DeploymentError::io(path, error)),
        },
    }
}

/// `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` and the directory
/// variants, from the platform C library, so every Unix
/// target opens with the same guarantees. A Unix target
/// without these flags fails to compile rather than silently
/// opening with weaker ones.
#[cfg(unix)]
const FILE_FLAGS: i32 = libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC;

#[cfg(unix)]
const DIR_NOFOLLOW_FLAGS: i32 = FILE_FLAGS | libc::O_DIRECTORY;

#[cfg(unix)]
const DIR_FOLLOW_FLAGS: i32 = (FILE_FLAGS & !libc::O_NOFOLLOW) | libc::O_DIRECTORY;

/// Open `path` without following a final symbolic link or
/// blocking on a FIFO, on Unix and Windows. With
/// `write`, the handle is write-only, for syncing a judged
/// file on platforms that refuse to flush a read handle.
fn open_no_follow(path: &Path, write: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    if write {
        options.write(true);
    } else {
        options.read(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(FILE_FLAGS);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT opens the link itself,
        // never its target, and FILE_FLAG_BACKUP_SEMANTICS lets
        // a directory open so the caller judges it on the
        // handle instead of failing the open.
        options.custom_flags(0x0020_0000 | 0x0200_0000);
    }
    options.open(path)
}

/// The judgement of one path opened once and inspected on its
/// handle. Every variant that found something carries the
/// identity a later deletion or quarantine rename verifies.
enum RegularOpen {
    /// A regular file within the size bound, ready to read
    /// through the handle.
    Opened {
        file: File,
        size: u64,
        identity: FileIdentity,
    },
    /// Nothing stands at the path.
    Missing,
    /// A symbolic link stands at the path; it was not followed.
    Symlink { identity: FileIdentity },
    /// A directory, FIFO, device, or other non-regular entry.
    NotRegular { identity: FileIdentity },
    /// A regular file past the size bound, not read.
    TooLarge { size: u64, identity: FileIdentity },
}

/// Open `path` once, non-blocking and without following a
/// final link, and judge regular-file shape and size on the
/// handle. A permission failure is an I/O error naming the
/// path; a link, a non-regular entry, and an oversized file
/// are judgements the caller quarantines or refuses, with the
/// identity of what was found.
fn open_regular(path: &Path, limit: u64) -> Result<RegularOpen, DeploymentError> {
    let file = match open_no_follow(path, false) {
        Ok(file) => file,
        Err(error) => {
            // The no-follow open fails on a link; classify on
            // the link itself. Nothing is read through this
            // probe, so it cannot redirect the judgement.
            return match fs::symlink_metadata(path) {
                Ok(metadata) if metadata.file_type().is_symlink() => Ok(RegularOpen::Symlink {
                    identity: identity_of(&metadata),
                }),
                Err(probe) if probe.kind() == io::ErrorKind::NotFound => Ok(RegularOpen::Missing),
                _ if error.kind() == io::ErrorKind::NotFound => Ok(RegularOpen::Missing),
                _ => Err(DeploymentError::io(path, error)),
            };
        }
    };
    let metadata = file
        .metadata()
        .map_err(|error| DeploymentError::io(path, error))?;
    let identity = identity_of(&metadata);
    if metadata.file_type().is_symlink() {
        return Ok(RegularOpen::Symlink { identity });
    }
    if !metadata.is_file() {
        return Ok(RegularOpen::NotRegular { identity });
    }
    if metadata.len() > limit {
        return Ok(RegularOpen::TooLarge {
            size: metadata.len(),
            identity,
        });
    }
    Ok(RegularOpen::Opened {
        file,
        size: metadata.len(),
        identity,
    })
}

/// Read a whole opened file, refusing past `limit` bytes. The
/// size was judged on the handle first; the read itself is
/// capped so a file growing under the reader is still refused.
fn read_opened(file: &mut File, path: &Path, limit: u64) -> Result<Vec<u8>, DeploymentError> {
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

/// Quarantine destination name for one malformed entry: a
/// bounded byte-length prefix of the original stem plus the
/// unpredictable suffix. Appending the suffix to the whole
/// stem could exceed the filesystem component limit for a
/// near-limit source name (a 240-byte stem plus `.json` fits a
/// 255-byte limit; the destination would not), wedging every
/// poll on the same impossible rename. Leading dots are
/// stripped so a `.tmp-` source cannot land under the stale
/// temporary sweep's prefix in `quarantine/`.
fn quarantine_file_name(stem: &str, random: &str) -> String {
    const MAX_STEM_PREFIX_BYTES: usize = 64;
    let stem = stem.trim_start_matches('.');
    let mut end = stem.len().min(MAX_STEM_PREFIX_BYTES);
    while end > 0 && !stem.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = if end == 0 { "outcome" } else { &stem[..end] };
    format!("{prefix}-{random}.json")
}

/// An unpredictable hex suffix from operating-system
/// randomness, for temporary and quarantine file names a
/// shared-directory writer cannot pre-plant or guess.
fn random_hex(context: &Path) -> Result<String, DeploymentError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| {
        DeploymentError::io(
            context,
            io::Error::other(format!("temporary name randomness failed: {error}")),
        )
    })?;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}

/// Remove `.tmp-*` files older than [`STALE_TEMP_AGE`] from a
/// transport directory, best effort: a crashed writer's
/// leavings are swept on open, a fresh temporary file is a
/// write in flight and stands, and a sweep failure never
/// blocks opening the transport. Only regular files and links
/// are swept, each identity-verified before deletion, and the
/// listing itself is capped.
fn sweep_stale_temps(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut removed = false;
    for entry in entries.take(MAX_SCAN_ENTRIES) {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_name().to_string_lossy().starts_with(".tmp-") {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_file() && !metadata.file_type().is_symlink() {
            continue;
        }
        let stale = metadata
            .modified()
            .ok()
            .and_then(|modified| std::time::SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age > STALE_TEMP_AGE);
        if stale && delete_verified(&path, identity_of(&metadata)).unwrap_or(false) {
            removed = true;
        }
    }
    if removed {
        let _ = sync_dir(dir, true);
    }
}

/// `*.json` entries of a directory, in file-name order, with
/// whether the listing was truncated at the scan cap. Other
/// names (temporary files, operator notes) are not intake and
/// are ignored, but they still count toward the examined cap
/// so a flooded directory cannot make the listing itself
/// unbounded.
fn list_json_entries(dir: &Path) -> Result<(Vec<PathBuf>, bool), DeploymentError> {
    let entries = fs::read_dir(dir).map_err(|error| DeploymentError::io(dir, error))?;
    let mut paths = Vec::new();
    let mut examined = 0usize;
    let mut truncated = false;
    for entry in entries {
        examined += 1;
        if examined > MAX_SCAN_ENTRIES {
            truncated = true;
            break;
        }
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
    Ok((paths, truncated))
}

/// Every assignment delivery standing in `dir`, validated and
/// deduplicated, in job, worker, attempt order. The scan is
/// capped in files and bytes and refuses past the cap rather
/// than reading a flooded directory without bound.
fn scan_assignments(dir: &Path) -> Result<Vec<AssignmentMessage>, DeploymentError> {
    let (entries, truncated) = list_json_entries(dir)?;
    if truncated {
        return Err(DeploymentError::ScanLimit {
            path: dir.to_path_buf(),
            files: entries.len(),
            file_limit: MAX_ASSIGNMENT_SCAN_FILES,
            bytes: 0,
            byte_limit: MAX_ASSIGNMENT_SCAN_BYTES,
        });
    }
    let mut messages: Vec<AssignmentMessage> = Vec::new();
    let mut bytes_read = 0u64;
    for (index, entry) in entries.into_iter().enumerate() {
        if index >= MAX_ASSIGNMENT_SCAN_FILES {
            return Err(DeploymentError::ScanLimit {
                path: dir.to_path_buf(),
                files: index,
                file_limit: MAX_ASSIGNMENT_SCAN_FILES,
                bytes: bytes_read,
                byte_limit: MAX_ASSIGNMENT_SCAN_BYTES,
            });
        }
        let files = index + 1;
        let (mut file, size) = match open_regular(&entry, MAX_MESSAGE_FILE_BYTES)? {
            RegularOpen::Missing => continue,
            RegularOpen::Symlink { .. } | RegularOpen::NotRegular { .. } => {
                return Err(DeploymentError::corrupt(
                    &entry,
                    "assignment entry is not a regular file",
                ));
            }
            RegularOpen::TooLarge { size, .. } => {
                return Err(DeploymentError::TooLarge {
                    path: entry,
                    size,
                    limit: MAX_MESSAGE_FILE_BYTES,
                });
            }
            RegularOpen::Opened { file, size, .. } => (file, size),
        };
        if bytes_read.saturating_add(size) > MAX_ASSIGNMENT_SCAN_BYTES {
            return Err(DeploymentError::ScanLimit {
                path: dir.to_path_buf(),
                files,
                file_limit: MAX_ASSIGNMENT_SCAN_FILES,
                bytes: bytes_read,
                byte_limit: MAX_ASSIGNMENT_SCAN_BYTES,
            });
        }
        let bytes = read_opened(&mut file, &entry, MAX_MESSAGE_FILE_BYTES)?;
        bytes_read = bytes_read.saturating_add(bytes.len() as u64);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_limit_diagnostic_has_single_spaces() {
        let error = DeploymentError::ScanLimit {
            path: PathBuf::from("outcomes"),
            files: 3,
            file_limit: 4,
            bytes: 5,
            byte_limit: 6,
        };
        assert_eq!(
            error.to_string(),
            "outcomes: scan capped at 3 of 4 files, 5 of 6 bytes; remaining intake deferred"
        );
    }

    #[test]
    fn quarantine_name_is_bounded_and_never_a_stale_temp() {
        let random = "a".repeat(32);
        // A near-limit stem keeps a bounded prefix: the whole
        // destination stays far inside a 255-byte component.
        let name = quarantine_file_name(&"a".repeat(240), &random);
        assert!(name.len() <= 255, "{name}");
        assert!(name.ends_with(&format!("-{random}.json")), "{name}");
        // A multibyte stem is cut on a character boundary.
        let name = quarantine_file_name(&"é".repeat(120), &random);
        assert!(name.len() <= 255, "{name}");
        assert!(name.starts_with(&"é".repeat(32)), "{name}");
        // A `.tmp-` source cannot land under the stale-temp
        // sweep prefix, and a dots-only stem still names a file.
        assert!(!quarantine_file_name(".tmp-foo", &random).starts_with(".tmp-"));
        assert_eq!(
            quarantine_file_name("...", &random),
            format!("outcome-{random}.json")
        );
    }

    #[test]
    fn post_rename_sync_failure_is_durability_not_a_failed_move() {
        let root = std::env::temp_dir().join(format!(
            "buildcrab-deployment-unit-{}-quarantine-sync",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
        let original = transport.outcomes_dir().join("garbage.json");
        fs::write(&original, b"not json").unwrap();
        let identity = identity_of(&fs::symlink_metadata(&original).unwrap());
        // A standing failure record for the same file, as an
        // earlier poll that could not move it would have left.
        transport.record_intake_failure(&original, "earlier failure".to_owned());

        // The outcomes sync fails after the rename lands; the
        // quarantine sync is still attempted.
        let outcomes_dir = transport.outcomes_dir();
        let mut synced: Vec<PathBuf> = Vec::new();
        transport
            .quarantine_with_sync(
                &original,
                "outcome does not parse".to_owned(),
                identity,
                &mut |path, _nofollow| {
                    synced.push(path.to_path_buf());
                    if path == outcomes_dir {
                        Err(DeploymentError::io(path, io::Error::other("sync failed")))
                    } else {
                        Ok(())
                    }
                },
            )
            .unwrap();

        assert_eq!(synced.len(), 2, "both directories are synced");
        assert!(!original.exists(), "the rename landed");
        assert_eq!(transport.quarantined().len(), 1);
        assert!(transport.quarantined()[0].quarantine_path.is_file());
        assert!(
            transport.quarantine_failures().is_empty(),
            "a landed move is not a standing quarantine failure"
        );
        assert_eq!(transport.durability_failures().len(), 1);
        assert!(
            matches!(
                transport.durability_failures()[0],
                DeploymentError::Durability { .. }
            ),
            "a post-rename sync failure is durability, not corruption: {}",
            transport.durability_failures()[0]
        );
        let rendered = transport.durability_failures()[0].to_string();
        assert!(rendered.contains("durability:"), "{rendered}");
        assert!(rendered.contains("syncing"), "{rendered}");
        assert!(!rendered.contains("corrupt"), "{rendered}");
        assert_eq!(transport.take_durability_failures().len(), 1);
        assert!(transport.durability_failures().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_of_vanished_entry_clears_its_standing_failure() {
        let root = std::env::temp_dir().join(format!(
            "buildcrab-deployment-unit-{}-quarantine-vanished",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
        let original = transport.outcomes_dir().join("garbage.json");
        fs::write(&original, b"not json").unwrap();
        let identity = identity_of(&fs::symlink_metadata(&original).unwrap());
        transport.record_intake_failure(&original, "earlier failure".to_owned());
        assert_eq!(transport.quarantine_failures().len(), 1);

        // The entry vanishes after being judged, before the
        // quarantine rename: nothing is quarantined and the
        // standing failure clears with the disappearance.
        fs::remove_file(&original).unwrap();
        transport
            .quarantine(&original, "outcome does not parse".to_owned(), identity)
            .unwrap();
        assert!(transport.quarantined().is_empty());
        assert!(
            transport.quarantine_failures().is_empty(),
            "a vanished entry leaves no standing failure"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_rename_losing_a_not_found_race_clears_its_standing_failure() {
        let root = std::env::temp_dir().join(format!(
            "buildcrab-deployment-unit-{}-quarantine-rename-race",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
        let original = transport.outcomes_dir().join("garbage.json");
        fs::write(&original, b"not json").unwrap();
        let identity = identity_of(&fs::symlink_metadata(&original).unwrap());
        transport.record_intake_failure(&original, "earlier failure".to_owned());
        assert_eq!(transport.quarantine_failures().len(), 1);

        // The entry vanishes between the identity check and
        // the rename, so the rename itself reports NotFound:
        // already gone, nothing quarantined, and the standing
        // failure clears instead of promising a retry.
        transport
            .quarantine_with_hooks(
                &original,
                "outcome does not parse".to_owned(),
                identity,
                &mut |path, nofollow| sync_dir(path, nofollow),
                &mut |from, _to| {
                    fs::remove_file(from).unwrap();
                    Err(io::Error::new(io::ErrorKind::NotFound, "vanished"))
                },
            )
            .unwrap();
        assert!(transport.quarantined().is_empty());
        assert!(
            transport.quarantine_failures().is_empty(),
            "a rename race with a vanished entry leaves no standing failure"
        );

        // The same NotFound with the entry still standing (the
        // quarantine directory went away) is a genuine failed
        // move, reported for the next poll to retry.
        fs::write(&original, b"not json").unwrap();
        let identity = identity_of(&fs::symlink_metadata(&original).unwrap());
        let error = transport
            .quarantine_with_hooks(
                &original,
                "outcome does not parse".to_owned(),
                identity,
                &mut |path, nofollow| sync_dir(path, nofollow),
                &mut |_from, _to| Err(io::Error::new(io::ErrorKind::NotFound, "no directory")),
            )
            .unwrap_err();
        assert!(matches!(error, DeploymentError::Io { .. }), "{error}");
        assert!(original.is_file(), "the standing entry is left for retry");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn post_landing_sync_failures_are_typed_durability() {
        let root = std::env::temp_dir().join(format!(
            "buildcrab-deployment-unit-{}-post-landing-sync",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let failing = &mut |path: &Path, _nofollow: bool| {
            Err(DeploymentError::io(path, io::Error::other("sync failed")))
        };

        // Atomic publish: the rename landed, so the sync
        // failure is durability and the bytes stand.
        let target = root.join("state.json");
        let error = write_atomically_with_sync(&target, b"{}\n", true, false, failing).unwrap_err();
        assert!(
            matches!(error, DeploymentError::Durability { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("durability:"), "{error}");
        assert!(!error.to_string().contains("corrupt"), "{error}");
        assert_eq!(fs::read(&target).unwrap(), b"{}\n");

        // Idempotent delivery already standing: the parent
        // sync failure is durability, the file untouched.
        let delivery = root.join("delivery.json");
        let message = AssignmentMessage {
            job: JobId::new("lib").unwrap(),
            worker: "w1".to_owned(),
            attempt: 1,
        };
        write_idempotent(&delivery, &message).unwrap();
        let error = write_idempotent_with_sync(&delivery, &message, failing).unwrap_err();
        assert!(
            matches!(error, DeploymentError::Durability { .. }),
            "{error}"
        );
        assert!(delivery.is_file());

        // Directory creation: the directory landed, every
        // created parent sync is attempted, and the failure
        // is durability.
        let nested = root.join("a").join("b");
        let mut synced: Vec<PathBuf> = Vec::new();
        let error = ensure_dir_with_sync(&nested, false, false, &mut |path, _nofollow| {
            synced.push(path.to_path_buf());
            Err(DeploymentError::io(path, io::Error::other("sync failed")))
        })
        .unwrap_err();
        assert!(
            matches!(error, DeploymentError::Durability { .. }),
            "{error}"
        );
        assert!(nested.is_dir());
        assert_eq!(synced.len(), 2, "both created parents are synced");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn created_private_directories_are_owner_only_existing_ones_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "buildcrab-deployment-unit-{}-private-dir",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let nested = root.join("state").join("inner");
        ensure_dir(&nested, true, false).unwrap();
        for dir in [&root, &root.join("state"), &nested] {
            assert_eq!(
                fs::metadata(dir).unwrap().permissions().mode() & 0o777,
                0o700,
                "{}",
                dir.display()
            );
        }
        // An existing private directory keeps the mode the
        // operator set; only created levels are pinned.
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o750)).unwrap();
        ensure_dir(&nested, true, false).unwrap();
        assert_eq!(
            fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o750
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn acknowledgement_and_assignment_removal_sync_failures_are_durability() {
        let root = std::env::temp_dir().join(format!(
            "buildcrab-deployment-unit-{}-ack-sync",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let mut transport = DirectoryWorkerTransport::open(&root).unwrap();
        let worker_dir = WorkerDirectory::open(&root).unwrap();
        let assignment = AssignmentMessage {
            job: JobId::new("lib").unwrap(),
            worker: "w1".to_owned(),
            attempt: 1,
        };
        transport.send_assignment(&assignment).unwrap();
        let outcome = OutcomeReport {
            job: JobId::new("lib").unwrap(),
            worker: "w1".to_owned(),
            attempt: 1,
            outcome: JobOutcome::Succeeded,
        };
        worker_dir.report_outcome(&outcome).unwrap();
        let results = vec![IntakeResult {
            report: outcome,
            verdict: IntakeVerdict::Recorded {
                terminal: Some(JobOutcome::Succeeded),
            },
        }];

        // Both directory syncs fail after the assignment prune
        // and the outcome deletion landed: both are attempted,
        // the removals stand, and the reported failure is
        // typed durability, never a failed acknowledgement.
        let mut synced: Vec<PathBuf> = Vec::new();
        let error = transport
            .acknowledge_outcomes_with_sync(&results, &mut |path, _nofollow| {
                synced.push(path.to_path_buf());
                Err(DeploymentError::io(path, io::Error::other("sync failed")))
            })
            .unwrap_err();
        assert!(
            matches!(error, DeploymentError::Durability { .. }),
            "{error}"
        );
        assert_eq!(synced.len(), 2, "both directories are synced");
        assert!(transport.pending_assignments().unwrap().is_empty());
        assert!(transport.poll_outcomes().unwrap().is_empty());
        // A repeated acknowledgement converges: nothing stands
        // to remove and the syncs now succeed.
        transport.acknowledge_outcomes(&results).unwrap();

        // Worker-side assignment removal is the same class.
        transport.send_assignment(&assignment).unwrap();
        let error = worker_dir
            .remove_assignment_with_sync(&assignment, &mut |path, _nofollow| {
                Err(DeploymentError::io(path, io::Error::other("sync failed")))
            })
            .unwrap_err();
        assert!(
            matches!(error, DeploymentError::Durability { .. }),
            "{error}"
        );
        assert!(transport.pending_assignments().unwrap().is_empty());
        let _ = fs::remove_dir_all(&root);
    }
}
