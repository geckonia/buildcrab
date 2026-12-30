//! Plan step execution: dependency installation and build steps.
//!
//! A backend declares its mechanism as ordered typed-argv steps;
//! the core executes steps inside the prepared root through a
//! [`StepExecutor`] -- or, for a step declaring `host`, on the
//! engine host outside the root, as stock runs its SBOM
//! generation -- captures output for the log, enforces the
//! timeout, times each stage, and reports failures as typed stage
//! errors instead of scraped exit codes. The core does not know
//! what any step's argv means.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::Stage;
use crate::backend::BuildCommand;
use crate::contract::{BuildRequest, BuildUserRef};
use crate::metrics::{Metrics, Timer, stage_metric};
use crate::runner::{PosixPath, RunAs, StepText, validate_env};

/// Install phase. Phases run in declaration order: preparation,
/// bulk install, the scriptlet pass, then
/// finalization. A plan that goes backwards is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InstallPhase {
    Prepare,
    Bulk,
    Scriptlet,
    Finalize,
}

impl InstallPhase {
    pub fn name(self) -> &'static str {
        match self {
            InstallPhase::Prepare => "prepare",
            InstallPhase::Bulk => "bulk",
            InstallPhase::Scriptlet => "scriptlet",
            InstallPhase::Finalize => "finalize",
        }
    }

    pub fn stage(self) -> Stage {
        match self {
            InstallPhase::Prepare => Stage::Init,
            InstallPhase::Bulk | InstallPhase::Finalize => Stage::Install,
            InstallPhase::Scriptlet => Stage::Scriptlet,
        }
    }
}

/// A step's captured output published as a declared file
/// below the prepared root: the typed form of a shell
/// redirection into a writer-owned artifact. The executor
/// owns publication (see [`prepare_output_capture`]): the
/// combined captured output lands at `path` with canonical
/// mode 0644 and, under a declared epoch in the step
/// environment (`SOURCE_DATE_EPOCH` /
/// `SOURCE_DATE_EPOCH_MTIME`), the epoch mtime clamp
/// instead of wall time. Publication is exclusive and
/// bound to the validated parent directory, so a symlink
/// planted at the file or a parent swapped while the step
/// runs is never written through. The step outcome keeps
/// the bounded output replay for the build log, framed by
/// `header` and `footer` when declared; the file carries
/// the full output alone, spilled to the publish temp as
/// the step runs so the replay bound never truncates the
/// report. A step whose program is absent from the root
/// publishes `missing_program_note` and succeeds instead
/// of failing to spawn, when the backend declares that
/// absence is a noted skip rather than a broken root. A
/// step declaring `static_content` publishes that content
/// and succeeds without running its program at all: the
/// typed form of a writer noting there was nothing for
/// the program to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputCapture {
    path: PosixPath,
    header: Option<String>,
    footer: Option<String>,
    missing_program_note: Option<String>,
    static_content: Option<String>,
}

impl OutputCapture {
    /// Capture to `path` below the prepared root, with no
    /// log framing and no missing-program note.
    pub fn new(path: PosixPath) -> Self {
        Self {
            path,
            header: None,
            footer: None,
            missing_program_note: None,
            static_content: None,
        }
    }

    /// Frame the build-log replay: `header` before the
    /// captured output and `footer` after it. Neither
    /// reaches the published file.
    pub fn with_frame(mut self, header: impl Into<String>, footer: impl Into<String>) -> Self {
        self.header = Some(header.into());
        self.footer = Some(footer.into());
        self
    }

    /// Publish `note` and succeed when the step program is
    /// absent from the root, instead of failing to spawn.
    pub fn with_missing_program_note(mut self, note: impl Into<String>) -> Self {
        self.missing_program_note = Some(note.into());
        self
    }

    pub fn path(&self) -> &PosixPath {
        &self.path
    }

    pub fn header(&self) -> Option<&str> {
        self.header.as_deref()
    }

    pub fn footer(&self) -> Option<&str> {
        self.footer.as_deref()
    }

    pub fn missing_program_note(&self) -> Option<&str> {
        self.missing_program_note.as_deref()
    }

    /// Publish `content` and succeed without running the
    /// step program: the backend declares there is
    /// nothing for the program to do, and the report file
    /// carries the note instead of a run's output.
    pub fn with_static_content(mut self, content: impl Into<String>) -> Self {
        self.static_content = Some(content.into());
        self
    }

    pub fn static_content(&self) -> Option<&str> {
        self.static_content.as_deref()
    }
}

/// One plan step: typed argv run inside the prepared root,
/// or on the engine host when it declares `host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub id: String,
    pub stage: Stage,
    /// Install phase, for install steps; `None` for build steps.
    pub phase: Option<InstallPhase>,
    pub command: BuildCommand,
    pub run_as: RunAs,
    /// Environment as planned: literal values and root-relative
    /// paths the executor resolves against the root as the step
    /// sees it. See [`StepText`].
    pub env: BTreeMap<String, StepText>,
    /// Working directory inside the root. `None` is the root
    /// itself (`/`), never an executor default such as the
    /// build user's home: relative argv (staged `deps/...`
    /// install paths, `rpm --root .`) resolves against the
    /// root. Use [`Step::effective_workdir`], the one
    /// definition of this rule.
    pub workdir: Option<PosixPath>,
    /// A failing step is recorded and execution continues.
    pub allow_failure: bool,
    /// The step creates its own user namespace (flatpak's
    /// bubblewrap sandbox). The container executor disables
    /// the SELinux label and unmasks /proc for that invocation
    /// alone, which an enforcing host requires for nested
    /// devpts/proc mounts; other executors' caller owns the
    /// equivalent pod/host policy. Undeclared steps never
    /// get it.
    pub nested_userns: bool,
    /// The step chroots into the prepared root (apk's
    /// initdb/install transactions, arch's pacman install,
    /// deb's dpkg --root install/configure transactions,
    /// rpm's --root transactions; the stock obs-build
    /// shape; docker's packages introspection chroots
    /// into the image rootfs inside its nested user
    /// namespace as the build user). The container
    /// executor adds CAP_SYS_CHROOT for that invocation
    /// alone -- every other step keeps cap-drop=ALL;
    /// other executors' caller owns the equivalent
    /// privilege. A build-user step declaring it
    /// without `nested_userns` refuses there.
    /// Undeclared steps never get it.
    pub sys_chroot: bool,
    /// The step runs even after an earlier step failed without
    /// `allow_failure` (wrapup semantics: stock obs-build still
    /// packs the compiler-cache archive after a failed build).
    /// The first failure remains the reported result; an
    /// always-run step's own failure is recorded in the
    /// completed list, never replacing it. The deadline still
    /// bounds always-run steps.
    pub always_run: bool,
    /// The step runs under a login shell, so the root's
    /// profile (`/etc/profile`, `/etc/profile.d/*.sh`, the
    /// build user's profile) is sourced before the command,
    /// as stock obs-build's `su - <user>` does. Distro build
    /// policy travels there (openSUSE exports `SUSE_ZNOW=1`
    /// and `SUSE_ASNEEDED=1` from
    /// `/etc/profile.d/suse-buildsystem.sh`, which the
    /// compiler driver reads); a step that skips the profile
    /// silently builds with different flags. Undeclared
    /// steps run the command directly.
    pub login_shell: bool,
    /// After the step's command succeeds, the executor
    /// sorts the pax extended-attribute records of the
    /// tar archive at this root-relative path, bytewise
    /// by keyword, in place (see
    /// [`crate::tar_xattr`]). GNU tar archives a
    /// member's extended attributes in the root
    /// filesystem's `listxattr` order and spells no
    /// sort, so the reproducible preinstallimage
    /// profile declares the ordering here instead of
    /// leaving archive bytes to the filesystem that
    /// populated the root. The executor owns the
    /// rewrite because the root closure carries no
    /// tool that can rewrite the archive; an executor
    /// that cannot open the archive as a plain file
    /// below plain directories under the root for
    /// writing refuses the step instead of publishing
    /// the unsorted order. The declaration is
    /// root-bound: a host step carrying it refuses in
    /// every executor, and no mount may shadow the
    /// archive or an ancestor of it inside the step's
    /// namespace, since the executor sorts the plain
    /// file below the root. A failed command leaves
    /// the archive untouched. Undeclared steps never
    /// rewrite anything.
    pub normalize_tar_xattrs: Option<PosixPath>,
    /// The step runs on the engine host, outside the
    /// prepared root (stock SBOM generation:
    /// `generate_sbom` and its dist config are host
    /// inputs, the archive and sidecar root files).
    /// Literal argv names host paths; root-relative
    /// paths resolve against the root directory as the
    /// host sees it; the workdir is that directory (or
    /// the declared root-relative directory under it).
    /// The identity drop still applies. Root-bound
    /// declarations have no host meaning and refuse
    /// beside it: an install phase, `login_shell`,
    /// `nested_userns`, and `sys_chroot` (plan
    /// validation, and every executor as backstop). An
    /// executor that cannot run a step on the host
    /// refuses it instead of running it inside the
    /// root or a container as a substitute. Undeclared
    /// steps run inside the root.
    pub host: bool,
    /// The step's chroot `/dev` is a devtmpfs mount, so
    /// kernel-created device nodes (kiwi oem loop
    /// partitions) appear with their real major/minor
    /// instead of pre-created nodes guessing them. Root
    /// steps only: host devices are exposed in the
    /// chroot, so a build-user or host step declaring
    /// it refuses at plan validation. Undeclared steps
    /// keep the bind-mounted node set alone.
    pub devtmpfs: bool,
    /// The step's captured output publishes as a declared
    /// file below the root (see [`OutputCapture`]). The
    /// executor validates and publishes it; an executor
    /// that cannot reach the declared path as a plain file
    /// below plain directories under the root refuses the
    /// step instead of dropping the report. Root-bound: a
    /// host or install-phase step carrying it refuses in
    /// every executor. Undeclared steps publish nothing.
    pub output_capture: Option<OutputCapture>,
}

impl Step {
    /// A step in `stage` with no install phase.
    pub fn new(id: impl Into<String>, stage: Stage, command: BuildCommand) -> Self {
        Self {
            id: id.into(),
            stage,
            phase: None,
            command,
            run_as: RunAs::Root,
            env: BTreeMap::new(),
            workdir: None,
            allow_failure: false,
            nested_userns: false,
            sys_chroot: false,
            always_run: false,
            login_shell: false,
            host: false,
            normalize_tar_xattrs: None,
            devtmpfs: false,
            output_capture: None,
        }
    }

    /// An install step; its stage derives from the phase.
    pub fn install(id: impl Into<String>, phase: InstallPhase, command: BuildCommand) -> Self {
        Self {
            stage: phase.stage(),
            phase: Some(phase),
            ..Self::new(id, phase.stage(), command)
        }
    }

    /// A build step, run as the build user by default.
    pub fn build(id: impl Into<String>, command: BuildCommand) -> Self {
        Self {
            run_as: RunAs::BuildUser,
            ..Self::new(id, Stage::Build, command)
        }
    }

    pub fn with_run_as(mut self, run_as: RunAs) -> Self {
        self.run_as = run_as;
        self
    }

    pub fn with_env(mut self, env: BTreeMap<String, StepText>) -> Self {
        self.env = env;
        self
    }

    pub fn with_workdir(mut self, workdir: PosixPath) -> Self {
        self.workdir = Some(workdir);
        self
    }

    /// The directory this step runs in, inside the root:
    /// `workdir` when set, the root itself (`/`) when `None`.
    /// Every executor runs the step here; no executor may
    /// substitute its own default.
    pub fn effective_workdir(&self) -> PosixPath {
        self.workdir.clone().unwrap_or_else(PosixPath::root)
    }

    pub fn with_allow_failure(mut self, allow_failure: bool) -> Self {
        self.allow_failure = allow_failure;
        self
    }

    pub fn with_nested_userns(mut self, nested: bool) -> Self {
        self.nested_userns = nested;
        self
    }

    pub fn with_sys_chroot(mut self, chroot: bool) -> Self {
        self.sys_chroot = chroot;
        self
    }

    pub fn with_always_run(mut self, always_run: bool) -> Self {
        self.always_run = always_run;
        self
    }

    pub fn with_login_shell(mut self, login_shell: bool) -> Self {
        self.login_shell = login_shell;
        self
    }

    pub fn with_host(mut self, host: bool) -> Self {
        self.host = host;
        self
    }

    pub fn with_normalize_tar_xattrs(mut self, archive: PosixPath) -> Self {
        self.normalize_tar_xattrs = Some(archive);
        self
    }

    pub fn with_devtmpfs(mut self, devtmpfs: bool) -> Self {
        self.devtmpfs = devtmpfs;
        self
    }

    pub fn with_output_capture(mut self, capture: OutputCapture) -> Self {
        self.output_capture = Some(capture);
        self
    }

    /// The command as executed: the planned command, wrapped
    /// in a login shell when the step declares one. The
    /// wrapper is `bash -l -c 'exec "$@"' <name> <program>
    /// <args...>`, so argv reaches the program verbatim and
    /// the shell replaces itself with it; only the profile
    /// environment is added. Every executor runs this, never
    /// the bare planned command.
    pub fn effective_command(&self) -> BuildCommand {
        if !self.login_shell {
            return self.command.clone();
        }
        let mut args = vec![
            StepText::literal("-l"),
            StepText::literal("-c"),
            StepText::literal("exec \"$@\""),
            StepText::literal("buildcrab-login-shell"),
            StepText::literal(self.command.program()),
        ];
        args.extend(self.command.args().iter().cloned());
        BuildCommand::new_typed("/bin/bash", args).expect("login shell wrapper is well-formed")
    }
}

/// An ordered, validated install plan. An empty plan is valid: a
/// build with no dependencies installs nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    steps: Vec<Step>,
}

impl InstallPlan {
    pub fn new(steps: Vec<Step>) -> Result<Self, PlanError> {
        let mut ids = BTreeSet::new();
        let mut previous: Option<InstallPhase> = None;
        for step in &steps {
            if !valid_step_id(&step.id) {
                return Err(PlanError::InvalidStepId(step.id.clone()));
            }
            if !ids.insert(step.id.clone()) {
                return Err(PlanError::DuplicateStepId(step.id.clone()));
            }
            let Some(phase) = step.phase else {
                return Err(PlanError::MissingPhase(step.id.clone()));
            };
            if step.stage != phase.stage() {
                return Err(PlanError::StagePhaseMismatch {
                    step_id: step.id.clone(),
                    stage: step.stage,
                    phase,
                });
            }
            if let Some(previous) = previous
                && phase < previous
            {
                return Err(PlanError::PhaseOutOfOrder {
                    step_id: step.id.clone(),
                    phase,
                    previous,
                });
            }
            previous = Some(phase);
            validate_host_step(step)?;
            validate_normalize_tar_step(step)?;
            validate_output_capture_step(step)?;
            for (key, value) in &step.env {
                validate_env(key, &value.resolve("")).map_err(|error| PlanError::InvalidEnv {
                    step_id: step.id.clone(),
                    detail: error.to_string(),
                })?;
            }
        }
        Ok(Self { steps })
    }

    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
}

/// Validate a step list outside an install plan (build steps):
/// unique well-formed ids and valid environment entries.
pub fn validate_steps(steps: &[Step]) -> Result<(), PlanError> {
    let mut ids = BTreeSet::new();
    for step in steps {
        if !valid_step_id(&step.id) {
            return Err(PlanError::InvalidStepId(step.id.clone()));
        }
        if !ids.insert(step.id.clone()) {
            return Err(PlanError::DuplicateStepId(step.id.clone()));
        }
        validate_host_step(step)?;
        validate_normalize_tar_step(step)?;
        validate_output_capture_step(step)?;
        for (key, value) in &step.env {
            validate_env(key, &value.resolve("")).map_err(|error| PlanError::InvalidEnv {
                step_id: step.id.clone(),
                detail: error.to_string(),
            })?;
        }
    }
    Ok(())
}

/// A host step carries no root-bound declaration: an
/// install phase, a login shell, a nested user
/// namespace, sys-chroot, and tar xattr ordering each
/// name a root mechanism with no host meaning, so the
/// combination refuses instead of one side being
/// silently dropped.
fn validate_host_step(step: &Step) -> Result<(), PlanError> {
    if step.devtmpfs && step.phase.is_some() {
        return Err(PlanError::InvalidHostStep {
            step_id: step.id.clone(),
            detail: "devtmpfs on an install phase",
        });
    }
    if step.devtmpfs && step.run_as != RunAs::Root {
        return Err(PlanError::InvalidHostStep {
            step_id: step.id.clone(),
            detail: "devtmpfs as the build user",
        });
    }
    if !step.host {
        return Ok(());
    }
    let detail = if step.phase.is_some() {
        "an install phase"
    } else if step.login_shell {
        "a login shell"
    } else if step.nested_userns {
        "a nested user namespace"
    } else if step.sys_chroot {
        "sys-chroot"
    } else if step.normalize_tar_xattrs.is_some() {
        "tar xattr ordering"
    } else if step.output_capture.is_some() {
        "output capture"
    } else if step.devtmpfs {
        "devtmpfs"
    } else {
        return Ok(());
    };
    Err(PlanError::InvalidHostStep {
        step_id: step.id.clone(),
        detail,
    })
}

/// A tar xattr ordering declaration names a build
/// step's archive below the root: an install step is a
/// package transaction with no archive of its own to
/// order, and the root itself is not an archive, so
/// either shape refuses instead of the declaration
/// being silently dropped.
fn validate_normalize_tar_step(step: &Step) -> Result<(), PlanError> {
    let Some(archive) = &step.normalize_tar_xattrs else {
        return Ok(());
    };
    let detail = if step.phase.is_some() {
        "an install phase"
    } else if archive.as_str() == "/" {
        "the root itself as the archive"
    } else {
        return Ok(());
    };
    Err(PlanError::InvalidNormalizeTarStep {
        step_id: step.id.clone(),
        detail,
    })
}

/// An output capture names a build step's report file
/// below the root: an install step is a package
/// transaction with no report of its own, the root itself
/// is not a file, and frame/note text carrying NUL or a
/// carriage return would corrupt the log frame, so either
/// shape refuses instead of the declaration being silently
/// dropped or mangled.
fn validate_output_capture_step(step: &Step) -> Result<(), PlanError> {
    let Some(capture) = &step.output_capture else {
        return Ok(());
    };
    let detail = if step.phase.is_some() {
        "an install phase"
    } else if capture.path.as_str() == "/" {
        "the root itself as the capture file"
    } else if [
        &capture.header,
        &capture.footer,
        &capture.missing_program_note,
        &capture.static_content,
    ]
    .into_iter()
    .flatten()
    .any(|text| text.contains(['\0', '\r']))
    {
        "frame or note text carrying NUL or carriage return"
    } else {
        return Ok(());
    };
    Err(PlanError::InvalidOutputCaptureStep {
        step_id: step.id.clone(),
        detail,
    })
}

fn valid_step_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    InvalidStepId(String),
    DuplicateStepId(String),
    PhaseOutOfOrder {
        step_id: String,
        phase: InstallPhase,
        previous: InstallPhase,
    },
    InvalidEnv {
        step_id: String,
        detail: String,
    },
    /// An install-plan step carries no install phase.
    MissingPhase(String),
    /// A host step carries a root-bound declaration.
    InvalidHostStep {
        step_id: String,
        detail: &'static str,
    },
    /// A tar xattr ordering declaration carries a shape
    /// with no archive to order.
    InvalidNormalizeTarStep {
        step_id: String,
        detail: &'static str,
    },
    /// An output capture declaration carries a shape with
    /// no report file to publish.
    InvalidOutputCaptureStep {
        step_id: String,
        detail: &'static str,
    },
    /// An install-plan step's stage does not derive from its phase.
    StagePhaseMismatch {
        step_id: String,
        stage: Stage,
        phase: InstallPhase,
    },
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanError::InvalidStepId(id) => write!(f, "invalid install step id {id:?}"),
            PlanError::DuplicateStepId(id) => write!(f, "duplicate install step id {id:?}"),
            PlanError::PhaseOutOfOrder {
                step_id,
                phase,
                previous,
            } => write!(
                f,
                "install step {step_id:?} is in phase {} after {}",
                phase.name(),
                previous.name()
            ),
            PlanError::InvalidEnv { step_id, detail } => {
                write!(f, "install step {step_id:?}: {detail}")
            }
            PlanError::MissingPhase(step_id) => {
                write!(f, "install step {step_id:?} carries no install phase")
            }
            PlanError::InvalidHostStep { step_id, detail } => write!(
                f,
                "host step {step_id:?} declares {detail}, which has no host meaning"
            ),
            PlanError::InvalidNormalizeTarStep { step_id, detail } => write!(
                f,
                "step {step_id:?} declares tar xattr ordering beside {detail}, \
                 which names no archive to order"
            ),
            PlanError::InvalidOutputCaptureStep { step_id, detail } => write!(
                f,
                "step {step_id:?} declares output capture beside {detail}, \
                 which names no report file to publish"
            ),
            PlanError::StagePhaseMismatch {
                step_id,
                stage,
                phase,
            } => write!(
                f,
                "install step {step_id:?} is in stage {} but phase {} runs in stage {}",
                stage.name(),
                phase.name(),
                phase.stage().name()
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// Result of one executed step, with captured output for the log
/// and failure classification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepOutcome {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// Combined stdout/stderr captured from the step,
    /// retained head-and-tail at
    /// [`MAX_STEP_OUTPUT_BYTES`] per stream with a
    /// truncation marker naming dropped bytes.
    pub output: String,
    /// The timeout expired, killing the step or ending
    /// a busy-spawn retry before it started.
    pub timed_out: bool,
}

/// Retained-output bound for one captured step stream,
/// shared by every executor: the in-root executor caps
/// stdout and stderr each at this bound, the container
/// executor caps the combined stream at it. Recipe output
/// is untrusted and unbounded; retention past the bound
/// would let a spewing step grow engine memory until the
/// process is killed, losing the verdict and the log.
pub const MAX_STEP_OUTPUT_BYTES: usize = 1024 * 1024;

/// Bounded step-output capture: head and tail retained up
/// to [`MAX_STEP_OUTPUT_BYTES`], the middle drained and
/// discarded. The caller keeps reading the pipe either
/// way, so the step never blocks on a full pipe; the
/// finished bytes carry a truncation marker naming the
/// dropped byte count between head and tail, so failure
/// classification markers at the end survive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoundedStepOutput {
    head: Vec<u8>,
    tail: Vec<u8>,
    dropped: u64,
}

impl BoundedStepOutput {
    const HEAD_BYTES: usize = MAX_STEP_OUTPUT_BYTES / 2;
    const TAIL_BYTES: usize = MAX_STEP_OUTPUT_BYTES - Self::HEAD_BYTES;

    pub fn new() -> Self {
        Self::default()
    }

    /// Record one drained chunk, discarding past the bound.
    pub fn push(&mut self, mut chunk: &[u8]) {
        if self.head.len() < Self::HEAD_BYTES {
            let take = (Self::HEAD_BYTES - self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
        }
        if chunk.is_empty() {
            return;
        }
        if chunk.len() > Self::TAIL_BYTES {
            // The chunk alone covers the whole tail; every
            // earlier tail byte is dropped with its excess.
            self.dropped += self.tail.len() as u64 + (chunk.len() - Self::TAIL_BYTES) as u64;
            self.tail.clear();
            self.tail
                .extend_from_slice(&chunk[chunk.len() - Self::TAIL_BYTES..]);
            return;
        }
        self.tail.extend_from_slice(chunk);
        if self.tail.len() > 2 * Self::TAIL_BYTES {
            // Trim in bulk so a spewing step does not pay a
            // memmove of the whole tail per chunk; retained
            // memory stays within head + 2 * tail + chunk.
            let excess = self.tail.len() - Self::TAIL_BYTES;
            self.tail.drain(..excess);
            self.dropped += excess as u64;
        }
    }

    /// The retained bytes: the exact output at or under
    /// the bound, else head, truncation marker naming the
    /// dropped bytes, and tail.
    pub fn finish(mut self) -> Vec<u8> {
        if self.dropped == 0 && self.tail.len() <= Self::TAIL_BYTES {
            self.head.extend_from_slice(&self.tail);
            return self.head;
        }
        let excess = self.tail.len().saturating_sub(Self::TAIL_BYTES);
        self.dropped += excess as u64;
        let marker = format!(
            "\n[buildcrab: step output truncated: dropped {} bytes past the \
             {MAX_STEP_OUTPUT_BYTES} byte retained-output bound; head and tail retained]\n",
            self.dropped
        );
        let mut output = self.head;
        output.extend_from_slice(marker.as_bytes());
        output.extend_from_slice(&self.tail[excess..]);
        output
    }
}

impl StepOutcome {
    pub fn exited(exit_code: i32) -> Self {
        Self {
            exit_code: Some(exit_code),
            ..Self::default()
        }
    }

    pub fn success(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutorErrorKind {
    /// The step process could not be started.
    Spawn,
    /// The invocation for the step could not be constructed.
    Invocation,
    /// The step identity cannot be assumed in this environment
    /// (for example supplementary groups cannot be cleared);
    /// refused fail-closed, never run with inherited identity.
    Unsupported,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutorError {
    pub kind: ExecutorErrorKind,
    pub message: String,
}

impl ExecutorError {
    pub fn spawn(message: String) -> Self {
        Self {
            kind: ExecutorErrorKind::Spawn,
            message,
        }
    }

    pub fn invocation(message: String) -> Self {
        Self {
            kind: ExecutorErrorKind::Invocation,
            message,
        }
    }

    pub fn unsupported(message: String) -> Self {
        Self {
            kind: ExecutorErrorKind::Unsupported,
            message,
        }
    }

    pub fn other(message: String) -> Self {
        Self {
            kind: ExecutorErrorKind::Other,
            message,
        }
    }
}

impl std::fmt::Display for ExecutorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "executor error ({:?}): {}", self.kind, self.message)
    }
}

impl std::error::Error for ExecutorError {}

/// Request fields the step executor owns: the build user
/// identity steps run as, and the memory and disk limits
/// the build runs under. The engine announces them before
/// root preparation; the executor applies each one or
/// refuses it by name. No backend declares these fields:
/// they describe the execution environment, not the recipe.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecutorFields {
    pub build_user: Option<BuildUserRef>,
    pub memory_bytes: Option<NonZeroU64>,
    pub disk_bytes: Option<NonZeroU64>,
}

impl ExecutorFields {
    pub fn from_request(request: &BuildRequest) -> Self {
        ExecutorFields {
            build_user: request.build_user(),
            memory_bytes: request.memory_bytes(),
            disk_bytes: request.disk_bytes(),
        }
    }

    /// The first set field, by contract name.
    pub fn first_set(&self) -> Option<&'static str> {
        if self.build_user.is_some() {
            Some("build_user")
        } else if self.memory_bytes.is_some() {
            Some("memory_bytes")
        } else if self.disk_bytes.is_some() {
            Some("disk_bytes")
        } else {
            None
        }
    }
}

/// Runs one step inside the prepared root, or on the
/// engine host for a step declaring `host`.
/// Implementations own
/// the mechanism (container invocation, in-root exec), capture
/// combined output, and kill the step at `timeout` when given;
/// the plan executor owns ordering, timing, and failure typing.
/// The step runs in [`Step::effective_workdir`]: `None` is the
/// root itself in every executor. Implementations run
/// [`Step::effective_command`], never the bare planned
/// command; a `login_shell` step must source the prepared
/// root's profile, and an executor that cannot do that
/// refuses the step instead of sourcing an image or host
/// profile. A host step runs outside the root: literal
/// argv names host paths, root-relative paths resolve
/// against the root directory as the host sees it, and
/// the identity drop still applies; an executor that
/// cannot run it there refuses it instead of running it
/// inside the root or a container as a substitute, and
/// a host step carrying a root-bound declaration
/// refuses in every executor. A step declaring `normalize_tar_xattrs`
/// has its archive's pax extended-attribute records
/// sorted by the executor after the command succeeds
/// ([`normalize_step_tar_xattrs`]); an executor that
/// cannot reach that archive as a plain file under
/// the root refuses instead of returning the unsorted
/// archive as a success. A step declaring
/// `output_capture` has its capture prepared before it
/// runs, its full output spilled to the publish temp as
/// it drains ([`PreparedOutputCapture::sink`]), and the
/// spill published as the declared file below the root
/// afterwards ([`prepare_output_capture`]); the bounded
/// outcome output is the build-log replay alone, never
/// the report. A declared static content publishes
/// instead of running the program, a declared
/// missing-program note publishes instead of spawning
/// when the executor proves the program absent from the
/// root (present-but-broken is not absent: it runs and
/// fails as itself), and every failure after preparation
/// publishes the declared file naming it before the
/// executor returns, so the artifact is never silently
/// dropped.
pub trait StepExecutor {
    /// Apply the executor-owned request fields, announced
    /// before root preparation and before any step runs.
    /// The default refuses every set field by name: an
    /// executor that cannot honour a field must refuse it
    /// instead of silently building under a different user
    /// or limit than the caller asked for. The engine
    /// announces the fields on every run, so a reused
    /// executor resets each field to its construction
    /// default when the request sets none, never keeping a
    /// previous request's value.
    fn apply_executor_fields(&mut self, fields: &ExecutorFields) -> Result<(), ExecutorError> {
        match fields.first_set() {
            Some(field) => Err(ExecutorError::unsupported(format!(
                "request field {field} is not supported by this executor"
            ))),
            None => Ok(()),
        }
    }

    /// Root-relative directories the plan declares for the
    /// build steps (layout, plan, and cache directories),
    /// announced before the first build step. An executor
    /// that hands root trees to the build user includes
    /// these; the default ignores them.
    fn declare_build_directories(&mut self, _directories: &[std::path::PathBuf]) {}

    /// Prepare the root for the build steps, after install
    /// steps and the [`StepExecutor::declare_build_directories`]
    /// announcement, before the first build step. An executor
    /// that touches root trees before building — handing
    /// ownership to the build user, perturbing payload
    /// directory order — does that work here, not inside the
    /// first `run_step`: the engine snapshots pre-existing
    /// artifacts for freshness after this preparation, so an
    /// engine touch (a chown moves the inode change time
    /// even to the same owner) cannot resurrect a stale
    /// artifact as produced. The default prepares nothing.
    fn prepare_build_steps(&mut self) -> Result<(), ExecutorError> {
        Ok(())
    }

    fn run_step(
        &mut self,
        step: &Step,
        timeout: Option<Duration>,
    ) -> Result<StepOutcome, ExecutorError>;
}

/// Order the pax extended-attribute records of the
/// archive a step declaring `normalize_tar_xattrs`
/// just wrote, after its command succeeded. `root` is
/// the prepared root directory as the executor sees
/// it on the host; the declared archive path resolves
/// below it through plain directories only, never a
/// symlinked component. A step without the declaration, or whose
/// command failed or timed out, leaves the archive
/// untouched: a partial archive from a failed tar
/// step is never rewritten into a shape that looks
/// finished. A refusal is an executor error naming
/// the step, so the unsorted archive is never
/// reported as a successful step outcome.
pub fn normalize_step_tar_xattrs(
    step: &Step,
    outcome: &StepOutcome,
    root: &std::path::Path,
) -> Result<(), ExecutorError> {
    let Some(archive) = &step.normalize_tar_xattrs else {
        return Ok(());
    };
    if outcome.timed_out || outcome.exit_code != Some(0) {
        return Ok(());
    }
    // The declaration is root-bound and names a build
    // step's archive: plan validation refuses a host or
    // install-phase step carrying it, and an executor
    // reaching here with one refuses instead of sorting
    // below the root anyway.
    if step.host || step.phase.is_some() {
        return Err(ExecutorError::unsupported(format!(
            "unsupported: step {:?} declares tar xattr ordering beside a host or \
             install-phase shape, which names no archive below the root to order; \
             refusing",
            step.id
        )));
    }
    crate::tar_xattr::sort_tar_pax_xattr_records_under_root(
        root,
        std::path::Path::new(archive.relative()),
    )
    .map_err(|error| {
        ExecutorError::other(format!(
            "step {:?}: tar xattr ordering failed: {error}",
            step.id
        ))
    })
}

/// A step's output capture prepared by an executor before
/// the step runs: the epoch environment validated, the
/// parent directory created below the root through plain
/// directories only and pinned by identity, and any
/// pre-existing capture file judged a plain regular file.
/// Preparation refusals are step outcomes (exit 1, the
/// step never runs, nothing is written), matching a
/// writer step refusing before it writes.
pub enum CapturePreparation {
    /// The step declares no capture.
    None,
    /// Ready to publish after the step runs.
    Ready(Box<PreparedOutputCapture>),
    /// Refused before the step runs; return this outcome.
    Refused(StepOutcome),
}

/// The full-output spill sink for one capture step: the
/// executor feeds every drained chunk here as the step
/// runs, in arrival order across streams, and the bytes
/// land in the publish temp below the validated parent.
/// The bounded outcome replay stays the build-log shape;
/// the declared file carries this full stream, never the
/// replay buffer. A spill write failure records here and
/// fails publication instead of publishing a truncated
/// report as if it were whole.
pub struct CaptureSink {
    state: std::sync::Mutex<CaptureSinkState>,
}

struct CaptureSinkState {
    file: Option<std::fs::File>,
    error: Option<String>,
    bytes: u64,
    last_byte: Option<u8>,
}

impl CaptureSink {
    fn new(file: std::fs::File) -> Self {
        Self {
            state: std::sync::Mutex::new(CaptureSinkState {
                file: Some(file),
                error: None,
                bytes: 0,
                last_byte: None,
            }),
        }
    }

    /// Record one drained chunk. Writes are best-effort
    /// here: the first failure sticks and publication
    /// fails naming it, so a spewing step never blocks
    /// on the sink beyond the write itself.
    pub fn write(&self, chunk: &[u8]) {
        use std::io::Write;
        let mut state = self.state.lock().expect("capture sink lock");
        if state.error.is_some() || chunk.is_empty() {
            return;
        }
        let Some(file) = state.file.as_mut() else {
            state.error = Some("capture spill already published".to_owned());
            return;
        };
        match file.write_all(chunk) {
            Ok(()) => {
                state.bytes += chunk.len() as u64;
                state.last_byte = chunk.last().copied();
            }
            Err(error) => {
                state.error = Some(format!("cannot write capture temp: {error}"));
            }
        }
    }

    fn fed(&self) -> bool {
        let state = self.state.lock().expect("capture sink lock");
        state.bytes > 0 || state.error.is_some()
    }

    fn take(&self) -> (Option<std::fs::File>, Option<String>) {
        let mut state = self.state.lock().expect("capture sink lock");
        (state.file.take(), state.error.take())
    }
}

/// One capture spill temp awaiting publication.
struct CaptureSpill {
    temp_name: String,
    #[cfg(not(unix))]
    temp_path: std::path::PathBuf,
    sink: Option<Arc<CaptureSink>>,
}

/// The validated capture an executor publishes through.
/// See [`prepare_output_capture`].
pub struct PreparedOutputCapture {
    step_id: String,
    capture: OutputCapture,
    // Pinned through futimens on Unix; the non-Unix
    // publish has no std mtime setter and keeps the
    // validated value for parity of refusal behaviour.
    #[cfg_attr(not(unix), allow(dead_code))]
    epoch_mtime: Option<u64>,
    root: std::path::PathBuf,
    parent_components: Vec<String>,
    leaf: String,
    #[cfg(unix)]
    parent: std::fs::File,
    #[cfg(unix)]
    parent_identity: (u64, u64),
    spill: std::sync::Mutex<Option<CaptureSpill>>,
}

/// Validate and prepare a step's declared output capture
/// against the prepared root at `root`, before the step
/// runs. The epoch environment validates first (both
/// variables when present and non-empty, leading zeros
/// decimal, never octal), then the parent directory is
/// created below the root refusing a symlinked or
/// non-directory component, and a symlinked or
/// non-regular pre-existing capture file refuses: nothing
/// is written on any refusal, and the pre-existing file
/// keeps its content and metadata. A host or
/// install-phase step carrying the declaration refuses
/// here as backstop to plan validation.
pub fn prepare_output_capture(step: &Step, root: &std::path::Path) -> CapturePreparation {
    let Some(capture) = &step.output_capture else {
        return CapturePreparation::None;
    };
    let refused = |message: String| {
        CapturePreparation::Refused(StepOutcome {
            exit_code: Some(1),
            output: format!("{message}\n"),
            ..Default::default()
        })
    };
    if step.host || step.phase.is_some() {
        return refused(format!(
            "{}: output capture beside a host or install-phase shape names no \
             report file below the root; refusing",
            step.id
        ));
    }
    let epoch_mtime = match capture_epoch_mtime(step) {
        Ok(epoch_mtime) => epoch_mtime,
        Err(message) => return refused(format!("{}: {message}", step.id)),
    };
    let components: Vec<String> = capture
        .path
        .relative()
        .split('/')
        .map(str::to_owned)
        .collect();
    let (leaf, parent_components) = components
        .split_last()
        .expect("a capture path below the root has a leaf");
    let leaf = leaf.clone();
    let parent_components = parent_components.to_vec();
    #[cfg(unix)]
    let (parent, parent_identity) = match open_capture_parent(root, &parent_components, true) {
        Ok(opened) => opened,
        Err(message) => {
            return refused(format!(
                "{}: cannot prepare capture directory for {}: {message}",
                step.id, capture.path
            ));
        }
    };
    #[cfg(not(unix))]
    {
        let mut directory = root.to_owned();
        for component in &parent_components {
            directory.push(component);
            match std::fs::symlink_metadata(&directory) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return refused(format!(
                        "{}: capture directory component {component:?} is a symlink; \
                         refusing",
                        step.id
                    ));
                }
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => {
                    return refused(format!(
                        "{}: capture directory component {component:?} is not a \
                         directory; refusing",
                        step.id
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if let Err(error) = std::fs::create_dir(&directory) {
                        return refused(format!(
                            "{}: cannot create capture directory {}: {error}",
                            step.id,
                            directory.display()
                        ));
                    }
                }
                Err(error) => {
                    return refused(format!(
                        "{}: cannot judge capture directory {}: {error}",
                        step.id,
                        directory.display()
                    ));
                }
            }
        }
    }
    // A pre-existing capture file must be a plain regular
    // file: a symlink or other shape is never written
    // through or replaced silently at preparation time.
    let existing = root.join(parent_components.join("/")).join(&leaf);
    match std::fs::symlink_metadata(&existing) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return refused(format!(
                "{}: capture file is a symlink: {}",
                step.id, capture.path
            ));
        }
        Ok(metadata) if !metadata.is_file() => {
            return refused(format!(
                "{}: capture file is not a regular file: {}",
                step.id, capture.path
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return refused(format!(
                "{}: cannot judge capture file {}: {error}",
                step.id, capture.path
            ));
        }
    }
    CapturePreparation::Ready(Box::new(PreparedOutputCapture {
        step_id: step.id.clone(),
        capture: capture.clone(),
        epoch_mtime,
        root: root.to_owned(),
        parent_components,
        leaf,
        #[cfg(unix)]
        parent,
        #[cfg(unix)]
        parent_identity,
        spill: std::sync::Mutex::new(None),
    }))
}

/// The epoch mtime clamp a capture publishes under: the
/// step environment's `SOURCE_DATE_EPOCH_MTIME` when set,
/// else `SOURCE_DATE_EPOCH + 1`, else none. Both variables
/// validate when present and non-empty; leading zeros are
/// decimal. Values are literal step environment: a
/// root-relative value names no epoch and refuses.
fn capture_epoch_mtime(step: &Step) -> Result<Option<u64>, String> {
    let parse = |name: &str| -> Result<Option<u64>, String> {
        let Some(value) = step.env.get(name) else {
            return Ok(None);
        };
        let Some(text) = value.as_literal() else {
            return Err(format!("{name} is not a literal epoch; refusing"));
        };
        if text.is_empty() {
            return Ok(None);
        }
        if !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("{name} is not numeric: {text}"));
        }
        // Leading zeros are decimal and an all-zeros
        // value is zero itself, never an empty parse.
        let digits = text.trim_start_matches('0');
        let digits = if digits.is_empty() { "0" } else { digits };
        if digits.len() > 10 {
            return Err(format!("{name} is out of range: {text}"));
        }
        digits
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("{name} is out of range: {text}"))
    };
    let epoch = parse("SOURCE_DATE_EPOCH")?;
    let epoch_mtime = parse("SOURCE_DATE_EPOCH_MTIME")?;
    Ok(epoch_mtime.or_else(|| epoch.map(|epoch| epoch + 1)))
}

impl PreparedOutputCapture {
    /// The declared missing-program note, when the backend
    /// declared absence a noted skip.
    pub fn missing_program_note(&self) -> Option<&str> {
        self.capture.missing_program_note()
    }

    /// The noted-skip outcome for a step program the
    /// executor proved absent from the root, when the
    /// capture declares one: the note publishes as the
    /// report and the step succeeds. `None` when no note
    /// is declared; absence then fails as a spawn failure.
    pub fn missing_program_outcome(&self) -> Option<StepOutcome> {
        let note = self.capture.missing_program_note.as_ref()?;
        Some(self.publish_content(
            StepOutcome {
                exit_code: Some(0),
                output: note.clone(),
                ..Default::default()
            },
            false,
        ))
    }

    /// The declared-content outcome, when the capture
    /// declares static content: it publishes as the
    /// report and the step succeeds without running its
    /// program. `None` when no content is declared.
    pub fn static_content_outcome(&self) -> Option<StepOutcome> {
        let content = self.capture.static_content.as_ref()?;
        Some(self.publish_content(
            StepOutcome {
                exit_code: Some(0),
                output: content.clone(),
                ..Default::default()
            },
            false,
        ))
    }

    /// The spill sink the executor feeds drained output
    /// chunks to while the step runs, creating the
    /// publish temp in the validated parent on first
    /// use. The same sink returns on every call, so
    /// reader threads and the collector share one temp.
    /// Creation failure is an error the executor reports
    /// instead of running a step whose report could not
    /// be published whole.
    pub fn sink(&self) -> Result<Arc<CaptureSink>, String> {
        let mut spill = self.spill.lock().expect("capture spill lock");
        if let Some(sink) = spill.as_ref().and_then(|spill| spill.sink.as_ref()) {
            return Ok(sink.clone());
        }
        let created = self.create_temp()?;
        let sink = Arc::new(CaptureSink::new(created.1));
        *spill = Some(CaptureSpill {
            temp_name: created.0,
            #[cfg(not(unix))]
            temp_path: created.2,
            sink: Some(sink.clone()),
        });
        Ok(sink)
    }

    /// Publish the step's captured output as the declared
    /// file and frame the outcome output for the build log.
    /// The file carries the full spilled stream when the
    /// executor fed the sink, else the outcome output.
    /// The file lands whatever the step's exit status or
    /// signal, preserving the verdict; a timed-out step
    /// publishes nothing, its partial output framed alone
    /// and its spill temp removed. A publication failure
    /// (the parent directory changed while the step ran,
    /// a planted shape refuses the exclusive publish, the
    /// canonical mode/mtime pin fails, the spill write
    /// failed) fails the step with exit 1 instead of
    /// publishing ambient metadata, a truncated report,
    /// or writing through a planted link, and the
    /// captured report still replays in the outcome.
    pub fn publish(&self, outcome: StepOutcome) -> StepOutcome {
        if outcome.timed_out {
            self.discard_spill();
            return StepOutcome {
                output: self.framed(&outcome.output),
                ..outcome
            };
        }
        self.publish_content(outcome, true)
    }

    /// Publish the declared file for a step that never
    /// started (spawn failure, busy-spawn timeout): the
    /// outcome output names the failure and lands as the
    /// report, framed for the build log, even when the
    /// outcome is a timeout. The declared artifact
    /// exists whatever kept the program from running.
    pub fn publish_unstarted(&self, outcome: StepOutcome) -> StepOutcome {
        self.publish_content(outcome, true)
    }

    /// Publish the declared file naming an executor
    /// failure that kept the step from completing, so
    /// the artifact exists beside the error the executor
    /// returns. Spilled output already captured lands
    /// first, the failure message after it. The result
    /// is the publication failure, when publishing also
    /// failed, for the executor to fold into its error.
    pub fn publish_failure(&self, message: &str) -> Result<(), String> {
        let mut content = message.to_owned();
        if !content.ends_with('\n') {
            content.push('\n');
        }
        // Append to a fed spill so the partial report and
        // the failure naming why it ends there publish
        // together.
        let spill = self.spill.lock().expect("capture spill lock");
        if let Some(sink) = spill.as_ref().and_then(|spill| spill.sink.as_ref())
            && sink.fed()
        {
            let needs_newline = {
                let state = sink.state.lock().expect("capture sink lock");
                state.last_byte.is_some_and(|byte| byte != b'\n')
            };
            if needs_newline {
                sink.write(b"\n");
            }
            sink.write(content.as_bytes());
        }
        drop(spill);
        let outcome = self.publish_content(
            StepOutcome {
                exit_code: Some(1),
                output: content,
                ..Default::default()
            },
            false,
        );
        if outcome.output.contains("cannot publish captured output to") {
            Err(outcome.output.trim().to_owned())
        } else {
            Ok(())
        }
    }

    fn framed(&self, content: &str) -> String {
        let mut framed = String::new();
        if let Some(header) = &self.capture.header {
            framed.push_str(header);
        }
        framed.push_str(content);
        if let Some(footer) = &self.capture.footer {
            framed.push_str(footer);
        }
        framed
    }

    fn publish_content(&self, outcome: StepOutcome, frame: bool) -> StepOutcome {
        let content = outcome.output.clone();
        match self.write_exclusive(content.as_bytes()) {
            Ok(()) => StepOutcome {
                output: if frame {
                    self.framed(&content)
                } else {
                    content
                },
                ..outcome
            },
            Err(message) => {
                let mut output = if frame {
                    self.framed(&content)
                } else {
                    content
                };
                if !output.is_empty() && !output.ends_with('\n') {
                    output.push('\n');
                }
                output.push_str(&format!(
                    "{}: cannot publish captured output to {}: {message}\n",
                    self.step_id, self.capture.path
                ));
                StepOutcome {
                    exit_code: Some(1),
                    signal: None,
                    output,
                    ..outcome
                }
            }
        }
    }

    /// Remove an unpublished spill temp: a timed-out
    /// step, or a capture dropped on an executor error
    /// path, leaves no stray temp beside the log.
    fn discard_spill(&self) {
        let spill = self.spill.lock().expect("capture spill lock").take();
        if let Some(spill) = spill {
            if let Some(sink) = &spill.sink {
                let _ = sink.take();
            }
            self.remove_temp(&spill);
        }
    }

    fn remove_temp(&self, spill: &CaptureSpill) {
        #[cfg(unix)]
        {
            let _ =
                rustix::fs::unlinkat(&self.parent, &spill.temp_name, rustix::fs::AtFlags::empty());
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(&spill.temp_path);
        }
    }

    /// Create the private publish temp in the validated
    /// parent, retrying a fresh counter value when the
    /// name already exists: a stale temp left by a
    /// crashed executor with a reused pid must not fail
    /// every later publish.
    #[cfg(unix)]
    fn create_temp(&self) -> Result<(String, std::fs::File), String> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        for _ in 0..65_536 {
            let temp_name = format!(
                ".{}.capture-{}-{}",
                self.leaf,
                std::process::id(),
                COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            match rustix::fs::openat(
                &self.parent,
                &temp_name,
                rustix::fs::OFlags::WRONLY
                    | rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::EXCL
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            ) {
                Ok(temp) => return Ok((temp_name, std::fs::File::from(temp))),
                Err(rustix::io::Errno::EXIST) => {}
                Err(error) => {
                    return Err(format!("cannot create capture temp: {error}"));
                }
            }
        }
        Err("cannot create capture temp: every candidate name exists".to_owned())
    }

    #[cfg(not(unix))]
    fn create_temp(&self) -> Result<(String, std::fs::File, std::path::PathBuf), String> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let directory = self.root.join(self.parent_components.join("/"));
        for _ in 0..65_536 {
            let temp_name = format!(
                ".{}.capture-{}-{}",
                self.leaf,
                std::process::id(),
                COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let temp_path = directory.join(&temp_name);
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
            {
                Ok(temp) => return Ok((temp_name, temp, temp_path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(format!("cannot create capture temp: {error}"));
                }
            }
        }
        Err("cannot create capture temp: every candidate name exists".to_owned())
    }

    /// Publish the report exclusively: the fed spill
    /// temp when the executor streamed the step output,
    /// else a fresh temp carrying `content`. Canonical
    /// mode and epoch mtime pin on the temp, then the
    /// leaf is removed and the temp hard-linked into its
    /// place, so a symlink planted at the leaf while the
    /// step ran is replaced as a link, never written
    /// through, and a replant between removal and link
    /// refuses instead of clobbering. The parent
    /// directory must still be the validated inode by
    /// path; a swapped parent refuses before anything in
    /// the new directory is touched.
    fn write_exclusive(&self, content: &[u8]) -> Result<(), String> {
        let spill = self.spill.lock().expect("capture spill lock").take();
        match spill {
            Some(spill) if spill.sink.as_ref().is_some_and(|sink| sink.fed()) => {
                let (file, error) = spill.sink.as_ref().expect("fed sink").take();
                if let Some(error) = error {
                    self.remove_temp(&spill);
                    return Err(error);
                }
                let file = file.expect("a fed spill holds its temp");
                return self.publish_temp(&spill, file, None);
            }
            Some(spill) => {
                // Created but never fed (the step never
                // ran): the outcome content is the report.
                if let Some(sink) = &spill.sink {
                    let _ = sink.take();
                }
                self.remove_temp(&spill);
            }
            None => {}
        }
        let created = self.create_temp()?;
        let spill = CaptureSpill {
            temp_name: created.0,
            #[cfg(not(unix))]
            temp_path: created.2,
            sink: None,
        };
        self.publish_temp(&spill, created.1, Some(content))
    }

    #[cfg(unix)]
    fn publish_temp(
        &self,
        spill: &CaptureSpill,
        mut temp: std::fs::File,
        content: Option<&[u8]>,
    ) -> Result<(), String> {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let publish = (|| -> Result<(), String> {
            let (_, identity) = open_capture_parent(&self.root, &self.parent_components, false)
                .map_err(|message| {
                    format!("capture directory changed while the step ran: {message}")
                })?;
            if identity != self.parent_identity {
                return Err("capture directory changed while the step ran".to_owned());
            }
            if let Some(content) = content {
                temp.write_all(content)
                    .map_err(|error| format!("cannot write capture temp: {error}"))?;
            }
            temp.set_permissions(std::fs::Permissions::from_mode(0o644))
                .map_err(|error| format!("cannot pin capture mode: {error}"))?;
            if let Some(epoch_mtime) = self.epoch_mtime {
                let times = rustix::fs::Timestamps {
                    last_access: rustix::fs::Timespec {
                        tv_sec: epoch_mtime as i64,
                        tv_nsec: 0,
                    },
                    last_modification: rustix::fs::Timespec {
                        tv_sec: epoch_mtime as i64,
                        tv_nsec: 0,
                    },
                };
                rustix::fs::futimens(&temp, &times)
                    .map_err(|error| format!("cannot pin capture mtime: {error}"))?;
            }
            drop(temp);
            match rustix::fs::unlinkat(&self.parent, &self.leaf, rustix::fs::AtFlags::empty()) {
                Ok(()) => {}
                Err(rustix::io::Errno::NOENT) => {}
                Err(error) => {
                    return Err(format!("cannot replace capture file: {error}"));
                }
            }
            rustix::fs::linkat(
                &self.parent,
                &spill.temp_name,
                &self.parent,
                &self.leaf,
                rustix::fs::AtFlags::empty(),
            )
            .map_err(|error| format!("cannot publish capture file exclusively: {error}"))?;
            Ok(())
        })();
        // The temp name goes either way: after a
        // successful link it is a stray beside the log,
        // after a failure it is the unpublished report.
        // A removal failure surfaces instead of leaving
        // the stray silently.
        match rustix::fs::unlinkat(&self.parent, &spill.temp_name, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => publish,
            Err(error) => Err(match publish {
                Ok(()) => format!(
                    "capture file published but its temp {} could not be removed: {error}",
                    spill.temp_name
                ),
                Err(message) => format!(
                    "{message}; capture temp {} could not be removed: {error}",
                    spill.temp_name
                ),
            }),
        }
    }

    /// Platforms without descriptor-relative opens publish
    /// by path under the same shape judgements; the
    /// parent-swap binding is the Unix form above.
    #[cfg(not(unix))]
    fn publish_temp(
        &self,
        spill: &CaptureSpill,
        mut temp: std::fs::File,
        content: Option<&[u8]>,
    ) -> Result<(), String> {
        use std::io::Write;
        let publish = (|| -> Result<(), String> {
            if let Some(content) = content {
                temp.write_all(content)
                    .map_err(|error| format!("cannot write capture temp: {error}"))?;
            }
            drop(temp);
            let directory = self.root.join(self.parent_components.join("/"));
            let target = directory.join(&self.leaf);
            match std::fs::symlink_metadata(&target) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    std::fs::remove_file(&target)
                        .map_err(|error| format!("cannot replace capture file: {error}"))?;
                }
                Ok(metadata) if !metadata.is_file() => {
                    return Err("capture file is not a regular file".to_owned());
                }
                Ok(_) => {
                    std::fs::remove_file(&target)
                        .map_err(|error| format!("cannot replace capture file: {error}"))?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("cannot judge capture file: {error}")),
            }
            std::fs::rename(&spill.temp_path, &target)
                .map_err(|error| format!("cannot publish capture file: {error}"))?;
            Ok(())
        })();
        if publish.is_err() {
            match std::fs::remove_file(&spill.temp_path) {
                Ok(()) => publish,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => publish,
                Err(error) => Err(format!(
                    "{}; capture temp {} could not be removed: {error}",
                    publish.unwrap_err(),
                    spill.temp_name
                )),
            }
        } else {
            publish
        }
    }
}

impl Drop for PreparedOutputCapture {
    fn drop(&mut self) {
        self.discard_spill();
    }
}

/// Open the capture parent directory below `root`
/// component by component without following a symlink,
/// creating missing components when `create` is set, and
/// return the pinned directory with its identity. A
/// symlinked or non-directory component refuses.
#[cfg(unix)]
fn open_capture_parent(
    root: &std::path::Path,
    components: &[String],
    create: bool,
) -> Result<(std::fs::File, (u64, u64)), String> {
    use std::os::unix::fs::MetadataExt;
    let mut directory = rustix::fs::open(
        root,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|error| format!("cannot open prepared root {}: {error}", root.display()))?;
    for component in components {
        match rustix::fs::openat(
            &directory,
            component,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) {
            Ok(opened) => directory = opened,
            Err(rustix::io::Errno::NOENT) if create => {
                rustix::fs::mkdirat(
                    &directory,
                    component,
                    rustix::fs::Mode::RWXU
                        | rustix::fs::Mode::RGRP
                        | rustix::fs::Mode::XGRP
                        | rustix::fs::Mode::ROTH
                        | rustix::fs::Mode::XOTH,
                )
                .map_err(|error| {
                    format!("cannot create capture directory component {component:?}: {error}")
                })?;
                directory = rustix::fs::openat(
                    &directory,
                    component,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|error| {
                    format!("capture directory component {component:?} is not a plain directory: {error}")
                })?;
            }
            Err(error) => {
                return Err(format!(
                    "capture directory component {component:?} is not a plain directory: {error}"
                ));
            }
        }
    }
    let directory = std::fs::File::from(directory);
    let metadata = directory
        .metadata()
        .map_err(|error| format!("cannot identify capture directory: {error}"))?;
    Ok((directory, (metadata.dev(), metadata.ino())))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    pub id: String,
    pub stage: Stage,
    pub phase: Option<InstallPhase>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// Combined output captured from the step, bounded
    /// as [`StepOutcome::output`].
    pub output: String,
    /// The timeout expired, killing the step or ending
    /// a busy-spawn retry before it started.
    pub timed_out: bool,
    /// Executor failure for a step that could not run; set on an
    /// allowed failure and on a post-failure always-run step,
    /// where no exit code or signal exists.
    pub error: Option<ExecutorError>,
    pub duration: Duration,
    /// The step failed and the plan allowed continuing past it.
    pub allowed_failure: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepsReport {
    pub steps: Vec<StepReport>,
    pub duration: Duration,
}

/// Typed step failure. `completed` carries every step that ran
/// before the failure, including allowed failures, plus every
/// always-run step that ran or was skipped at the deadline
/// after it; the primary failing step itself is never repeated
/// there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepsError {
    StepFailed {
        step_id: String,
        stage: Stage,
        phase: Option<InstallPhase>,
        exit_code: Option<i32>,
        signal: Option<i32>,
        output: String,
        timed_out: bool,
        completed: Vec<StepReport>,
    },
    ExecutorFailed {
        step_id: String,
        stage: Stage,
        phase: Option<InstallPhase>,
        error: ExecutorError,
        completed: Vec<StepReport>,
    },
}

impl StepsError {
    pub fn step_id(&self) -> &str {
        match self {
            StepsError::StepFailed { step_id, .. } | StepsError::ExecutorFailed { step_id, .. } => {
                step_id
            }
        }
    }

    pub fn stage(&self) -> Stage {
        match self {
            StepsError::StepFailed { stage, .. } | StepsError::ExecutorFailed { stage, .. } => {
                *stage
            }
        }
    }

    pub fn phase(&self) -> Option<InstallPhase> {
        match self {
            StepsError::StepFailed { phase, .. } | StepsError::ExecutorFailed { phase, .. } => {
                *phase
            }
        }
    }

    pub fn completed(&self) -> &[StepReport] {
        match self {
            StepsError::StepFailed { completed, .. }
            | StepsError::ExecutorFailed { completed, .. } => completed,
        }
    }
}

impl std::fmt::Display for StepsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StepsError::StepFailed {
                step_id,
                stage,
                exit_code,
                signal,
                timed_out,
                ..
            } => write!(
                f,
                "step {step_id:?} ({}) failed: exit_code={exit_code:?} signal={signal:?} timed_out={timed_out}",
                stage.name()
            ),
            StepsError::ExecutorFailed {
                step_id,
                stage,
                error,
                ..
            } => write!(
                f,
                "step {step_id:?} ({}) could not run: {error}",
                stage.name()
            ),
        }
    }
}

impl std::error::Error for StepsError {}

/// Execute steps in order, failing on the first step that
/// fails without `allow_failure`; later steps are skipped
/// except `always_run` steps, which still execute (wrapup),
/// with the first failure remaining the reported result. Each stage times itself through
/// the shared stage timer; step results count by stage. `deadline`
/// bounds the whole list: each step receives the remaining time
/// as its timeout, and an expired deadline fails the next step as
/// timed out without running it.
pub fn execute_steps(
    steps: &[Step],
    executor: &mut dyn StepExecutor,
    metrics: &Arc<Metrics>,
    deadline: Option<Instant>,
) -> Result<StepsReport, StepsError> {
    let started = Instant::now();
    let mut completed: Vec<StepReport> = Vec::new();
    let mut stage_timer: Option<(Stage, Timer)> = None;
    // First non-allowed failure, held while always-run steps
    // still execute; constructed into StepsError at the end so
    // `completed` carries every step that ran.
    let mut first_failure: Option<StepsError> = None;

    for (index, step) in steps.iter().enumerate() {
        if first_failure.is_some() && !step.always_run {
            continue;
        }
        if stage_timer.as_ref().map(|(stage, _)| *stage) != Some(step.stage) {
            // Dropping the previous guard records that stage segment.
            stage_timer = Some((step.stage, metrics.timer(&stage_metric(step.stage))));
        }
        let timeout = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if timeout == Some(Duration::ZERO) {
            let became_primary = first_failure.is_none();
            if became_primary {
                metrics.increment(&format!("step.{}.timed_out", step.stage.name()));
            }
            if became_primary {
                first_failure = Some(StepsError::StepFailed {
                    step_id: step.id.clone(),
                    stage: step.stage,
                    phase: step.phase,
                    exit_code: None,
                    signal: None,
                    output: String::new(),
                    timed_out: true,
                    completed: Vec::new(),
                });
            }
            // Deadline expired: always-run steps get no time
            // either; record every remaining always-run step
            // so the verdict shows the wrapup never ran, then
            // stop.
            if first_failure.is_some() {
                // The step that just became the primary failure
                // is not also a completed wrapup; with an
                // earlier failure it is one.
                let start = if became_primary { index + 1 } else { index };
                for remaining in &steps[start..] {
                    if remaining.always_run {
                        metrics.increment(&format!("step.{}.timed_out", remaining.stage.name()));
                        completed.push(StepReport {
                            id: remaining.id.clone(),
                            stage: remaining.stage,
                            phase: remaining.phase,
                            exit_code: None,
                            signal: None,
                            output: String::new(),
                            timed_out: true,
                            error: None,
                            duration: Duration::ZERO,
                            allowed_failure: remaining.allow_failure,
                        });
                    }
                }
            }
            break;
        }
        let step_started = Instant::now();
        let outcome = match executor.run_step(step, timeout) {
            Ok(outcome) => outcome,
            Err(error) => {
                metrics.increment(&format!("step.{}.executor_failed", step.stage.name()));
                if step.allow_failure || first_failure.is_some() {
                    if step.allow_failure {
                        metrics.increment(&format!("step.{}.failed_allowed", step.stage.name()));
                    }
                    completed.push(StepReport {
                        id: step.id.clone(),
                        stage: step.stage,
                        phase: step.phase,
                        exit_code: None,
                        signal: None,
                        output: String::new(),
                        timed_out: false,
                        error: Some(error),
                        duration: step_started.elapsed(),
                        allowed_failure: step.allow_failure,
                    });
                    continue;
                }
                first_failure = Some(StepsError::ExecutorFailed {
                    step_id: step.id.clone(),
                    stage: step.stage,
                    phase: step.phase,
                    error,
                    completed: Vec::new(),
                });
                continue;
            }
        };
        let duration = step_started.elapsed();
        if outcome.success() {
            metrics.increment(&format!("step.{}.ok", step.stage.name()));
            completed.push(StepReport {
                id: step.id.clone(),
                stage: step.stage,
                phase: step.phase,
                exit_code: outcome.exit_code,
                signal: outcome.signal,
                output: outcome.output,
                timed_out: false,
                error: None,
                duration,
                allowed_failure: false,
            });
        } else if (step.allow_failure && !outcome.timed_out) || first_failure.is_some() {
            if outcome.timed_out {
                metrics.increment(&format!("step.{}.timed_out", step.stage.name()));
            } else if step.allow_failure {
                metrics.increment(&format!("step.{}.failed_allowed", step.stage.name()));
            } else {
                // Post-failure always-run outcome counts too;
                // the original failure stays primary.
                metrics.increment(&format!("step.{}.failed", step.stage.name()));
            }
            completed.push(StepReport {
                id: step.id.clone(),
                stage: step.stage,
                phase: step.phase,
                exit_code: outcome.exit_code,
                signal: outcome.signal,
                output: outcome.output,
                timed_out: outcome.timed_out,
                error: None,
                duration,
                allowed_failure: step.allow_failure,
            });
        } else {
            metrics.increment(&format!(
                "step.{}.{}",
                step.stage.name(),
                if outcome.timed_out {
                    "timed_out"
                } else {
                    "failed"
                }
            ));
            if first_failure.is_none() {
                first_failure = Some(StepsError::StepFailed {
                    step_id: step.id.clone(),
                    stage: step.stage,
                    phase: step.phase,
                    exit_code: outcome.exit_code,
                    signal: outcome.signal,
                    output: outcome.output,
                    timed_out: outcome.timed_out,
                    completed: Vec::new(),
                });
            }
        }
    }

    drop(stage_timer);
    match first_failure {
        Some(StepsError::StepFailed {
            step_id,
            stage,
            phase,
            exit_code,
            signal,
            output,
            timed_out,
            ..
        }) => Err(StepsError::StepFailed {
            step_id,
            stage,
            phase,
            exit_code,
            signal,
            output,
            timed_out,
            completed,
        }),
        Some(StepsError::ExecutorFailed {
            step_id,
            stage,
            phase,
            error,
            ..
        }) => Err(StepsError::ExecutorFailed {
            step_id,
            stage,
            phase,
            error,
            completed,
        }),
        None => Ok(StepsReport {
            steps: completed,
            duration: started.elapsed(),
        }),
    }
}

/// Execute an install plan. See [`execute_steps`].
pub fn execute_plan(
    plan: &InstallPlan,
    executor: &mut dyn StepExecutor,
    metrics: &Arc<Metrics>,
) -> Result<StepsReport, StepsError> {
    execute_steps(plan.steps(), executor, metrics, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(id: &str, phase: InstallPhase) -> Step {
        Step::install(
            id,
            phase,
            BuildCommand::new("install-tool", vec![id.to_owned()]).unwrap(),
        )
    }

    struct ScriptedExecutor {
        outcomes: std::collections::VecDeque<Result<StepOutcome, ExecutorError>>,
        delays: std::collections::VecDeque<Duration>,
        ran: Vec<String>,
    }

    impl ScriptedExecutor {
        fn new(outcomes: Vec<Result<StepOutcome, ExecutorError>>) -> Self {
            Self {
                outcomes: outcomes.into(),
                delays: std::collections::VecDeque::new(),
                ran: Vec::new(),
            }
        }

        fn with_delays(
            outcomes: Vec<Result<StepOutcome, ExecutorError>>,
            delays: Vec<Duration>,
        ) -> Self {
            Self {
                outcomes: outcomes.into(),
                delays: delays.into(),
                ran: Vec::new(),
            }
        }
    }

    impl StepExecutor for ScriptedExecutor {
        fn run_step(
            &mut self,
            step: &Step,
            _timeout: Option<Duration>,
        ) -> Result<StepOutcome, ExecutorError> {
            self.ran.push(step.id.clone());
            if let Some(delay) = self.delays.pop_front() {
                std::thread::sleep(delay);
            }
            self.outcomes
                .pop_front()
                .unwrap_or(Ok(StepOutcome::exited(0)))
        }
    }

    fn counter(metrics: &Arc<Metrics>, name: &str) -> u64 {
        metrics
            .snapshot()
            .iter()
            .find(|metric| metric.name == name)
            .map(|metric| metric.counter.count)
            .unwrap_or(0)
    }

    #[test]
    fn bounded_step_output_keeps_exact_output_at_the_bound() {
        let mut capture = BoundedStepOutput::new();
        capture.push(b"head");
        capture.push(b"tail");
        assert_eq!(capture.finish(), b"headtail");
        let mut capture = BoundedStepOutput::new();
        capture.push(&vec![b'x'; MAX_STEP_OUTPUT_BYTES]);
        let finished = capture.finish();
        assert_eq!(finished.len(), MAX_STEP_OUTPUT_BYTES);
        assert!(!String::from_utf8_lossy(&finished).contains("truncated"));
    }

    #[test]
    fn bounded_step_output_drops_the_middle_and_names_it() {
        // One byte past the bound drops exactly that byte
        // from the middle; a large spew retains the first
        // and last halves with the dropped count named,
        // chunked or in one push alike.
        let mut capture = BoundedStepOutput::new();
        capture.push(&vec![b'x'; MAX_STEP_OUTPUT_BYTES + 1]);
        let finished = String::from_utf8_lossy(&capture.finish()).into_owned();
        assert!(finished.contains("dropped 1 bytes"), "{finished:.80}");
        for chunked in [false, true] {
            let mut capture = BoundedStepOutput::new();
            let spew = {
                let mut spew = b"HEAD".to_vec();
                spew.extend(vec![b'x'; 3 * MAX_STEP_OUTPUT_BYTES]);
                spew.extend_from_slice(b"TAIL");
                spew
            };
            if chunked {
                for chunk in spew.chunks(8192) {
                    capture.push(chunk);
                }
            } else {
                capture.push(&spew);
            }
            let finished = capture.finish();
            assert!(
                finished.len() <= MAX_STEP_OUTPUT_BYTES + 256,
                "{} bytes retained",
                finished.len()
            );
            let text = String::from_utf8_lossy(&finished);
            assert!(text.starts_with("HEAD"), "head retained");
            assert!(text.ends_with("TAIL"), "tail retained");
            let dropped = spew.len() - MAX_STEP_OUTPUT_BYTES;
            assert!(
                text.contains(&format!("dropped {dropped} bytes")),
                "marker names {dropped} dropped bytes"
            );
        }
    }

    #[test]
    fn effective_workdir_none_is_root_and_some_is_kept() {
        let install = step("install", InstallPhase::Bulk);
        assert_eq!(install.workdir, None);
        assert_eq!(install.effective_workdir().as_str(), "/");
        let build = Step::build(
            "build",
            BuildCommand::new("build-tool", Vec::new()).unwrap(),
        );
        assert_eq!(build.effective_workdir().as_str(), "/");
        let explicit = install.with_workdir(PosixPath::new("/home/abuild/src").unwrap());
        assert_eq!(explicit.effective_workdir().as_str(), "/home/abuild/src");
    }

    #[test]
    fn always_run_step_runs_after_failure_and_first_failure_wins() {
        let metrics = Metrics::new();
        let steps = vec![
            step("build", InstallPhase::Bulk),
            step("skipped", InstallPhase::Bulk),
            step("wrapup", InstallPhase::Finalize).with_always_run(true),
        ];
        let mut executor =
            ScriptedExecutor::new(vec![Ok(StepOutcome::exited(1)), Ok(StepOutcome::exited(0))]);
        let error = execute_steps(&steps, &mut executor, &metrics, None).unwrap_err();
        assert_eq!(executor.ran, ["build", "wrapup"]);
        assert_eq!(error.step_id(), "build");
        let completed: Vec<&str> = error.completed().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(completed, ["wrapup"]);
    }

    #[test]
    fn always_run_failure_is_recorded_not_reported() {
        let metrics = Metrics::new();
        let steps = vec![
            step("build", InstallPhase::Bulk),
            step("wrapup", InstallPhase::Finalize).with_always_run(true),
        ];
        let mut executor =
            ScriptedExecutor::new(vec![Ok(StepOutcome::exited(2)), Ok(StepOutcome::exited(3))]);
        let error = execute_steps(&steps, &mut executor, &metrics, None).unwrap_err();
        assert_eq!(error.step_id(), "build");
        assert_eq!(error.completed().len(), 1);
        assert!(!error.completed()[0].allowed_failure);
        assert_eq!(error.completed()[0].exit_code, Some(3));
    }

    #[test]
    fn deadline_on_always_run_step_records_it_once() {
        // Deadline first expires on the wrapup: it becomes the
        // primary failure and is not repeated in completed.
        let metrics = Metrics::new();
        let steps = vec![step("wrapup", InstallPhase::Finalize).with_always_run(true)];
        let mut executor = ScriptedExecutor::new(vec![]);
        let error = execute_steps(
            &steps,
            &mut executor,
            &metrics,
            Some(Instant::now() - Duration::from_secs(1)),
        )
        .unwrap_err();
        assert_eq!(error.step_id(), "wrapup");
        assert!(error.completed().is_empty(), "{error:?}");
        assert!(executor.ran.is_empty());
        // With an earlier failure the skipped wrapup is a
        // completed timed-out record.
        let steps = vec![
            step("build", InstallPhase::Bulk),
            step("wrapup", InstallPhase::Finalize).with_always_run(true),
        ];
        // Controlled deadline: the build runs past it and
        // fails, so the expired-deadline branch is reached
        // with a prior failure. The build error stays primary
        // and the unexecuted wrapup is recorded exactly once
        // as timed out.
        let metrics = Metrics::new();
        let mut executor = ScriptedExecutor::with_delays(
            vec![Ok(StepOutcome::exited(1))],
            vec![Duration::from_millis(350)],
        );
        let error = execute_steps(
            &steps,
            &mut executor,
            &metrics,
            Some(Instant::now() + Duration::from_millis(200)),
        )
        .unwrap_err();
        assert_eq!(error.step_id(), "build");
        assert_eq!(executor.ran, ["build"]);
        assert_eq!(error.completed().len(), 1, "{error:?}");
        assert_eq!(error.completed()[0].id, "wrapup");
        assert!(error.completed()[0].timed_out);
        assert_eq!(counter(&metrics, "step.install.timed_out"), 1);
    }

    #[test]
    fn post_failure_wrapup_failure_counts() {
        let metrics = Metrics::new();
        let steps = vec![
            step("build", InstallPhase::Bulk),
            step("wrapup", InstallPhase::Finalize).with_always_run(true),
        ];
        let mut executor =
            ScriptedExecutor::new(vec![Ok(StepOutcome::exited(2)), Ok(StepOutcome::exited(3))]);
        let error = execute_steps(&steps, &mut executor, &metrics, None).unwrap_err();
        assert_eq!(error.step_id(), "build");
        assert_eq!(counter(&metrics, "step.install.failed"), 2);
        // Timed-out wrapup counts as timed out, not failed.
        let metrics = Metrics::new();
        let mut executor = ScriptedExecutor::new(vec![
            Ok(StepOutcome::exited(2)),
            Ok(StepOutcome {
                exit_code: None,
                timed_out: true,
                ..StepOutcome::default()
            }),
        ]);
        let error = execute_steps(&steps, &mut executor, &metrics, None).unwrap_err();
        assert_eq!(error.step_id(), "build");
        assert_eq!(counter(&metrics, "step.install.failed"), 1);
        assert_eq!(counter(&metrics, "step.install.timed_out"), 1);
    }

    #[test]
    fn plan_validation_rejects_duplicates_order_and_env() {
        assert!(matches!(
            InstallPlan::new(vec![
                step("bulk", InstallPhase::Bulk),
                step("bulk", InstallPhase::Scriptlet),
            ]),
            Err(PlanError::DuplicateStepId(_))
        ));
        assert!(matches!(
            InstallPlan::new(vec![
                step("scriptlets", InstallPhase::Scriptlet),
                step("bulk", InstallPhase::Bulk),
            ]),
            Err(PlanError::PhaseOutOfOrder { .. })
        ));
        assert!(matches!(
            InstallPlan::new(vec![step("bad id", InstallPhase::Bulk)]),
            Err(PlanError::InvalidStepId(_))
        ));
        assert!(matches!(
            InstallPlan::new(vec![
                step("bulk", InstallPhase::Bulk)
                    .with_env(BTreeMap::from([("1BAD".to_owned(), "x".into())])),
            ]),
            Err(PlanError::InvalidEnv { .. })
        ));
    }

    #[test]
    fn plan_validation_rejects_stage_phase_mismatch() {
        let mut mismatched = step("bulk", InstallPhase::Bulk);
        mismatched.stage = Stage::Build;
        assert!(matches!(
            InstallPlan::new(vec![mismatched]),
            Err(PlanError::StagePhaseMismatch { .. })
        ));
    }

    #[test]
    fn phases_map_to_stages() {
        assert_eq!(InstallPhase::Prepare.stage(), Stage::Init);
        assert_eq!(InstallPhase::Bulk.stage(), Stage::Install);
        assert_eq!(InstallPhase::Scriptlet.stage(), Stage::Scriptlet);
        assert_eq!(InstallPhase::Finalize.stage(), Stage::Install);
    }

    #[test]
    fn execute_plan_runs_in_order_and_records_metrics() {
        let plan = InstallPlan::new(vec![
            step("prepare", InstallPhase::Prepare),
            step("bulk", InstallPhase::Bulk),
            step("scriptlets", InstallPhase::Scriptlet),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![]);
        let metrics = Metrics::new();
        let report = execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert_eq!(
            executor.ran,
            vec!["prepare", "bulk", "scriptlets", "finalize"]
        );
        assert_eq!(report.steps.len(), 4);
        assert!(report.steps.iter().all(|step| !step.allowed_failure));
        assert_eq!(counter(&metrics, "step.install.ok"), 2);
        assert_eq!(counter(&metrics, "step.scriptlet.ok"), 1);
        // Prepare, bulk+finalize share the install stage timer with
        // the scriptlet phase between them: three timer records.
        assert_eq!(counter(&metrics, "stage.init"), 1);
        assert_eq!(counter(&metrics, "stage.install"), 2);
        assert_eq!(counter(&metrics, "stage.scriptlet"), 1);
    }

    #[test]
    fn empty_plan_installs_nothing_successfully() {
        let plan = InstallPlan::new(vec![]).unwrap();
        assert!(plan.is_empty());
        let mut executor = ScriptedExecutor::new(vec![]);
        let metrics = Metrics::new();
        let report = execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert!(report.steps.is_empty());
    }

    #[test]
    fn step_failure_is_typed_and_stops_the_plan() {
        let plan = InstallPlan::new(vec![
            step("bulk", InstallPhase::Bulk),
            step("scriptlets", InstallPhase::Scriptlet),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![
            Ok(StepOutcome::exited(0)),
            Ok(StepOutcome {
                exit_code: None,
                signal: Some(9),
                ..StepOutcome::default()
            }),
        ]);
        let metrics = Metrics::new();
        let error = execute_plan(&plan, &mut executor, &metrics).unwrap_err();
        assert_eq!(executor.ran, vec!["bulk", "scriptlets"]);
        assert_eq!(error.step_id(), "scriptlets");
        assert_eq!(error.phase(), Some(InstallPhase::Scriptlet));
        assert_eq!(error.stage(), Stage::Scriptlet);
        assert_eq!(error.completed().len(), 1);
        assert_eq!(error.completed()[0].id, "bulk");
        assert!(matches!(
            error,
            StepsError::StepFailed {
                exit_code: None,
                signal: Some(9),
                ..
            }
        ));
        assert_eq!(counter(&metrics, "step.scriptlet.failed"), 1);
        // The failing phase still records its stage timer.
        assert_eq!(counter(&metrics, "stage.scriptlet"), 1);
    }

    #[test]
    fn executor_failure_is_typed_with_completed_steps() {
        let plan = InstallPlan::new(vec![
            step("bulk", InstallPhase::Bulk),
            step("scriptlets", InstallPhase::Scriptlet),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![
            Ok(StepOutcome::exited(0)),
            Err(ExecutorError::spawn("engine not found".to_owned())),
        ]);
        let metrics = Metrics::new();
        let error = execute_plan(&plan, &mut executor, &metrics).unwrap_err();
        assert_eq!(error.stage(), Stage::Scriptlet);
        assert_eq!(error.completed().len(), 1);
        assert!(matches!(
            error,
            StepsError::ExecutorFailed {
                error: ExecutorError {
                    kind: ExecutorErrorKind::Spawn,
                    ..
                },
                ..
            }
        ));
        assert_eq!(counter(&metrics, "step.scriptlet.executor_failed"), 1);
    }

    #[test]
    fn adjacent_install_phases_share_one_stage_timer() {
        let plan = InstallPlan::new(vec![
            step("bulk", InstallPhase::Bulk),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![]);
        let metrics = Metrics::new();
        execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert_eq!(counter(&metrics, "stage.install"), 1);
    }

    #[test]
    fn allowed_executor_failure_is_recorded_and_execution_continues() {
        let plan = InstallPlan::new(vec![
            step("optional", InstallPhase::Scriptlet).with_allow_failure(true),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![
            Err(ExecutorError::spawn("engine not found".to_owned())),
            Ok(StepOutcome::exited(0)),
        ]);
        let metrics = Metrics::new();
        let report = execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert_eq!(executor.ran, ["optional", "finalize"]);
        assert_eq!(report.steps.len(), 2);
        assert!(report.steps[0].allowed_failure);
        assert_eq!(report.steps[0].exit_code, None);
        assert_eq!(report.steps[0].signal, None);
        assert_eq!(
            report.steps[0].error,
            Some(ExecutorError::spawn("engine not found".to_owned()))
        );
        assert_eq!(report.steps[1].error, None);
        assert_eq!(counter(&metrics, "step.scriptlet.executor_failed"), 1);
        assert_eq!(counter(&metrics, "step.scriptlet.failed_allowed"), 1);
    }

    #[test]
    fn allowed_failure_is_recorded_and_execution_continues() {
        let plan = InstallPlan::new(vec![
            step("bulk", InstallPhase::Bulk),
            step("optional", InstallPhase::Scriptlet).with_allow_failure(true),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![
            Ok(StepOutcome::exited(0)),
            Ok(StepOutcome::exited(1)),
            Ok(StepOutcome::exited(0)),
        ]);
        let metrics = Metrics::new();
        let report = execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert_eq!(report.steps.len(), 3);
        assert!(report.steps[1].allowed_failure);
        assert_eq!(report.steps[1].exit_code, Some(1));
        assert_eq!(counter(&metrics, "step.scriptlet.failed_allowed"), 1);
    }

    #[test]
    fn phase_names_are_stable() {
        assert_eq!(InstallPhase::Prepare.name(), "prepare");
        assert_eq!(InstallPhase::Bulk.name(), "bulk");
        assert_eq!(InstallPhase::Scriptlet.name(), "scriptlet");
        assert_eq!(InstallPhase::Finalize.name(), "finalize");
    }

    #[test]
    fn nonempty_plan_is_not_empty() {
        let plan = InstallPlan::new(vec![step("bulk", InstallPhase::Bulk)]).unwrap();
        assert!(!plan.is_empty());
        assert_eq!(plan.steps().len(), 1);
    }

    #[test]
    fn validate_steps_rejects_bad_ids_duplicates_and_env() {
        assert!(validate_steps(&[]).is_ok());
        assert!(validate_steps(&[step("bulk", InstallPhase::Bulk)]).is_ok());
        assert_eq!(
            validate_steps(&[step("", InstallPhase::Bulk)]),
            Err(PlanError::InvalidStepId(String::new()))
        );
        // Hyphen, underscore and dot are the allowed punctuation.
        assert!(validate_steps(&[step("a-b_c.d9", InstallPhase::Bulk)]).is_ok());
        assert_eq!(
            validate_steps(&[step("bad id", InstallPhase::Bulk)]),
            Err(PlanError::InvalidStepId("bad id".into()))
        );
        assert_eq!(
            validate_steps(&[
                step("bulk", InstallPhase::Bulk),
                step("bulk", InstallPhase::Scriptlet),
            ]),
            Err(PlanError::DuplicateStepId("bulk".into()))
        );
        assert_eq!(
            validate_steps(&[step("bulk", InstallPhase::Bulk)
                .with_env(BTreeMap::from([("1BAD".to_owned(), "x".into())]))]),
            Err(PlanError::InvalidEnv {
                step_id: "bulk".into(),
                detail: "invalid environment key \"1BAD\"".into(),
            })
        );
    }

    #[test]
    fn validate_steps_refuses_bad_output_capture_shapes() {
        // Build steps validate through validate_steps, so
        // the capture declaration judges there too: the
        // root itself as the file and frame text carrying
        // a carriage return refuse before any executor.
        for capture in [
            OutputCapture::new(PosixPath::root()),
            OutputCapture::new(PosixPath::new("/OTHER/rpmlint.log").unwrap())
                .with_frame("header\r\n", "\n"),
            OutputCapture::new(PosixPath::new("/OTHER/rpmlint.log").unwrap())
                .with_missing_program_note("note\0\n"),
        ] {
            let step = Step::build("rpmlint", BuildCommand::new("tool", vec![]).unwrap())
                .with_output_capture(capture);
            let error = validate_steps(&[step]).unwrap_err();
            assert!(error.to_string().contains("output capture"), "{error}");
        }
        let step = Step::build("rpmlint", BuildCommand::new("tool", vec![]).unwrap())
            .with_output_capture(OutputCapture::new(
                PosixPath::new("/OTHER/rpmlint.log").unwrap(),
            ));
        assert!(validate_steps(&[step]).is_ok());
    }

    #[test]
    fn host_step_refuses_root_bound_combinations() {
        // A host step runs outside the prepared root; the
        // root-bound declarations (install phase, login
        // shell, nested user namespace, sys-chroot) have no
        // host meaning and refuse instead of being dropped.
        let host = Step::build("sbom", BuildCommand::new("tool", vec![]).unwrap()).with_host(true);
        assert!(host.host);
        assert!(validate_steps(&[host]).is_ok());
        for step in [
            step("bulk", InstallPhase::Bulk).with_host(true),
            Step::build("sbom", BuildCommand::new("tool", vec![]).unwrap())
                .with_host(true)
                .with_login_shell(true),
            Step::build("sbom", BuildCommand::new("tool", vec![]).unwrap())
                .with_host(true)
                .with_nested_userns(true),
            Step::build("sbom", BuildCommand::new("tool", vec![]).unwrap())
                .with_host(true)
                .with_sys_chroot(true),
            Step::build("tar", BuildCommand::new("tar", vec![]).unwrap())
                .with_host(true)
                .with_normalize_tar_xattrs(PosixPath::new("/OTHER/preinstallimage.tar").unwrap()),
        ] {
            let error = validate_steps(&[step]).unwrap_err();
            assert!(error.to_string().contains("host"), "{error}");
        }
        assert!(InstallPlan::new(vec![step("bulk", InstallPhase::Bulk).with_host(true)]).is_err());
    }

    #[test]
    fn normalize_tar_step_refuses_shapes_with_no_archive() {
        // The ordering declaration names a build step's
        // archive below the root; an install phase and
        // the root itself name no archive and refuse.
        let archive = PosixPath::new("/OTHER/preinstallimage.tar").unwrap();
        let tar = Step::build("tar", BuildCommand::new("tar", vec![]).unwrap())
            .with_normalize_tar_xattrs(archive.clone());
        assert!(validate_steps(&[tar]).is_ok());
        for step in [
            step("bulk", InstallPhase::Bulk).with_normalize_tar_xattrs(archive),
            Step::build("tar", BuildCommand::new("tar", vec![]).unwrap())
                .with_normalize_tar_xattrs(PosixPath::root()),
        ] {
            let error = validate_steps(&[step]).unwrap_err();
            assert!(error.to_string().contains("tar xattr ordering"), "{error}");
        }
    }

    #[test]
    fn normalize_step_tar_xattrs_orders_only_after_success() {
        // The executor ordering runs only on a
        // successful command: a failed tar step leaves
        // its partial archive untouched, and a step
        // without the declaration never rewrites.
        use crate::tar_xattr::tests::{archive, member, record};
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-install-normalize-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("OTHER")).unwrap();
        let unsorted = archive(&[
            member(
                "PaxHeaders/a",
                b'x',
                &[
                    record("SCHILY.xattr.user.b", b"2"),
                    record("SCHILY.xattr.user.a", b"1"),
                ]
                .concat(),
            ),
            member("a", b'0', b"a"),
        ]);
        let path = dir.join("OTHER/preinstallimage.tar");
        let step = Step::build("tar", BuildCommand::new("tar", vec![]).unwrap())
            .with_normalize_tar_xattrs(PosixPath::new("/OTHER/preinstallimage.tar").unwrap());
        std::fs::write(&path, &unsorted).unwrap();
        let failed = StepOutcome {
            exit_code: Some(1),
            ..Default::default()
        };
        normalize_step_tar_xattrs(&step, &failed, &dir).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), unsorted);
        let succeeded = StepOutcome {
            exit_code: Some(0),
            ..Default::default()
        };
        normalize_step_tar_xattrs(&step, &succeeded, &dir).unwrap();
        let sorted = std::fs::read(&path).unwrap();
        assert_ne!(sorted, unsorted);
        let position = |needle: &[u8]| {
            sorted
                .windows(needle.len())
                .position(|window| window == needle)
                .unwrap()
        };
        assert!(
            position(b"SCHILY.xattr.user.a=") < position(b"SCHILY.xattr.user.b="),
            "xattr records sort by keyword"
        );
        // No declaration: even a malformed archive is
        // not the executor's to judge.
        std::fs::write(&path, b"not a tar").unwrap();
        let plain = Step::build("tar", BuildCommand::new("tar", vec![]).unwrap());
        normalize_step_tar_xattrs(&plain, &succeeded, &dir).unwrap();
        // Declared and successful, a malformed archive
        // is an executor error naming the step.
        let error = normalize_step_tar_xattrs(&step, &succeeded, &dir).unwrap_err();
        assert!(error.message.contains("tar xattr ordering"), "{error}");
        // A host or install-phase step carrying the
        // root-bound declaration never has its archive
        // sorted, whatever executor reaches here.
        std::fs::write(&path, &unsorted).unwrap();
        for invalid in [
            step.clone().with_host(true),
            crate::install::Step {
                phase: Some(InstallPhase::Bulk),
                ..step.clone()
            },
        ] {
            let error = normalize_step_tar_xattrs(&invalid, &succeeded, &dir).unwrap_err();
            assert!(error.message.contains("tar xattr ordering"), "{error}");
            assert_eq!(std::fs::read(&path).unwrap(), unsorted);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn normalize_step_tar_xattrs_refuses_symlinked_parent() {
        // Only the archive itself being plain is not
        // enough: a symlinked intermediate component
        // resolves inside the root for the chrooted or
        // container step but on the host here, so sorting
        // through it would rewrite a file outside the
        // root. The outside archive stays untouched.
        use crate::tar_xattr::tests::{archive, member, record};
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-install-normalize-link-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let root = dir.join("root");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let unsorted = archive(&[
            member(
                "PaxHeaders/a",
                b'x',
                &[
                    record("SCHILY.xattr.user.b", b"2"),
                    record("SCHILY.xattr.user.a", b"1"),
                ]
                .concat(),
            ),
            member("a", b'0', b"a"),
        ]);
        std::fs::write(outside.join("preinstallimage.tar"), &unsorted).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("OTHER")).unwrap();
        let step = Step::build("tar", BuildCommand::new("tar", vec![]).unwrap())
            .with_normalize_tar_xattrs(PosixPath::new("/OTHER/preinstallimage.tar").unwrap());
        let succeeded = StepOutcome {
            exit_code: Some(0),
            ..Default::default()
        };
        let error = normalize_step_tar_xattrs(&step, &succeeded, &root).unwrap_err();
        assert!(error.message.contains("symlink"), "{error}");
        assert_eq!(
            std::fs::read(outside.join("preinstallimage.tar")).unwrap(),
            unsorted
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn capture_step(epoch: &str, epoch_mtime: &str) -> Step {
        let mut env = BTreeMap::new();
        if !epoch.is_empty() {
            env.insert("SOURCE_DATE_EPOCH".to_owned(), StepText::literal(epoch));
        }
        if !epoch_mtime.is_empty() {
            env.insert(
                "SOURCE_DATE_EPOCH_MTIME".to_owned(),
                StepText::literal(epoch_mtime),
            );
        }
        Step::build(
            "rpmlint",
            BuildCommand::new("/usr/bin/rpmcrab", vec!["--info".to_owned()]).unwrap(),
        )
        .with_env(env)
        .with_output_capture(
            OutputCapture::new(PosixPath::new("/OTHER/rpmlint.log").unwrap())
                .with_frame("\nRPMLINT report:\n===============\n", "\n")
                .with_missing_program_note(
                    "rpmcrab not installed in build root; skipping rpmcrab\n",
                ),
        )
    }

    #[cfg(unix)]
    fn capture_root(case: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "buildcrab-install-capture-{case}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("OTHER")).unwrap();
        root
    }

    #[cfg(unix)]
    fn prepared_capture(step: &Step, root: &std::path::Path) -> Box<PreparedOutputCapture> {
        match prepare_output_capture(step, root) {
            CapturePreparation::Ready(capture) => capture,
            CapturePreparation::Refused(outcome) => {
                panic!("capture refused: {}", outcome.output)
            }
            CapturePreparation::None => panic!("capture not declared"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn output_capture_publishes_pinned_report_and_preserves_verdict() {
        use std::os::unix::fs::PermissionsExt;
        let root = capture_root("publish");
        let log = root.join("OTHER/rpmlint.log");
        std::fs::write(&log, "stale\n").unwrap();
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).unwrap();
        // A lint failure publishes its report, framed for
        // the build log, with canonical mode and the epoch
        // mtime clamp; the verdict is preserved.
        let capture = prepared_capture(&capture_step("1765972800", "1765972801"), &root);
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(64),
            output: "demo.rpm: E: bad\n".to_owned(),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(64));
        assert_eq!(
            outcome.output,
            "\nRPMLINT report:\n===============\ndemo.rpm: E: bad\n\n"
        );
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "demo.rpm: E: bad\n");
        let metadata = std::fs::metadata(&log).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o644);
        assert_eq!(
            metadata
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            1_765_972_801
        );
        // Epoch alone derives the epoch+1 clamp; leading
        // zeros are decimal, never octal.
        for (epoch, mtime) in [
            ("1765972800", 1_765_972_801),
            ("010", 11),
            ("08", 9),
            ("0", 1),
            ("000", 1),
        ] {
            let capture = prepared_capture(&capture_step(epoch, ""), &root);
            let outcome = capture.publish(StepOutcome::exited(0));
            assert_eq!(outcome.exit_code, Some(0), "{epoch}");
            assert_eq!(
                std::fs::metadata(&log)
                    .unwrap()
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                mtime,
                "{epoch}"
            );
        }
        // An all-zeros mtime clamp is zero itself, not an
        // out-of-range refusal.
        let capture = prepared_capture(&capture_step("", "000"), &root);
        let outcome = capture.publish(StepOutcome::exited(0));
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            std::fs::metadata(&log)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            0
        );
        // The absent-program note publishes unframed and
        // succeeds.
        let capture = prepared_capture(&capture_step("", ""), &root);
        let outcome = capture.missing_program_outcome().expect("note declared");
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(
            outcome.output,
            "rpmcrab not installed in build root; skipping rpmcrab\n"
        );
        assert_eq!(std::fs::read_to_string(&log).unwrap(), outcome.output);
        // Declared static content publishes and succeeds
        // without running the program.
        let static_step = capture_step("", "").with_output_capture(
            OutputCapture::new(PosixPath::new("/OTHER/rpmlint.log").unwrap())
                .with_static_content("no binary packages to lint\n"),
        );
        let capture = prepared_capture(&static_step, &root);
        let outcome = capture.static_content_outcome().expect("static declared");
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "no binary packages to lint\n"
        );
        // A timed-out step publishes nothing.
        std::fs::remove_file(&log).unwrap();
        let capture = prepared_capture(&capture_step("", ""), &root);
        let outcome = capture.publish(StepOutcome {
            timed_out: true,
            output: "partial\n".to_owned(),
            ..Default::default()
        });
        assert!(outcome.timed_out);
        assert!(!log.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn output_capture_refuses_bad_epoch_and_symlink_before_writing() {
        let root = capture_root("refuse");
        let log = root.join("OTHER/rpmlint.log");
        std::fs::write(&log, "stale\n").unwrap();
        for (epoch, epoch_mtime) in [
            ("notanepoch", ""),
            ("notanepoch", "1765972801"),
            ("1765972800", "08x"),
            ("99999999999", ""),
        ] {
            match prepare_output_capture(&capture_step(epoch, epoch_mtime), &root) {
                CapturePreparation::Refused(outcome) => {
                    assert_eq!(outcome.exit_code, Some(1), "{epoch}");
                    assert!(
                        outcome.output.contains("SOURCE_DATE_EPOCH"),
                        "{}",
                        outcome.output
                    );
                }
                _ => panic!("bad epoch {epoch:?} must refuse"),
            }
            assert_eq!(std::fs::read_to_string(&log).unwrap(), "stale\n");
        }
        // A symlinked or non-regular pre-existing log is
        // never written through.
        std::fs::remove_file(&log).unwrap();
        let target = root.join("OTHER/target.log");
        std::fs::write(&target, "stale\n").unwrap();
        std::os::unix::fs::symlink(&target, &log).unwrap();
        match prepare_output_capture(&capture_step("", ""), &root) {
            CapturePreparation::Refused(outcome) => {
                assert!(outcome.output.contains("symlink"), "{}", outcome.output);
            }
            _ => panic!("symlinked log must refuse"),
        }
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "stale\n");
        std::fs::remove_file(&log).unwrap();
        std::fs::create_dir(&log).unwrap();
        match prepare_output_capture(&capture_step("", ""), &root) {
            CapturePreparation::Refused(outcome) => {
                assert!(
                    outcome.output.contains("not a regular file"),
                    "{}",
                    outcome.output
                );
            }
            _ => panic!("directory log must refuse"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn output_capture_publish_binds_validated_parent() {
        let root = capture_root("parent");
        let log = root.join("OTHER/rpmlint.log");
        // A symlink planted at the log while the step runs
        // is replaced as a link, never written through.
        let capture = prepared_capture(&capture_step("", ""), &root);
        let target = root.join("target.log");
        std::fs::write(&target, "stale\n").unwrap();
        std::os::unix::fs::symlink(&target, &log).unwrap();
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: "report\n".to_owned(),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "report\n");
        assert!(
            !std::fs::symlink_metadata(&log)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "stale\n");
        // A parent directory swapped while the step runs
        // refuses publication: the planted log in the new
        // directory is never removed or written.
        let capture = prepared_capture(&capture_step("", ""), &root);
        std::fs::rename(root.join("OTHER"), root.join("OTHER-moved")).unwrap();
        std::fs::create_dir(root.join("OTHER")).unwrap();
        std::fs::write(&log, "planted\n").unwrap();
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: "report\n".to_owned(),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(1), "{}", outcome.output);
        assert!(outcome.output.contains("changed"), "{}", outcome.output);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "planted\n");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn output_capture_publish_retries_a_stale_temp_name() {
        // A stale capture temp left by a crashed executor
        // (same pid reused) must not fail every later
        // publish: the exclusive create retries a fresh
        // counter value instead of refusing.
        let root = capture_root("stale-temp");
        let other = root.join("OTHER");
        for counter in 0..4096 {
            std::fs::write(
                other.join(format!(
                    ".rpmlint.log.capture-{}-{counter}",
                    std::process::id()
                )),
                "stale\n",
            )
            .unwrap();
        }
        let capture = prepared_capture(&capture_step("", ""), &root);
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: "report\n".to_owned(),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            std::fs::read_to_string(other.join("rpmlint.log")).unwrap(),
            "report\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_error_display_names_the_step_and_cause() {
        assert_eq!(
            PlanError::InvalidStepId("bad id".into()).to_string(),
            "invalid install step id \"bad id\""
        );
        assert_eq!(
            PlanError::DuplicateStepId("bulk".into()).to_string(),
            "duplicate install step id \"bulk\""
        );
        assert_eq!(
            PlanError::PhaseOutOfOrder {
                step_id: "bulk".into(),
                phase: InstallPhase::Bulk,
                previous: InstallPhase::Scriptlet,
            }
            .to_string(),
            "install step \"bulk\" is in phase bulk after scriptlet"
        );
        assert_eq!(
            PlanError::InvalidEnv {
                step_id: "bulk".into(),
                detail: "invalid environment key \"1BAD\"".into(),
            }
            .to_string(),
            "install step \"bulk\": invalid environment key \"1BAD\""
        );
        assert_eq!(
            PlanError::MissingPhase("bulk".into()).to_string(),
            "install step \"bulk\" carries no install phase"
        );
        assert_eq!(
            PlanError::StagePhaseMismatch {
                step_id: "bulk".into(),
                stage: Stage::Build,
                phase: InstallPhase::Bulk,
            }
            .to_string(),
            "install step \"bulk\" is in stage build but phase bulk runs in stage install"
        );
    }

    #[test]
    fn steps_error_display_names_the_step_stage_and_cause() {
        assert_eq!(
            StepsError::StepFailed {
                step_id: "scriptlets".into(),
                stage: Stage::Scriptlet,
                phase: Some(InstallPhase::Scriptlet),
                exit_code: None,
                signal: Some(9),
                output: String::new(),
                timed_out: false,
                completed: Vec::new(),
            }
            .to_string(),
            "step \"scriptlets\" (scriptlet) failed: \
             exit_code=None signal=Some(9) timed_out=false"
        );
        assert_eq!(
            StepsError::StepFailed {
                step_id: "bulk".into(),
                stage: Stage::Install,
                phase: Some(InstallPhase::Bulk),
                exit_code: Some(1),
                signal: None,
                output: String::new(),
                timed_out: true,
                completed: Vec::new(),
            }
            .to_string(),
            "step \"bulk\" (install) failed: \
             exit_code=Some(1) signal=None timed_out=true"
        );
        assert_eq!(
            StepsError::ExecutorFailed {
                step_id: "bulk".into(),
                stage: Stage::Install,
                phase: Some(InstallPhase::Bulk),
                error: ExecutorError::spawn("engine not found".into()),
                completed: Vec::new(),
            }
            .to_string(),
            "step \"bulk\" (install) could not run: \
             executor error (Spawn): engine not found"
        );
    }

    #[test]
    fn executor_error_display_names_the_kind_and_cause() {
        assert_eq!(
            ExecutorError::invocation("bad argv".into()).to_string(),
            "executor error (Invocation): bad argv"
        );
        assert_eq!(
            ExecutorError::unsupported("cannot clear groups".into()).to_string(),
            "executor error (Unsupported): cannot clear groups"
        );
        assert_eq!(
            ExecutorError::other("disk full".into()).to_string(),
            "executor error (Other): disk full"
        );
    }

    #[test]
    fn effective_command_wraps_only_login_shell_steps() {
        let plain = step("install", InstallPhase::Bulk);
        let command = plain.effective_command();
        assert_eq!(command.program(), "install-tool");
        assert_eq!(command.args(), ["install"]);
        let login = plain.with_login_shell(true).effective_command();
        assert_eq!(login.program(), "/bin/bash");
        assert_eq!(
            login.args(),
            [
                "-l",
                "-c",
                "exec \"$@\"",
                "buildcrab-login-shell",
                "install-tool",
                "install"
            ]
        );
    }
}
