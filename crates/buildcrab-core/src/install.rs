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
use crate::image_operation::ImageOperation;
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
/// the output for the build log, framed by `header` and
/// `footer` when declared; the file carries the output
/// alone. A step whose program is absent from the root
/// publishes the declared missing-program note instead
/// of failing to spawn: as a noted skip that succeeds,
/// or as an explicit failure, as the backend declares
/// for the distro it planned against. A program present
/// but broken (a dangling symlink, a non-regular or
/// non-executable file, a spawn failure) is never a
/// skip: it publishes an explicit broken-program note
/// and fails, in every executor alike. The step's full
/// stdout spools to a private file in the capture
/// directory while it runs, so the published report is
/// never the bounded head-and-tail retention the build
/// log keeps; stderr publishes after stdout. A declared
/// machine artifact publishes the raw stdout verbatim
/// beside the primary report, and a declared render
/// derives the primary report from that machine form
/// instead of publishing stdout as-is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputCapture {
    path: PosixPath,
    header: Option<String>,
    footer: Option<String>,
    missing_program: Option<MissingProgram>,
    machine_path: Option<PosixPath>,
    render: CaptureRender,
}

/// What a declared output capture does when the step
/// program is absent from the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MissingProgram {
    /// Publish the note and succeed: absence is a noted
    /// skip (an old distro carrying no such tool).
    Skip(String),
    /// Publish the note and fail: the root was
    /// provisioned to carry the program, so absence is a
    /// broken root, named as itself.
    Fail(String),
}

impl MissingProgram {
    pub fn note(&self) -> &str {
        match self {
            MissingProgram::Skip(note) | MissingProgram::Fail(note) => note,
        }
    }

    pub fn fails(&self) -> bool {
        matches!(self, MissingProgram::Fail(_))
    }
}

/// How the primary capture file derives from the step's
/// stdout.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CaptureRender {
    /// Stdout verbatim, stderr after it.
    #[default]
    Verbatim,
    /// Stdout is an rpmcrab `--format json` document:
    /// the machine artifact publishes it verbatim and
    /// the primary file renders the human report from
    /// its records and typed verdict summary (see
    /// [`render_rpmcrab_report`]).
    RpmcrabJson,
    /// Stdout is an rpmlint text report: the primary
    /// file carries it verbatim and the machine artifact
    /// records only rpmlint's exit verdict and a pointer
    /// to that log, naming `validator: rpmlint` (see
    /// [`rpmlint_machine_record`]). The report itself is
    /// never parsed or reinterpreted.
    RpmlintRecord,
}

impl CaptureRender {
    /// Whether `exit_code` is a judged lint verdict for
    /// this render: pass or findings, the exits whose
    /// evidence is the captured report itself. A capture
    /// problem beside a verdict exit fails the step with
    /// exit 1 instead of leaving the verdict standing
    /// over a lost report; a fatal tool exit already
    /// carries its verdict and keeps it. rpmlint's
    /// findings exits are 64 and 66, rpmcrab's is 64; a
    /// verbatim capture has no findings verdict, only
    /// success beside a lost report fails.
    fn verdict_exit(self, exit_code: Option<i32>) -> bool {
        match self {
            CaptureRender::RpmlintRecord => matches!(exit_code, Some(0 | 64 | 66)),
            CaptureRender::RpmcrabJson => matches!(exit_code, Some(0 | 64)),
            CaptureRender::Verbatim => matches!(exit_code, Some(0)),
        }
    }
}

/// The judged state of a step program where the step
/// would resolve it, shared by every executor so absent
/// and present-but-broken mean the same in each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramState {
    /// No candidate exists in any shape.
    Absent,
    /// A regular executable file (through a symlink
    /// when the candidate is one).
    Present,
    /// Present in a shape that cannot run, named.
    Broken(String),
}

/// Judge one program candidate path: absent only when
/// nothing is there; a dangling symlink, a non-regular
/// file, and a file with no execute bit are present
/// but broken, never absent. A candidate that cannot
/// be judged is broken naming the error, never a skip.
pub fn classify_program_path(path: &std::path::Path) -> ProgramState {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return ProgramState::Absent;
        }
        Err(error) => {
            return ProgramState::Broken(format!(
                "program {} cannot be judged: {error}",
                path.display()
            ));
        }
    };
    let target = if metadata.file_type().is_symlink() {
        match std::fs::metadata(path) {
            Ok(target) => target,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return ProgramState::Broken(format!(
                    "program {} is a dangling symlink",
                    path.display()
                ));
            }
            Err(error) => {
                return ProgramState::Broken(format!(
                    "program {} cannot be judged: {error}",
                    path.display()
                ));
            }
        }
    } else {
        metadata
    };
    if !target.is_file() {
        return ProgramState::Broken(format!("program {} is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if target.permissions().mode() & 0o111 == 0 {
            return ProgramState::Broken(format!("program {} is not executable", path.display()));
        }
    }
    ProgramState::Present
}

/// Judge one program candidate in the root context it
/// would execute in: with `root`, symlink components
/// resolve inside that root, so a link to
/// `/opt/tools/rpmcrab` judges the in-root target the
/// chrooted exec would run, never the host path of the
/// same spelling. Without a root the host judgement
/// stands. A candidate outside the root keeps the host
/// judgement.
pub fn classify_program_path_in_root(
    path: &std::path::Path,
    root: Option<&std::path::Path>,
) -> ProgramState {
    let Some(root) = root else {
        return classify_program_path(path);
    };
    let Ok(relative) = path.strip_prefix(root) else {
        return classify_program_path(path);
    };
    use std::collections::VecDeque;
    use std::path::Component;
    // Each queued component remembers whether a symlink
    // target supplied it: a missing component from a
    // target is a dangling link, a missing original
    // component is an absent candidate.
    let mut queue: VecDeque<(std::ffi::OsString, bool)> = relative
        .components()
        .map(|component| (component.as_os_str().to_owned(), false))
        .collect();
    let mut current = root.to_path_buf();
    let mut hops = 0usize;
    while let Some((component, via_symlink)) = queue.pop_front() {
        if component == "." {
            continue;
        }
        if component == ".." {
            if current != root {
                current.pop();
            }
            continue;
        }
        let next = current.join(&component);
        let metadata = match std::fs::symlink_metadata(&next) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return if via_symlink {
                    ProgramState::Broken(format!(
                        "program {} is a dangling symlink",
                        path.display()
                    ))
                } else {
                    ProgramState::Absent
                };
            }
            Err(error) => {
                return ProgramState::Broken(format!(
                    "program {} cannot be judged: {error}",
                    path.display()
                ));
            }
        };
        if metadata.file_type().is_symlink() {
            hops += 1;
            if hops > 40 {
                return ProgramState::Broken(format!(
                    "program {} symlink chain does not resolve",
                    path.display()
                ));
            }
            let target = match std::fs::read_link(&next) {
                Ok(target) => target,
                Err(error) => {
                    return ProgramState::Broken(format!(
                        "program {} cannot be judged: {error}",
                        path.display()
                    ));
                }
            };
            if target.is_absolute() {
                current = root.to_path_buf();
            }
            let mut rest: VecDeque<(std::ffi::OsString, bool)> = target
                .components()
                .filter(|component| !matches!(component, Component::RootDir))
                .map(|component| (component.as_os_str().to_owned(), true))
                .collect();
            rest.extend(queue);
            queue = rest;
            continue;
        }
        current = next;
    }
    let metadata = match std::fs::symlink_metadata(&current) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return ProgramState::Absent;
        }
        Err(error) => {
            return ProgramState::Broken(format!(
                "program {} cannot be judged: {error}",
                path.display()
            ));
        }
    };
    if !metadata.is_file() {
        return ProgramState::Broken(format!("program {} is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return ProgramState::Broken(format!("program {} is not executable", path.display()));
        }
    }
    ProgramState::Present
}

impl OutputCapture {
    /// Capture to `path` below the prepared root, with no
    /// log framing and no missing-program note.
    pub fn new(path: PosixPath) -> Self {
        Self {
            path,
            header: None,
            footer: None,
            missing_program: None,
            machine_path: None,
            render: CaptureRender::Verbatim,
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
        self.missing_program = Some(MissingProgram::Skip(note.into()));
        self
    }

    /// Publish `note` and fail when the step program is
    /// absent from the root: the root was provisioned to
    /// carry it, so absence is explicit, never a skip.
    pub fn with_missing_program_failure(mut self, note: impl Into<String>) -> Self {
        self.missing_program = Some(MissingProgram::Fail(note.into()));
        self
    }

    /// Publish the step's raw stdout verbatim at
    /// `machine_path` beside the primary report: the
    /// machine-readable artifact next to the human one,
    /// under the same exclusive publish and mode/mtime
    /// pin.
    pub fn with_machine_artifact(mut self, machine_path: PosixPath) -> Self {
        self.machine_path = Some(machine_path);
        self
    }

    /// The step's stdout is an rpmcrab `--format json`
    /// document published verbatim at `machine_path`;
    /// the primary report renders from its records and
    /// typed verdict summary.
    pub fn with_rpmcrab_json(mut self, machine_path: PosixPath) -> Self {
        self.machine_path = Some(machine_path);
        self.render = CaptureRender::RpmcrabJson;
        self
    }

    /// The step's stdout is an rpmlint text report
    /// published verbatim as the primary report; the
    /// machine artifact at `machine_path` records only
    /// rpmlint's exit verdict and the log pointer, with
    /// `validator: rpmlint`.
    pub fn with_rpmlint_record(mut self, machine_path: PosixPath) -> Self {
        self.machine_path = Some(machine_path);
        self.render = CaptureRender::RpmlintRecord;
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
        self.missing_program.as_ref().map(MissingProgram::note)
    }

    pub fn missing_program(&self) -> Option<&MissingProgram> {
        self.missing_program.as_ref()
    }

    pub fn machine_path(&self) -> Option<&PosixPath> {
        self.machine_path.as_ref()
    }

    pub fn render(&self) -> CaptureRender {
        self.render
    }
}

/// One baselibs generation a typed op runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselibsPairOp {
    pub package: String,
    pub arch: String,
    pub targetarch: String,
    pub targettype: String,
}

/// One `build.origtar` export a typed op runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrigtarEntryOp {
    pub tar: String,
    pub delta: Option<String>,
    pub output: String,
}

/// A typed engine operation a step declares instead of
/// embedded shell: the executor runs it in Rust against
/// the prepared root on the host side of the root (the
/// `normalize_tar_xattrs` precedent), calling root-format
/// tools only as typed argv where a format needs one.
/// Every op emits one machine JSON record line naming
/// what it found and did; validation findings inside an
/// op are recorded, never a refusal gate -- the build
/// runs as-is and the record is the evidence. Paths are
/// root-relative. An op step carries no login shell,
/// host, nested-userns, sys-chroot, devtmpfs, tar-xattr,
/// output-capture, argv-glob, umask, or workdir
/// declaration, and no image operation beside it (plan
/// validation, executor backstop); an install phase is
/// allowed (bootstrap tar extraction). It runs as
/// [`RunAs::Root`] in the engine process -- the engine
/// identity is the identity, in every executor -- with
/// the step environment alone resolved against the host
/// root (see [`typed_step_env`]), under the step timeout
/// judged by [`run_typed_step`]. A declared
/// `output_record` wraps its outcome in the plan
/// executor, as for a command step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOp {
    /// Derive `SOURCE_DATE_EPOCH` from a debian changelog
    /// latest entry and export it to later steps. A
    /// declared epoch in the step environment wins; a
    /// disagreement is recorded, not refused.
    DebEpoch { changelog: PosixPath },
    /// Pin `.buildinfo` `Build-Date` beside a source
    /// directory to the changelog epoch and recompute the
    /// `.changes` checksum rows naming it, as far as the
    /// files as found allow; the rest is recorded.
    DebBuildDatePin {
        source_dir: PosixPath,
        changelog: PosixPath,
        /// Required after dpkg-buildpackage, which always
        /// writes the .buildinfo/.changes pair; optional
        /// after a build.script, which may write neither
        /// but never exactly one of them.
        required: bool,
    },
    /// Repackage built `.deb` files as baselibs variants.
    DebBaselibs {
        artifact_dir: PosixPath,
        changelog: PosixPath,
        pairs: Vec<BaselibsPairOp>,
    },
    /// Export `build.origtar` tarballs beside a source
    /// directory: gzipped, or recreated through a
    /// pristine-tar delta, which refuses naming the tool
    /// when the host cannot apply it instead of exporting
    /// a gzipped substitute. The directory leaves the
    /// tree only after every declared export stands; on
    /// failure it stays as the only copy, recorded.
    DebOrigtar {
        source_dir: PosixPath,
        entries: Vec<OrigtarEntryOp>,
    },
    /// Generate the debtransform source package from the
    /// staged sources and the manifest/config files under
    /// the build directory.
    DebTransform {
        sources_dir: PosixPath,
        build_dir: PosixPath,
    },
    /// Record the apk reproducible profile as found in
    /// the root: abuild configuration assignments naming
    /// profile keys, and the compressor lookup. Record
    /// only; abuild then runs as-is.
    ApkReproRecord { recipe_dir: PosixPath },
    /// Move `debian.*` overlay files into `debian/`.
    DebOverlay {
        source_dir: PosixPath,
        overlays: Vec<String>,
    },
    /// Copy named source files beside the built packages
    /// where absent.
    DebLinkedSources {
        sources_dir: PosixPath,
        artifact_dir: PosixPath,
        files: Vec<String>,
    },
    /// Unpack a staged `debian.obscpio` over a tree.
    DebObscpio {
        archive_dir: PosixPath,
        extracted: PosixPath,
        remove_archive: bool,
    },
    /// Rewrite the changelog top entry version to the
    /// stamped release version.
    DebStamp {
        extracted: PosixPath,
        source: String,
        version: String,
        stamped: String,
    },
    /// Install the engine helper binary (this binary,
    /// re-executed by name) at a root-relative destination,
    /// mode 0755: the flatpak bwrap no-userns shim.
    InstallHelper { destination: PosixPath },
    /// Extract a staged tarball (bootstrap package or
    /// flatpak runtime/SDK) below a root-relative
    /// destination, recording the member shapes found.
    /// Members extract as found; a member that would
    /// write outside the destination, and device/fifo
    /// members, are skipped and recorded, never a
    /// whole-archive refusal.
    TarExtract {
        label: String,
        archive: PosixPath,
        dest: PosixPath,
        excludes: Vec<String>,
    },
}

impl StepOp {
    pub fn name(&self) -> &'static str {
        match self {
            StepOp::DebEpoch { .. } => "deb-epoch",
            StepOp::DebBuildDatePin { .. } => "deb-build-date-pin",
            StepOp::DebBaselibs { .. } => "deb-baselibs",
            StepOp::DebOrigtar { .. } => "deb-origtar",
            StepOp::DebTransform { .. } => "debtransform",
            StepOp::ApkReproRecord { .. } => "apk-repro-record",
            StepOp::DebOverlay { .. } => "deb-overlay",
            StepOp::DebLinkedSources { .. } => "deb-linked-sources",
            StepOp::DebObscpio { .. } => "deb-obscpio-overlay",
            StepOp::DebStamp { .. } => "deb-release-stamp",
            StepOp::InstallHelper { .. } => "install-helper",
            StepOp::TarExtract { .. } => "tar-extract",
        }
    }
}

/// Which step failures execution continues past.
///
/// A judged outcome (an exit code or a signal) and an
/// executor error (the step could not run, or a probe
/// could not prove its condition) are different
/// failures: the first is a verdict, the second is
/// indeterminate — no verdict was reached and any
/// artifact the step owed is missing. A step whose
/// exit is advisory evidence but which owes a verdict
/// or artifact declares `AllowExit`; only a wholly
/// optional step, owing neither, declares `AllowAny`.
/// A timeout is indeterminate under every policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FailurePolicy {
    /// Any failure fails execution.
    #[default]
    Fail,
    /// A judged exit/signal failure is recorded and
    /// execution continues; an executor error fails.
    AllowExit,
    /// Exit and executor failures are both recorded
    /// and execution continues.
    AllowAny,
}

impl FailurePolicy {
    fn allows_exit(self) -> bool {
        !matches!(self, FailurePolicy::Fail)
    }

    fn allows_executor(self) -> bool {
        matches!(self, FailurePolicy::AllowAny)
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
    /// Which failures of this step execution continues
    /// past (see [`FailurePolicy`]).
    pub failure_policy: FailurePolicy,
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
    /// The step runs even after an earlier step failed
    /// unallowed (wrapup semantics: stock obs-build still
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
    /// A typed image-backend operation the executor runs
    /// in the engine process against the root directory
    /// instead of spawning `command` (which then carries
    /// only the operation name as typed argv for plan
    /// display). External tools the operation needs spawn
    /// with typed argv from the engine, never a shell.
    /// An executor that cannot reach the root directory
    /// refuses the step instead of substituting a script.
    /// The combination rules match [`StepOp`]: no typed
    /// op, output capture, argv glob, umask, workdir, or
    /// root-bound mechanism beside it, the step
    /// environment alone, and the step timeout judged
    /// as for a typed op. [`RunAs::BuildUser`] is
    /// honoured, never dropped: the operation's
    /// external tools spawn as the build user and its
    /// published files belong to that identity. A
    /// `host`
    /// declaration is the stock host-side shape and
    /// passes; an install phase refuses.
    pub image_operation: Option<ImageOperation>,
    /// A typed engine operation instead of the command:
    /// executors run it in Rust against the root and
    /// never spawn `command`, which names the op for
    /// plan readers. See [`StepOp`].
    pub op: Option<StepOp>,
    /// Wrap the step outcome in a machine JSON record
    /// line of this kind before its captured output, so
    /// a tool whose findings are evidence, not a gate
    /// (lintian), leaves a parseable record in the log.
    pub output_record: Option<String>,
    /// Expand literal argv entries carrying `*`/`?` as
    /// file-name globs in the step workdir below the
    /// root, sorted, before spawning; an entry matching
    /// nothing stays literal. Typed argv globbing
    /// replaces shell expansion for the steps that
    /// declare it; undeclared steps pass argv verbatim.
    pub expand_argv_globs: bool,
    /// The file-creation mask the step process runs
    /// under, as an octal mask (`0o022` canonical): the
    /// typed form of a `umask 0022; exec "$@"` shell
    /// wrapper. The in-root executor sets it in the
    /// child before exec; the container executor passes
    /// the runtime's umask option (podman) and refuses
    /// where the runtime spells none (docker) instead
    /// of dropping it. A mask past `0o777` refuses at
    /// plan validation. Typed op and image-operation
    /// steps refuse it: the engine process mask is
    /// never mutated for one step. Undeclared steps
    /// inherit the executor's ambient mask.
    pub umask: Option<u32>,
    /// Run only when this absolute program path is
    /// absent from the root; present or present-but-
    /// broken skips the step without touching its
    /// declared capture files. The fallback-validator
    /// shape: a secondary tool runs only where the
    /// primary is not provisioned, and never masks a
    /// broken primary. Root-bound: a host or typed-op
    /// step carrying it refuses.
    pub run_if_program_absent: Option<String>,
    /// Text fed to the step program on stdin, never in
    /// argv a neighbouring process could read through
    /// the command line: the shell contract's command
    /// fragments travel this way. `None` runs the
    /// program with stdin closed (`/dev/null`), as
    /// every build step does. An executor that cannot
    /// feed stdin refuses the declaration by name
    /// instead of running the program without its
    /// input; a typed operation spawns no program and
    /// refuses it in combination.
    pub stdin: Option<String>,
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
            failure_policy: FailurePolicy::Fail,
            nested_userns: false,
            sys_chroot: false,
            always_run: false,
            login_shell: false,
            host: false,
            normalize_tar_xattrs: None,
            devtmpfs: false,
            output_capture: None,
            image_operation: None,
            op: None,
            output_record: None,
            expand_argv_globs: false,
            umask: None,
            run_if_program_absent: None,
            stdin: None,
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

    pub fn with_failure_policy(mut self, failure_policy: FailurePolicy) -> Self {
        self.failure_policy = failure_policy;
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

    pub fn with_image_operation(mut self, operation: ImageOperation) -> Self {
        self.image_operation = Some(operation);
        self
    }

    /// A build step running a typed engine operation.
    /// The operation runs in the engine process, so the
    /// step declares [`RunAs::Root`], never the build
    /// user: no identity drop applies to engine logic.
    pub fn op(id: impl Into<String>, op: StepOp) -> Self {
        let command = BuildCommand::new("buildcrab-op", vec![op.name().to_owned()])
            .expect("op command is well-formed");
        Self {
            op: Some(op),
            ..Self::new(id, Stage::Build, command)
        }
    }

    /// An install step running a typed engine operation.
    pub fn install_op(id: impl Into<String>, phase: InstallPhase, op: StepOp) -> Self {
        let command = BuildCommand::new("buildcrab-op", vec![op.name().to_owned()])
            .expect("op command is well-formed");
        Self {
            op: Some(op),
            ..Self::install(id, phase, command)
        }
    }

    pub fn with_output_record(mut self, kind: impl Into<String>) -> Self {
        self.output_record = Some(kind.into());
        self
    }

    pub fn with_expand_argv_globs(mut self, expand: bool) -> Self {
        self.expand_argv_globs = expand;
        self
    }

    pub fn with_umask(mut self, umask: u32) -> Self {
        self.umask = Some(umask);
        self
    }

    pub fn with_run_if_program_absent(mut self, program: impl Into<String>) -> Self {
        self.run_if_program_absent = Some(program.into());
        self
    }

    /// Feed `stdin` to the step program on its stdin.
    pub fn with_stdin(mut self, stdin: impl Into<String>) -> Self {
        self.stdin = Some(stdin.into());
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
            validate_step_combinations(step)?;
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
        validate_step_combinations(step)?;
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

/// The declaration combination a step refuses, if any:
/// the one judgement plan validation and every executor
/// share, so a combination refused in a plan refuses
/// identically when an executor is handed the step
/// directly, and no executor silently drops one side.
///
/// A typed op or image operation runs in the engine
/// process and spawns no command, so a second typed
/// declaration, output capture (it publishes a spawned
/// program's output; the operation record is the log),
/// argv glob expansion (there is no argv to expand), a
/// umask (the engine process mask is never mutated for
/// one step), a workdir (operation paths are
/// root-relative), declared stdin (no spawned program
/// reads it), a login shell, a nested user namespace,
/// sys-chroot, devtmpfs, run-if-program-absent, and
/// tar xattr ordering each refuse beside it. A typed op runs
/// as [`RunAs::Root`] -- the engine identity -- so a
/// build-user declaration beside it refuses instead
/// of being dropped; an image operation honours the
/// build user for its spawned tools and published
/// files. An op beside `host` refuses (its paths are
/// root-relative); an image operation beside `host` is
/// the stock host-side shape and passes, and beside an
/// install phase refuses, where an op install phase
/// (bootstrap tar extraction) passes. A declared
/// `output_record` passes beside either: the plan
/// executor wraps the outcome, as for a command step.
///
/// Beside any step, a umask past `0o777` and an empty
/// or control-carrying `output_record` kind refuse.
/// `run_if_program_absent` beside an install phase
/// refuses for every step shape: the condition names a
/// program in the prepared root, and an install step is
/// a package transaction, so no executor probes for it
/// (the container executor probing where the in-root
/// executor refused gave one step two semantics).
pub fn step_combination_refusal(step: &Step) -> Option<&'static str> {
    if step.umask.is_some_and(|umask| umask > 0o777) {
        return Some("a umask past 0o777");
    }
    if step
        .output_record
        .as_deref()
        .is_some_and(|kind| kind.is_empty() || kind.chars().any(char::is_control))
    {
        return Some("an empty or control-carrying output record kind");
    }
    if step
        .run_if_program_absent
        .as_deref()
        .is_some_and(|program| !program.starts_with('/') || program.chars().any(char::is_control))
    {
        return Some("a run-if-absent program that is not an absolute path");
    }
    if step.run_if_program_absent.is_some() && step.phase.is_some() {
        return Some("run-if-program-absent beside an install phase");
    }
    if step.op.is_none() && step.image_operation.is_none() {
        return None;
    }
    let detail = if step.op.is_some() && step.image_operation.is_some() {
        "a typed op and a typed image operation together"
    } else if step.output_capture.is_some() {
        "output capture beside a typed operation"
    } else if step.expand_argv_globs {
        "argv glob expansion beside a typed operation"
    } else if step.umask.is_some() {
        "a umask beside a typed operation"
    } else if step.workdir.is_some() {
        "a workdir beside a typed operation"
    } else if step.op.is_some() && step.run_as != RunAs::Root {
        "the build user beside a typed operation"
    } else if step.login_shell {
        "a login shell beside a typed operation"
    } else if step.nested_userns {
        "a nested user namespace beside a typed operation"
    } else if step.sys_chroot {
        "sys-chroot beside a typed operation"
    } else if step.devtmpfs {
        "devtmpfs beside a typed operation"
    } else if step.run_if_program_absent.is_some() {
        "run-if-program-absent beside a typed operation"
    } else if step.stdin.is_some() {
        "stdin beside a typed operation"
    } else if step.normalize_tar_xattrs.is_some() {
        "tar xattr ordering beside a typed operation"
    } else if step.op.is_some() && step.host {
        "host execution beside a typed op"
    } else if step.image_operation.is_some() && step.phase.is_some() {
        "an install phase beside a typed image operation"
    } else {
        return None;
    };
    Some(detail)
}

fn validate_step_combinations(step: &Step) -> Result<(), PlanError> {
    match step_combination_refusal(step) {
        Some(detail) => Err(PlanError::InvalidStepCombination {
            step_id: step.id.clone(),
            detail,
        }),
        None => Ok(()),
    }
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
    } else if step.run_if_program_absent.is_some() {
        "run-if-program-absent"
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
    } else if capture.path.as_str() == "/"
        || capture
            .machine_path
            .as_ref()
            .is_some_and(|path| path.as_str() == "/")
    {
        "the root itself as the capture file"
    } else if capture
        .machine_path
        .as_ref()
        .is_some_and(|path| path == &capture.path)
    {
        "the machine artifact naming the capture file itself"
    } else if capture.render == CaptureRender::RpmcrabJson && capture.machine_path.is_none() {
        "an rpmcrab JSON render with no machine artifact to publish it at"
    } else if capture.render == CaptureRender::RpmlintRecord && capture.machine_path.is_none() {
        "an rpmlint record with no machine artifact to publish it at"
    } else if [
        capture.header.as_deref(),
        capture.footer.as_deref(),
        capture.missing_program_note(),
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
    /// A step declares a combination with no execution
    /// meaning (see [`step_combination_refusal`]).
    InvalidStepCombination {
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
            PlanError::InvalidStepCombination { step_id, detail } => write!(
                f,
                "step {step_id:?} declares {detail}, which has no execution meaning; refusing"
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

/// Stdout and stderr captured apart, bounded as the
/// combined output: the pair is one value, so no
/// outcome carries one stream without the other.
/// `None` where an outcome holds this type is no
/// separate capture (a combined-only or fake executor,
/// or a note replayed in the combined output for a
/// program that never ran); an empty `stdout` here is
/// a captured stdout that was empty, which no consumer
/// may read as the combined output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeparateStreams {
    pub stdout: String,
    pub stderr: String,
}

impl SeparateStreams {
    pub fn new(stdout: String, stderr: String) -> Self {
        Self { stdout, stderr }
    }

    /// Both streams captured, both empty.
    pub fn empty() -> Self {
        Self::default()
    }
}

/// Result of one executed step, with captured output for the log
/// and failure classification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepOutcome {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// Combined stdout/stderr captured from the step,
    /// retained head-and-tail at
    /// [`MAX_STEP_OUTPUT_BYTES`] per stream with a
    /// truncation marker naming dropped bytes. This is
    /// the build-log retention; a declared output
    /// capture publishes the full spooled stdout, never
    /// this bounded form.
    pub output: String,
    /// The step's stdout and stderr apart: the shell
    /// contract reports them separate, so every
    /// executor that captures the streams apart fills
    /// this; a declared output capture publishes the
    /// stderr after the full stdout, and a
    /// machine-format render keeps diagnostics out of
    /// the machine document.
    pub streams: Option<SeparateStreams>,
    /// Writing the capture spool failed naming the
    /// error: the published report would be incomplete,
    /// so capture publication fails the step explicitly
    /// instead of publishing a truncated report.
    pub spool_error: Option<String>,
    /// The timeout expired, killing the step or ending
    /// a busy-spawn retry before it started.
    pub timed_out: bool,
    /// Environment a typed op exports to later steps
    /// (the derived `SOURCE_DATE_EPOCH`); empty for
    /// command steps. The plan executor inserts each
    /// entry into later steps that do not declare it.
    pub exported_env: BTreeMap<String, String>,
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
#[derive(Debug, Default)]
pub struct BoundedStepOutput {
    head: Vec<u8>,
    tail: Vec<u8>,
    dropped: u64,
    /// Full-stream spool for a declared output capture:
    /// every chunk lands here whole while the retained
    /// head-and-tail stays bounded for the build log.
    spool: Option<std::sync::Arc<std::sync::Mutex<std::fs::File>>>,
    spool_error: Option<String>,
}

impl Clone for BoundedStepOutput {
    fn clone(&self) -> Self {
        Self {
            head: self.head.clone(),
            tail: self.tail.clone(),
            dropped: self.dropped,
            spool: self.spool.clone(),
            spool_error: self.spool_error.clone(),
        }
    }
}

impl PartialEq for BoundedStepOutput {
    fn eq(&self, other: &Self) -> bool {
        self.head == other.head
            && self.tail == other.tail
            && self.dropped == other.dropped
            && self.spool_error == other.spool_error
            && self.spool.is_some() == other.spool.is_some()
    }
}

impl Eq for BoundedStepOutput {}

impl BoundedStepOutput {
    const HEAD_BYTES: usize = MAX_STEP_OUTPUT_BYTES / 2;
    const TAIL_BYTES: usize = MAX_STEP_OUTPUT_BYTES - Self::HEAD_BYTES;

    pub fn new() -> Self {
        Self::default()
    }

    /// Spool every chunk whole to `spool` beside the
    /// bounded retention: a declared output capture
    /// publishes the spool, so its report is complete
    /// however far past the retained-output bound the
    /// step spews. A spool write failure is recorded
    /// for [`BoundedStepOutput::take_spool_error`],
    /// never silently dropped.
    pub fn with_spool(mut self, spool: std::sync::Arc<std::sync::Mutex<std::fs::File>>) -> Self {
        self.spool = Some(spool);
        self
    }

    /// The recorded spool write failure, if any.
    pub fn take_spool_error(&mut self) -> Option<String> {
        self.spool_error.take()
    }

    /// Record one drained chunk, discarding past the bound.
    pub fn push(&mut self, mut chunk: &[u8]) {
        if let Some(spool) = &self.spool
            && self.spool_error.is_none()
        {
            use std::io::Write;
            let written = spool
                .lock()
                .map_err(|_| "capture spool lock poisoned".to_owned())
                .and_then(|mut file| {
                    file.write_all(chunk)
                        .map_err(|error| format!("cannot spool captured output: {error}"))
                });
            if let Err(error) = written {
                self.spool_error = Some(error);
            }
        }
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

/// The environment a typed op or image operation runs
/// with, in every executor: the step environment alone,
/// root-relative values resolved against the host root
/// directory. No executor base environment, login
/// profile variable, or ambient engine variable joins
/// it, so the same step sees the same environment in
/// the container and in-root executors.
pub fn typed_step_env(step: &Step, host_root: &std::path::Path) -> BTreeMap<String, String> {
    let prefix = host_root.to_string_lossy();
    step.env
        .iter()
        .map(|(key, value)| (key.clone(), value.resolve(&prefix)))
        .collect()
}

/// The environment an external tool a typed operation
/// spawns runs with: [`typed_step_env`] plus the engine
/// `PATH` when the step declares none, so the tool
/// resolves as the engine resolves it and nothing else
/// ambient (epoch, locale, proxy, credential variables)
/// leaks into it. Callers clear the child environment
/// and apply exactly this map.
pub fn typed_tool_env(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut tool_env = env.clone();
    if !tool_env.contains_key("PATH")
        && let Some(path) = std::env::var_os("PATH")
    {
        tool_env.insert("PATH".to_owned(), path.to_string_lossy().into_owned());
    }
    tool_env
}

/// Run one typed op or image operation under the step
/// timeout, the same judgement in every executor. A
/// zero timeout runs nothing and reports the timeout.
/// Engine logic cannot be killed mid-write the way a
/// spawned step can -- abandoning it would race its
/// writes against the next step and root teardown -- so
/// an operation that overruns runs to its own end and
/// then reports `timed_out` with no exit code, its
/// output kept for the log and its exported environment
/// dropped: the deadline failure is explicit, never a
/// success the clock contradicts.
pub fn run_typed_step(
    timeout: Option<Duration>,
    run: impl FnOnce() -> Result<StepOutcome, ExecutorError>,
) -> Result<StepOutcome, ExecutorError> {
    if timeout == Some(Duration::ZERO) {
        return Ok(StepOutcome {
            timed_out: true,
            ..StepOutcome::default()
        });
    }
    let started = Instant::now();
    let mut outcome = run()?;
    if timeout.is_some_and(|timeout| started.elapsed() > timeout) {
        outcome.timed_out = true;
        outcome.exit_code = None;
        outcome.signal = None;
        outcome.exported_env.clear();
    }
    Ok(outcome)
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
/// runs and its captured output published as the declared
/// file below the root afterwards
/// ([`prepare_output_capture`]); a declared
/// missing-program note publishes instead of spawning
/// when the executor proves the program absent from the
/// root, and an executor that cannot prove absence or
/// reach the declared path refuses instead of dropping
/// the report. A step declaring `stdin` is fed that text
/// on the program's stdin by an executor that can, and
/// refused by name by one that cannot; the input never
/// travels in argv and is never silently dropped.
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

/// One declared capture file prepared against the root:
/// its parent directory pinned by identity and any
/// pre-existing file judged a plain regular file.
struct PreparedCaptureFile {
    path: PosixPath,
    parent_components: Vec<String>,
    leaf: String,
    #[cfg(unix)]
    parent: std::fs::File,
    #[cfg(unix)]
    parent_identity: (u64, u64),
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
    primary: PreparedCaptureFile,
    machine: Option<PreparedCaptureFile>,
    /// The full-stdout spool, created on first use in
    /// the primary capture directory under a private
    /// name and removed at publish: the published
    /// report carries every byte the step wrote, never
    /// the bounded build-log retention.
    spool: std::sync::Mutex<Option<CaptureSpool>>,
}

struct CaptureSpool {
    name: String,
    writer: std::sync::Arc<std::sync::Mutex<std::fs::File>>,
}

/// Validate and prepare a step's declared output capture
/// against the prepared root at `root`, before the step
/// runs. The epoch environment validates first (both
/// variables when present and non-empty, leading zeros
/// decimal, never octal, zero a real epoch), then each
/// declared file's parent directory is created below
/// the root refusing a symlinked or non-directory
/// component, and a symlinked or non-regular
/// pre-existing capture file refuses: nothing is
/// written on any refusal, and the pre-existing files
/// keep their content and metadata. A host or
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
    let primary = match prepare_capture_file(step, root, &capture.path) {
        Ok(prepared) => prepared,
        Err(message) => return refused(message),
    };
    let machine = match &capture.machine_path {
        Some(path) => match prepare_capture_file(step, root, path) {
            Ok(prepared) => Some(prepared),
            Err(message) => return refused(message),
        },
        None => None,
    };
    CapturePreparation::Ready(Box::new(PreparedOutputCapture {
        step_id: step.id.clone(),
        capture: capture.clone(),
        epoch_mtime,
        root: root.to_owned(),
        primary,
        machine,
        spool: std::sync::Mutex::new(None),
    }))
}

/// Prepare one declared capture file: parent directory
/// created through plain directories only and pinned,
/// pre-existing file judged plain regular.
fn prepare_capture_file(
    step: &Step,
    root: &std::path::Path,
    path: &PosixPath,
) -> Result<PreparedCaptureFile, String> {
    let components: Vec<String> = path.relative().split('/').map(str::to_owned).collect();
    let (leaf, parent_components) = components
        .split_last()
        .expect("a capture path below the root has a leaf");
    let leaf = leaf.clone();
    let parent_components = parent_components.to_vec();
    #[cfg(unix)]
    let (parent, parent_identity) =
        open_capture_parent(root, &parent_components, true).map_err(|message| {
            format!(
                "{}: cannot prepare capture directory for {}: {message}",
                step.id, path
            )
        })?;
    #[cfg(not(unix))]
    {
        let mut directory = root.to_owned();
        for component in &parent_components {
            directory.push(component);
            match std::fs::symlink_metadata(&directory) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(format!(
                        "{}: capture directory component {component:?} is a symlink; \
                         refusing",
                        step.id
                    ));
                }
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => {
                    return Err(format!(
                        "{}: capture directory component {component:?} is not a \
                         directory; refusing",
                        step.id
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if let Err(error) = std::fs::create_dir(&directory) {
                        return Err(format!(
                            "{}: cannot create capture directory {}: {error}",
                            step.id,
                            directory.display()
                        ));
                    }
                }
                Err(error) => {
                    return Err(format!(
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
            return Err(format!("{}: capture file is a symlink: {}", step.id, path));
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(format!(
                "{}: capture file is not a regular file: {}",
                step.id, path
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "{}: cannot judge capture file {}: {error}",
                step.id, path
            ));
        }
    }
    Ok(PreparedCaptureFile {
        path: path.clone(),
        parent_components,
        leaf,
        #[cfg(unix)]
        parent,
        #[cfg(unix)]
        parent_identity,
    })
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
        // Zero is a real epoch, never an out-of-range
        // refusal: an all-zeros value parses as 0.
        let digits = text.trim_start_matches('0');
        if digits.len() > 10 {
            return Err(format!("{name} is out of range: {text}"));
        }
        if digits.is_empty() {
            return Ok(Some(0));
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
    /// declared how absence publishes.
    pub fn missing_program_note(&self) -> Option<&str> {
        self.capture.missing_program_note()
    }

    /// The declared missing-program policy, if any.
    pub fn missing_program(&self) -> Option<&MissingProgram> {
        self.capture.missing_program()
    }

    /// The full-stdout spool writer for this capture,
    /// created private and exclusive in the primary
    /// capture directory on first use. Executors spool
    /// the step's stdout here whole; publication reads
    /// it back and removes it, so the published report
    /// is never the bounded build-log retention.
    pub fn spool_writer(&self) -> Result<std::sync::Arc<std::sync::Mutex<std::fs::File>>, String> {
        let mut spool = self
            .spool
            .lock()
            .map_err(|_| "capture spool lock poisoned".to_owned())?;
        if let Some(spool) = &*spool {
            return Ok(spool.writer.clone());
        }
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let name = format!(
            ".{}.spool-{}-{}",
            self.primary.leaf,
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        #[cfg(unix)]
        let file = {
            let opened = rustix::fs::openat(
                &self.primary.parent,
                &name,
                rustix::fs::OFlags::WRONLY
                    | rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::EXCL
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            )
            .map_err(|error| format!("cannot create capture spool: {error}"))?;
            std::fs::File::from(opened)
        };
        #[cfg(not(unix))]
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(
                self.root
                    .join(self.primary.parent_components.join("/"))
                    .join(&name),
            )
            .map_err(|error| format!("cannot create capture spool: {error}"))?;
        let writer = std::sync::Arc::new(std::sync::Mutex::new(file));
        *spool = Some(CaptureSpool {
            name,
            writer: writer.clone(),
        });
        Ok(writer)
    }

    /// The outcome for a step program the executor proved
    /// absent from the root, when the capture declares a
    /// missing-program policy: the note publishes as the
    /// report (and as the machine artifact's status
    /// document under an rpmcrab render), succeeding for
    /// a noted skip and failing where the root was
    /// provisioned to carry the program. `None` when no
    /// policy is declared; absence then fails as a spawn
    /// failure.
    pub fn missing_program_outcome(&self) -> Option<StepOutcome> {
        let policy = self.capture.missing_program()?;
        let exit_code = if policy.fails() { 1 } else { 0 };
        Some(self.publish_note(policy.note(), exit_code, "absent"))
    }

    /// The outcome for a step program present but broken
    /// (a dangling symlink, a non-regular or
    /// non-executable file, a spawn failure): the
    /// explicit note publishes as the report and the
    /// step fails, in every executor alike — never a
    /// noted skip, never a bare spawn error with no
    /// report artifact.
    pub fn broken_program_outcome(&self, reason: &str) -> StepOutcome {
        let note = format!("{}: program present but broken: {reason}\n", self.step_id);
        self.publish_note(&note, 1, "broken")
    }

    /// Abandon a capture whose step never produced an
    /// outcome to publish (spawn/wait failure, timeout
    /// before publication): remove the spool and clear
    /// every declared leaf, so neither the spool nor a
    /// stale previous report stands. Returns one failure
    /// line per leaf that could not clear.
    pub fn abort(&self) -> Vec<String> {
        self.cleanup_spool();
        self.clear_declared()
    }

    /// Publish the step's captured output as the declared
    /// files and frame the outcome output for the build
    /// log. The files land whatever the step's exit
    /// status or signal, preserving the verdict; a
    /// timed-out step publishes nothing and clears any
    /// stale declared files, its partial output framed
    /// alone, so a previous report never passes as this
    /// step's. An incomplete spool likewise publishes
    /// nothing and clears the stale set instead of
    /// falling back to the bounded retention or the
    /// partial spool as if whole. The declared files
    /// publish as one set: a failure staging or
    /// committing any of them leaves none standing. The primary file carries the
    /// full spooled stdout (rendered, under a declared
    /// render) with stderr after it; the machine
    /// artifact carries the raw stdout verbatim. A
    /// publication failure (the parent directory changed
    /// while the step ran, a planted shape refuses the
    /// exclusive publish, the canonical mode/mtime pin
    /// fails, the spool write failed) fails the step
    /// with exit 1 instead of publishing ambient
    /// metadata, writing through a planted link, or
    /// publishing a truncated report as whole, and the
    /// captured report still replays in the outcome.
    pub fn publish(&self, outcome: StepOutcome) -> StepOutcome {
        use std::io::Read as _;
        if outcome.timed_out {
            self.cleanup_spool();
            let mut output = self.framed(&outcome.output);
            for failure in self.clear_declared() {
                if !output.is_empty() && !output.ends_with('\n') {
                    output.push('\n');
                }
                output.push_str(&failure);
                output.push('\n');
            }
            return StepOutcome { output, ..outcome };
        }
        let mut problems: Vec<String> = Vec::new();
        // Render observations recorded in the outcome and
        // log without failing the lint verdict: the bound,
        // a summary inconsistency, an unmodelled level.
        // The machine artifact carries the document whole
        // either way; the tool's exit is the verdict.
        let mut notes: Vec<String> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        // An incomplete spool (creation or write failed,
        // or it cannot be read back) suppresses
        // publication below: the bounded retention and
        // the partial spool are log replay only, never
        // the published report.
        let mut spool_incomplete = outcome.spool_error.is_some();
        if let Some(error) = &outcome.spool_error {
            problems.push(format!(
                "{}: captured output spool incomplete: {error}",
                self.step_id
            ));
        }
        // The raw stdout source: the spool when the
        // executor spooled, else the outcome output a
        // fake or spool-less executor captured.
        // Presence only: every reader below reopens the
        // spool, because a cloned handle shares the file
        // offset and the first reader would leave the
        // next at EOF.
        let spool = match self.open_spool() {
            Ok(spool) => spool.is_some(),
            Err(message) => {
                spool_incomplete = true;
                problems.push(format!("{}: {message}", self.step_id));
                false
            }
        };
        // No-spool fallback (fake executors): the separate
        // stdout capture when the executor kept one, else
        // the combined output it captured. Presence is
        // the type, never emptiness: a captured empty
        // stdout beside a stderr diagnostic is not the
        // combined output. A declared capture from a
        // real executor always spools, so this never
        // substitutes bounded retention for a spooled
        // report.
        let raw_stdout = match &outcome.streams {
            Some(streams) => streams.stdout.clone(),
            None => outcome.output.clone(),
        };
        let combined = match &outcome.streams {
            Some(streams) => format!("{}{}", streams.stdout, streams.stderr),
            None => outcome.output.clone(),
        };
        let stderr_text = outcome
            .streams
            .as_ref()
            .map(|streams| streams.stderr.clone())
            .unwrap_or_default();
        let raw_fallback;
        let (mut primary, machine, replay): (
            Box<dyn std::io::Read>,
            Option<Box<dyn std::io::Read>>,
            String,
        ) = match self.capture.render {
            CaptureRender::Verbatim => {
                let stderr = stderr_text.clone();
                let primary: Box<dyn std::io::Read> = if spool {
                    match self.reopen_spool() {
                        Ok(file) => Box::new(file.chain(std::io::Cursor::new(stderr.into_bytes()))),
                        Err(reason) => {
                            spool_incomplete = true;
                            problems.push(format!("{}: {reason}", self.step_id));
                            Box::new(std::io::Cursor::new(outcome.output.clone().into_bytes()))
                        }
                    }
                } else {
                    Box::new(std::io::Cursor::new(combined.clone().into_bytes()))
                };
                let machine: Option<Box<dyn std::io::Read>> = match (&self.machine, spool) {
                    (Some(file_decl), true) => match self.reopen_spool() {
                        Ok(file) => Some(Box::new(file) as Box<dyn std::io::Read>),
                        Err(reason) => {
                            spool_incomplete = true;
                            failures.push(format!(
                                "{}: machine artifact {}: {reason}",
                                self.step_id, file_decl.path
                            ));
                            None
                        }
                    },
                    (Some(_), false) => Some(Box::new(std::io::Cursor::new(
                        raw_stdout.clone().into_bytes(),
                    ))),
                    (None, _) => None,
                };
                (primary, machine, outcome.output.clone())
            }
            CaptureRender::RpmcrabJson => {
                // The render parses the machine document;
                // past the render bound the machine
                // artifact still publishes whole and the
                // primary report names the bound instead
                // of truncating findings silently.
                const RENDER_BOUND: u64 = 64 * 1024 * 1024;
                let raw = if spool {
                    use std::io::Read;
                    let mut bytes = Vec::new();
                    match self.reopen_spool().and_then(|file| {
                        file.take(RENDER_BOUND + 1)
                            .read_to_end(&mut bytes)
                            .map_err(|error| format!("cannot read capture spool: {error}"))
                    }) {
                        Ok(_) => bytes,
                        Err(reason) => {
                            spool_incomplete = true;
                            problems.push(format!("{}: {reason}", self.step_id));
                            Vec::new()
                        }
                    }
                } else {
                    raw_stdout.clone().into_bytes()
                };
                let machine: Option<Box<dyn std::io::Read>> = match (&self.machine, spool) {
                    (Some(file_decl), true) => match self.reopen_spool() {
                        Ok(file) => Some(Box::new(file) as Box<dyn std::io::Read>),
                        Err(reason) => {
                            spool_incomplete = true;
                            failures.push(format!(
                                "{}: machine artifact {}: {reason}",
                                self.step_id, file_decl.path
                            ));
                            None
                        }
                    },
                    (Some(_), false) => {
                        raw_fallback = raw.clone();
                        Some(Box::new(std::io::Cursor::new(raw_fallback)))
                    }
                    (None, _) => None,
                };
                let rendered = if raw.len() as u64 > RENDER_BOUND {
                    notes.push(format!(
                        "{}: rpmcrab JSON report past the {RENDER_BOUND} byte render \
                         bound; the machine artifact carries it whole",
                        self.step_id
                    ));
                    format!(
                        "rpmcrab report too large to render; see the machine artifact\n{}",
                        stderr_text
                    )
                } else {
                    match render_rpmcrab_report(&raw, &stderr_text, outcome.exit_code) {
                        Ok((report, inconsistency)) => {
                            if let Some(inconsistency) = inconsistency {
                                // Recorded, never a verdict
                                // change: the summary
                                // disagreement is named in
                                // the log and outcome, the
                                // machine document stands
                                // whole, and the lint exit
                                // (0 or 64) or a fatal tool
                                // exit keeps its verdict.
                                notes.push(format!(
                                    "{}: rpmcrab report inconsistent: {inconsistency} \
                                     (recorded; tool exit preserved)",
                                    self.step_id
                                ));
                            }
                            report
                        }
                        Err(reason) => {
                            if self.capture.render.verdict_exit(outcome.exit_code) {
                                problems.push(format!(
                                    "{}: rpmcrab present but broken: {reason}",
                                    self.step_id
                                ));
                            }
                            let mut report = format!("rpmcrab present but broken: {reason}\n");
                            report.push_str(&String::from_utf8_lossy(&raw));
                            if !report.ends_with('\n') {
                                report.push('\n');
                            }
                            report.push_str(&stderr_text);
                            report
                        }
                    }
                };
                // The build-log replay is the rendered
                // report under the retained-output bound,
                // never the raw machine document.
                let mut bounded = BoundedStepOutput::new();
                bounded.push(rendered.as_bytes());
                let replay = String::from_utf8_lossy(&bounded.finish()).into_owned();
                (
                    Box::new(std::io::Cursor::new(rendered.into_bytes())),
                    machine,
                    replay,
                )
            }
            CaptureRender::RpmlintRecord => {
                // The log is rpmlint's own report: stdout
                // whole and verbatim from the spool, then
                // the bounded stderr retention every
                // capture carries. Never decoded or
                // parsed. The machine record carries only
                // the exit verdict and the log pointer OBS
                // needs.
                let stderr = stderr_text.clone();
                let primary: Box<dyn std::io::Read> = if spool {
                    match self.reopen_spool() {
                        Ok(file) => Box::new(file.chain(std::io::Cursor::new(stderr.into_bytes()))),
                        Err(reason) => {
                            spool_incomplete = true;
                            problems.push(format!("{}: {reason}", self.step_id));
                            Box::new(std::io::Cursor::new(outcome.output.clone().into_bytes()))
                        }
                    }
                } else {
                    // No spool (fake executors): stdout
                    // whole, then stderr, as the spool path
                    // publishes them.
                    Box::new(std::io::Cursor::new(combined.clone().into_bytes()))
                };
                let record =
                    rpmlint_machine_record(outcome.exit_code, outcome.signal, &self.primary.leaf);
                (
                    primary,
                    Some(Box::new(std::io::Cursor::new(record.into_bytes()))
                        as Box<dyn std::io::Read>),
                    outcome.output.clone(),
                )
            }
        };
        let mut machine = machine;
        if spool_incomplete {
            // No fallback publication: clear the stale
            // set so absence, not a truncated or previous
            // report, is what the declared names carry.
            failures.extend(self.clear_declared());
        } else {
            let mut files: Vec<(&PreparedCaptureFile, &mut dyn std::io::Read)> = Vec::new();
            if let (Some(file), Some(content)) = (&self.machine, machine.as_mut()) {
                files.push((file, content.as_mut()));
            }
            files.push((&self.primary, primary.as_mut()));
            failures.extend(self.publish_files(files));
        }
        self.cleanup_spool();
        let mut output = self.framed(&replay);
        // Capture problems fail a lint verdict (see
        // `CaptureRender::verdict_exit`); a fatal tool
        // exit already carries its verdict and keeps it,
        // with the problem named. No exit at all (a
        // signal) leaves no verdict standing over a lost
        // capture either. Render notes never change the
        // verdict.
        let mut exit_code = outcome.exit_code;
        let mut signal = outcome.signal;
        for problem in notes.iter().chain(problems.iter()).chain(failures.iter()) {
            if !output.is_empty() && !output.ends_with('\n') {
                output.push('\n');
            }
            output.push_str(problem);
            output.push('\n');
        }
        if !failures.is_empty()
            || (!problems.is_empty()
                && (outcome.exit_code.is_none()
                    || self.capture.render.verdict_exit(outcome.exit_code)))
        {
            exit_code = Some(1);
            signal = None;
        }
        StepOutcome {
            exit_code,
            signal,
            output,
            ..outcome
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

    /// Publish a missing/broken-program note as the
    /// primary report and, under a declared machine
    /// artifact, its status document beside it. The
    /// note replays unframed in the outcome, as the
    /// noted skip always has.
    fn publish_note(&self, note: &str, exit_code: i32, status: &str) -> StepOutcome {
        self.cleanup_spool();
        let mut machine_content: Option<std::io::Cursor<Vec<u8>>> = None;
        if let Some(_file) = &self.machine {
            let document = match self.capture.render {
                CaptureRender::RpmlintRecord => {
                    serde_json::json!({
                        "program": "rpmlint",
                        "validator": "rpmlint",
                        "status": status,
                        "exit_code": exit_code,
                        "log": self.primary.leaf,
                        "note": note.trim_end(),
                    })
                    .to_string()
                        + "\n"
                }
                CaptureRender::RpmcrabJson => {
                    serde_json::json!({
                        "program": "rpmcrab",
                        "validator": "rpmcrab",
                        "status": status,
                        "exit_code": exit_code,
                        "findings": [],
                        "summary": null,
                        "note": note.trim_end(),
                    })
                    .to_string()
                        + "\n"
                }
                CaptureRender::Verbatim => note.to_owned(),
            };
            machine_content = Some(std::io::Cursor::new(document.into_bytes()));
        }
        let mut content = std::io::Cursor::new(note.as_bytes().to_vec());
        let mut files: Vec<(&PreparedCaptureFile, &mut dyn std::io::Read)> = Vec::new();
        if let (Some(file), Some(machine_content)) = (&self.machine, machine_content.as_mut()) {
            files.push((file, machine_content));
        }
        files.push((&self.primary, &mut content));
        let failures = self.publish_files(files);
        let mut output = note.to_owned();
        for failure in &failures {
            if !output.ends_with('\n') {
                output.push('\n');
            }
            output.push_str(failure);
            output.push('\n');
        }
        StepOutcome {
            exit_code: Some(if failures.is_empty() { exit_code } else { 1 }),
            output,
            ..Default::default()
        }
    }

    /// Reopen a spool the presence check already proved:
    /// a spool that has since vanished and an open that
    /// fails are different reasons, and the OS error
    /// rides the diagnostic exactly once (open_spool
    /// already carries the `cannot read capture spool`
    /// prefix).
    fn reopen_spool(&self) -> Result<std::fs::File, String> {
        match self.open_spool() {
            Ok(Some(file)) => Ok(file),
            Ok(None) => Err("cannot read capture spool: spool missing".to_owned()),
            Err(reason) => Err(reason),
        }
    }

    /// Reopen the spool for reading at publish, bound to
    /// the validated primary directory.
    fn open_spool(&self) -> Result<Option<std::fs::File>, String> {
        let spool = self
            .spool
            .lock()
            .map_err(|_| "capture spool lock poisoned".to_owned())?;
        let Some(spool) = &*spool else {
            return Ok(None);
        };
        // Flush the writer before reading the spool back.
        if let Ok(writer) = spool.writer.lock() {
            use std::io::Write;
            let mut writer = writer;
            let _ = writer.flush();
        }
        #[cfg(unix)]
        {
            let opened = rustix::fs::openat(
                &self.primary.parent,
                &spool.name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|error| format!("cannot read capture spool: {error}"))?;
            Ok(Some(std::fs::File::from(opened)))
        }
        #[cfg(not(unix))]
        {
            std::fs::File::open(
                self.root
                    .join(self.primary.parent_components.join("/"))
                    .join(&spool.name),
            )
            .map(Some)
            .map_err(|error| format!("cannot read capture spool: {error}"))
        }
    }

    /// Remove the spool file; publication and every
    /// note/timeout path leave no spool behind.
    fn cleanup_spool(&self) {
        let Ok(mut spool) = self.spool.lock() else {
            return;
        };
        let Some(spool) = spool.take() else {
            return;
        };
        drop(spool.writer);
        #[cfg(unix)]
        {
            let _ = rustix::fs::unlinkat(
                &self.primary.parent,
                &spool.name,
                rustix::fs::AtFlags::empty(),
            );
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(
                self.root
                    .join(self.primary.parent_components.join("/"))
                    .join(&spool.name),
            );
        }
    }

    /// Publish the declared files as one set: every file
    /// stages to a private temp first, then every staged
    /// temp commits. A staging or commit failure
    /// discards the temps and clears every declared
    /// leaf, so neither a partial new set nor a stale
    /// previous file stands under a declared name.
    fn publish_files(
        &self,
        files: Vec<(&PreparedCaptureFile, &mut dyn std::io::Read)>,
    ) -> Vec<String> {
        let mut staged: Vec<(&PreparedCaptureFile, StagedCapture)> = Vec::new();
        for (file, content) in files {
            match self.stage_exclusive(file, content) {
                Ok(temp) => staged.push((file, temp)),
                Err(message) => {
                    for (file, temp) in staged {
                        self.discard_staged(file, &temp);
                    }
                    let mut failures = vec![format!(
                        "{}: cannot publish captured output to {}: {message}",
                        self.step_id, file.path
                    )];
                    failures.extend(self.clear_declared());
                    return failures;
                }
            }
        }
        let mut pending = staged.into_iter();
        while let Some((file, temp)) = pending.next() {
            if let Err(message) = self.commit_staged(file, &temp) {
                self.discard_staged(file, &temp);
                for (file, temp) in pending {
                    self.discard_staged(file, &temp);
                }
                let mut failures = vec![format!(
                    "{}: cannot publish captured output to {}: {message}",
                    self.step_id, file.path
                )];
                failures.extend(self.clear_declared());
                return failures;
            }
        }
        Vec::new()
    }

    /// Clear every declared capture leaf, through the
    /// validated parent only: a swapped parent refuses
    /// and nothing in the new directory is touched.
    /// Returns one failure line per leaf that could not
    /// clear.
    fn clear_declared(&self) -> Vec<String> {
        let mut failures = Vec::new();
        let mut files = vec![&self.primary];
        if let Some(machine) = &self.machine {
            files.push(machine);
        }
        for file in files {
            if let Err(message) = self.clear_declared_file(file) {
                failures.push(format!(
                    "{}: cannot clear stale captured output {}: {message}",
                    self.step_id, file.path
                ));
            }
        }
        failures
    }

    #[cfg(unix)]
    fn clear_declared_file(&self, file: &PreparedCaptureFile) -> Result<(), String> {
        let (_, identity) = open_capture_parent(&self.root, &file.parent_components, false)
            .map_err(|message| {
                format!("capture directory changed while the step ran: {message}")
            })?;
        if identity != file.parent_identity {
            return Err("capture directory changed while the step ran".to_owned());
        }
        match rustix::fs::unlinkat(&file.parent, &file.leaf, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(format!("cannot remove capture file: {error}")),
        }
    }

    #[cfg(not(unix))]
    fn clear_declared_file(&self, file: &PreparedCaptureFile) -> Result<(), String> {
        let target = self
            .root
            .join(file.parent_components.join("/"))
            .join(&file.leaf);
        match std::fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                Err("capture file is not a regular file".to_owned())
            }
            Ok(_) => std::fs::remove_file(&target)
                .map_err(|error| format!("cannot remove capture file: {error}")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!("cannot judge capture file: {error}")),
        }
    }

    /// Stage `content` for one declared capture file
    /// exclusively: a private temp in the validated
    /// parent directory, canonical mode and epoch mtime
    /// pinned on the temp. The parent directory must
    /// still be the validated inode by path; a swapped
    /// parent refuses before anything in the new
    /// directory is touched. [`Self::commit_staged`]
    /// links the temp into the leaf's place.
    #[cfg(unix)]
    fn stage_exclusive(
        &self,
        file: &PreparedCaptureFile,
        content: &mut dyn std::io::Read,
    ) -> Result<StagedCapture, String> {
        use std::os::unix::fs::PermissionsExt;
        let (_, identity) = open_capture_parent(&self.root, &file.parent_components, false)
            .map_err(|message| {
                format!("capture directory changed while the step ran: {message}")
            })?;
        if identity != file.parent_identity {
            return Err("capture directory changed while the step ran".to_owned());
        }
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let temp_name = format!(
            ".{}.capture-{}-{}",
            file.leaf,
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let temp = rustix::fs::openat(
            &file.parent,
            &temp_name,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .map_err(|error| format!("cannot create capture temp: {error}"))?;
        let mut temp = std::fs::File::from(temp);
        let staged = (|| -> Result<(), String> {
            std::io::copy(content, &mut temp)
                .map_err(|error| format!("cannot write capture temp: {error}"))?;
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
            Ok(())
        })();
        drop(temp);
        if let Err(message) = staged {
            let _ = rustix::fs::unlinkat(&file.parent, &temp_name, rustix::fs::AtFlags::empty());
            return Err(message);
        }
        Ok(StagedCapture { temp_name })
    }

    /// Commit one staged temp: the leaf removed and the
    /// temp hard-linked into its place, so a symlink
    /// planted at the leaf while the step ran is
    /// replaced as a link, never written through, and a
    /// replant between removal and link refuses instead
    /// of clobbering.
    #[cfg(unix)]
    fn commit_staged(
        &self,
        file: &PreparedCaptureFile,
        staged: &StagedCapture,
    ) -> Result<(), String> {
        match rustix::fs::unlinkat(&file.parent, &file.leaf, rustix::fs::AtFlags::empty()) {
            Ok(()) => {}
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(format!("cannot replace capture file: {error}"));
            }
        }
        rustix::fs::linkat(
            &file.parent,
            &staged.temp_name,
            &file.parent,
            &file.leaf,
            rustix::fs::AtFlags::empty(),
        )
        .map_err(|error| format!("cannot publish capture file exclusively: {error}"))?;
        let _ = rustix::fs::unlinkat(
            &file.parent,
            &staged.temp_name,
            rustix::fs::AtFlags::empty(),
        );
        Ok(())
    }

    #[cfg(unix)]
    fn discard_staged(&self, file: &PreparedCaptureFile, staged: &StagedCapture) {
        let _ = rustix::fs::unlinkat(
            &file.parent,
            &staged.temp_name,
            rustix::fs::AtFlags::empty(),
        );
    }

    /// Platforms without descriptor-relative opens stage
    /// by path under the same shape judgements; the
    /// parent-swap binding is the Unix form above.
    #[cfg(not(unix))]
    fn stage_exclusive(
        &self,
        file: &PreparedCaptureFile,
        content: &mut dyn std::io::Read,
    ) -> Result<StagedCapture, String> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let directory = self.root.join(file.parent_components.join("/"));
        let temp_path = directory.join(format!(
            ".{}.capture-{}-{}",
            file.leaf,
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|error| format!("cannot create capture temp: {error}"))?;
        if let Err(error) = std::io::copy(content, &mut out) {
            drop(out);
            let _ = std::fs::remove_file(&temp_path);
            return Err(format!("cannot write capture temp: {error}"));
        }
        Ok(StagedCapture { temp_path })
    }

    #[cfg(not(unix))]
    fn commit_staged(
        &self,
        file: &PreparedCaptureFile,
        staged: &StagedCapture,
    ) -> Result<(), String> {
        let target = self
            .root
            .join(file.parent_components.join("/"))
            .join(&file.leaf);
        match std::fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                return Err("capture file is not a regular file".to_owned());
            }
            Ok(_) => {
                std::fs::remove_file(&target)
                    .map_err(|error| format!("cannot replace capture file: {error}"))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot judge capture file: {error}")),
        }
        std::fs::rename(&staged.temp_path, &target)
            .map_err(|error| format!("cannot publish capture file: {error}"))
    }

    #[cfg(not(unix))]
    fn discard_staged(&self, _file: &PreparedCaptureFile, staged: &StagedCapture) {
        let _ = std::fs::remove_file(&staged.temp_path);
    }
}

/// One staged capture temp awaiting commit.
struct StagedCapture {
    #[cfg(unix)]
    temp_name: String,
    #[cfg(not(unix))]
    temp_path: std::path::PathBuf,
}

/// The machine verdict record for an rpmlint run.
/// rpmlint's report is not parsed: the verdict is its
/// documented exit code alone — 0 no errors, 64 an
/// error message printed, 66 badness threshold
/// exceeded, 1 unspecified error, 2 interrupted; any
/// other nonzero exit is a tool error, never findings.
/// The record names the validator, that verdict, and
/// the raw log beside it; OBS needs nothing else from
/// the fallback, and the log carries the findings in
/// rpmlint's own words.
pub fn rpmlint_machine_record(exit_code: Option<i32>, signal: Option<i32>, log: &str) -> String {
    let status = match (exit_code, signal) {
        (Some(0), _) => "pass",
        (Some(64 | 66), _) => "findings",
        (Some(2), _) => "interrupted",
        (Some(_), _) => "error",
        (None, Some(_)) => "signal",
        (None, None) => "error",
    };
    let mut record = serde_json::json!({
        "program": "rpmlint",
        "validator": "rpmlint",
        "status": status,
        "exit_code": exit_code,
        "log": log,
    });
    if let Some(signal) = signal {
        record["signal"] = serde_json::json!(signal);
    }
    record.to_string() + "\n"
}

/// Render the human lint report from an rpmcrab
/// `--format json` document: session banner, version,
/// checks line, one line per finding record in document
/// order, stderr diagnostics, and the summary line from
/// the typed verdict summary. Returns the report and
/// any inconsistency between the summary and the step
/// verdict or the finding records; a document that is
/// not the modelled shape at all is an error naming
/// the field. Unknown extra fields are the tool's to
/// add and never refuse the render.
pub fn render_rpmcrab_report(
    raw: &[u8],
    stderr: &str,
    step_exit: Option<i32>,
) -> Result<(String, Option<String>), String> {
    let document: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|error| format!("stdout is not an rpmcrab JSON document: {error}"))?;
    let field = |name: &str| -> Result<&serde_json::Value, String> {
        document
            .get(name)
            .ok_or_else(|| format!("rpmcrab JSON document carries no {name:?} field"))
    };
    let text_field = |value: &serde_json::Value, name: &str| -> Result<String, String> {
        value
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("rpmcrab JSON field {name:?} is not a string"))
    };
    let count_field = |value: &serde_json::Value, name: &str| -> Result<u64, String> {
        value
            .as_u64()
            .ok_or_else(|| format!("rpmcrab JSON field {name:?} is not a count"))
    };
    let program = text_field(field("program")?, "program")?;
    let version = text_field(field("version")?, "version")?;
    let checks = count_field(field("checks")?, "checks")?;
    let header_packages = count_field(field("packages")?, "packages")?;
    let duration = field("duration_secs")?
        .as_f64()
        .ok_or_else(|| "rpmcrab JSON field \"duration_secs\" is not a number".to_owned())?;
    let findings = field("findings")?
        .as_array()
        .ok_or_else(|| "rpmcrab JSON field \"findings\" is not an array".to_owned())?;
    let summary = field("summary")?;
    let summary_count = |name: &str| -> Result<u64, String> {
        count_field(
            summary
                .get(name)
                .ok_or_else(|| format!("rpmcrab JSON summary carries no {name:?} field"))?,
            name,
        )
    };
    let errors = summary_count("errors")?;
    let warnings = summary_count("warnings")?;
    let filtered = summary_count("filtered")?;
    let packages = summary_count("packages")?;
    let specfiles = summary_count("specfiles")?;
    let summary_exit = summary
        .get("exit_code")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| "rpmcrab JSON summary carries no \"exit_code\" count".to_owned())?;
    let mut inconsistencies: Vec<String> = Vec::new();
    if program != "rpmcrab" {
        inconsistencies.push(format!("program is {program:?}, not rpmcrab"));
    }
    if let Some(step_exit) = step_exit
        && summary_exit != i64::from(step_exit)
    {
        inconsistencies.push(format!(
            "summary exit_code {summary_exit} disagrees with step exit {step_exit}"
        ));
    }
    if duration < 0.0 {
        inconsistencies.push(format!("duration_secs {duration} is negative"));
    }
    let mut report = String::new();
    report.push_str(
        "============================ rpmcrab session starts ============================\n",
    );
    report.push_str(&format!("rpmcrab: {version}\n"));
    report.push_str(&format!(
        "checks: {checks}, packages: {header_packages}\n\n"
    ));
    let (mut error_records, mut warning_records) = (0u64, 0u64);
    for finding in findings {
        let level = text_field(
            finding
                .get("level")
                .ok_or_else(|| "rpmcrab finding carries no \"level\" field".to_owned())?,
            "level",
        )?;
        match level.as_str() {
            "E" => error_records += 1,
            "W" => warning_records += 1,
            "I" => {}
            other => {
                inconsistencies.push(format!(
                    "finding level {other:?} is not modelled; recorded as-is"
                ));
            }
        }
        let check = text_field(
            finding
                .get("check")
                .ok_or_else(|| "rpmcrab finding carries no \"check\" field".to_owned())?,
            "check",
        )?;
        let package = text_field(
            finding
                .get("package")
                .ok_or_else(|| "rpmcrab finding carries no \"package\" field".to_owned())?,
            "package",
        )?;
        let arch = match finding.get("arch") {
            Some(serde_json::Value::Null) | None => String::new(),
            Some(value) => format!(".{}", text_field(value, "arch")?),
        };
        let line = match finding.get("line") {
            Some(serde_json::Value::Null) | None => String::new(),
            Some(value) => format!("{}:", count_field(value, "line")?),
        };
        let mut details = String::new();
        if let Some(values) = finding.get("details") {
            let values = values
                .as_array()
                .ok_or_else(|| "rpmcrab finding \"details\" is not an array".to_owned())?;
            for value in values {
                let detail = text_field(value, "details")?;
                if !detail.is_empty() {
                    details.push(' ');
                    details.push_str(&detail);
                }
            }
        }
        report.push_str(&format!(
            "{package}{arch}:{line} {level}: {check}{details}\n"
        ));
    }
    if error_records != errors {
        inconsistencies.push(format!(
            "summary errors {errors} disagrees with {error_records} error records"
        ));
    }
    if warning_records != warnings {
        inconsistencies.push(format!(
            "summary warnings {warnings} disagrees with {warning_records} warning records"
        ));
    }
    if !stderr.trim().is_empty() {
        if !findings.is_empty() {
            report.push('\n');
        }
        report.push_str(stderr.trim_end_matches('\n'));
        report.push('\n');
    }
    report.push_str(&format!(
        " {packages} packages and {specfiles} specfiles checked; \
         {errors} errors, {warnings} warnings, {filtered} filtered; \
         has taken {:.1} s \n",
        duration.max(0.0)
    ));
    Ok((
        report,
        if inconsistencies.is_empty() {
            None
        } else {
            Some(inconsistencies.join("; "))
        },
    ))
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
    /// allowed executor failure and on a post-failure always-run
    /// step, where no exit code or signal exists.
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

/// Resolve a directory below `root` in the root
/// context execution sees: symlink components resolve
/// inside the root, so an in-root absolute link such
/// as `/var/run -> /run` enumerates the build root's
/// `/run`, never the host's. Unresolvable shapes
/// (missing component, unreadable link, hop limit)
/// return `None`: the plain join would follow an
/// earlier absolute link onto the host.
pub fn resolve_dir_in_root(
    root: &std::path::Path,
    relative: &std::path::Path,
) -> Option<std::path::PathBuf> {
    use std::collections::VecDeque;
    use std::path::Component;
    let mut queue: VecDeque<std::ffi::OsString> = relative
        .components()
        .map(|component| component.as_os_str().to_owned())
        .collect();
    let mut current = root.to_path_buf();
    let mut hops = 0usize;
    while let Some(component) = queue.pop_front() {
        if component == "." {
            continue;
        }
        if component == ".." {
            if current != root {
                current.pop();
            }
            continue;
        }
        let next = current.join(&component);
        let Ok(metadata) = std::fs::symlink_metadata(&next) else {
            return None;
        };
        if metadata.file_type().is_symlink() {
            hops += 1;
            if hops > 40 {
                return None;
            }
            let Ok(target) = std::fs::read_link(&next) else {
                return None;
            };
            if target.is_absolute() {
                current = root.to_path_buf();
            }
            let mut rest: VecDeque<std::ffi::OsString> = target
                .components()
                .filter(|component| !matches!(component, Component::RootDir))
                .map(|component| component.as_os_str().to_owned())
                .collect();
            rest.extend(queue);
            queue = rest;
            continue;
        }
        current = next;
    }
    Some(current)
}

/// Expand a step's declared argv globs against its
/// workdir below `root` (the prepared root as the
/// executor sees it on the host). Literal entries
/// carrying `*` or `?` match file names in that
/// directory, sorted bytewise; an entry matching
/// nothing, a non-literal entry, and an undeclared step
/// pass through verbatim.
pub fn expand_step_argv_globs(step: &Step, root: &std::path::Path) -> Step {
    if !step.expand_argv_globs {
        return step.clone();
    }
    let dir = resolve_dir_in_root(
        root,
        std::path::Path::new(step.effective_workdir().relative()),
    );
    let mut names: Vec<String> = dir
        .as_deref()
        .and_then(|dir| std::fs::read_dir(dir).ok())
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    let mut args = Vec::new();
    for arg in step.command.args() {
        let matched: Vec<&String> = match arg.as_literal() {
            Some(pattern) if pattern.contains(['*', '?']) => names
                .iter()
                .filter(|name| glob_match(pattern, name))
                .collect(),
            _ => Vec::new(),
        };
        if matched.is_empty() {
            args.push(arg.clone());
        } else {
            args.extend(
                matched
                    .into_iter()
                    .map(|name| StepText::literal(name.clone())),
            );
        }
    }
    let mut expanded = step.clone();
    if let Ok(command) = BuildCommand::new_typed(step.command.program(), args) {
        expanded.command = command;
    }
    expanded
}

/// File-name glob match: `*` any run, `?` one char,
/// everything else literal. A leading dot matches only
/// a pattern starting with a dot, as shell expansion.
fn glob_match(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    fn inner(pattern: &[char], name: &[char]) -> bool {
        match pattern.first() {
            None => name.is_empty(),
            Some('*') => {
                inner(&pattern[1..], name) || (!name.is_empty() && inner(pattern, &name[1..]))
            }
            Some('?') => !name.is_empty() && inner(&pattern[1..], &name[1..]),
            Some(c) => name.first() == Some(c) && inner(&pattern[1..], &name[1..]),
        }
    }
    inner(&pattern, &name)
}

/// Execute steps in order, failing on the first step whose
/// failure its [`FailurePolicy`] does not allow; later steps
/// are skipped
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
    // Environment typed ops export to later steps.
    let mut exported_env: BTreeMap<String, String> = BTreeMap::new();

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
                            // Never ran: a timeout is
                            // indeterminate under every
                            // policy, never an allowed
                            // failure.
                            allowed_failure: false,
                        });
                    }
                }
            }
            break;
        }
        let step_started = Instant::now();
        // Later steps inherit op-exported environment
        // entries they do not declare themselves.
        let owned_step;
        let step = if exported_env.is_empty() {
            step
        } else {
            owned_step = {
                let mut step = step.clone();
                for (key, value) in &exported_env {
                    step.env
                        .entry(key.clone())
                        .or_insert_with(|| StepText::literal(value.clone()));
                }
                step
            };
            &owned_step
        };
        let outcome = match executor.run_step(step, timeout) {
            Ok(outcome) => outcome,
            Err(error) => {
                metrics.increment(&format!("step.{}.executor_failed", step.stage.name()));
                // An executor error is indeterminate: only
                // `AllowAny` continues past it. `AllowExit`
                // covers the judged exit alone, so an
                // unprovable condition (the fallback
                // validator's presence probe) fails the
                // execution instead of leaving the primary
                // skip record standing with no verdict.
                if step.failure_policy.allows_executor() || first_failure.is_some() {
                    if step.failure_policy.allows_executor() {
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
                        allowed_failure: step.failure_policy.allows_executor(),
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
        let mut outcome = outcome;
        exported_env.extend(
            outcome
                .exported_env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
        if let Some(kind) = &step.output_record {
            let record = serde_json::json!({
                "record": kind,
                "step": step.id,
                "exit_code": outcome.exit_code,
                "signal": outcome.signal,
                "timed_out": outcome.timed_out,
            });
            outcome.output = format!("{record}\n{}", outcome.output);
        }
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
        } else if (step.failure_policy.allows_exit() && !outcome.timed_out)
            || first_failure.is_some()
        {
            if outcome.timed_out {
                metrics.increment(&format!("step.{}.timed_out", step.stage.name()));
            } else if step.failure_policy.allows_exit() {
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
                allowed_failure: step.failure_policy.allows_exit() && !outcome.timed_out,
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
            step("optional", InstallPhase::Scriptlet).with_failure_policy(FailurePolicy::AllowAny),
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
    fn allowed_exit_failure_is_recorded_and_execution_continues() {
        let plan = InstallPlan::new(vec![
            step("bulk", InstallPhase::Bulk),
            step("optional", InstallPhase::Scriptlet).with_failure_policy(FailurePolicy::AllowExit),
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
    fn allow_exit_failure_does_not_suppress_executor_errors() {
        // The fallback-validator shape: the primary step
        // recorded its skip, the fallback's exit is
        // advisory (`AllowExit`), but its presence probe
        // could not prove the primary absent — an
        // executor error, indeterminate. Execution fails
        // with that error instead of succeeding on the
        // skip record alone with no fallback verdict,
        // and later steps do not run.
        let steps = vec![
            Step::build(
                "rpmlint",
                BuildCommand::new("/usr/bin/rpmcrab", Vec::new()).unwrap(),
            ),
            Step::build(
                "rpmlint-fallback",
                BuildCommand::new("/usr/bin/rpmlint", Vec::new()).unwrap(),
            )
            .with_failure_policy(FailurePolicy::AllowExit)
            .with_run_if_program_absent("/usr/bin/rpmcrab"),
            Step::build(
                "baselibs",
                BuildCommand::new("/usr/bin/mkbaselibs", Vec::new()).unwrap(),
            ),
        ];
        let mut executor = ScriptedExecutor::new(vec![
            Ok(StepOutcome::exited(0)),
            Err(ExecutorError::other(
                "cannot prove program \"/usr/bin/rpmcrab\" present or absent \
                 in the container image: probe exited Some(2)"
                    .to_owned(),
            )),
        ]);
        let metrics = Metrics::new();
        let error = execute_steps(&steps, &mut executor, &metrics, None).unwrap_err();
        assert_eq!(executor.ran, ["rpmlint", "rpmlint-fallback"]);
        assert_eq!(error.step_id(), "rpmlint-fallback");
        assert!(
            matches!(error, StepsError::ExecutorFailed { .. }),
            "{error:?}"
        );
        let completed: Vec<&str> = error.completed().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(completed, ["rpmlint"]);
        assert_eq!(counter(&metrics, "step.build.executor_failed"), 1);
        assert_eq!(counter(&metrics, "step.build.failed_allowed"), 0);
    }

    #[test]
    fn failure_policy_signal_timeout_and_post_failure_edges() {
        // A signal is a judged outcome: AllowExit
        // continues past it.
        let plan = InstallPlan::new(vec![
            step("optional", InstallPhase::Scriptlet).with_failure_policy(FailurePolicy::AllowExit),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![
            Ok(StepOutcome {
                exit_code: None,
                signal: Some(9),
                ..Default::default()
            }),
            Ok(StepOutcome::exited(0)),
        ]);
        let metrics = Metrics::new();
        let report = execute_plan(&plan, &mut executor, &metrics).unwrap();
        assert_eq!(executor.ran, ["optional", "finalize"]);
        assert!(report.steps[0].allowed_failure);
        assert_eq!(report.steps[0].signal, Some(9));
        // A timeout is indeterminate under every policy,
        // AllowAny included.
        let plan = InstallPlan::new(vec![
            step("optional", InstallPhase::Scriptlet).with_failure_policy(FailurePolicy::AllowAny),
            step("finalize", InstallPhase::Finalize),
        ])
        .unwrap();
        let mut executor = ScriptedExecutor::new(vec![Ok(StepOutcome {
            exit_code: None,
            timed_out: true,
            ..Default::default()
        })]);
        let metrics = Metrics::new();
        let error = execute_plan(&plan, &mut executor, &metrics).unwrap_err();
        assert_eq!(executor.ran, ["optional"]);
        assert!(matches!(
            error,
            StepsError::StepFailed {
                timed_out: true,
                ..
            }
        ));
        // Post-failure, an always-run AllowExit step's
        // executor error is recorded without replacing
        // the primary failure, and is not an allowed
        // failure.
        let steps = vec![
            step("build", InstallPhase::Bulk),
            step("wrapup", InstallPhase::Finalize)
                .with_always_run(true)
                .with_failure_policy(FailurePolicy::AllowExit),
        ];
        let mut executor = ScriptedExecutor::new(vec![
            Ok(StepOutcome::exited(2)),
            Err(ExecutorError::other("probe indeterminate".to_owned())),
        ]);
        let metrics = Metrics::new();
        let error = execute_steps(&steps, &mut executor, &metrics, None).unwrap_err();
        assert_eq!(error.step_id(), "build");
        assert_eq!(error.completed().len(), 1);
        assert_eq!(error.completed()[0].id, "wrapup");
        assert!(error.completed()[0].error.is_some());
        assert!(!error.completed()[0].allowed_failure);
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
    fn typed_step_combinations_refuse_or_honour_explicitly() {
        // A typed op or image operation spawns no
        // command: every declaration naming a spawned
        // command's mechanism refuses beside it, in plan
        // validation and in the shared executor judgement
        // alike, instead of one side being dropped.
        let op = || {
            Step::op(
                "epoch",
                StepOp::DebEpoch {
                    changelog: PosixPath::new("/src/debian/changelog").unwrap(),
                },
            )
        };
        let image = || {
            Step::new(
                "pin",
                Stage::Build,
                BuildCommand::new("buildcrab-image-operation", vec!["archive-pin".into()]).unwrap(),
            )
            .with_image_operation(ImageOperation::ArchivePin {
                archive: PosixPath::new("/OTHER/image.tar").unwrap(),
                epoch: 1,
                oci: false,
            })
        };
        assert_eq!(
            op().run_as,
            RunAs::Root,
            "an op declares the engine identity"
        );
        assert!(validate_steps(&[op()]).is_ok());
        assert!(validate_steps(&[image()]).is_ok());
        // Host beside an image operation is the stock
        // host-side shape; an install-phase op is the
        // bootstrap extraction shape. Both pass.
        assert!(validate_steps(&[image().with_host(true)]).is_ok());
        // The build user beside an image operation is
        // honoured for its tools and published files.
        assert!(validate_steps(&[image().with_run_as(RunAs::BuildUser)]).is_ok());
        assert!(
            InstallPlan::new(vec![Step::install_op(
                "extract",
                InstallPhase::Prepare,
                StepOp::TarExtract {
                    label: "bootstrap".into(),
                    archive: PosixPath::new("/deps/base.tar").unwrap(),
                    dest: PosixPath::root(),
                    excludes: Vec::new(),
                },
            )])
            .is_ok()
        );
        let capture = OutputCapture::new(PosixPath::new("/OTHER/report.txt").unwrap());
        for (step, needle) in [
            (
                op().with_image_operation(ImageOperation::ArchivePin {
                    archive: PosixPath::new("/OTHER/image.tar").unwrap(),
                    epoch: 1,
                    oci: false,
                }),
                "together",
            ),
            (op().with_output_capture(capture.clone()), "output capture"),
            (image().with_output_capture(capture), "output capture"),
            (op().with_expand_argv_globs(true), "glob"),
            (image().with_expand_argv_globs(true), "glob"),
            (op().with_umask(0o022), "umask"),
            (image().with_umask(0o022), "umask"),
            (
                op().with_workdir(PosixPath::new("/src").unwrap()),
                "workdir",
            ),
            (op().with_run_as(RunAs::BuildUser), "build user"),
            (op().with_host(true), "host"),
            (op().with_login_shell(true), "login shell"),
            (image().with_sys_chroot(true), "sys-chroot"),
            (op().with_stdin("echo hi\n"), "stdin"),
            (image().with_stdin("echo hi\n"), "stdin"),
        ] {
            let refusal = step_combination_refusal(&step).expect("refused combination");
            assert!(refusal.contains(needle), "{refusal} names {needle}");
            let error = validate_steps(&[step]).unwrap_err();
            assert!(
                matches!(error, PlanError::InvalidStepCombination { .. }),
                "{error}"
            );
        }
        // An image operation on an install phase refuses
        // through the install plan too.
        let mut install_image = image();
        install_image.phase = Some(InstallPhase::Bulk);
        install_image.stage = InstallPhase::Bulk.stage();
        assert!(InstallPlan::new(vec![install_image]).is_err());
        // Beside any step: a mask past 0o777 and an empty
        // record kind refuse; a declared umask, capture,
        // glob, and record on a command step pass -- each
        // is honoured by the executors and plan executor.
        let command = || Step::build("tool", BuildCommand::new("tool", vec![]).unwrap());
        assert!(validate_steps(&[command().with_umask(0o1000)]).is_err());
        assert!(validate_steps(&[command().with_output_record("")]).is_err());
        assert!(
            validate_steps(&[command()
                .with_umask(0o022)
                .with_expand_argv_globs(true)
                .with_output_record("lintian")
                .with_output_capture(OutputCapture::new(
                    PosixPath::new("/OTHER/report.txt").unwrap(),
                ))])
            .is_ok()
        );
        // Run-if-program-absent beside an install phase
        // refuses in the shared check for an ordinary
        // command step, so plan validation and both
        // executors judge it identically instead of the
        // container executor probing where the in-root
        // executor refused.
        let conditional_install = Step::install(
            "install-tool",
            InstallPhase::Bulk,
            BuildCommand::new("tool", vec![]).unwrap(),
        )
        .with_run_if_program_absent("/usr/bin/rpmcrab");
        assert_eq!(
            step_combination_refusal(&conditional_install),
            Some("run-if-program-absent beside an install phase")
        );
        assert!(validate_steps(&[conditional_install]).is_err());
        // The same condition on a build step passes.
        assert!(
            validate_steps(&[command().with_run_if_program_absent("/usr/bin/rpmcrab")]).is_ok()
        );
        // A record beside a typed op is honoured: the
        // plan executor wraps the op outcome.
        let mut executor = ScriptedExecutor::new(vec![Ok(StepOutcome {
            exit_code: Some(0),
            output: "{\"record\":\"deb-epoch\"}\n".into(),
            ..StepOutcome::default()
        })]);
        let metrics = Metrics::new();
        let report = execute_steps(
            &[op().with_output_record("epoch")],
            &mut executor,
            &metrics,
            None,
        )
        .unwrap();
        assert!(
            report.steps[0].output.starts_with("{\"exit_code\":0"),
            "{}",
            report.steps[0].output
        );
        assert!(report.steps[0].output.contains("\"record\":\"epoch\""));
    }

    #[test]
    fn typed_step_timeout_and_env_judge_identically() {
        // Zero timeout: nothing runs, the timeout reports.
        let ran = std::cell::Cell::new(false);
        let outcome = run_typed_step(Some(Duration::ZERO), || {
            ran.set(true);
            Ok(StepOutcome::exited(0))
        })
        .unwrap();
        assert!(!ran.get());
        assert!(outcome.timed_out);
        assert_eq!(outcome.exit_code, None);
        // An overrun reports the timeout with no exit
        // code and no exported environment, output kept.
        let outcome = run_typed_step(Some(Duration::from_millis(1)), || {
            std::thread::sleep(Duration::from_millis(20));
            Ok(StepOutcome {
                exit_code: Some(0),
                output: "record\n".into(),
                exported_env: BTreeMap::from([("SOURCE_DATE_EPOCH".into(), "1".into())]),
                ..StepOutcome::default()
            })
        })
        .unwrap();
        assert!(outcome.timed_out);
        assert_eq!(outcome.exit_code, None);
        assert!(outcome.exported_env.is_empty());
        assert_eq!(outcome.output, "record\n");
        // Inside the bound the outcome stands.
        let outcome =
            run_typed_step(Some(Duration::from_secs(60)), || Ok(StepOutcome::exited(0))).unwrap();
        assert!(outcome.success());
        // The typed environment is the step environment
        // alone, resolved against the host root.
        let step = Step::op(
            "epoch",
            StepOp::DebEpoch {
                changelog: PosixPath::new("/src/debian/changelog").unwrap(),
            },
        )
        .with_env(BTreeMap::from([
            ("SOURCE_DATE_EPOCH".to_owned(), StepText::literal("42")),
            (
                "ROOTED".to_owned(),
                StepText::root_path(PosixPath::new("/src").unwrap()),
            ),
        ]));
        let env = typed_step_env(&step, std::path::Path::new("/host/root"));
        assert_eq!(env.len(), 2, "{env:?}");
        assert_eq!(env["ROOTED"], "/host/root/src");
        // A spawned tool sees that plus the engine PATH
        // only when the step declares none.
        let tool_env = typed_tool_env(&env);
        assert_eq!(tool_env.get("PATH"), std::env::var("PATH").ok().as_ref());
        let mut declared = env.clone();
        declared.insert("PATH".into(), "/declared".into());
        assert_eq!(typed_tool_env(&declared)["PATH"], "/declared");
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
        for (epoch, mtime) in [("1765972800", 1_765_972_801), ("010", 11), ("08", 9)] {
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
    fn output_capture_empty_stdout_is_not_the_combined_output() {
        // A step that wrote only stderr captured an
        // empty stdout: the machine artifact is that
        // empty stdout, never the combined output
        // replayed as if it were stdout.
        let root = capture_root("empty-stdout");
        let step = Step::build(
            "tool",
            BuildCommand::new("/usr/bin/tool", Vec::new()).unwrap(),
        )
        .with_output_capture(
            OutputCapture::new(PosixPath::new("/OTHER/report.log").unwrap())
                .with_machine_artifact(PosixPath::new("/OTHER/report.json").unwrap()),
        );
        let capture = prepared_capture(&step, &root);
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: "err\n".to_owned(),
            streams: Some(SeparateStreams::new(String::new(), "err\n".to_owned())),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            std::fs::read_to_string(root.join("OTHER/report.json")).unwrap(),
            ""
        );
        assert_eq!(
            std::fs::read_to_string(root.join("OTHER/report.log")).unwrap(),
            "err\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rpmlint_record_is_the_exit_verdict_and_log_pointer_only() {
        // Documented rpmlint exits: 0 no errors, 64 an
        // error message, 66 badness threshold, 1
        // unspecified error, 2 interrupted. Anything
        // else nonzero is a tool error, never findings,
        // and a signal carries no exit code.
        for (exit_code, signal, status) in [
            (Some(0), None, "pass"),
            (Some(64), None, "findings"),
            (Some(66), None, "findings"),
            (Some(1), None, "error"),
            (Some(2), None, "interrupted"),
            (Some(3), None, "error"),
            (None, Some(9), "signal"),
            (None, None, "error"),
        ] {
            let record: serde_json::Value =
                serde_json::from_str(&rpmlint_machine_record(exit_code, signal, "rpmlint.log"))
                    .unwrap();
            assert_eq!(record["program"], "rpmlint", "{exit_code:?}");
            assert_eq!(record["validator"], "rpmlint", "{exit_code:?}");
            assert_eq!(record["status"], status, "{exit_code:?}");
            assert_eq!(record["exit_code"], serde_json::json!(exit_code));
            assert_eq!(record["log"], "rpmlint.log");
            assert!(record.get("findings").is_none(), "{record}");
            assert!(record.get("summary").is_none(), "{record}");
            assert_eq!(
                record.get("signal").cloned(),
                signal.map(|signal| serde_json::json!(signal))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rpmlint_capture_publishes_the_raw_log_verbatim() {
        use std::io::Write as _;
        let root = capture_root("rpmlint-raw");
        let step = Step::build(
            "rpmlint-fallback",
            BuildCommand::new("/usr/bin/rpmlint", Vec::new()).unwrap(),
        )
        .with_output_capture(
            OutputCapture::new(PosixPath::new("/OTHER/rpmlint.log").unwrap())
                .with_rpmlint_record(PosixPath::new("/OTHER/rpmcrab.json").unwrap()),
        );
        let capture = prepared_capture(&step, &root);
        // Bytes no parser or decoder may touch: invalid
        // UTF-8, no trailing newline, finding-shaped
        // lines the record must not reinterpret.
        let raw: &[u8] = b"demo: E: no-url-tag\xff\xfe no newline";
        {
            let writer = capture.spool_writer().unwrap();
            writer.lock().unwrap().write_all(raw).unwrap();
        }
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(66),
            output: "bounded replay\n".to_owned(),
            streams: Some(SeparateStreams::new(
                String::new(),
                "diagnostic\n".to_owned(),
            )),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(66), "{}", outcome.output);
        let mut published = raw.to_vec();
        published.extend_from_slice(b"diagnostic\n");
        assert_eq!(
            std::fs::read(root.join("OTHER/rpmlint.log")).unwrap(),
            published
        );
        let record: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("OTHER/rpmcrab.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(record["validator"], "rpmlint");
        assert_eq!(record["status"], "findings");
        assert_eq!(record["exit_code"], 66);
        assert_eq!(record["log"], "rpmlint.log");
        assert!(record.get("findings").is_none(), "{record}");
        assert!(record.get("summary").is_none(), "{record}");
        // The same findings exit over an incomplete spool:
        // the report is lost and the declared set clears,
        // so the step reports the capture failure (exit 1),
        // never the 66 verdict standing over no report.
        // Every verdict exit (0, 64, 66) behaves alike; a
        // fatal tool exit keeps its own verdict.
        for (exit_code, reported) in [(0, 1), (64, 1), (66, 1), (3, 3)] {
            std::fs::write(root.join("OTHER/rpmlint.log"), "stale\n").unwrap();
            std::fs::write(root.join("OTHER/rpmcrab.json"), "stale\n").unwrap();
            let capture = prepared_capture(&step, &root);
            let outcome = capture.publish(StepOutcome {
                exit_code: Some(exit_code),
                output: "bounded replay\n".to_owned(),
                spool_error: Some("cannot spool captured output: full".to_owned()),
                ..Default::default()
            });
            assert_eq!(
                outcome.exit_code,
                Some(reported),
                "{exit_code}: {}",
                outcome.output
            );
            assert!(
                outcome.output.contains("spool incomplete"),
                "{}",
                outcome.output
            );
            assert!(!root.join("OTHER/rpmlint.log").exists(), "{exit_code}");
            assert!(!root.join("OTHER/rpmcrab.json").exists(), "{exit_code}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    fn rpmcrab_capture_step(missing_fails: bool) -> Step {
        let capture = OutputCapture::new(PosixPath::new("/OTHER/rpmlint.log").unwrap())
            .with_frame("\nRPMLINT report:\n===============\n", "\n")
            .with_rpmcrab_json(PosixPath::new("/OTHER/rpmcrab.json").unwrap());
        let capture = if missing_fails {
            capture.with_missing_program_failure(
                "rpmcrab not installed in build root; this distro provisions rpmcrab, refusing to skip lint\n",
            )
        } else {
            capture.with_missing_program_note(
                "rpmcrab not installed in build root; skipping rpmcrab\n",
            )
        };
        Step::build(
            "rpmlint",
            BuildCommand::new(
                "/usr/bin/rpmcrab",
                vec![
                    "--info".to_owned(),
                    "--format".to_owned(),
                    "json".to_owned(),
                ],
            )
            .unwrap(),
        )
        .with_output_capture(capture)
    }

    #[cfg(unix)]
    const RPMCRAB_JSON: &str = "{\n  \"program\": \"rpmcrab\",\n  \"version\": \"0.4.8\",\n  \"packages\": 2,\n  \"checks\": 48,\n  \"duration_secs\": 0.1,\n  \"findings\": [{\"level\": \"W\", \"check\": \"no-url-tag\", \"package\": \"demo\", \"arch\": \"noarch\", \"line\": null, \"details\": []}],\n  \"summary\": {\"errors\": 0, \"warnings\": 1, \"filtered\": 0, \"packages\": 2, \"specfiles\": 0, \"exit_code\": 0}\n}\n";

    #[cfg(unix)]
    #[test]
    fn rpmcrab_capture_renders_log_and_publishes_machine_json() {
        let root = capture_root("rpmcrab-render");
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: RPMCRAB_JSON.to_owned(),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        // The machine artifact is the raw document whole;
        // the log renders banner, finding, and the typed
        // summary from its records.
        assert_eq!(
            std::fs::read_to_string(root.join("OTHER/rpmcrab.json")).unwrap(),
            RPMCRAB_JSON
        );
        let log = std::fs::read_to_string(root.join("OTHER/rpmlint.log")).unwrap();
        assert!(log.contains("rpmcrab session starts"), "{log}");
        assert!(log.contains("rpmcrab: 0.4.8"), "{log}");
        assert!(log.contains("checks: 48, packages: 2"), "{log}");
        assert!(log.contains("demo.noarch: W: no-url-tag"), "{log}");
        assert!(
            log.contains(
                " 2 packages and 0 specfiles checked; 0 errors, 1 warnings, 0 filtered; has taken 0.1 s "
            ),
            "{log}"
        );
        // Unparsable machine output is present-but-broken:
        // explicit in the log, raw in the machine artifact,
        // and a lint verdict exit becomes a failure.
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: "not json\n".to_owned(),
            streams: Some(SeparateStreams::new(
                "not json\n".to_owned(),
                "boom\n".to_owned(),
            )),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(1), "{}", outcome.output);
        let log = std::fs::read_to_string(root.join("OTHER/rpmlint.log")).unwrap();
        assert!(log.contains("present but broken"), "{log}");
        assert!(log.contains("not json"), "{log}");
        assert_eq!(
            std::fs::read_to_string(root.join("OTHER/rpmcrab.json")).unwrap(),
            "not json\n"
        );
        // A summary disagreeing with the records is
        // recorded in the outcome; the lint verdict
        // stands and the machine document is whole.
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(64),
            output: RPMCRAB_JSON.replace("\"warnings\": 1", "\"warnings\": 2"),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(64), "{}", outcome.output);
        assert!(
            outcome.output.contains("rpmcrab report inconsistent"),
            "{}",
            outcome.output
        );
        // An unmodelled finding level renders as-is and
        // is recorded, never a verdict change.
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: RPMCRAB_JSON.replace("\"level\": \"W\"", "\"level\": \"X\""),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert!(
            outcome.output.contains("not modelled"),
            "{}",
            outcome.output
        );
        let log = std::fs::read_to_string(root.join("OTHER/rpmlint.log")).unwrap();
        assert!(log.contains("demo.noarch: X: no-url-tag"), "{log}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn missing_and_broken_program_publish_status_documents() {
        let root = capture_root("missing-broken");
        // Provisioned distro: absence fails, with the note
        // in the log and an absent status document beside.
        let capture = prepared_capture(&rpmcrab_capture_step(true), &root);
        let outcome = capture.missing_program_outcome().expect("policy declared");
        assert_eq!(outcome.exit_code, Some(1));
        assert!(outcome.output.contains("refusing to skip lint"));
        let document = std::fs::read_to_string(root.join("OTHER/rpmcrab.json")).unwrap();
        assert!(document.contains("\"status\":\"absent\""), "{document}");
        assert!(document.contains("\"summary\":null"), "{document}");
        // Old distro: absence is a noted skip, still with
        // the status document, never a destroyed build.
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        let outcome = capture.missing_program_outcome().expect("policy declared");
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.output.contains("skipping rpmcrab"));
        // Present-but-broken fails explicitly in both.
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        let outcome = capture.broken_program_outcome("dangling symlink");
        assert_eq!(outcome.exit_code, Some(1));
        assert!(outcome.output.contains("present but broken"));
        let document = std::fs::read_to_string(root.join("OTHER/rpmcrab.json")).unwrap();
        assert!(document.contains("\"status\":\"broken\""), "{document}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn capture_spool_publishes_whole_past_the_bounded_retention() {
        use std::io::Write as _;
        let root = capture_root("spool-whole");
        let capture = prepared_capture(&capture_step("", ""), &root);
        // Past the 1 MiB bounded retention, with a marker
        // in the middle the bounded replay drops.
        let mut whole = vec![b'a'; 700_000];
        whole.extend_from_slice(b"MIDDLE-MARKER\n");
        whole.extend(vec![b'b'; 700_000]);
        whole.push(b'\n');
        {
            let writer = capture.spool_writer().unwrap();
            writer.lock().unwrap().write_all(&whole).unwrap();
        }
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(64),
            output: "bounded replay\n".to_owned(),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(64), "{}", outcome.output);
        let published = std::fs::read(root.join("OTHER/rpmlint.log")).unwrap();
        assert_eq!(published, whole);
        // The spool never outlives publication.
        let leftovers: Vec<_> = std::fs::read_dir(root.join("OTHER"))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains("spool"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn spooled_capture_readers_each_start_at_zero() {
        use std::io::Write as _;
        // Rpmcrab render consumes the spool before the
        // machine artifact publishes; verbatim stages the
        // machine reader first. Both published files must
        // carry the whole spool, never a shared-offset
        // remainder.
        let root = capture_root("spool-readers");
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        {
            let writer = capture.spool_writer().unwrap();
            writer
                .lock()
                .unwrap()
                .write_all(RPMCRAB_JSON.as_bytes())
                .unwrap();
        }
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: "bounded\n".to_owned(),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            std::fs::read_to_string(root.join("OTHER/rpmcrab.json")).unwrap(),
            RPMCRAB_JSON
        );
        assert!(
            std::fs::read_to_string(root.join("OTHER/rpmlint.log"))
                .unwrap()
                .contains("demo.noarch: W: no-url-tag")
        );
        let verbatim = Step::build(
            "tool",
            BuildCommand::new("/usr/bin/tool", Vec::new()).unwrap(),
        )
        .with_output_capture(
            OutputCapture::new(PosixPath::new("/OTHER/report.log").unwrap())
                .with_machine_artifact(PosixPath::new("/OTHER/report.json").unwrap()),
        );
        let capture = prepared_capture(&verbatim, &root);
        {
            let writer = capture.spool_writer().unwrap();
            writer.lock().unwrap().write_all(b"whole spool\n").unwrap();
        }
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: "bounded\n".to_owned(),
            streams: Some(SeparateStreams::new(String::new(), "err\n".to_owned())),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            std::fs::read_to_string(root.join("OTHER/report.json")).unwrap(),
            "whole spool\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("OTHER/report.log")).unwrap(),
            "whole spool\nerr\n"
        );
        // Abort removes the spool and clears stale leaves.
        let capture = prepared_capture(&verbatim, &root);
        {
            let writer = capture.spool_writer().unwrap();
            writer.lock().unwrap().write_all(b"partial").unwrap();
        }
        assert!(capture.abort().is_empty());
        assert!(!root.join("OTHER/report.log").exists());
        assert!(!root.join("OTHER/report.json").exists());
        let leftovers: Vec<_> = std::fs::read_dir(root.join("OTHER"))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains("spool"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn capture_timeout_and_spool_failure_clear_the_stale_set() {
        use std::io::Write as _;
        let root = capture_root("stale-set");
        let log = root.join("OTHER/rpmlint.log");
        let machine = root.join("OTHER/rpmcrab.json");
        // A timed-out step publishes nothing and clears
        // the previous report set, never leaving it to
        // pass as this step's.
        std::fs::write(&log, "stale\n").unwrap();
        std::fs::write(&machine, "stale\n").unwrap();
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        let outcome = capture.publish(StepOutcome {
            timed_out: true,
            output: "partial\n".to_owned(),
            ..Default::default()
        });
        assert!(outcome.timed_out);
        assert!(!log.exists(), "stale log survived a timeout");
        assert!(!machine.exists(), "stale machine artifact survived");
        // An incomplete spool publishes neither the
        // bounded-retention fallback nor the partial
        // spool, and clears the stale set.
        std::fs::write(&log, "stale\n").unwrap();
        std::fs::write(&machine, "stale\n").unwrap();
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        {
            let writer = capture.spool_writer().unwrap();
            writer.lock().unwrap().write_all(b"partial").unwrap();
        }
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(64),
            output: "bounded replay\n".to_owned(),
            spool_error: Some("cannot spool captured output: full".to_owned()),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(1), "{}", outcome.output);
        assert!(
            outcome.output.contains("spool incomplete"),
            "{}",
            outcome.output
        );
        assert!(!log.exists(), "fallback published over a failed spool");
        assert!(
            !machine.exists(),
            "partial set published over a failed spool"
        );
        // A partial set never stands: the machine
        // artifact commits, the primary leaf is a planted
        // directory whose commit refuses, and the
        // committed machine artifact clears again.
        std::fs::write(&machine, "stale\n").unwrap();
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        std::fs::create_dir(&log).unwrap();
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: RPMCRAB_JSON.to_owned(),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(1), "{}", outcome.output);
        assert!(!machine.exists(), "partial set left the machine artifact");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn spool_reopen_failure_preserves_its_reason() {
        use std::io::Write as _;
        let root = capture_root("spool-reopen");
        // No spool was ever created: missing, named as such.
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        let reason = capture.reopen_spool().unwrap_err();
        assert!(reason.contains("spool missing"), "{reason}");
        // A spool that vanished after creation is an open
        // error carrying the OS reason, with the prefix
        // exactly once, through publish as well: the
        // stale set clears and the verdict fails.
        let log = root.join("OTHER/rpmlint.log");
        let machine = root.join("OTHER/rpmcrab.json");
        std::fs::write(&log, "stale\n").unwrap();
        std::fs::write(&machine, "stale\n").unwrap();
        let capture = prepared_capture(&rpmcrab_capture_step(false), &root);
        {
            let writer = capture.spool_writer().unwrap();
            writer.lock().unwrap().write_all(b"whole\n").unwrap();
        }
        let spool_name = capture
            .spool
            .lock()
            .unwrap()
            .as_ref()
            .expect("spool created")
            .name
            .clone();
        std::fs::remove_file(root.join("OTHER").join(&spool_name)).unwrap();
        let reason = capture.reopen_spool().unwrap_err();
        assert!(!reason.contains("spool missing"), "{reason}");
        assert_eq!(
            reason.matches("cannot read capture spool").count(),
            1,
            "{reason}"
        );
        let outcome = capture.publish(StepOutcome {
            exit_code: Some(0),
            output: "bounded replay\n".to_owned(),
            ..Default::default()
        });
        assert_eq!(outcome.exit_code, Some(1), "{}", outcome.output);
        assert!(
            outcome.output.contains(&reason),
            "{} vs {reason}",
            outcome.output
        );
        assert!(!log.exists(), "stale log survived a failed spool");
        assert!(!machine.exists(), "stale machine artifact survived");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn capture_epoch_zero_is_a_real_epoch() {
        let root = capture_root("epoch-zero");
        let log = root.join("OTHER/rpmlint.log");
        for (epoch, epoch_mtime, mtime) in [("0", "", 1), ("", "0", 0), ("000", "", 1)] {
            let capture = prepared_capture(&capture_step(epoch, epoch_mtime), &root);
            let outcome = capture.publish(StepOutcome::exited(0));
            assert_eq!(outcome.exit_code, Some(0), "{epoch} {epoch_mtime}");
            assert_eq!(
                std::fs::metadata(&log)
                    .unwrap()
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                mtime,
                "{epoch} {epoch_mtime}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn glob_workdir_resolves_absolute_symlink_in_root() {
        let root = capture_root("glob-in-root");
        std::fs::create_dir_all(root.join("run")).unwrap();
        std::fs::create_dir_all(root.join("var")).unwrap();
        std::fs::write(root.join("run/in-root.rpm"), b"x").unwrap();
        std::os::unix::fs::symlink("/run", root.join("var/run")).unwrap();
        let dir = resolve_dir_in_root(&root, std::path::Path::new("var/run"));
        assert_eq!(dir.as_deref(), Some(root.join("run").as_path()));
        let names: Vec<String> = std::fs::read_dir(dir.as_ref().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["in-root.rpm"]);
        // Missing leaf below an absolute link resolves
        // to nothing, never the host subdir.
        assert_eq!(
            resolve_dir_in_root(&root, std::path::Path::new("var/run/systemd")),
            None
        );
        // Loop never resolves.
        std::os::unix::fs::symlink("/loop", root.join("loop")).unwrap();
        assert_eq!(
            resolve_dir_in_root(&root, std::path::Path::new("loop")),
            None
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn program_state_distinguishes_absent_from_broken() {
        use std::os::unix::fs::PermissionsExt;
        let root = capture_root("program-state");
        let program = root.join("rpmcrab");
        assert_eq!(classify_program_path(&program), ProgramState::Absent);
        // Dangling symlink: present, broken.
        std::os::unix::fs::symlink(root.join("gone"), &program).unwrap();
        assert!(matches!(
            classify_program_path(&program),
            ProgramState::Broken(_)
        ));
        std::fs::remove_file(&program).unwrap();
        // Non-executable regular file: present, broken.
        std::fs::write(&program, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            classify_program_path(&program),
            ProgramState::Broken(_)
        ));
        // Executable regular file, and a symlink to one.
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(classify_program_path(&program), ProgramState::Present);
        let link = root.join("rpmcrab-link");
        std::os::unix::fs::symlink(&program, &link).unwrap();
        assert_eq!(classify_program_path(&link), ProgramState::Present);
        // Directory: present, broken.
        assert!(matches!(
            classify_program_path(&root.join("OTHER")),
            ProgramState::Broken(_)
        ));
        // An absolute symlink resolves inside the root
        // it would execute in: /opt/tools/rpmcrab names
        // the in-root target, not the host path.
        std::fs::create_dir_all(root.join("opt/tools")).unwrap();
        let in_root = root.join("opt/tools/rpmcrab");
        std::fs::write(&in_root, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&in_root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let absolute_link = root.join("rpmcrab-absolute");
        std::os::unix::fs::symlink("/opt/tools/rpmcrab", &absolute_link).unwrap();
        assert_eq!(
            classify_program_path_in_root(&absolute_link, Some(&root)),
            ProgramState::Present
        );
        // A dangling in-root target is broken, and a
        // symlink loop never resolves.
        let dangling = root.join("rpmcrab-dangling");
        std::os::unix::fs::symlink("/opt/tools/gone", &dangling).unwrap();
        assert!(matches!(
            classify_program_path_in_root(&dangling, Some(&root)),
            ProgramState::Broken(_)
        ));
        let loop_link = root.join("rpmcrab-loop");
        std::os::unix::fs::symlink("/rpmcrab-loop", &loop_link).unwrap();
        assert!(matches!(
            classify_program_path_in_root(&loop_link, Some(&root)),
            ProgramState::Broken(_)
        ));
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
