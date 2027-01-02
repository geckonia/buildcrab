//! Typed executor operations for the image backends.
//!
//! The kiwi, docker, and productcompose backends declare
//! their post-build engine logic (package summaries,
//! repository preparation, container postprocessing, SBOM
//! generation, archive and output pinning, milestone
//! stamps) as one of these operations on the step instead
//! of an embedded shell script. The executor runs the
//! operation in the engine process against the prepared
//! root directory; external tools (`kiwi-ng`, `skopeo`,
//! `umoci`, `rpm`, `createrepo`, `xzdec`,
//! `generate_sbom`) are spawned with typed argv, never a
//! shell. Recipe-inherent shell (a Dockerfile `RUN`, kiwi
//! config scripts) stays with the recipe tool.
//!
//! Summaries, SBOM, and containerinfo travel as machine
//! JSON records: package query lines parse into records
//! and render back to the stock sidecar shape, the SBOM
//! document parses as JSON before it publishes, and the
//! containerinfo document is a JSON record whose `file`
//! field the operation stamps per archive.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::archive_names::{
    MAX_PAX_RECORDS, WrapperNameIndex, judge_pax_plain, judge_wrapper_member_name,
    pax_numeric_value_plain, pax_timestamp_past_epoch,
};
#[cfg(unix)]
use crate::paths::exclusive_temp_file_read_write;
use crate::paths::{
    TempFile, contained_ancestors, contained_dir, contained_path, exclusive_temp_dir,
    exclusive_temp_file, sanitised_bare_join, sanitised_join, set_dir_mode,
    set_file_mode_no_follow,
};

use sha2::{Digest, Sha256};

use crate::runner::{PosixPath, SPAWN_BUSY_WAIT, kill_process_group, spawn_retry_busy_until};

/// Hidden first argv token selecting the identity-drop
/// helper in the engine binary. The helper protocol is
/// `--buildcrab-exec-as <uid> <gid> <report-fd> <env-fd>
/// [options] -- <program> [args...]`: the report and the
/// NUL-separated `KEY=VALUE` environment travel on
/// inherited descriptors, never in argv (readable through
/// `/proc/<pid>/cmdline`) and never by path (a swapped
/// path could forge the report or block the helper on a
/// FIFO). It runs setgroups/setgid/setuid, applies the
/// carried environment, and execs the program.
pub const EXEC_AS_TOKEN: &str = "--buildcrab-exec-as";

/// Bound on the carried step environment, in
/// serialised bytes (`KEY=VALUE` plus the NUL
/// separator per entry). One limit shared by the
/// writer here and the helper reader, so an oversized
/// environment refuses before it is materialised
/// instead of after the whole file is written.
pub const EXEC_AS_ENV_LIMIT: usize = 16 * 1024 * 1024;

/// Parent side of one identity-drop helper launch: the
/// report and environment files whose duplicates the
/// helper inherits, plus those duplicate descriptor
/// numbers. The caller closes the duplicates with
/// [`ExecAsHandoff::close_inherited`] once the spawn
/// returns (success or failure) and reads the report
/// through the created handle, never by reopening a
/// path another identity could have swapped.
#[cfg(unix)]
pub struct ExecAsHandoff {
    report: std::fs::File,
    inherited: Vec<std::os::fd::OwnedFd>,
}

/// Non-unix shape of the handoff: identity switching
/// refuses before a handoff exists there, but callers
/// name the type unconditionally.
#[cfg(not(unix))]
pub struct ExecAsHandoff;

#[cfg(not(unix))]
impl ExecAsHandoff {
    pub fn close_inherited(&mut self) {}

    pub fn report(&mut self) -> String {
        String::new()
    }
}

#[cfg(unix)]
impl ExecAsHandoff {
    /// Close the parent copies of the descriptors the
    /// helper inherited. Idempotent; the report handle
    /// itself stays open for [`ExecAsHandoff::report`].
    pub fn close_inherited(&mut self) {
        // Dropping the owned duplicates closes them.
        self.inherited.clear();
    }

    /// The helper's refusal report, read capped through
    /// the created handle from the start of the file.
    pub fn report(&mut self) -> String {
        use std::io::Seek as _;
        if self.report.seek(std::io::SeekFrom::Start(0)).is_err() {
            return String::new();
        }
        let mut bytes = Vec::new();
        let _ = (&self.report)
            .take(DENIAL_REPORT_CAP)
            .read_to_end(&mut bytes);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

#[cfg(unix)]
impl Drop for ExecAsHandoff {
    fn drop(&mut self) {
        self.close_inherited();
    }
}

/// Build the identity-drop helper command for `uid`/`gid`
/// carrying `env` on an inherited descriptor, with the
/// refusal report on another. Neither the environment
/// nor a report path appears in argv. The caller adds
/// helper options and `-- <program> [args...]`, clears
/// the command environment, spawns, then closes the
/// handoff's inherited descriptors.
#[cfg(unix)]
pub fn exec_as_command(
    helper: &Path,
    uid: u32,
    gid: u32,
    env: &[(std::ffi::OsString, std::ffi::OsString)],
) -> std::io::Result<(Command, ExecAsHandoff)> {
    use std::io::Seek as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::AsRawFd as _;
    // Validate before materialising anything: the
    // helper splits entries at NUL and at the first
    // `=`, so a NUL in a key or value, an `=` or empty
    // key, or a serialised size past the shared bound
    // (separators counted) would corrupt or overflow
    // the handoff the direct command path refuses.
    let mut serialised = 0usize;
    for (key, value) in env {
        let key_bytes = key.as_os_str().as_bytes();
        let value_bytes = value.as_os_str().as_bytes();
        if key_bytes.is_empty() || key_bytes.contains(&b'=') || key_bytes.contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "identity-drop environment key is empty or carries `=` or NUL",
            ));
        }
        if value_bytes.contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "identity-drop environment value carries NUL",
            ));
        }
        serialised = serialised
            .checked_add(key_bytes.len() + 1 + value_bytes.len() + 1)
            .filter(|total| *total <= EXEC_AS_ENV_LIMIT)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "identity-drop environment exceeds the carried bound",
                )
            })?;
    }
    // Each operation names itself: a preparation
    // failure is never reported as a different step.
    let context = |what: &str, error: std::io::Error| {
        std::io::Error::new(error.kind(), format!("{what}: {error}"))
    };
    let (report_path, report) =
        exclusive_temp_file_read_write(&std::env::temp_dir(), "identity-report")
            .map_err(|error| context("cannot create identity-drop report file", error))?;
    // The guard retries removal on every failure path
    // below; a successful unlink disarms it. Unlink
    // each name immediately after creation, before the
    // next fallible operation, and require success:
    // the handles and their duplicates are the whole
    // handoff, so the carried environment never sits
    // named on disk (or forever if this process is
    // killed), and no failure leaves a name behind.
    // The report is read back through its handle; the
    // helper uses the inherited descriptors.
    let mut report_guard = TempFile::new(report_path);
    std::fs::remove_file(report_guard.path())
        .map_err(|error| context("cannot unlink identity-drop report file", error))?;
    report_guard.disarm();
    let (env_path, mut env_file) =
        exclusive_temp_file_read_write(&std::env::temp_dir(), "identity-env")
            .map_err(|error| context("cannot create identity-drop environment file", error))?;
    let mut env_guard = TempFile::new(env_path);
    std::fs::remove_file(env_guard.path())
        .map_err(|error| context("cannot unlink identity-drop environment file", error))?;
    env_guard.disarm();
    for (key, value) in env {
        env_file
            .write_all(key.as_os_str().as_bytes())
            .map_err(|error| context("cannot write identity-drop environment", error))?;
        env_file
            .write_all(b"=")
            .map_err(|error| context("cannot write identity-drop environment", error))?;
        env_file
            .write_all(value.as_os_str().as_bytes())
            .map_err(|error| context("cannot write identity-drop environment", error))?;
        env_file
            .write_all(&[0])
            .map_err(|error| context("cannot write identity-drop environment", error))?;
    }
    env_file
        .seek(std::io::SeekFrom::Start(0))
        .map_err(|error| context("cannot rewind identity-drop environment", error))?;
    // Duplicates without close-on-exec survive into the
    // helper; the originals stay close-on-exec here and
    // the helper closes the inherited numbers after
    // opening its own handles, so the step program never
    // inherits them.
    let mut inherited = Vec::new();
    let mut dup_fd = |file: &std::fs::File, what: &str| -> std::io::Result<i32> {
        // Above the standard descriptors: with some of
        // 0..=2 closed a plain duplicate could land
        // there, which the helper refuses as malformed.
        // Keep each low duplicate alive while duplicating
        // again so the next lands higher, then drop the
        // low ones.
        let mut low = Vec::new();
        let dup = loop {
            let dup = rustix::io::dup(file)
                .map_err(std::io::Error::from)
                .map_err(|error| context(what, error))?;
            if dup.as_raw_fd() > 2 {
                break dup;
            }
            low.push(dup);
        };
        drop(low);
        let fd = dup.as_raw_fd();
        inherited.push(dup);
        Ok(fd)
    };
    let report_fd = dup_fd(&report, "cannot duplicate identity-drop report descriptor")?;
    let env_fd = dup_fd(
        &env_file,
        "cannot duplicate identity-drop environment descriptor",
    )?;
    drop(env_file);
    let mut command = Command::new(helper);
    command
        .arg(EXEC_AS_TOKEN)
        .arg(uid.to_string())
        .arg(gid.to_string())
        .arg(report_fd.to_string())
        .arg(env_fd.to_string());
    Ok((command, ExecAsHandoff { report, inherited }))
}

/// The identity an operation's external tools spawn as
/// and its published files belong to: the prepared
/// root's build user. Dropping to a different identity
/// routes through the engine binary's identity-drop
/// helper, which clears supplementary groups before
/// the drop; without a helper the spawn refuses. When
/// the engine already runs as that uid/gid the tool
/// spawns directly and carries the engine's
/// supplementary groups, which are that identity's own
/// groups; clearing them would need a privilege a
/// same-identity process does not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolIdentity {
    pub uid: u32,
    pub gid: u32,
    pub helper: Option<PathBuf>,
}

impl ToolIdentity {
    pub fn new(uid: u32, gid: u32, helper: Option<PathBuf>) -> Self {
        Self {
            uid,
            gid,
            helper: helper.map(resolve_helper_program),
        }
    }

    fn owner(&self) -> (u32, u32) {
        (self.uid, self.gid)
    }
}

/// Resolve a named identity-drop helper to the absolute
/// program its launches exec. The helper spawn clears
/// the environment, so no `PATH` reaches it, and the
/// install-helper op copies the named file: a bare
/// program name left as named resolves against neither
/// and fails `NotFound` at launch, however findable it
/// was on the embedder's `PATH`. A name carrying a
/// separator canonicalizes as named; a bare name is
/// searched on this process's `PATH` now, at naming
/// time, and the found program canonicalizes. A name
/// nothing resolves stays as named and fails closed at
/// launch or copy, never silently launching a
/// different program: an embedder naming a helper that
/// does not exist yet names it by absolute path.
pub fn resolve_helper_program(helper: PathBuf) -> PathBuf {
    resolve_helper_program_on(helper, std::env::var_os("PATH"))
}

fn resolve_helper_program_on(helper: PathBuf, path: Option<std::ffi::OsString>) -> PathBuf {
    let bare = helper
        .parent()
        .is_none_or(|parent| parent.as_os_str().is_empty());
    if !bare {
        return std::fs::canonicalize(&helper).unwrap_or(helper);
    }
    let Some(path) = path else {
        return helper;
    };
    for dir in std::env::split_paths(&path) {
        // An empty PATH entry names the working
        // directory, exactly as the exec search the
        // embedder expected reads it.
        let candidate = if dir.as_os_str().is_empty() {
            PathBuf::from(".").join(&helper)
        } else {
            dir.join(&helper)
        };
        let executable = std::fs::metadata(&candidate).is_ok_and(|metadata| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                metadata.is_file()
            }
        });
        if executable && let Ok(canonical) = std::fs::canonicalize(&candidate) {
            return canonical;
        }
    }
    helper
}

/// One typed image-backend operation. Paths are
/// root-relative; the executor resolves them against the
/// prepared root directory it owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageOperation {
    /// Link the staged kiwi repositories at `/repos` and
    /// create rpm-md repodata in each.
    KiwiReposPrep {
        sources: PosixPath,
        repositories: Vec<String>,
    },
    /// `kiwi-ng result bundle` plus the bundle file
    /// moves beside the target directory.
    KiwiBundle {
        target: PosixPath,
        bundle_id: String,
    },
    /// Container package-list introspection jobs
    /// (`.packages`, `.basepackages`, `.pkgsummaries`).
    PackageLists { jobs: Vec<PackageListJob> },
    /// Kiwi container postprocess: uncompress archives,
    /// write containerinfo records, generate SBOMs.
    KiwiContainerPostprocess {
        dir: PosixPath,
        containerinfo: serde_json::Value,
        sbom: Option<SbomSpec>,
    },
    /// SBOM generation for one declared target shape.
    SbomGenerate { target: SbomTarget, spec: SbomSpec },
    /// Pin one container archive wrapper (docker): retar
    /// an OCI archive, then pin the file mode and mtime.
    /// A symlinked, non-regular, or hardlinked archive,
    /// and an OCI wrapper that cannot retar, refuse by
    /// name under the declared epoch.
    ArchivePin {
        archive: PosixPath,
        epoch: u64,
        oci: bool,
    },
    /// Pin every kiwi offline archive (docker, oci,
    /// wsl, appx, tbz) in a directory, internal bytes
    /// and wrapper alike, and the top-level artifact
    /// files beside them. Unmodelled shapes refuse
    /// by name; nothing pins as found.
    KiwiArchivePin { dir: PosixPath, epoch: u64 },
    /// Pin writer-owned output shape at an epoch:
    /// top-level regular files (a top-level symlink or
    /// directory pins its own mtime; a special or
    /// hardlinked file, an empty output, and a missing
    /// or empty beside directory refuse by name), or
    /// the whole product tree when `tree` is set.
    OutputPin {
        dirs: Vec<PosixPath>,
        epoch: u64,
        tree: bool,
    },
    /// Productcompose milestone stamps beside each iso,
    /// report, and product directory.
    Milestone {
        dir: PosixPath,
        milestone: String,
        epoch: Option<u64>,
    },
}

impl ImageOperation {
    /// Stable operation name, carried as the step's
    /// typed argv for plan display.
    pub fn name(&self) -> &'static str {
        match self {
            ImageOperation::KiwiReposPrep { .. } => "kiwi-repos-prep",
            ImageOperation::KiwiBundle { .. } => "kiwi-bundle",
            ImageOperation::PackageLists { .. } => "package-lists",
            ImageOperation::KiwiContainerPostprocess { .. } => "kiwi-container-postprocess",
            ImageOperation::SbomGenerate { .. } => "sbom-generate",
            ImageOperation::ArchivePin { .. } => "archive-pin",
            ImageOperation::KiwiArchivePin { .. } => "kiwi-archive-pin",
            ImageOperation::OutputPin { .. } => "output-pin",
            ImageOperation::Milestone { .. } => "milestone",
        }
    }
}

/// One package-list introspection job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageListJob {
    pub source: PackageSource,
    pub query: PackageQuery,
    /// Sidecar to write; `None` for the kiwi summaries
    /// scan, which derives it per `.packages` stem.
    pub output: Option<PosixPath>,
    /// Rootless umoci unpack (docker build-user shape).
    pub rootless: bool,
    /// Chroot the image rpm through a nested user
    /// namespace (docker build-user shape).
    pub nested_chroot: bool,
}

/// Where a package list introspects from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageSource {
    /// One saved archive through a skopeo transport
    /// (`docker-archive` or `oci-archive`).
    Archive {
        archive: PosixPath,
        transport: String,
    },
    /// Every `.packages` stem in the directory, paired
    /// with the container archive beside it.
    KiwiSummaries { dir: PosixPath },
}

/// The stock rpm query shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageQuery {
    /// `.packages` / `.basepackages` fields.
    Packages,
    /// `.pkgsummaries` fields.
    Summaries,
}

impl PackageQuery {
    fn query_format(self) -> &'static str {
        match self {
            PackageQuery::Packages => {
                "[%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{DISTURL}|%{LICENSE}\\n]"
            }
            PackageQuery::Summaries => {
                "[%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SUMMARY}\\n]"
            }
        }
    }

    fn fields(self) -> &'static [&'static str] {
        match self {
            PackageQuery::Packages => &[
                "name", "epoch", "version", "release", "arch", "disturl", "license",
            ],
            PackageQuery::Summaries => &["name", "epoch", "version", "release", "arch", "summary"],
        }
    }
}

/// SBOM generation parameters, as the stock
/// `generate_sbom` argv carries them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomSpec {
    pub dist: Option<String>,
    pub configdir: Option<String>,
    pub arch: Option<String>,
    pub vcs: Option<String>,
    pub disturl: Option<String>,
    pub buildtime: Option<u64>,
    pub no_files_generation: bool,
    pub formats: Vec<String>,
    /// Refuse a pre-existing sidecar instead of
    /// replacing it.
    pub exclusive: bool,
}

/// What an SBOM generation reads and where it writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SbomTarget {
    /// One saved archive, one explicit output per
    /// format (docker).
    Archive {
        archive: PosixPath,
        archive_flag: String,
        outputs: Vec<(String, PosixPath)>,
    },
    /// Every docker/oci archive in the directory, the
    /// sidecar beside each (kiwi container).
    ContainerDir { dir: PosixPath },
    /// The built image root, the sidecar beside the
    /// bundle `.packages` stem in the target directory
    /// (kiwi non-container).
    ImageRoot {
        image_root: PosixPath,
        target: PosixPath,
    },
}

struct Context<'a> {
    root: &'a Path,
    env: &'a BTreeMap<String, String>,
    log: String,
    /// The identity external tools spawn as and
    /// published files belong to, when the step
    /// declares the build user. `None` is the engine
    /// identity.
    identity: Option<ToolIdentity>,
}

impl Context<'_> {
    fn owner(&self) -> Option<(u32, u32)> {
        self.identity.as_ref().map(ToolIdentity::owner)
    }

    /// Resolve a root-relative path, refusing a symlinked
    /// ancestor below the root that resolves outside it.
    fn resolve(&self, path: &PosixPath) -> Result<PathBuf, String> {
        let joined = self.root.join(path.relative());
        contained_ancestors(self.root, &joined).map_err(|error| error.to_string())?;
        Ok(joined)
    }

    /// Resolve a root-relative directory the operation
    /// traverses: a final-component directory symlink
    /// resolving outside the root refuses, exactly as a
    /// symlinked ancestor does.
    fn resolve_dir(&self, path: &PosixPath) -> Result<PathBuf, String> {
        let joined = self.root.join(path.relative());
        contained_dir(self.root, &joined).map_err(|error| error.to_string())?;
        Ok(joined)
    }

    /// Resolve a root-relative file the operation
    /// reads or pins: a final symlink resolving
    /// outside the root refuses instead of following it.
    fn resolve_file(&self, path: &PosixPath) -> Result<PathBuf, String> {
        let joined = self.root.join(path.relative());
        contained_path(self.root, &joined).map_err(|error| error.to_string())?;
        Ok(joined)
    }

    /// Judge a derived path against the root, final
    /// component included.
    fn contained(&self, path: &Path) -> Result<(), String> {
        contained_path(self.root, path).map_err(|error| error.to_string())
    }

    fn line(&mut self, line: String) {
        self.log.push_str(&line);
        self.log.push('\n');
    }
}

/// Run one operation against the prepared root
/// directory. `env` is the step environment alone,
/// resolved against the host root
/// ([`crate::install::typed_step_env`]); external
/// tools run with exactly that plus the engine `PATH`
/// when the step declares none
/// ([`crate::install::typed_tool_env`]), never the
/// ambient engine environment. The returned text is
/// the step log.
pub fn run_image_operation(
    operation: &ImageOperation,
    root: &Path,
    env: &BTreeMap<String, String>,
) -> Result<String, String> {
    run_image_operation_as(operation, root, env, None)
}

/// Run one operation with its external tools spawned
/// as `identity` (the prepared root's build user) and
/// its published files owned by that identity, so
/// a root engine never leaves build-user outputs the
/// build user cannot update. The engine logic itself
/// stays in the engine process; only the spawned
/// tools drop and the published files hand over.
pub fn run_image_operation_as(
    operation: &ImageOperation,
    root: &Path,
    env: &BTreeMap<String, String>,
    identity: Option<ToolIdentity>,
) -> Result<String, String> {
    let mut ctx = Context {
        root,
        env,
        log: String::new(),
        identity,
    };
    let result = run_operation(&mut ctx, operation);
    match result {
        Ok(()) => Ok(ctx.log),
        // Records emitted before the failure are evidence;
        // they travel with the error instead of vanishing.
        Err(error) if ctx.log.is_empty() => Err(error),
        Err(error) => Err(format!("{}{error}", ctx.log)),
    }
}

fn run_operation(ctx: &mut Context<'_>, operation: &ImageOperation) -> Result<(), String> {
    match operation {
        ImageOperation::KiwiReposPrep {
            sources,
            repositories,
        } => kiwi_repos_prep(ctx, sources, repositories),
        ImageOperation::KiwiBundle { target, bundle_id } => kiwi_bundle(ctx, target, bundle_id),
        ImageOperation::PackageLists { jobs } => {
            for job in jobs {
                package_list(ctx, job)?;
            }
            Ok(())
        }
        ImageOperation::KiwiContainerPostprocess {
            dir,
            containerinfo,
            sbom,
        } => kiwi_container_postprocess(ctx, dir, containerinfo, sbom.as_ref()),
        ImageOperation::SbomGenerate { target, spec } => sbom_generate(ctx, target, spec),
        ImageOperation::ArchivePin {
            archive,
            epoch,
            oci,
        } => {
            // Ancestors are contained; the final
            // component is judged here. A symlinked,
            // non-regular, or hardlinked archive refuses
            // by name under the declared epoch, whichever
            // way a link resolves and whether or not it
            // would retar: retar never opens or replaces
            // it and the pin never chmods or stamps
            // through a shared inode, and publishing the
            // wrapper unpinned beside a reproducible
            // claim is the shape the kiwi archive pin
            // refuses the same way.
            let archive = ctx.resolve(archive)?;
            if let Some(detail) = archive_pin_refusal_detail(&archive) {
                return Err(format!(
                    "archive {} {detail}; refusing instead of publishing \
                     it unpinned under the declared epoch",
                    archive.display()
                ));
            }
            ctx.contained(&archive)?;
            if *oci {
                // A wrapper shape that cannot retar
                // refuses by name; the original bytes
                // stand and nothing publishes unpinned.
                retar_pinned(&archive, *epoch, ctx.owner()).map_err(|error| {
                    format!(
                        "archive {} cannot retar under the declared \
                         epoch: {error}; refusing",
                        archive.display()
                    )
                })?;
            }
            pin_file(&archive, *epoch)
        }
        ImageOperation::KiwiArchivePin { dir, epoch } => kiwi_archive_pin(ctx, dir, *epoch),
        ImageOperation::OutputPin { dirs, epoch, tree } => output_pin(ctx, dirs, *epoch, *tree),
        ImageOperation::Milestone {
            dir,
            milestone,
            epoch,
        } => milestone_stamps(ctx, dir, milestone, *epoch),
    }
}

fn io_error(action: &str, path: &Path, error: &std::io::Error) -> String {
    format!("{action} {}: {error}", path.display())
}

/// Sorted directory entries (names only).
fn entries(dir: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let read = std::fs::read_dir(dir).map_err(|error| io_error("cannot list", dir, &error))?;
    for entry in read {
        let entry = entry.map_err(|error| io_error("cannot list", dir, &error))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

/// Why an archive refuses instead of retarring and
/// pinning: a symlink (retar would replace the link,
/// the pin would chmod through it), a non-regular
/// file (retar would open a special file, the pin
/// would stamp it), or a hardlink (the pin would
/// chmod and stamp the shared inode through every
/// other name, inside the root or outside it). A
/// missing archive is none of these: it errors as
/// before.
fn archive_pin_refusal_detail(path: &Path) -> Option<&'static str> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() {
        Some("is a symlink")
    } else if !metadata.is_file() {
        Some("is not a regular file")
    } else if hardlinked(path) {
        Some("is hardlinked, shared inode left as found")
    } else {
        None
    }
}

/// Set `mode` without following a final symlink: a
/// plain directory chmods through its no-follow
/// handle, a plain file through the no-follow file
/// helper, and a symlink (or special shape) refuses
/// instead of chmodding its target outside the tree.
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| io_error("cannot set mode on", path, &error))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "cannot set mode on {}: symlink left as found",
            path.display()
        ));
    }
    if metadata.is_dir() {
        set_dir_mode(path, mode)
    } else {
        set_file_mode_no_follow(path, mode)
    }
    .map_err(|error| io_error("cannot set mode on", path, &error))
}

fn set_mtime(path: &Path, epoch: u64) -> Result<(), String> {
    #[cfg(unix)]
    {
        let times = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec {
                tv_sec: epoch as i64,
                tv_nsec: 0,
            },
            last_modification: rustix::fs::Timespec {
                tv_sec: epoch as i64,
                tv_nsec: 0,
            },
        };
        rustix::fs::utimensat(
            rustix::fs::CWD,
            path,
            &times,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| format!("cannot pin mtime of {}: {error}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, epoch);
    Ok(())
}

fn pin_file(path: &Path, epoch: u64) -> Result<(), String> {
    set_mode(path, 0o644)?;
    set_mtime(path, epoch)
}

/// Hand a published file to `identity` when the
/// engine identity differs: a root engine publishing
/// a build-user file chowns it so the build user
/// can still update its own output. Already-owned
/// files need no syscall.
fn hand_over(path: &Path, identity: Option<(u32, u32)>) -> Result<(), String> {
    let Some((uid, gid)) = identity else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        if rustix::process::geteuid().as_raw() == uid && rustix::process::getegid().as_raw() == gid
        {
            return Ok(());
        }
        rustix::fs::chownat(
            rustix::fs::CWD,
            path,
            Some(rustix::process::Uid::from_raw(uid)),
            Some(rustix::process::Gid::from_raw(gid)),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| format!("cannot hand {} to {uid}:{gid}: {error}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (uid, gid);
        Err(format!(
            "cannot hand {} to {uid}:{gid}: identity switching is not \
             supported on this platform",
            path.display()
        ))
    }
    #[cfg(unix)]
    Ok(())
}

/// Publish `bytes` at `path` through an exclusive
/// private same-directory temporary file and rename,
/// mode `0666 & ~umask`. A planted symlink at a guessed
/// temp name is never followed, the destination name is
/// replaced rather than written through, and a failed
/// publish leaves the existing file standing.
fn write_atomic_as(path: &Path, bytes: &[u8], identity: Option<(u32, u32)>) -> Result<(), String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let (tmp, mut file) = exclusive_temp_file(dir, "write")
        .map_err(|error| io_error("cannot write", path, &error))?;
    let mut tmp = TempFile::new(tmp);
    let write = (|| -> Result<(), String> {
        file.write_all(bytes)
            .map_err(|error| io_error("cannot write", tmp.path(), &error))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o666 & !current_umask()))
                .map_err(|error| io_error("cannot write", tmp.path(), &error))?;
        }
        file.sync_all()
            .map_err(|error| io_error("cannot write", tmp.path(), &error))?;
        drop(file);
        Ok(())
    })();
    write?;
    let published = publish_temp(tmp.path(), path, identity);
    if published.is_ok() {
        tmp.disarm();
    }
    published
}

/// Publish the exclusive temporary file `tmp` at
/// `path` by rename, handing it to `identity` before
/// the rename: a hand-over the filesystem denies (a
/// root-squash mount under a root engine) fails with
/// whatever stood at `path` still standing, never a
/// published file the caller then cannot roll
/// back. The caller's `TempFile` guard removes the
/// temporary on failure and disarms after success.
fn publish_temp(tmp: &Path, path: &Path, identity: Option<(u32, u32)>) -> Result<(), String> {
    hand_over(tmp, identity).map_err(|error| format!("{error} (publishing {})", path.display()))?;
    std::fs::rename(tmp, path).map_err(|error| io_error("cannot publish", path, &error))
}

/// The engine process umask, read without mutating it
/// (Linux `/proc/self/status`); the stock redirect mode
/// for writer-owned files is `0666 & ~umask`.
#[cfg(unix)]
pub fn current_umask() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("Umask:")
                    .and_then(|value| u32::from_str_radix(value.trim(), 8).ok())
            })
        })
        .unwrap_or(0o022)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, String> {
        Self::new_as(tag, None)
    }

    /// A private temp directory the identity's tools
    /// can write into: handed over after creation, so
    /// a build-user tool never faces a root-owned
    /// 0700 directory.
    fn new_as(tag: &str, identity: Option<(u32, u32)>) -> Result<Self, String> {
        // exclusive_temp_dir already names the operation
        // and candidate; wrapping again repeats the phrase.
        let path =
            exclusive_temp_dir(&std::env::temp_dir(), tag).map_err(|error| error.to_string())?;
        if let Err(error) = hand_over(&path, identity) {
            let _ = std::fs::remove_dir(&path);
            return Err(error);
        }
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // An unpacked rootfs can carry read-only
        // directories; make the tree removable first.
        fn writable(path: &Path) {
            let _ = set_mode(path, 0o755);
            if let Ok(read) = std::fs::read_dir(path) {
                for entry in read.flatten() {
                    let child = entry.path();
                    if child.is_dir() && !is_symlink(&child) {
                        writable(&child);
                    }
                }
            }
        }
        writable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Captured stdout bound for one tool run. Package
/// lists, SBOM documents, and tool logs fit far below
/// it; past it the tool is stopped and the failure is
/// explicit instead of memory growing without bound or
/// a truncated document parsing as whole.
pub(crate) const TOOL_STDOUT_CAP: usize = 64 * 1024 * 1024;
/// Retained stderr tail for one tool run; stderr drains
/// separately from stdout and is recorded, never merged
/// into a document the caller parses.
pub(crate) const TOOL_STDERR_CAP: usize = 1024 * 1024;
/// Bound for a tool writing stdout to a file (archive
/// uncompression): nominal against a runaway writer,
/// far past any staged archive shape.
pub(crate) const TOOL_FILE_CAP: u64 = 64 * 1024 * 1024 * 1024;
/// Default per-tool wall bound; a hung tool fails
/// naming itself instead of hanging the step forever.
/// `BUILDCRAB_TOOL_TIMEOUT_SECS` in the step environment
/// overrides it.
pub(crate) const TOOL_TIMEOUT: Duration = Duration::from_secs(3600);
/// Bound for joining a finished tool's pipe threads.
/// A descendant that left the process group (`setsid`)
/// and holds stdout, stderr, or stdin cannot block the
/// joins past it: the pipes close and the run refuses
/// instead of publishing a capture that may be partial.
pub(crate) const TOOL_JOIN_BOUND: Duration = Duration::from_secs(2);

pub(crate) fn tool_timeout(env: &BTreeMap<String, String>) -> Duration {
    env.get("BUILDCRAB_TOOL_TIMEOUT_SECS")
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .map(Duration::from_secs)
        .unwrap_or(TOOL_TIMEOUT)
}

pub(crate) struct BoundedToolOutput {
    pub status: std::process::ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

/// Pipes drain nonblocking on unix so a reader or
/// writer thread can observe the abandon flag and
/// close its pipe when the join bound expires, even
/// while a `setsid` descendant holds the other end
/// open and silent. Best effort: the join bound holds
/// either way.
#[cfg(unix)]
fn set_pipe_nonblocking(pipe: &impl std::os::unix::io::AsFd) {
    if let Ok(flags) = rustix::fs::fcntl_getfl(pipe) {
        let _ = rustix::fs::fcntl_setfl(pipe, flags | rustix::fs::OFlags::NONBLOCK);
    }
}

#[cfg(not(unix))]
fn set_pipe_nonblocking<T>(_pipe: &T) {}

/// Bound for the identity-drop denial report read:
/// the report is one short line the helper writes;
/// read it capped so a tool that found the path
/// cannot materialise an unbounded file here. Lossy,
/// so invalid UTF-8 or a multi-byte character split
/// at the cap cannot discard the refusal prefix.
#[cfg(unix)]
const DENIAL_REPORT_CAP: u64 = 64 * 1024;

/// Spawn one external tool with typed argv under a wall
/// timeout and bounded capture. Stdin binds to bytes or
/// a file; stdout binds to an exclusive private temp
/// beside `stdout_file` and publishes by rename only on
/// success, so a failed tool leaves an existing output
/// file standing and a planted symlink is never written
/// through. Stderr is captured separately as a bounded
/// tail.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_bounded_tool(
    program: &str,
    args: &[String],
    envs: &[(String, String)],
    stdin_bytes: Option<Vec<u8>>,
    stdin_file: Option<&Path>,
    stdout_file: Option<&Path>,
    timeout: Duration,
    cwd: Option<&Path>,
) -> Result<BoundedToolOutput, String> {
    run_bounded_tool_as(
        program,
        args,
        envs,
        stdin_bytes,
        stdin_file,
        stdout_file,
        timeout,
        cwd,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_bounded_tool_as(
    program: &str,
    args: &[String],
    envs: &[(String, String)],
    stdin_bytes: Option<Vec<u8>>,
    stdin_file: Option<&Path>,
    stdout_file: Option<&Path>,
    timeout: Duration,
    cwd: Option<&Path>,
    identity: Option<&ToolIdentity>,
) -> Result<BoundedToolOutput, String> {
    // Dropping to a different identity routes through
    // the identity-drop helper: a bare uid/gid spawn
    // would inherit the engine's supplementary groups.
    // Without a helper the spawn refuses instead. The
    // same uid/gid spawns directly and carries the
    // engine's supplementary groups, that identity's
    // own groups (see ToolIdentity).
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut identity_report: Option<ExecAsHandoff> = None;
    let drop_needed = identity.is_some_and(|identity| {
        #[cfg(unix)]
        {
            rustix::process::geteuid().as_raw() != identity.uid
                || rustix::process::getegid().as_raw() != identity.gid
        }
        #[cfg(not(unix))]
        {
            let _ = identity;
            true
        }
    });
    // The helper carries the tool environment on an
    // inherited descriptor and applies it after the
    // identity switch; its own process environment
    // stays clear, exactly as the in-root executor
    // launches it. A direct tool launch carries the
    // environment itself.
    let via_helper = identity.is_some() && drop_needed;
    let mut command = match identity {
        Some(identity) if drop_needed => {
            #[cfg(not(unix))]
            {
                return Err(format!(
                    "cannot run {program} as {}:{}: identity switching \
                     is not supported on this platform",
                    identity.uid, identity.gid
                ));
            }
            #[cfg(unix)]
            {
                let Some(helper) = &identity.helper else {
                    return Err(format!(
                        "cannot run {program} as {}:{}: no identity-drop \
                         helper is available, refusing instead of \
                         inheriting supplementary groups",
                        identity.uid, identity.gid
                    ));
                };
                let env: Vec<(std::ffi::OsString, std::ffi::OsString)> = envs
                    .iter()
                    .map(|(key, value)| {
                        (
                            std::ffi::OsString::from(key),
                            std::ffi::OsString::from(value),
                        )
                    })
                    .collect();
                let (mut command, handoff) =
                    exec_as_command(helper, identity.uid, identity.gid, &env).map_err(|error| {
                        format!("cannot prepare identity-drop handoff: {error}")
                    })?;
                command.arg("--").arg(program).args(args);
                identity_report = Some(handoff);
                command
            }
        }
        _ => {
            let mut command = Command::new(program);
            command.args(args);
            command
        }
    };
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command.env_clear();
    if !via_helper {
        for (key, value) in envs {
            command.env(key, value);
        }
    }
    if stdin_bytes.is_some() {
        command.stdin(Stdio::piped());
    } else if let Some(path) = stdin_file {
        let file =
            std::fs::File::open(path).map_err(|error| io_error("cannot open", path, &error))?;
        command.stdin(Stdio::from(file));
    } else {
        command.stdin(Stdio::null());
    }
    let mut stdout_temp: Option<TempFile> = None;
    if let Some(path) = stdout_file {
        let dir = path.parent().unwrap_or(Path::new("."));
        let (tmp, file) = exclusive_temp_file(dir, "tool-out")
            .map_err(|error| io_error("cannot create", path, &error))?;
        command.stdout(Stdio::from(file));
        stdout_temp = Some(TempFile::new(tmp));
    } else {
        command.stdout(Stdio::piped());
    }
    command.stderr(Stdio::piped());
    // Own process group on unix, so the bound kills the
    // whole group: a grandchild holding a pipe dies with
    // the tool instead of leaving the reader joins
    // blocked until it closes the pipes.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    // Retry ETXTBSY like every other host spawn: a
    // just-written tool (generate_sbom stub in tests, a
    // replaced engine helper in production) whose write
    // fd a forked sibling still holds refuses exec
    // transiently. The retry counts against the tool
    // timeout, never past it.
    let spawn_started = Instant::now();
    let retry_deadline = spawn_started.checked_add(SPAWN_BUSY_WAIT.min(timeout));
    let mut child = match spawn_retry_busy_until(&mut command, retry_deadline) {
        Ok(child) => child,
        // The temp guards drop with the return,
        // removing the report and stdout temporary.
        Err(error)
            if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                && timeout <= SPAWN_BUSY_WAIT =>
        {
            // Busy for the whole tool timeout is a
            // timeout, as the runner classifies it.
            return Err(format!(
                "{program} timed out after {}s; stopped",
                timeout.as_secs()
            ));
        }
        Err(error) => return Err(format!("cannot run {program}: {error}")),
    };
    if let Some(handoff) = &mut identity_report {
        handoff.close_inherited();
    }
    if let Some(pipe) = &child.stdin {
        set_pipe_nonblocking(pipe);
    }
    if let Some(pipe) = &child.stdout {
        set_pipe_nonblocking(pipe);
    }
    if let Some(pipe) = &child.stderr {
        set_pipe_nonblocking(pipe);
    }
    // Set when the join bound expires: pipe threads
    // stop and drop their pipe ends, closing them
    // against a descendant that escaped the group.
    let abandon = std::sync::Arc::new(AtomicBool::new(false));
    let writer = stdin_bytes.map(|bytes| {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let abandon = abandon.clone();
        let (sender, receiver) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let mut offset = 0;
            while offset < bytes.len() && !abandon.load(Ordering::SeqCst) {
                match stdin.write(&bytes[offset..]) {
                    Ok(0) => break,
                    Ok(written) => offset += written,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            drop(stdin);
            let _ = sender.send(());
        });
        receiver
    });
    let overflow = std::sync::Arc::new(AtomicBool::new(false));
    let stdout_reader = child.stdout.take().map(|mut pipe| {
        let overflow = overflow.clone();
        let abandon = abandon.clone();
        let (sender, receiver) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut kept: Vec<u8> = Vec::new();
            let mut buffer = [0u8; 64 * 1024];
            while !abandon.load(Ordering::SeqCst) {
                match pipe.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        if kept.len() + read <= TOOL_STDOUT_CAP {
                            kept.extend_from_slice(&buffer[..read]);
                        } else {
                            overflow.store(true, Ordering::SeqCst);
                            let room = TOOL_STDOUT_CAP.saturating_sub(kept.len());
                            kept.extend_from_slice(&buffer[..room.min(read)]);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            drop(pipe);
            let _ = sender.send(kept);
        });
        receiver
    });
    let stderr_reader = child.stderr.take().map(|mut pipe| {
        let abandon = abandon.clone();
        let (sender, receiver) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            let mut kept: Vec<u8> = Vec::new();
            let mut buffer = [0u8; 16 * 1024];
            while !abandon.load(Ordering::SeqCst) {
                match pipe.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        kept.extend_from_slice(&buffer[..read]);
                        if kept.len() > TOOL_STDERR_CAP * 2 {
                            kept.drain(..kept.len() - TOOL_STDERR_CAP);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            drop(pipe);
            if kept.len() > TOOL_STDERR_CAP {
                kept.drain(..kept.len() - TOOL_STDERR_CAP);
            }
            let _ = sender.send(String::from_utf8_lossy(&kept).into_owned());
        });
        receiver
    });
    let pid = child.id();
    // A timeout too large to represent never expires
    // instead of panicking on the addition.
    let deadline = spawn_started.checked_add(timeout);
    let mut failure: Option<String> = None;
    let mut exited_after_deadline = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // The exit may only be observed after the
                // deadline; that is a timeout, not a
                // success the poll happened to miss.
                exited_after_deadline = deadline.is_some_and(|deadline| Instant::now() >= deadline);
                break Some(status);
            }
            Ok(None) => {
                if overflow.load(Ordering::SeqCst) {
                    failure = Some(format!(
                        "{program} stdout exceeds the {TOOL_STDOUT_CAP} byte capture bound; stopped"
                    ));
                } else if let Some(tmp) = &stdout_temp
                    && std::fs::metadata(tmp.path())
                        .map(|meta| meta.len())
                        .unwrap_or(0)
                        > TOOL_FILE_CAP
                {
                    failure = Some(format!(
                        "{program} output file exceeds the {TOOL_FILE_CAP} byte bound; stopped"
                    ));
                }
                if failure.is_none() && deadline.is_some_and(|deadline| Instant::now() >= deadline)
                {
                    failure = Some(format!(
                        "{program} timed out after {}s; stopped",
                        timeout.as_secs()
                    ));
                }
                if failure.is_some() {
                    kill_process_group(pid);
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => {
                failure = Some(format!("cannot wait for {program}: {error}"));
                kill_process_group(pid);
                let _ = child.kill();
                break child.wait().ok();
            }
        }
    };
    // The tool is done; its process group ends with it.
    // A grandchild still holding stdout, stderr, or
    // stdin would otherwise block the joins below past
    // every bound the poll loop enforced. The group
    // kill reaches group members; a `setsid` descendant
    // escapes it, so the joins themselves are bounded
    // and expiry closes the pipes and refuses, rather
    // than publishing a capture that may be partial.
    kill_process_group(pid);
    let join_deadline = Instant::now() + TOOL_JOIN_BOUND;
    let mut held = false;
    if let Some(writer) = writer {
        let wait = join_deadline.saturating_duration_since(Instant::now());
        if writer.recv_timeout(wait).is_err() {
            held = true;
        }
    }
    let stdout = stdout_reader
        .map(|receiver| {
            let wait = join_deadline.saturating_duration_since(Instant::now());
            match receiver.recv_timeout(wait) {
                Ok(bytes) => bytes,
                Err(_) => {
                    held = true;
                    Vec::new()
                }
            }
        })
        .unwrap_or_default();
    let stderr = stderr_reader
        .map(|receiver| {
            let wait = join_deadline.saturating_duration_since(Instant::now());
            match receiver.recv_timeout(wait) {
                Ok(text) => text,
                Err(_) => {
                    held = true;
                    String::new()
                }
            }
        })
        .unwrap_or_default();
    if held {
        abandon.store(true, Ordering::SeqCst);
        if failure.is_none() {
            failure = Some(format!(
                "{program} descendant held its pipes past the {}s join bound; stopped",
                TOOL_JOIN_BOUND.as_secs()
            ));
        }
    }
    // Recheck the bounds after exit and drain: a tool
    // that overflowed the capture, grew the output file
    // past its bound, or only exited after the deadline
    // between polls refuses here instead of publishing
    // a truncated capture as whole.
    if failure.is_none() && overflow.load(Ordering::SeqCst) {
        failure = Some(format!(
            "{program} stdout exceeds the {TOOL_STDOUT_CAP} byte capture bound; stopped"
        ));
    }
    if failure.is_none()
        && let Some(tmp) = &stdout_temp
        && std::fs::metadata(tmp.path())
            .map(|meta| meta.len())
            .unwrap_or(0)
            > TOOL_FILE_CAP
    {
        failure = Some(format!(
            "{program} output file exceeds the {TOOL_FILE_CAP} byte bound; stopped"
        ));
    }
    if failure.is_none() && exited_after_deadline {
        failure = Some(format!(
            "{program} timed out after {}s; stopped",
            timeout.as_secs()
        ));
    }
    if let Some(failure) = failure {
        return Err(if stderr.trim().is_empty() {
            failure
        } else {
            format!("{failure}; stderr: {}", stderr.trim())
        });
    }
    if let Some(report) = &mut identity_report {
        let denial = report.report();
        if !denial.trim().is_empty() {
            return Err(format!(
                "cannot run {program} as the build user: {}",
                denial.trim()
            ));
        }
    }
    let status = status.ok_or_else(|| format!("cannot wait for {program}"))?;
    if let (Some(tmp), Some(path)) = (&mut stdout_temp, stdout_file)
        && status.success()
    {
        publish_temp(tmp.path(), path, identity.map(ToolIdentity::owner))?;
        tmp.disarm();
    }
    Ok(BoundedToolOutput {
        status,
        stdout,
        stderr,
    })
}

/// Spawn one external tool with typed argv. Stdout
/// returns for the log or the caller; stderr records
/// separately as a machine JSON line and never merges
/// into a parsed document.
fn run_tool(
    ctx: &mut Context<'_>,
    program: &str,
    args: &[String],
    extra_env: &[(&str, &str)],
    stdin_file: Option<&Path>,
    stdout_file: Option<&Path>,
) -> Result<String, String> {
    let mut envs: Vec<(String, String)> = crate::install::typed_tool_env(ctx.env)
        .into_iter()
        .collect();
    for (key, value) in extra_env {
        envs.push(((*key).to_owned(), (*value).to_owned()));
    }
    let timeout = tool_timeout(ctx.env);
    let output = run_bounded_tool_as(
        program,
        args,
        &envs,
        None,
        stdin_file,
        stdout_file,
        timeout,
        None,
        ctx.identity.as_ref(),
    )?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() {
        if !output.stderr.trim().is_empty() {
            ctx.line(
                serde_json::json!({
                    "record": "tool-stderr",
                    "program": program,
                    "stderr": output.stderr.trim(),
                })
                .to_string(),
            );
        }
        Ok(stdout)
    } else {
        Err(format!(
            "{program} {} failed ({}): stdout: {} stderr: {}",
            args.join(" "),
            output.status,
            stdout.trim(),
            output.stderr.trim()
        ))
    }
}

fn sha256_hex(path: &Path) -> Result<String, String> {
    let mut file =
        std::fs::File::open(path).map_err(|error| io_error("cannot open", path, &error))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| io_error("cannot read", path, &error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Regenerate a `<archive>.sha256` sidecar in the stock
/// `sha256sum` shape, owned by `identity` when the
/// operation declares one.
fn write_sha256_sidecar(archive: &Path, identity: Option<(u32, u32)>) -> Result<(), String> {
    let name = archive
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let digest = sha256_hex(archive)?;
    let sidecar = PathBuf::from(format!("{}.sha256", archive.display()));
    write_atomic_as(&sidecar, format!("{digest}  {name}\n").as_bytes(), identity)
}

fn kiwi_repos_prep(
    ctx: &mut Context<'_>,
    sources: &PosixPath,
    repositories: &[String],
) -> Result<(), String> {
    let sources_dir = ctx.resolve_dir(sources)?;
    let repos_link = ctx.root.join("repos");
    if repos_link.exists() && !is_symlink(&repos_link) {
        return Err("kiwi repos prep: /repos exists and is not a symlink".into());
    }
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&repos_link);
        std::os::unix::fs::symlink(format!("{}/repos", sources.as_str()), &repos_link)
            .map_err(|error| io_error("cannot link", &repos_link, &error))?;
    }
    for repository in repositories {
        let repos_dir = sources_dir.join("repos");
        // A final-component symlink at sources/repos
        // resolving outside the root refuses before any
        // join below it traverses the link.
        ctx.contained(&repos_dir)
            .map_err(|error| format!("kiwi repository {repository}: {error}"))?;
        let dir = sanitised_join(&repos_dir, repository)
            .map_err(|error| format!("kiwi repository {repository}: {error}"))?;
        // The host directory createrepo writes into,
        // judged contained: a plain staged directory,
        // the colon-name directory behind the link this
        // op creates, or the in-root target of a link
        // an earlier run created. A directory symlink
        // resolving outside the root never reaches the
        // tool.
        let mut host_dir: Option<PathBuf> = None;
        if is_symlink(&dir) {
            if let Ok(target) = std::fs::read_link(&dir) {
                let candidate = if target.is_absolute() {
                    ctx.root.join(target.strip_prefix("/").unwrap_or(&target))
                } else {
                    dir.clone()
                };
                if candidate.is_dir() && ctx.contained(&candidate).is_ok() {
                    host_dir = Some(candidate);
                }
            }
        } else if dir.is_dir() {
            ctx.contained(&dir)
                .map_err(|error| format!("kiwi repository {repository}: {error}"))?;
            host_dir = Some(dir.clone());
        }
        if host_dir.is_none() {
            // The scheduler spells a colon project as a
            // trailing colon component; the staged tree
            // may carry the colon name itself.
            let alt = repository.replace(":/", ":");
            let alt_dir = sanitised_join(&repos_dir, &alt)
                .map_err(|error| format!("kiwi repository {repository}: {error}"))?;
            if alt_dir.is_dir() {
                ctx.contained(&alt_dir)
                    .map_err(|error| format!("kiwi repository {repository}: {error}"))?;
                if let Some(parent) = dir.parent() {
                    ctx.contained(parent)
                        .map_err(|error| format!("kiwi repository {repository}: {error}"))?;
                    std::fs::create_dir_all(parent)
                        .map_err(|error| io_error("cannot create", parent, &error))?;
                }
                #[cfg(unix)]
                {
                    // Only a link name is replaced; a
                    // plain file there is as-found data.
                    if is_symlink(&dir) {
                        let _ = std::fs::remove_file(&dir);
                    }
                    std::os::unix::fs::symlink(format!("{}/repos/{alt}", sources.as_str()), &dir)
                        .map_err(|error| io_error("cannot link", &dir, &error))?;
                }
                host_dir = Some(alt_dir);
            }
        }
        let Some(host_dir) = host_dir else {
            return Err(format!("kiwi repository {repository} is not staged"));
        };
        let dir_arg = host_dir.to_string_lossy().into_owned();
        let simple = run_tool(
            ctx,
            "createrepo",
            &[
                "--no-database".into(),
                "--simple-md-filenames".into(),
                "--help".into(),
            ],
            &[],
            None,
            None,
        )
        .is_ok();
        let mut args = Vec::new();
        if simple {
            args.push("--no-database".to_owned());
            args.push("--simple-md-filenames".to_owned());
        }
        args.push(dir_arg);
        let output = run_tool(ctx, "createrepo", &args, &[], None, None)?;
        ctx.line(output.trim_end().to_owned());
    }
    Ok(())
}

/// Bundle into an exclusive private staging directory
/// beside the target, verify the replacement set, move
/// it in, and only then remove stale target files: a
/// failed or empty bundle leaves the target standing
/// whole, and the staging tree is preserved and named
/// on failure instead of deleted as the only copy.
fn kiwi_bundle(ctx: &mut Context<'_>, target: &PosixPath, bundle_id: &str) -> Result<(), String> {
    let target_dir = ctx.resolve_dir(target)?;
    // Beside the target, contained: a target at the
    // root itself stages inside the root, never in
    // the root's parent on the host.
    let parent = if target_dir == ctx.root {
        ctx.root
    } else {
        target_dir.parent().unwrap_or(Path::new("."))
    };
    ctx.contained(parent)?;
    let bundle_dir = exclusive_temp_dir(parent, "kiwi-bundle")
        .map_err(|error| io_error("cannot create bundle staging in", parent, &error))?;
    let result = (|| -> Result<(), String> {
        let output = run_tool(
            ctx,
            "kiwi-ng",
            &[
                "result".into(),
                "bundle".into(),
                "--target-dir".into(),
                target_dir.to_string_lossy().into_owned(),
                "--id".into(),
                bundle_id.to_owned(),
                "--bundle-dir".into(),
                bundle_dir.to_string_lossy().into_owned(),
            ],
            &[("LANG", "en_US.UTF-8")],
            None,
            None,
        )?;
        ctx.line(output.trim_end().to_owned());
        let movable: Vec<String> = entries(&bundle_dir)?
            .into_iter()
            .filter(|name| !name.ends_with(".changes.xz"))
            .collect();
        if movable.is_empty() {
            return Err("kiwi bundle produced no files".into());
        }
        // Every replacement name, staging shape, and
        // destination shape is judged before any target
        // file is touched: a staged directory or an
        // existing directory at a destination refuses
        // here, never after an earlier rename already
        // replaced its target.
        let mut moves: Vec<(PathBuf, PathBuf)> = Vec::new();
        for name in &movable {
            let from = sanitised_bare_join(&bundle_dir, name).map_err(|error| error.to_string())?;
            let to = sanitised_bare_join(&target_dir, name).map_err(|error| error.to_string())?;
            if std::fs::symlink_metadata(&from)
                .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(format!(
                    "bundle staging {} is a directory; refusing",
                    from.display()
                ));
            }
            if std::fs::symlink_metadata(&to)
                .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(format!(
                    "bundle destination {} is an existing directory; refusing",
                    to.display()
                ));
            }
            moves.push((from, to));
        }
        // Stale plain files the bundle does not replace
        // are judged now too, so the whole publication
        // -- replacements in, stale out -- commits or
        // rolls back as one set.
        let mut stale: Vec<PathBuf> = Vec::new();
        for name in entries(&target_dir)? {
            if movable.contains(&name) {
                continue;
            }
            let path = target_dir.join(&name);
            if path.is_file() && !is_symlink(&path) {
                stale.push(path);
            }
        }
        let backup_dir = bundle_dir.join(".bundle-backup");
        std::fs::create_dir(&backup_dir)
            .map_err(|error| io_error("cannot create bundle backup in", &bundle_dir, &error))?;
        commit_bundle_moves(&moves, &stale, &backup_dir)?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            // Staging now holds only the dropped
            // `.changes.xz` shape, if any, and the
            // `.bundle-backup` directory holding the
            // replaced old target files.
            std::fs::remove_dir_all(&bundle_dir)
                .map_err(|error| io_error("cannot remove", &bundle_dir, &error))
        }
        Err(error) => Err(format!(
            "{error}; bundle staging preserved at {}",
            bundle_dir.display()
        )),
    }
}

/// Publish judged bundle moves as one set: old target
/// files move to a backup inside the staging directory
/// first, replacements move in, stale files move to the
/// backup last. A failure part-way rolls every moved
/// replacement back to staging and restores the old
/// files, so the target never stands half replaced; the
/// backup leaves with the staging directory on success.
/// Rollback failures are reported, naming the backup
/// path that still holds the old file.
fn commit_bundle_moves(
    moves: &[(PathBuf, PathBuf)],
    stale: &[PathBuf],
    backup_dir: &Path,
) -> Result<(), String> {
    let mut backed_up: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut moved_in: Vec<(PathBuf, PathBuf)> = Vec::new();
    let commit = (|| -> Result<(), String> {
        for (_, to) in moves {
            if std::fs::symlink_metadata(to).is_ok() {
                let backup =
                    backup_dir.join(to.file_name().expect("bundle destination carries a name"));
                std::fs::rename(to, &backup)
                    .map_err(|error| io_error("cannot back up bundle file", to, &error))?;
                backed_up.push((backup, to.clone()));
            }
        }
        for (from, to) in moves {
            std::fs::rename(from, to)
                .map_err(|error| io_error("cannot move bundle file", from, &error))?;
            moved_in.push((from.clone(), to.clone()));
        }
        if !stale.is_empty() {
            let stale_dir = backup_dir.join("stale");
            std::fs::create_dir(&stale_dir)
                .map_err(|error| io_error("cannot create bundle backup in", backup_dir, &error))?;
            for path in stale {
                let backup =
                    stale_dir.join(path.file_name().expect("stale bundle file carries a name"));
                std::fs::rename(path, &backup)
                    .map_err(|error| io_error("cannot remove stale bundle file", path, &error))?;
                backed_up.push((backup, path.clone()));
            }
        }
        Ok(())
    })();
    match commit {
        Ok(()) => Ok(()),
        Err(error) => {
            let rollback = rollback_bundle(&moved_in, &backed_up);
            if rollback.is_empty() {
                Err(error)
            } else {
                Err(format!(
                    "{error}; rollback incomplete: {}",
                    rollback.join("; ")
                ))
            }
        }
    }
}

/// Undo a part-committed bundle publication: moved
/// replacements rename back to staging (a directory
/// shape included -- `remove_file` would strand it and
/// block the restore), then backed-up old files rename
/// back over their names. Every failure is returned,
/// naming the backup path still holding the old file.
fn rollback_bundle(
    moved_in: &[(PathBuf, PathBuf)],
    backed_up: &[(PathBuf, PathBuf)],
) -> Vec<String> {
    let mut failures = Vec::new();
    for (from, to) in moved_in.iter().rev() {
        if let Err(error) = std::fs::rename(to, from) {
            failures.push(format!(
                "cannot move {} back to {}: {error}",
                to.display(),
                from.display()
            ));
            // Clear the name anyway so the backed-up
            // original can still restore over it.
            let cleared = if std::fs::symlink_metadata(to)
                .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                std::fs::remove_dir_all(to)
            } else {
                std::fs::remove_file(to)
            };
            if let Err(error) = cleared
                && error.kind() != std::io::ErrorKind::NotFound
            {
                failures.push(format!("cannot clear {}: {error}", to.display()));
            }
        }
    }
    for (backup, to) in backed_up.iter().rev() {
        if let Err(error) = std::fs::rename(backup, to) {
            failures.push(format!(
                "cannot restore {} from backup {}: {error}",
                to.display(),
                backup.display()
            ));
        }
    }
    failures
}

/// Copy an expanded stream to `out`, refusing once it
/// grows past `limit` bytes in total. The reader is
/// capped at `limit + 1`, so a multi-member archive is
/// judged on its cumulative expansion and at most one
/// byte past the bound ever lands on disk.
fn copy_expanded_bounded(
    reader: impl Read,
    out: &mut impl Write,
    limit: u64,
) -> Result<u64, String> {
    let copied = std::io::copy(&mut reader.take(limit.saturating_add(1)), out)
        .map_err(|error| error.to_string())?;
    if copied > limit {
        return Err(format!(
            "expanded archive exceeds the {limit} byte bound; refusing"
        ));
    }
    Ok(copied)
}

/// Copy one archive member into its spool against the
/// running total: the budget is what remains of `cap`,
/// and the copied bytes are what the total accounts —
/// never a declared header or central-directory size,
/// which a pax `size` record or a deflate stream can
/// belie in either direction.
fn copy_member_bounded(
    reader: impl Read,
    out: &mut impl Write,
    total: &mut u64,
    cap: u64,
) -> Result<u64, String> {
    let remaining = cap.saturating_sub(*total);
    let copied = std::io::copy(&mut reader.take(remaining.saturating_add(1)), out)
        .map_err(|error| error.to_string())?;
    if copied > remaining {
        return Err(format!("members total past the {cap} byte bound"));
    }
    *total += copied;
    Ok(copied)
}

/// Create the staged container file the build-user
/// `skopeo copy` then reads, handing it to the
/// operation identity before any bytes land: created
/// by a root engine under a restrictive umask it
/// would otherwise stand root-owned at mode 0600,
/// unreadable to the build user, exactly as the
/// staging directory beside it would without its
/// hand-over. The xz branch stages through the tool
/// stdout publish, which hands over the same way.
fn create_staged_container(
    container: &Path,
    owner: Option<(u32, u32)>,
) -> Result<std::fs::File, String> {
    let out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(container)
        .map_err(|error| io_error("cannot create", container, &error))?;
    hand_over(container, owner)?;
    Ok(out)
}

/// Introspect one container archive into package
/// records through skopeo, umoci, and the image rpm.
fn introspect(
    ctx: &mut Context<'_>,
    archive: &Path,
    transport: &str,
    query: PackageQuery,
    rootless: bool,
    nested_chroot: bool,
) -> Result<Vec<serde_json::Value>, String> {
    if !archive.is_file()
        || std::fs::metadata(archive)
            .map(|meta| meta.len())
            .unwrap_or(0)
            == 0
    {
        return Err(format!("archive {} is missing or empty", archive.display()));
    }
    let tmp = TempDir::new_as("packages", ctx.owner())?;
    let container = tmp.0.join("cont");
    let name = archive.to_string_lossy();
    if name.ends_with(".xz") {
        run_tool(ctx, "xzdec", &[], &[], Some(archive), Some(&container))?;
    } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        let file = std::fs::File::open(archive)
            .map_err(|error| io_error("cannot open", archive, &error))?;
        let decoder = flate2::read::MultiGzDecoder::new(file);
        let mut out = create_staged_container(&container, ctx.owner())?;
        // Cumulative across every gzip member, at the
        // same bound the xzdec tool path carries: an
        // archive expanding past it stops here, before
        // skopeo ever reads the container file.
        copy_expanded_bounded(decoder, &mut out, TOOL_FILE_CAP)
            .map_err(|error| format!("cannot decompress {}: {error}", archive.display()))?;
    } else if name.ends_with(".tar") {
        let mut source = std::fs::File::open(archive)
            .map_err(|error| io_error("cannot open", archive, &error))?;
        let mut out = create_staged_container(&container, ctx.owner())?;
        copy_expanded_bounded(&mut source, &mut out, TOOL_FILE_CAP)
            .map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
    } else {
        return Err(format!("unsupported archive name {}", archive.display()));
    }
    run_tool(
        ctx,
        "skopeo",
        &[
            "copy".into(),
            format!("{transport}:{}", container.display()),
            format!("oci:{}/image:latest", tmp.0.display()),
        ],
        &[],
        None,
        None,
    )?;
    let mut umoci_args = vec!["unpack".to_owned()];
    if rootless {
        umoci_args.push("--rootless".to_owned());
    }
    umoci_args.push("--image".to_owned());
    umoci_args.push(format!("{}/image:latest", tmp.0.display()));
    umoci_args.push(format!("{}/unpack", tmp.0.display()));
    run_tool(ctx, "umoci", &umoci_args, &[], None, None)?;
    let rootfs = tmp.0.join("unpack/rootfs");
    let qf = query.query_format().to_owned();
    let host_query = |ctx: &mut Context<'_>| {
        run_tool(
            ctx,
            "rpm",
            &[
                "--root".into(),
                rootfs.to_string_lossy().into_owned(),
                "-qa".into(),
                "--qf".into(),
                qf.clone(),
            ],
            &[],
            None,
            None,
        )
    };
    let text = if rootfs.join("usr/bin/rpm").is_file() {
        let rootfs_arg = rootfs.to_string_lossy().into_owned();
        let chroot_args: Vec<String> = if nested_chroot {
            vec![
                "--user".into(),
                "--map-root-user".into(),
                "chroot".into(),
                rootfs_arg,
                "rpm".into(),
                "-qa".into(),
                "--qf".into(),
                qf.clone(),
            ]
        } else {
            vec![
                rootfs_arg,
                "rpm".into(),
                "-qa".into(),
                "--qf".into(),
                qf.clone(),
            ]
        };
        let program = if nested_chroot { "unshare" } else { "chroot" };
        match run_tool(ctx, program, &chroot_args, &[], None, None) {
            Ok(text) => text,
            // A foreign-arch image rpm cannot execute in
            // the chroot; the host rpm judges the same
            // rootfs, as stock falls back.
            Err(_) => host_query(ctx)?,
        }
    } else {
        host_query(ctx)?
    };
    parse_package_records(&text, query)
}

/// Split rpm query lines into records. Only the last
/// field may carry free text (summary, license), so
/// split at most `fields - 1` times: a `|` inside the
/// summary round-trips instead of aborting the step.
fn parse_package_records(
    text: &str,
    query: PackageQuery,
) -> Result<Vec<serde_json::Value>, String> {
    let fields = query.fields();
    let mut records = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let values: Vec<&str> = line.splitn(fields.len(), '|').collect();
        if values.len() != fields.len() {
            return Err(format!("rpm query line is not a package record: {line}"));
        }
        let mut record = serde_json::Map::new();
        for (field, value) in fields.iter().zip(values) {
            record.insert(
                (*field).to_owned(),
                serde_json::Value::String(value.to_owned()),
            );
        }
        records.push(serde_json::Value::Object(record));
    }
    Ok(records)
}

fn render_package_records(records: &[serde_json::Value], query: PackageQuery) -> String {
    let mut out = String::new();
    for record in records {
        let values: Vec<&str> = query
            .fields()
            .iter()
            .map(|field| {
                record
                    .get(field)
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
            })
            .collect();
        out.push_str(&values.join("|"));
        out.push('\n');
    }
    out
}

fn package_list(ctx: &mut Context<'_>, job: &PackageListJob) -> Result<(), String> {
    let mut jobs: Vec<(PathBuf, String, PathBuf)> = Vec::new();
    match &job.source {
        PackageSource::Archive { archive, transport } => {
            let output = match &job.output {
                Some(output) => ctx.resolve(output)?,
                None => return Err("package list job carries no output".into()),
            };
            jobs.push((ctx.resolve_file(archive)?, transport.clone(), output));
        }
        PackageSource::KiwiSummaries { dir } => {
            let dir = ctx.resolve_dir(dir)?;
            for name in entries(&dir)? {
                let Some(stem) = name.strip_suffix(".packages") else {
                    continue;
                };
                let mut archive = None;
                for (suffix, transport) in [
                    (".docker.tar.xz", "docker-archive"),
                    (".docker.tar", "docker-archive"),
                    (".oci.tar.xz", "oci-archive"),
                    (".oci.tar", "oci-archive"),
                ] {
                    let candidate = sanitised_bare_join(&dir, &format!("{stem}{suffix}"))
                        .map_err(|error| error.to_string())?;
                    if ctx.contained(&candidate).is_ok()
                        && candidate.is_file()
                        && std::fs::metadata(&candidate)
                            .map(|meta| meta.len())
                            .unwrap_or(0)
                            > 0
                    {
                        archive = Some((candidate, transport.to_owned()));
                        break;
                    }
                }
                let (archive, transport) = archive.ok_or_else(|| {
                    format!("kiwi pkgsummaries: no container archive beside {name}")
                })?;
                let output = sanitised_bare_join(&dir, &format!("{stem}.pkgsummaries"))
                    .map_err(|error| error.to_string())?;
                jobs.push((archive, transport, output));
            }
            if jobs.is_empty() {
                return Err(format!(
                    "kiwi pkgsummaries: no .packages in {}",
                    dir.display()
                ));
            }
        }
    }
    for (archive, transport, output) in jobs {
        let records = introspect(
            ctx,
            &archive,
            &transport,
            job.query,
            job.rootless,
            job.nested_chroot,
        )?;
        ctx.line(
            serde_json::json!({
                "package_records": records,
                "output": output.file_name().map(|name| name.to_string_lossy().into_owned()),
            })
            .to_string(),
        );
        write_atomic_as(
            &output,
            render_package_records(&records, job.query).as_bytes(),
            ctx.owner(),
        )?;
    }
    Ok(())
}

/// The stock containerinfo rendering: sorted keys,
/// three-space indent, `"key" : value`, trailing
/// newline.
fn render_containerinfo(record: &serde_json::Value) -> String {
    fn render(value: &serde_json::Value, depth: usize, out: &mut String) {
        match value {
            serde_json::Value::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for (index, key) in keys.iter().enumerate() {
                    out.push_str(&"   ".repeat(depth + 1));
                    out.push_str(&serde_json::to_string(key).unwrap_or_default());
                    out.push_str(" : ");
                    render(&map[*key], depth + 1, out);
                    if index + 1 < keys.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"   ".repeat(depth));
                out.push('}');
            }
            serde_json::Value::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (index, item) in items.iter().enumerate() {
                    out.push_str(&"   ".repeat(depth + 1));
                    render(item, depth + 1, out);
                    if index + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"   ".repeat(depth));
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    render(record, 0, &mut out);
    out.push('\n');
    out
}

fn sbom_suffix(format: &str) -> &str {
    if format == "cyclonedx" { "cdx" } else { format }
}

/// A file this run published, moved, or removed, with
/// what stood at its name before: on a later failure
/// the pre-existing shape restores exactly -- bytes,
/// mode, and owner, a symlink's target and owner, or
/// the moved-aside original itself -- and a file this
/// run created new is removed, so a failed run
/// preserves what was there and ships no partial set.
/// Ownership rides every shape: restoring a build-user
/// file as the engine identity would leave the
/// build user unable to update its own output while
/// the rollback reported success.
struct MadeFile {
    path: PathBuf,
    replaced: Replaced,
}

enum Replaced {
    /// Nothing stood at the name; restore removes it.
    Absent,
    /// A regular file's bytes, mode, and owner.
    Bytes {
        bytes: Vec<u8>,
        mode: Option<u32>,
        owner: Option<(u32, u32)>,
    },
    /// A symlink's target and owner; restore relinks
    /// it and hands the link itself back.
    Symlink {
        target: PathBuf,
        owner: Option<(u32, u32)>,
    },
    /// The original moved aside to this backup name
    /// (a removed archive or sidecar), with its owner
    /// judged before the move; restore renames it
    /// back, success discards it. The rename preserves
    /// the inode, so contents and ownership travel
    /// with it and restore verifies both by name.
    Backup {
        backup: PathBuf,
        owner: Option<(u32, u32)>,
    },
}

/// The owner a captured shape restores to, judged
/// from its own metadata, never the operation
/// identity: the pre-existing file may belong to
/// neither the engine nor the build user.
fn captured_owner(metadata: &std::fs::Metadata) -> Option<(u32, u32)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((metadata.uid(), metadata.gid()))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

/// Outcome of restoring the made set: the names that
/// actually restored, the names whose restore failed,
/// and one failure line per failed step. A name is
/// never both restored and failed.
struct RestoreOutcome {
    restored: Vec<String>,
    failed: Vec<String>,
    failures: Vec<String>,
}

/// Verify a restored regular file carries the
/// captured contents and owner, before the captured
/// mode lands: a mode with no read bit for the
/// verifying identity (`0000`, write-only `0200`)
/// makes the read-back itself fail, and a restore
/// that landed exactly is never reported failed for
/// carrying its captured mode. A restore that landed
/// different bytes or a different owner is a failed
/// restore, never a reported success.
fn verify_restored_contents(
    path: &Path,
    bytes: &[u8],
    owner: Option<(u32, u32)>,
    failures: &mut Vec<String>,
) {
    match std::fs::read(path) {
        Ok(restored) if restored == bytes => {}
        Ok(_) => failures.push(format!(
            "cannot verify restored {}: contents differ",
            path.display()
        )),
        Err(error) => failures.push(format!(
            "cannot verify restored {}: {error}",
            path.display()
        )),
    }
    verify_restored_owner(path, owner, failures);
}

/// Verify a restored regular file carries the
/// captured mode, once that mode has landed: the
/// metadata read needs no read bit on the file, so
/// an unreadable captured mode still verifies.
fn verify_restored_mode(path: &Path, mode: Option<u32>, failures: &mut Vec<String>) {
    #[cfg(not(unix))]
    let _ = (path, failures);
    if let Some(mode) = mode {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            match std::fs::symlink_metadata(path) {
                Ok(metadata) if metadata.permissions().mode() & 0o7777 == mode => {}
                Ok(metadata) => failures.push(format!(
                    "cannot verify restored {}: mode {:o} is not {mode:o}",
                    path.display(),
                    metadata.permissions().mode() & 0o7777
                )),
                Err(error) => failures.push(format!(
                    "cannot verify restored {}: {error}",
                    path.display()
                )),
            }
        }
        #[cfg(not(unix))]
        let _ = mode;
    }
}

/// Verify a restored symlink points at the captured
/// target and carries the captured owner.
#[cfg(unix)]
fn verify_restored_symlink(
    path: &Path,
    target: &Path,
    owner: Option<(u32, u32)>,
    failures: &mut Vec<String>,
) {
    match std::fs::read_link(path) {
        Ok(restored) if restored == target => {}
        Ok(restored) => failures.push(format!(
            "cannot verify restored symlink {}: target {} is not {}",
            path.display(),
            restored.display(),
            target.display()
        )),
        Err(error) => failures.push(format!(
            "cannot verify restored symlink {}: {error}",
            path.display()
        )),
    }
    verify_restored_owner(path, owner, failures);
}

/// Verify the name at `path` stands with the captured
/// owner, the link itself for a symlink.
fn verify_restored_owner(path: &Path, owner: Option<(u32, u32)>, failures: &mut Vec<String>) {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            failures.push(format!(
                "cannot verify restored {}: {error}",
                path.display()
            ));
            return;
        }
    };
    if let Some(owner) = owner
        && captured_owner(&metadata) != Some(owner)
    {
        failures.push(format!(
            "cannot verify restored {}: owner {:?} is not {owner:?}",
            path.display(),
            captured_owner(&metadata)
        ));
    }
}

/// Restore the pre-run shape of every made file,
/// returning each failure instead of discarding it: a
/// backup that could not rename back is named, so the
/// only copy of the old file is never silently lost.
fn restore_made(made: &[MadeFile]) -> RestoreOutcome {
    fn clear(path: &Path, failures: &mut Vec<String>) -> bool {
        match std::fs::remove_file(path) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(error) => {
                failures.push(format!("cannot clear {}: {error}", path.display()));
                false
            }
        }
    }
    let mut outcome = RestoreOutcome {
        restored: Vec::new(),
        failed: Vec::new(),
        failures: Vec::new(),
    };
    for file in made.iter().rev() {
        // Full path, not bare file name: duplicate
        // basenames in different directories must stay
        // distinguishable in the record.
        let name = file.path.display().to_string();
        let failures_before = outcome.failures.len();
        match &file.replaced {
            Replaced::Absent => {
                if clear(&file.path, &mut outcome.failures)
                    && std::fs::symlink_metadata(&file.path).is_ok()
                {
                    outcome.failures.push(format!(
                        "cannot verify restored {}: name still stands",
                        file.path.display()
                    ));
                }
            }
            Replaced::Bytes { bytes, mode, owner } => {
                match write_atomic_as(&file.path, bytes, *owner) {
                    Ok(()) => {
                        // Contents verify before the
                        // captured mode lands: an
                        // unreadable mode would fail the
                        // read-back of a restore that
                        // landed exactly.
                        verify_restored_contents(&file.path, bytes, *owner, &mut outcome.failures);
                        let mode_landed = match mode {
                            Some(mode) => match set_mode(&file.path, *mode) {
                                Ok(()) => true,
                                Err(error) => {
                                    outcome.failures.push(format!(
                                        "cannot restore mode of {}: {error}",
                                        file.path.display()
                                    ));
                                    false
                                }
                            },
                            None => false,
                        };
                        if mode_landed {
                            verify_restored_mode(&file.path, *mode, &mut outcome.failures);
                        }
                    }
                    Err(error) => outcome
                        .failures
                        .push(format!("cannot restore {}: {error}", file.path.display())),
                }
            }
            Replaced::Symlink { target, owner } => {
                if !clear(&file.path, &mut outcome.failures) {
                    outcome.failures.push(format!(
                        "cannot restore symlink {} to {}: name could not be cleared",
                        file.path.display(),
                        target.display()
                    ));
                } else {
                    #[cfg(unix)]
                    {
                        match std::os::unix::fs::symlink(target, &file.path) {
                            Ok(()) => {
                                if let Err(error) = hand_over(&file.path, *owner) {
                                    outcome.failures.push(format!(
                                        "cannot restore owner of symlink {}: {error}",
                                        file.path.display()
                                    ));
                                } else {
                                    verify_restored_symlink(
                                        &file.path,
                                        target,
                                        *owner,
                                        &mut outcome.failures,
                                    );
                                }
                            }
                            Err(error) => outcome.failures.push(format!(
                                "cannot restore symlink {}: {error}",
                                file.path.display()
                            )),
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = owner;
                        outcome.failures.push(format!(
                            "cannot restore symlink {} to {} on this platform",
                            file.path.display(),
                            target.display()
                        ));
                    }
                }
            }
            Replaced::Backup { backup, owner } => {
                if !clear(&file.path, &mut outcome.failures) {
                    // Name the backup still holding the
                    // only copy of the old file.
                    outcome.failures.push(format!(
                        "cannot restore {} from backup {}: name could not be cleared",
                        file.path.display(),
                        backup.display()
                    ));
                } else if let Err(error) = std::fs::rename(backup, &file.path) {
                    outcome.failures.push(format!(
                        "cannot restore {} from backup {}: {error}",
                        file.path.display(),
                        backup.display()
                    ));
                } else {
                    verify_restored_owner(&file.path, *owner, &mut outcome.failures);
                }
            }
        }
        if outcome.failures.len() == failures_before {
            outcome.restored.push(name);
        } else {
            outcome.failed.push(name);
        }
    }
    outcome.restored.reverse();
    outcome.failed.reverse();
    outcome
}

/// Roll back the made set and emit its machine record:
/// `restored` names only files whose restore actually
/// succeeded, `restore_failed` the rest, so the record
/// never claims a restore the error beside it refutes.
/// Returns the failure lines for the caller's error.
fn rollback_record(ctx: &mut Context<'_>, record: &str, made: &[MadeFile]) -> Vec<String> {
    let outcome = restore_made(made);
    ctx.line(
        serde_json::json!({
            "record": record,
            "restored": outcome.restored,
            "restore_failed": outcome.failed,
        })
        .to_string(),
    );
    outcome.failures
}

/// Success path for moved-aside originals: the backups
/// leave, the published set stands.
fn discard_made(made: &[MadeFile]) {
    for file in made {
        if let Replaced::Backup { backup, .. } = &file.replaced {
            let _ = std::fs::remove_file(backup);
        }
    }
}

/// Judge what stands at `path` before this run
/// replaces it, for exact restore. A shape that cannot
/// restore exactly -- an unreadable regular file, a
/// hardlink whose other name would keep the old bytes
/// under a broken identity, a non-regular file --
/// refuses before anything overwrites it.
fn capture_replaced(path: &Path) -> Result<Replaced, String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Replaced::Absent);
        }
        Err(error) => {
            return Err(format!(
                "existing {} cannot be judged to preserve it; refusing to overwrite: {error}",
                path.display()
            ));
        }
    };
    if metadata.file_type().is_symlink() {
        let target = std::fs::read_link(path).map_err(|error| {
            format!(
                "existing symlink {} cannot be read to preserve it; refusing to overwrite: {error}",
                path.display()
            )
        })?;
        return Ok(Replaced::Symlink {
            target,
            owner: captured_owner(&metadata),
        });
    }
    if !metadata.is_file() {
        return Err(format!(
            "existing {} is not a regular file; refusing to overwrite",
            path.display()
        ));
    }
    if hardlinked(path) {
        return Err(format!(
            "existing {} is hardlinked; refusing to overwrite a shared inode",
            path.display()
        ));
    }
    let bytes = std::fs::read(path).map_err(|error| {
        format!(
            "existing {} cannot be read to preserve it; refusing to overwrite: {error}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(metadata.permissions().mode() & 0o7777)
    };
    #[cfg(not(unix))]
    let mode = None;
    Ok(Replaced::Bytes {
        bytes,
        mode,
        owner: captured_owner(&metadata),
    })
}

/// Move `path` aside to an exclusive backup name in
/// `dir`, returning the backup path and the owner
/// judged before the move. The original shape --
/// file, symlink, hardlink -- survives the rename
/// exactly for restore.
fn move_to_backup(path: &Path, dir: &Path) -> Result<(PathBuf, Option<(u32, u32)>), String> {
    let owner = std::fs::symlink_metadata(path)
        .map(|metadata| captured_owner(&metadata))
        .unwrap_or(None);
    let (backup, file) = exclusive_temp_file(dir, "restore")
        .map_err(|error| io_error("cannot stage restore backup for", path, &error))?;
    drop(file);
    let backup = TempFile::new(backup);
    std::fs::rename(path, backup.path())
        .map_err(|error| io_error("cannot move aside", path, &error))?;
    Ok((backup.into_path(), owner))
}

/// One `generate_sbom` run publishing one sidecar. The
/// document parses as a JSON record before it
/// publishes; an empty or non-JSON result fails and
/// preserves any existing sidecar as found.
fn generate_one_sbom(
    ctx: &mut Context<'_>,
    spec: &SbomSpec,
    format: &str,
    source_flag: &str,
    operand: &str,
    output: &Path,
) -> Result<MadeFile, String> {
    if spec.exclusive && (output.exists() || is_symlink(output)) {
        return Err(format!(
            "sbom sidecar {} already exists; refusing to overwrite",
            output.display()
        ));
    }
    let mut args: Vec<String> = Vec::new();
    if let Some(dist) = &spec.dist {
        args.push("--dist".into());
        args.push(dist.clone());
    }
    if let Some(configdir) = &spec.configdir {
        args.push("--configdir".into());
        args.push(configdir.clone());
    }
    if let Some(arch) = &spec.arch {
        args.push("--arch".into());
        args.push(arch.clone());
    }
    args.push("--format".into());
    args.push(format.to_owned());
    if let Some(buildtime) = spec.buildtime {
        args.push(format!("--buildtime={buildtime}"));
    }
    if let Some(vcs) = &spec.vcs {
        args.push(format!("--vcs={vcs}"));
    }
    if let Some(disturl) = &spec.disturl {
        args.push(format!("--disturl={disturl}"));
    }
    args.push(source_flag.to_owned());
    if spec.no_files_generation {
        args.push("--no-files-generation".into());
    }
    // The archive or image-root operand rides last, as
    // stock passes it.
    args.push(operand.to_owned());
    let tool = ctx
        .env
        .get("BUILDCRAB_GENERATE_SBOM")
        .map(String::as_str)
        .unwrap_or("/usr/lib/build/generate_sbom");
    // A failed generation preserves any existing sidecar
    // exactly as found; only a validated document
    // publishes over it, by rename.
    let preserved = if output.exists() || is_symlink(output) {
        format!("; existing {} preserved", output.display())
    } else {
        String::new()
    };
    let document = match run_tool(ctx, tool, &args, &[], None, None) {
        Ok(document) => document,
        Err(error) => {
            return Err(format!(
                "generate_sbom failed for {format}: {error}{preserved}"
            ));
        }
    };
    if document.trim().is_empty() {
        return Err(format!(
            "generate_sbom produced an empty {format} SBOM{preserved}"
        ));
    }
    let record: serde_json::Value = match serde_json::from_str(&document) {
        Ok(record) => record,
        Err(error) => {
            return Err(format!(
                "generate_sbom produced a non-JSON {format} SBOM: {error}{preserved}"
            ));
        }
    };
    ctx.line(
        serde_json::json!({
            "sbom_record": {
                "format": format,
                "output": output.file_name().map(|name| name.to_string_lossy().into_owned()),
                "top_level_keys": record.as_object().map(|map| map.keys().collect::<Vec<_>>()),
            }
        })
        .to_string(),
    );
    // Judge the pre-existing sidecar for exact restore
    // before publishing over it: a symlink restores as
    // a symlink, an unreadable or hardlinked sidecar
    // refuses here with the original standing.
    let replaced = capture_replaced(output)?;
    write_atomic_as(output, document.as_bytes(), ctx.owner())?;
    Ok(MadeFile {
        path: output.to_path_buf(),
        replaced,
    })
}

fn container_archives(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut archives = Vec::new();
    for name in entries(dir)? {
        if name.ends_with(".docker.tar") || name.ends_with(".oci.tar") {
            archives.push(dir.join(name));
        }
    }
    Ok(archives)
}

fn sbom_for_container_archives(
    ctx: &mut Context<'_>,
    dir: &Path,
    spec: &SbomSpec,
    made: &mut Vec<MadeFile>,
) -> Result<bool, String> {
    let archives = container_archives(dir)?;
    for archive in &archives {
        ctx.contained(archive)?;
        if is_symlink(archive) || !archive.is_file() {
            return Err(format!(
                "container archive {} is not a regular file; refusing",
                archive.display()
            ));
        }
        let name = archive
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stem = name.strip_suffix(".tar").unwrap_or(&name);
        let container_format = if name.ends_with(".oci.tar") {
            "oci"
        } else {
            "docker"
        };
        for format in &spec.formats {
            let output = sanitised_bare_join(dir, &format!("{stem}.{}.json", sbom_suffix(format)))
                .map_err(|error| error.to_string())?;
            let made_file = generate_one_sbom(
                ctx,
                spec,
                format,
                &format!("--container-{container_format}-archive"),
                &archive.to_string_lossy(),
                &output,
            )?;
            made.push(made_file);
        }
    }
    Ok(!archives.is_empty())
}

fn sbom_generate(
    ctx: &mut Context<'_>,
    target: &SbomTarget,
    spec: &SbomSpec,
) -> Result<(), String> {
    let mut made: Vec<MadeFile> = Vec::new();
    let mut result = (|| -> Result<(), String> {
        match target {
            SbomTarget::Archive {
                archive,
                archive_flag,
                outputs,
            } => {
                let archive = ctx.resolve_file(archive)?;
                if !archive.is_file()
                    || std::fs::metadata(&archive)
                        .map(|meta| meta.len())
                        .unwrap_or(0)
                        == 0
                {
                    return Err(format!("archive {} is missing or empty", archive.display()));
                }
                for (format, output) in outputs {
                    let output = ctx.resolve(output)?;
                    let made_file = generate_one_sbom(
                        ctx,
                        spec,
                        format,
                        archive_flag,
                        &archive.to_string_lossy(),
                        &output,
                    )?;
                    made.push(made_file);
                }
                Ok(())
            }
            SbomTarget::ContainerDir { dir } => {
                let dir = ctx.resolve_dir(dir)?;
                if sbom_for_container_archives(ctx, &dir, spec, &mut made)? {
                    Ok(())
                } else {
                    Err(format!(
                        "no docker/oci container archive in {}",
                        dir.display()
                    ))
                }
            }
            SbomTarget::ImageRoot { image_root, target } => {
                let image_root = ctx.resolve_dir(image_root)?;
                let target = ctx.resolve_dir(target)?;
                let mut stem: Option<String> = None;
                for name in entries(&target)? {
                    if let Some(found) = name.strip_suffix(".packages") {
                        if stem.is_some() {
                            return Err("multiple bundle .packages files".into());
                        }
                        stem = Some(found.to_owned());
                    }
                }
                let stem = stem.ok_or("bundle carries no .packages file")?;
                if !image_root.is_dir() {
                    return Err(format!("image root {} is missing", image_root.display()));
                }
                for format in &spec.formats {
                    let output = sanitised_bare_join(
                        &target,
                        &format!("{stem}.{}.json", sbom_suffix(format)),
                    )
                    .map_err(|error| error.to_string())?;
                    let made_file = generate_one_sbom(
                        ctx,
                        spec,
                        format,
                        "--dir",
                        &image_root.to_string_lossy(),
                        &output,
                    )?;
                    made.push(made_file);
                }
                Ok(())
            }
        }
    })();
    if result.is_err() && !made.is_empty() {
        // A later format failing restores any
        // pre-existing sidecar this run replaced and
        // removes sidecars it created new.
        let rollback = rollback_record(ctx, "sbom-generate", &made);
        if !rollback.is_empty() {
            result = result
                .map_err(|error| format!("{error}; rollback incomplete: {}", rollback.join("; ")));
        }
    } else {
        discard_made(&made);
    }
    result
}

fn kiwi_container_postprocess(
    ctx: &mut Context<'_>,
    dir: &PosixPath,
    containerinfo: &serde_json::Value,
    sbom: Option<&SbomSpec>,
) -> Result<(), String> {
    let dir = ctx.resolve_dir(dir)?;
    if !dir.is_dir() {
        return Err(format!("target directory {} is missing", dir.display()));
    }
    let mut made: Vec<MadeFile> = Vec::new();
    let mut result = (|| -> Result<(), String> {
        for name in entries(&dir)? {
            if !(name.ends_with(".docker.tar.xz") || name.ends_with(".oci.tar.xz")) {
                continue;
            }
            let xz = sanitised_bare_join(&dir, &name).map_err(|error| error.to_string())?;
            ctx.contained(&xz)?;
            if is_symlink(&xz) || !xz.is_file() {
                return Err(format!(
                    "container archive {} is not a regular file; refusing",
                    xz.display()
                ));
            }
            let tar_name = name.strip_suffix(".xz").unwrap_or(&name);
            let tar = sanitised_bare_join(&dir, tar_name).map_err(|error| error.to_string())?;
            if tar.exists() || is_symlink(&tar) {
                return Err(format!(
                    "both {} and {} exist; refusing to overwrite",
                    tar.display(),
                    xz.display()
                ));
            }
            // The tool publishes through its own exclusive
            // temp beside the target; a failure leaves the
            // `.xz` and any existing name standing.
            let uncompress =
                run_tool(ctx, "xzdec", &[], &[], Some(&xz), Some(&tar)).and_then(|_| {
                    if std::fs::metadata(&tar).map(|meta| meta.len()).unwrap_or(0) == 0 {
                        // The tool already published the
                        // empty output beside the .xz;
                        // remove it so the pair does not
                        // refuse the next run as both
                        // present.
                        let _ = std::fs::remove_file(&tar);
                        Err(format!(
                            "uncompressing {} produced an empty archive",
                            xz.display()
                        ))
                    } else {
                        Ok(())
                    }
                });
            uncompress?;
            // Every name this loop creates, moves, or
            // removes joins the restore set, so a later
            // failure brings the `.xz` and its sidecar
            // back and takes the uncompressed archive
            // and its sidecar away again.
            made.push(MadeFile {
                path: tar.clone(),
                replaced: Replaced::Absent,
            });
            set_mode(&tar, 0o644)?;
            let xz_sidecar = PathBuf::from(format!("{}.sha256", xz.display()));
            if xz_sidecar.exists() || is_symlink(&xz_sidecar) {
                let (backup, owner) = move_to_backup(&xz_sidecar, &dir)?;
                made.push(MadeFile {
                    path: xz_sidecar,
                    replaced: Replaced::Backup { backup, owner },
                });
                let tar_sidecar = PathBuf::from(format!("{}.sha256", tar.display()));
                let replaced = capture_replaced(&tar_sidecar)?;
                write_sha256_sidecar(&tar, ctx.owner())?;
                made.push(MadeFile {
                    path: tar_sidecar,
                    replaced,
                });
            }
            let (backup, owner) = move_to_backup(&xz, &dir)?;
            made.push(MadeFile {
                path: xz,
                replaced: Replaced::Backup { backup, owner },
            });
        }
        let archives = container_archives(&dir)?;
        if archives.is_empty() {
            return Err(format!(
                "no docker/oci container archive in {}",
                dir.display()
            ));
        }
        for archive in &archives {
            ctx.contained(archive)?;
            if is_symlink(archive) || !archive.is_file() {
                return Err(format!(
                    "container archive {} is not a regular file; refusing",
                    archive.display()
                ));
            }
            if std::fs::metadata(archive)
                .map(|meta| meta.len())
                .unwrap_or(0)
                == 0
            {
                return Err(format!("container archive {} is empty", archive.display()));
            }
            let name = archive
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let stem = name.strip_suffix(".tar").unwrap_or(&name);
            let info = sanitised_bare_join(&dir, &format!("{stem}.containerinfo"))
                .map_err(|error| error.to_string())?;
            if info.exists() || is_symlink(&info) {
                return Err(format!(
                    "containerinfo {} already exists; refusing to overwrite",
                    info.display()
                ));
            }
            let mut record = containerinfo.clone();
            if let Some(object) = record.as_object_mut() {
                object.insert("file".into(), serde_json::Value::String(name.clone()));
            }
            ctx.line(serde_json::json!({"containerinfo_record": record}).to_string());
            write_atomic_as(&info, render_containerinfo(&record).as_bytes(), ctx.owner())?;
            made.push(MadeFile {
                path: info,
                replaced: Replaced::Absent,
            });
        }
        if let Some(spec) = sbom {
            sbom_for_container_archives(ctx, &dir, spec, &mut made)?;
        }
        Ok(())
    })();
    if result.is_err() && !made.is_empty() {
        let rollback = rollback_record(ctx, "kiwi-container-postprocess", &made);
        if !rollback.is_empty() {
            result = result
                .map_err(|error| format!("{error}; rollback incomplete: {}", rollback.join("; ")));
        }
    } else {
        discard_made(&made);
    }
    result
}

/// Retar a container archive wrapper with member order
/// sorted bytewise, owners zeroed, directory/file modes
/// 0755/0644, and member mtimes at the epoch. Member
/// payloads spool through temporary files, so a large
/// blob never loads whole. Members judge like the kiwi
/// wrapper spool: strict bounded relative names (never
/// lossy-rewritten), duplicate/ancestor conflicts
/// refuse, member count and total spool bytes bounded,
/// malformed or sparse pax refuses instead of retarring
/// a member another extractor reads differently.
fn retar_pinned(archive: &Path, epoch: u64, owner: Option<(u32, u32)>) -> Result<(), String> {
    let file =
        std::fs::File::open(archive).map_err(|error| io_error("cannot open", archive, &error))?;
    let mut reader = tar::Archive::new(file);
    let tmp = TempDir::new("retar")?;
    let mut members: Vec<(String, bool, PathBuf)> = Vec::new();
    let mut names = WrapperNameIndex::new();
    let mut total: u64 = 0;
    let entries = reader
        .entries()
        .map_err(|error| format!("cannot list archive {}: {error}", archive.display()))?;
    for (index, entry) in entries.enumerate() {
        let mut entry =
            entry.map_err(|error| format!("cannot list archive {}: {error}", archive.display()))?;
        let raw = entry.path_bytes().into_owned();
        if raw.is_empty() || raw == b"." || raw == b"./" {
            continue;
        }
        let path = judge_wrapper_member_name(&raw).map_err(|class| {
            format!(
                "archive {} carries a member that is not judgeable ({class}); refusing",
                archive.display()
            )
        })?;
        if members.len() >= KIWI_PIN_MEMBER_CAP {
            return Err(format!(
                "archive {} carries over {KIWI_PIN_MEMBER_CAP} members; refusing",
                archive.display()
            ));
        }
        judge_pax_plain(&mut entry).map_err(|refusal| {
            format!(
                "archive {} member {path} carries {}; refusing",
                archive.display(),
                refusal.reason()
            )
        })?;
        let entry_type = entry.header().entry_type();
        let spool = tmp.0.join(index.to_string());
        if entry_type.is_dir() {
            names.record(&path, true).map_err(|class| {
                format!(
                    "archive {} member {path}: {class}; refusing",
                    archive.display()
                )
            })?;
            members.push((path, true, spool));
        } else if entry_type.is_file() {
            names.record(&path, false).map_err(|class| {
                format!(
                    "archive {} member {path}: {class}; refusing",
                    archive.display()
                )
            })?;
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&spool)
                .map_err(|error| io_error("cannot create", &spool, &error))?;
            copy_member_bounded(&mut entry, &mut out, &mut total, TOOL_FILE_CAP).map_err(
                |error| {
                    format!(
                        "archive {} member {path}: {error}; refusing",
                        archive.display()
                    )
                },
            )?;
            members.push((path, false, spool));
        } else {
            return Err(format!(
                "archive {} carries a non-file member {path}; refusing",
                archive.display()
            ));
        }
    }
    if members.is_empty() {
        return Err(format!("archive {} carries no members", archive.display()));
    }
    members.sort_by(|a, b| a.0.cmp(&b.0));
    let (out_path, out) =
        exclusive_temp_file(archive.parent().unwrap_or(Path::new(".")), "archive")
            .map_err(|error| io_error("cannot create", archive, &error))?;
    let mut out_path = TempFile::new(out_path);
    let write = (|| -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            out.set_permissions(std::fs::Permissions::from_mode(0o644))
                .map_err(|error| io_error("cannot create", out_path.path(), &error))?;
        }
        let mut builder = tar::Builder::new(out);
        for (path, is_dir, spool) in &members {
            let mut header = tar::Header::new_gnu();
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(epoch);
            header.set_username("").ok();
            header.set_groupname("").ok();
            if *is_dir {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(0o755);
                header.set_size(0);
                builder
                    .append_data(&mut header, format!("{path}/"), std::io::empty())
                    .map_err(|error| format!("cannot retar archive member {path}: {error}"))?;
            } else {
                let size = std::fs::metadata(spool).map(|meta| meta.len()).unwrap_or(0);
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(0o644);
                header.set_size(size);
                let mut payload = std::fs::File::open(spool)
                    .map_err(|error| io_error("cannot open", spool, &error))?;
                builder
                    .append_data(&mut header, path, &mut payload)
                    .map_err(|error| format!("cannot retar archive member {path}: {error}"))?;
            }
        }
        builder
            .finish()
            .map_err(|error| format!("cannot retar archive {}: {error}", archive.display()))
    })();
    write?;
    let published = publish_temp(out_path.path(), archive, owner);
    if published.is_ok() {
        out_path.disarm();
    }
    published
}

// ---- kiwi archive-internal pin ----
//
// Pin-or-refuse internal pinning for the offline kiwi
// archive types (docker, oci, wsl, appx, tbz) under a
// judged epoch. Every archive shape the pin models
// rewrites deterministically; every shape it does not
// model refuses by name with the original bytes
// standing. Nothing pins as found under the profile:
// a recorded skip would publish unpinned bytes beside
// a reproducible claim.
//
// Judgements declared here:
// - Root/layer tar member order is filesystem order
//   and stays; whiteout and hardlink semantics ride
//   it. Member mtimes clamp to the epoch (older
//   package timestamps are declared content and
//   stay), owner uid/gid and modes (setuid/sticky
//   included) are content and stay, uname/gname pin
//   empty because a name lookup can leak the build
//   host's passwd database. PAX mtime/atime/ctime
//   clamp the same way, PAX uname/gname and comment
//   drop, every other PAX record (xattrs, sparse,
//   path) and every entry type (symlink, hardlink,
//   device, fifo, sparse) carries verbatim through a
//   raw header rewrite.
// - Image config `created`, history `created`, the
//   `org.opencontainers.image.created` label and
//   descriptor annotation pin at the epoch exactly.
//   Layer diff_ids, config/manifest digests, blob
//   names, and descriptor sizes recompute over the
//   pinned bytes; a digest or diff_id that does not
//   match the bytes it names refuses instead of
//   being silently re-pointed.
// - Zip (appx/wsl) member order is not semantic and
//   sorts bytewise; DOS timestamps and the UT/NTFS
//   extra fields pin at the epoch, other extra
//   fields and comments drop, external attributes
//   and the stored/deflate choice stay, deflate
//   recompresses at a fixed level. A nested root
//   archive member (tar, tar.gz, tbz) pins through
//   the same root pin, a plain gzip/bzip2 member
//   judges its inner payload the same way (a root
//   tar inside pins, an unmodelled archive inside
//   refuses); a nested archive under an unmodelled
//   compression (zip, xz, zstd, cab, lz4 and kin, by
//   name or by content magic) refuses, as does a
//   signed appx shape, because pinning would
//   invalidate the signature.
// - Legacy docker members judge whole: a layer
//   `json` pins every modelled timestamp field and
//   refuses an unmodelled timestamp string, `VERSION`
//   carries only its declared version text, and
//   `repositories` is a judged tag map. A duplicate
//   JSON key in a canonicalised document refuses
//   instead of collapsing silently. Travelling
//   checksum records (sums records and sidecars in
//   every modelled spelling, chains naming another
//   record included) regenerate over the pinned
//   bytes in their modelled shape; an unmodelled
//   checksum algorithm naming the archive, a
//   signature over the archive or over a regenerated
//   record, and an archive-name variant beside the
//   modelled archive refuse. Record naming judges
//   through the one shared shape every pin uses.
// - gzip headers pin mtime at the epoch with no
//   filename at a fixed level; bzip2 recompresses
//   at a fixed level (the format carries no stamp).
// - A top-level special or hardlinked file, and a
//   symlinked, non-regular, or hardlinked archive,
//   refuse by name; an archive-variant or record
//   shape refuses as a symlink or a directory the
//   same as a regular file. A plain top-level
//   symlink pins its own mtime without following it.

/// Epoch ceiling the internal formats carry exactly:
/// 2100-01-01T00:00:00Z, the profile ceiling.
const KIWI_PIN_MAX_EPOCH: u64 = 4_102_444_800;
/// JSON documents (config, manifest, index, legacy
/// image json) load whole; anything larger is not a
/// modelled container document.
const KIWI_PIN_JSON_CAP: u64 = 16 * 1024 * 1024;
/// Member count bound for one archive, wrapper, root
/// tar, or zip alike.
const KIWI_PIN_MEMBER_CAP: usize = 2_000_000;
/// One checksum-record name, judged the same by every
/// pin (kiwi archive, productcompose tree, final
/// top-level): a sums record (`SHA256SUMS`,
/// `SHA256SUMS.txt`, `checksums.txt`, and kin) or a
/// sidecar naming its stem file (`<file>.sha256`,
/// `<file>.sha256.txt`, `<file>.sha384`, and kin).
/// `algo` is `None` for an inferred-algorithm sums
/// record (`checksums.txt`), whose lines name their
/// own digest length; `stem` is `None` for a sums
/// record. An unmodelled-algorithm record (blake2,
/// sha3, and kin) cannot regenerate, so naming a
/// pinned or regenerated file refuses instead of
/// travelling stale.
enum ChecksumRecordName {
    Modelled {
        algo: Option<PcAlgo>,
        stem: Option<String>,
    },
    Unmodelled {
        stem: Option<String>,
    },
}

fn checksum_record_name(name: &str) -> Option<ChecksumRecordName> {
    let lower = name.to_ascii_lowercase();
    let base = lower.strip_suffix(".txt").unwrap_or(&lower);
    let sums = match base {
        "md5sums" => Some(Some(PcAlgo::Md5)),
        "sha1sums" => Some(Some(PcAlgo::Sha1)),
        "sha224sums" => Some(Some(PcAlgo::Sha224)),
        "sha256sums" => Some(Some(PcAlgo::Sha256)),
        "sha384sums" => Some(Some(PcAlgo::Sha384)),
        "sha512sums" => Some(Some(PcAlgo::Sha512)),
        "checksums" | "checksum" => Some(None),
        _ => None,
    };
    if let Some(algo) = sums {
        return Some(ChecksumRecordName::Modelled { algo, stem: None });
    }
    if matches!(base, "blake2sums" | "b2sums" | "sha3sums") {
        return Some(ChecksumRecordName::Unmodelled { stem: None });
    }
    // The stem keeps the name's own case; only the
    // suffix judgement is case-insensitive, and an
    // optional `.txt` tail rides the same shape.
    let stem_of = |suffix: &str| -> Option<String> {
        let tail = if base.len() < lower.len() {
            suffix.len() + ".txt".len()
        } else {
            suffix.len()
        };
        if base.ends_with(suffix) && name.len() > tail {
            Some(name[..name.len() - tail].to_owned())
        } else {
            None
        }
    };
    for (suffix, algo) in [
        (".sha256sum", PcAlgo::Sha256),
        (".sha512sum", PcAlgo::Sha512),
        (".sha384sum", PcAlgo::Sha384),
        (".sha224sum", PcAlgo::Sha224),
        (".sha1sum", PcAlgo::Sha1),
        (".md5sum", PcAlgo::Md5),
        (".sha256", PcAlgo::Sha256),
        (".sha512", PcAlgo::Sha512),
        (".sha384", PcAlgo::Sha384),
        (".sha224", PcAlgo::Sha224),
        (".sha1", PcAlgo::Sha1),
        (".md5", PcAlgo::Md5),
    ] {
        if let Some(stem) = stem_of(suffix) {
            return Some(ChecksumRecordName::Modelled {
                algo: Some(algo),
                stem: Some(stem),
            });
        }
    }
    for suffix in [
        ".blake2b512",
        ".blake2b",
        ".blake2s256",
        ".blake2s",
        ".b2",
        ".blake2",
        ".b2sum",
        ".sha3-512",
        ".sha3-384",
        ".sha3-256",
        ".sha3-224",
        ".sha3",
        ".sha512-256",
        ".sha512-224",
    ] {
        if let Some(stem) = stem_of(suffix) {
            return Some(ChecksumRecordName::Unmodelled { stem: Some(stem) });
        }
    }
    None
}

/// The stem a signature/key name records over, when it
/// carries a signature suffix (case-insensitively).
fn signature_record_stem(name: &str) -> Option<&str> {
    let lower = name.to_ascii_lowercase();
    PC_SIGNATURE_SUFFIXES
        .iter()
        .find(|suffix| lower.ends_with(*suffix))
        .map(|suffix| &name[..name.len() - suffix.len()])
        .filter(|stem| !stem.is_empty())
}

fn kiwi_pin_is_archive(name: &str) -> bool {
    name.ends_with(".docker.tar")
        || name.ends_with(".oci.tar")
        || name.ends_with(".tbz")
        || name.ends_with(".appx")
        || name.ends_with(".wsl")
}

/// Whether a top-level name beside a modelled kiwi
/// archive is an archive shape the pin does not
/// model: a modelled suffix in another case, a
/// modelled archive under another compression, or
/// another archive/compressed-artifact suffix whose
/// internal timestamps would ride unpinned.
fn kiwi_archive_variant(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if kiwi_pin_is_archive(&lower) {
        return true;
    }
    [
        ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst", ".tzst",
        ".zip", ".gz", ".bz2", ".xz", ".zst", ".lzma", ".7z", ".rar", ".cab",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix))
}

/// Whether a checksum-record name records over a
/// pinned archive, directly or through another record
/// (`img.tbz.sha256`, `SHA256SUMS`, and a record over
/// either): its bytes regenerate, so a signature over
/// it cannot stand.
fn kiwi_record_names_archive(name: &str, archives: &[String]) -> bool {
    match checksum_record_name(name) {
        Some(ChecksumRecordName::Modelled { stem: None, .. })
        | Some(ChecksumRecordName::Unmodelled { stem: None }) => true,
        Some(ChecksumRecordName::Modelled {
            stem: Some(stem), ..
        })
        | Some(ChecksumRecordName::Unmodelled { stem: Some(stem) }) => {
            archives
                .iter()
                .any(|archive| archive.eq_ignore_ascii_case(&stem))
                || kiwi_record_names_archive(&stem, archives)
        }
        None => false,
    }
}

/// One travelling checksum record beside the pinned
/// archives: a sums record, a sidecar naming an
/// archive, another record, or a plain file (whose
/// lines may still name an archive). It regenerates
/// over the pinned bytes in its modelled shape, an
/// unmodelled algorithm naming a pinned or
/// regenerated file refuses, and a record naming only
/// plain unchanged files stands.
struct KiwiChecksumSidecar {
    name: String,
    algo: Option<PcAlgo>,
    stem: Option<String>,
    unmodelled: bool,
}

fn kiwi_checksum_sidecars(names: &[String], archives: &[String]) -> Vec<KiwiChecksumSidecar> {
    let mut sidecars = Vec::new();
    for name in names {
        // The exact stock `<archive>.sha256` rewrites
        // through `write_sha256_sidecar` at publish;
        // its final bytes still feed the digest chain.
        if archives
            .iter()
            .any(|archive| name == &format!("{archive}.sha256"))
        {
            continue;
        }
        match checksum_record_name(name) {
            Some(ChecksumRecordName::Modelled { algo, stem }) => {
                sidecars.push(KiwiChecksumSidecar {
                    name: name.clone(),
                    algo,
                    stem,
                    unmodelled: false,
                });
            }
            Some(ChecksumRecordName::Unmodelled { stem }) => {
                sidecars.push(KiwiChecksumSidecar {
                    name: name.clone(),
                    algo: None,
                    stem,
                    unmodelled: true,
                });
            }
            None => {}
        }
    }
    sidecars
}

/// Stream one staged archive into a digest.
fn kiwi_digest_file(path: &Path, algo: PcAlgo) -> Result<String, String> {
    let mut file =
        std::fs::File::open(path).map_err(|error| io_error("cannot open", path, &error))?;
    let mut hasher = PcHasher::new(algo);
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| io_error("cannot read", path, &error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize_hex())
}

/// Regenerate one kiwi checksum record over the final
/// digests `digest_of` resolves (a pinned archive, or
/// another record's final bytes), in the modelled
/// shapes the productcompose pin regenerates (the
/// `sha256sum` line, the BSD line, a `name: digest`
/// line, and a bare digest beside its file). A record
/// naming only plain files stands; an unmodelled
/// shape or algorithm naming a pinned archive or a
/// regenerated record, a bare digest in a sums
/// record, and a line naming a missing regenerated
/// record refuse.
fn kiwi_regen_checksum(
    text: &str,
    sidecar: &KiwiChecksumSidecar,
    archives: &[String],
    record_names: &[String],
    digest_of: &dyn Fn(&str, PcAlgo) -> Option<String>,
) -> Result<Vec<u8>, String> {
    let stem_pinned = sidecar.stem.as_deref().is_some_and(|stem| {
        archives
            .iter()
            .any(|archive| archive.eq_ignore_ascii_case(stem))
            || kiwi_record_names_archive(stem, archives)
    });
    if sidecar.unmodelled && stem_pinned {
        return Err(format!(
            "{}: unmodelled checksum algorithm naming a pinned \
             archive; refusing instead of travelling stale",
            sidecar.name
        ));
    }
    // A name a line carries resolves to the pinned
    // archive or regenerated record it names
    // (case-insensitively, by basename); a record
    // shape naming a pinned archive that is not
    // travelling refuses as missing.
    let resolve = |named: &str| -> Result<Option<String>, String> {
        let basename = named.rsplit('/').next().unwrap_or(named);
        if let Some(archive) = archives
            .iter()
            .find(|archive| archive.eq_ignore_ascii_case(basename))
        {
            return Ok(Some(archive.clone()));
        }
        if let Some(record) = record_names
            .iter()
            .find(|record| record.eq_ignore_ascii_case(basename))
        {
            return Ok(Some(record.clone()));
        }
        if kiwi_record_names_archive(basename, archives) {
            return Err(format!(
                "{}: checksum names missing regenerated record \
                 {named}; refusing",
                sidecar.name
            ));
        }
        Ok(None)
    };
    let names_pinned = |line: &str| {
        archives
            .iter()
            .any(|archive| line.contains(archive.as_str()))
            || record_names
                .iter()
                .any(|record| line.contains(record.as_str()))
    };
    let pinned = pc_map_lines(text, |line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(line.to_owned());
        }
        let hex_algo = |value: &str| -> Option<PcAlgo> {
            if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            match sidecar.algo {
                Some(algo) if value.len() == algo.digest_len() => Some(algo),
                Some(_) => None,
                None => PcAlgo::from_digest_len(value.len()),
            }
        };
        if sidecar.unmodelled {
            // An unmodelled algorithm cannot regenerate:
            // a line naming a pinned archive or a
            // regenerated record refuses, the rest stands.
            let named = trimmed
                .split_whitespace()
                .any(|word| resolve(word.trim_matches('*')).ok().flatten().is_some());
            if named || names_pinned(line) {
                return Err(format!(
                    "{}: unmodelled checksum algorithm naming a pinned \
                     archive; refusing instead of travelling stale",
                    sidecar.name
                ));
            }
            return Ok(line.to_owned());
        }
        if let Some(algo) = hex_algo(trimmed) {
            return match &sidecar.stem {
                Some(stem) => match resolve(stem)? {
                    Some(target) => match digest_of(&target, algo) {
                        Some(digest) => Ok(line.replacen(trimmed, &digest, 1)),
                        None => Ok(line.to_owned()),
                    },
                    None => Ok(line.to_owned()),
                },
                None => Err(format!(
                    "{}: bare digest in a sums record beside a pinned \
                     archive cannot be judged; refusing",
                    sidecar.name
                )),
            };
        }
        let bsd = (|| {
            let open = trimmed.find(" (")?;
            let close = trimmed.find(") = ")?;
            let digest = trimmed[close + 4..].trim();
            let algo = PcAlgo::from_name(&trimmed[..open])?;
            if sidecar.algo.is_none_or(|want| want == algo)
                && digest.len() == algo.digest_len()
                && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                Some((digest.to_owned(), trimmed[open + 2..close].to_owned(), algo))
            } else {
                None
            }
        })();
        let standard = (|| {
            let (digest, rest) = trimmed.split_once(char::is_whitespace)?;
            let name = rest
                .trim_start()
                .strip_prefix('*')
                .unwrap_or(rest.trim_start());
            let algo = hex_algo(digest)?;
            if name.is_empty() {
                return None;
            }
            Some((digest.to_owned(), name.trim().to_owned(), algo))
        })();
        let colon = (|| {
            let (name, digest) = trimmed.rsplit_once(": ")?;
            let algo = hex_algo(digest.trim())?;
            Some((digest.trim().to_owned(), name.trim().to_owned(), algo))
        })();
        match bsd.or(standard).or(colon) {
            Some((digest, named, algo)) => match resolve(&named)? {
                Some(target) => match digest_of(&target, algo) {
                    Some(final_digest) => Ok(line.replacen(&digest, &final_digest, 1)),
                    None => Ok(line.to_owned()),
                },
                None => Ok(line.to_owned()),
            },
            None => {
                if stem_pinned || names_pinned(line) {
                    Err(format!(
                        "{}: unmodelled checksum format naming a pinned \
                         archive; refusing",
                        sidecar.name
                    ))
                } else {
                    Ok(line.to_owned())
                }
            }
        }
    })?;
    Ok(pinned.into_bytes())
}

/// The kiwi archive pin: pin every offline archive in
/// the directory internal bytes and wrapper alike,
/// regenerate each travelling checksum sidecar, then
/// pin the top-level artifact files. All archives
/// transform to same-directory temporaries first, so
/// a refusal anywhere leaves every original archive
/// standing; only then do the renames publish.
fn kiwi_internal_archive_pin(
    ctx: &mut Context<'_>,
    dir: &PosixPath,
    epoch: u64,
) -> Result<(), String> {
    if epoch > KIWI_PIN_MAX_EPOCH {
        return Err(format!(
            "kiwi archive pin epoch {epoch} is past the {KIWI_PIN_MAX_EPOCH} \
             format ceiling; refusing"
        ));
    }
    let dir = ctx.resolve_dir(dir)?;
    if !dir.is_dir() {
        return Err(format!("target directory {} is missing", dir.display()));
    }
    let names = entries(&dir)?;
    let archives: Vec<String> = names
        .iter()
        .filter(|name| kiwi_pin_is_archive(name))
        .cloned()
        .collect();
    if archives.is_empty() {
        return Err(format!(
            "no kiwi archive (docker/oci/tbz/appx/wsl) in {}; refusing \
             instead of pinning top-level files alone",
            dir.display()
        ));
    }
    // Judge every top-level shape before any byte
    // moves: a special or hardlinked file refuses by
    // name, an archive that is a symlink, non-regular,
    // or hardlinked refuses, an archive-name variant
    // or checksum/signature record shape beside the
    // modelled archive refuses as a symlink or a
    // directory the same as a regular file, and a
    // signature naming a pinned archive or a
    // regenerated checksum record refuses (it cannot
    // regenerate over the pinned bytes).
    let signature_refuses = |name: &str| {
        signature_record_stem(name).is_some_and(|stem| {
            archives
                .iter()
                .any(|archive| archive.eq_ignore_ascii_case(stem))
                || kiwi_record_names_archive(stem, &archives)
                || (checksum_record_name(stem).is_some()
                    && names.iter().any(|entry| entry.eq_ignore_ascii_case(stem)))
        })
    };
    for name in &names {
        let path = dir.join(name);
        let is_archive = kiwi_pin_is_archive(name);
        let record_shape =
            checksum_record_name(name).is_some() || signature_record_stem(name).is_some();
        if is_symlink(&path) {
            let signature_sibling = signature_record_stem(name)
                .is_some_and(|stem| names.iter().any(|entry| entry == stem));
            if is_archive || kiwi_archive_variant(name) || record_shape || signature_sibling {
                return Err(format!(
                    "kiwi archive, variant, or record {name} is a symlink; \
                     refusing instead of replacing the link or pinning \
                     through it"
                ));
            }
            continue;
        }
        if path.is_dir() {
            if kiwi_archive_variant(name) || record_shape {
                return Err(format!(
                    "top-level {name} is a directory with an archive or \
                     record shape beside the pinned archive; refusing \
                     instead of pinning its wrapper mtime alone"
                ));
            }
            continue;
        }
        if !path.is_file() {
            return Err(format!(
                "top-level {name} is not a regular file; refusing instead \
                 of leaving a special file unpinned"
            ));
        }
        if hardlinked(&path) {
            return Err(format!(
                "top-level {name} is hardlinked; refusing instead of \
                 pinning the shared inode through another name"
            ));
        }
        if !is_archive && kiwi_archive_variant(name) {
            return Err(format!(
                "top-level {name} is an unmodelled archive shape beside \
                 the pinned archive; refusing instead of pinning its \
                 wrapper mtime alone"
            ));
        }
        if signature_refuses(name) {
            return Err(format!(
                "signature/key {name} naming a pinned archive or a \
                 regenerated checksum record cannot regenerate over \
                 the pinned bytes; refusing"
            ));
        }
        if is_archive {
            ctx.contained(&path)?;
        }
    }
    let mut sidecars: Vec<String> = Vec::new();
    for name in &archives {
        let sidecar_name = format!("{name}.sha256");
        let sidecar = dir.join(&sidecar_name);
        if sidecar.exists() || is_symlink(&sidecar) {
            if is_symlink(&sidecar) || !sidecar.is_file() || hardlinked(&sidecar) {
                return Err(format!(
                    "sha256 sidecar {sidecar_name} is not a plain regular \
                     file; refusing instead of writing through it"
                ));
            }
            sidecars.push(sidecar_name);
        }
    }
    // Transform phase: one exclusive temporary beside
    // each archive, carrying the archive's own mode.
    let mut staged: Vec<(String, TempFile)> = Vec::new();
    for name in &archives {
        let archive = dir.join(name);
        let (tmp_path, tmp_file) = exclusive_temp_file(&dir, "kiwi-pin")
            .map_err(|error| io_error("cannot create", &archive, &error))?;
        let tmp = TempFile::new(tmp_path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&archive)
                .map(|meta| meta.permissions().mode() & 0o7777)
                .unwrap_or(0o644);
            tmp_file
                .set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(|error| io_error("cannot create", tmp.path(), &error))?;
        }
        kiwi_pin_archive_file(&archive, tmp_file, name, epoch)?;
        staged.push((name.clone(), tmp));
    }
    // Plan the travelling checksum records beyond the
    // stock `.sha256` over the staged pinned bytes, so
    // an unmodelled shape refuses before any archive
    // publishes. A record naming another record
    // settles by iteration, bounded by the record
    // count plus a confirming pass: a self-naming or
    // cyclic record changes every pass and refuses
    // instead of publishing digests that name other
    // bytes.
    let checksum_sidecars = kiwi_checksum_sidecars(&names, &archives);
    let mut record_names: Vec<String> = checksum_sidecars
        .iter()
        .map(|sidecar| sidecar.name.clone())
        .collect();
    record_names.extend(sidecars.iter().cloned());
    let mut planned_sidecars: Vec<(String, Vec<u8>)> = Vec::new();
    if !checksum_sidecars.is_empty() {
        let mut algos: Vec<PcAlgo> = Vec::new();
        for sidecar in &checksum_sidecars {
            match sidecar.algo {
                Some(algo) => {
                    if !algos.contains(&algo) {
                        algos.push(algo);
                    }
                }
                None if !sidecar.unmodelled => {
                    for algo in PcAlgo::ALL {
                        if !algos.contains(&algo) {
                            algos.push(algo);
                        }
                    }
                }
                None => {}
            }
        }
        if !sidecars.is_empty() && !algos.contains(&PcAlgo::Sha256) {
            algos.push(PcAlgo::Sha256);
        }
        let mut archive_digests: BTreeMap<(String, PcAlgo), String> = BTreeMap::new();
        for (name, tmp) in &staged {
            for algo in &algos {
                archive_digests.insert((name.clone(), *algo), kiwi_digest_file(tmp.path(), *algo)?);
            }
        }
        // Final bytes per record name: the stock
        // sidecar's regenerated shape, and each planned
        // record starting from its travelling bytes.
        let mut planned: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for archive in &archives {
            let stock = format!("{archive}.sha256");
            if sidecars.contains(&stock) {
                let digest = archive_digests
                    .get(&(archive.clone(), PcAlgo::Sha256))
                    .cloned()
                    .unwrap_or_default();
                planned.insert(stock, format!("{digest}  {archive}\n").into_bytes());
            }
        }
        let mut originals: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut texts: BTreeMap<String, String> = BTreeMap::new();
        for sidecar in &checksum_sidecars {
            let path = dir.join(&sidecar.name);
            let bytes = kiwi_read_bounded(&path, &sidecar.name)?;
            match std::str::from_utf8(&bytes) {
                Ok(text) => {
                    texts.insert(sidecar.name.clone(), text.to_owned());
                }
                Err(_) => {
                    let stem_pinned = sidecar.stem.as_deref().is_some_and(|stem| {
                        archives
                            .iter()
                            .any(|archive| archive.eq_ignore_ascii_case(stem))
                            || kiwi_record_names_archive(stem, &archives)
                    });
                    let names_pinned = archives.iter().chain(record_names.iter()).any(|named| {
                        bytes
                            .windows(named.len())
                            .any(|window| window == named.as_bytes())
                    });
                    if sidecar.stem.is_none() || stem_pinned || names_pinned {
                        return Err(format!(
                            "{}: checksum record is not UTF-8 text; refusing",
                            sidecar.name
                        ));
                    }
                    // A non-text record naming only plain
                    // unchanged bytes stands as found.
                }
            }
            planned.insert(sidecar.name.clone(), bytes.clone());
            originals.insert(sidecar.name.clone(), bytes);
        }
        let mut converged = false;
        for _ in 0..=checksum_sidecars.len() + 1 {
            let mut changed = false;
            for sidecar in &checksum_sidecars {
                let Some(text) = texts.get(&sidecar.name) else {
                    continue;
                };
                let digest_of = |target: &str, algo: PcAlgo| -> Option<String> {
                    if let Some(digest) = archive_digests.get(&(target.to_owned(), algo)) {
                        return Some(digest.clone());
                    }
                    planned
                        .get(target)
                        .map(|bytes| pc_digest_bytes(algo, bytes))
                };
                let regenerated =
                    kiwi_regen_checksum(text, sidecar, &archives, &record_names, &digest_of)?;
                if planned.get(&sidecar.name) != Some(&regenerated) {
                    changed = true;
                    planned.insert(sidecar.name.clone(), regenerated);
                }
            }
            if !changed {
                converged = true;
                break;
            }
        }
        if !converged {
            let names: Vec<&str> = checksum_sidecars
                .iter()
                .take(8)
                .map(|sidecar| sidecar.name.as_str())
                .collect();
            return Err(format!(
                "checksum records {} do not converge (self-naming or \
                 cyclic record shape); refusing instead of publishing \
                 stale digests",
                names.join(", ")
            ));
        }
        for sidecar in &checksum_sidecars {
            let bytes = planned.remove(&sidecar.name).unwrap_or_default();
            if originals.get(&sidecar.name) != Some(&bytes) {
                planned_sidecars.push((sidecar.name.clone(), bytes));
            }
        }
    }
    // Publish phase: same-directory renames, sidecar
    // regeneration over the pinned bytes, then the
    // top-level pin. Judgement is whole before this
    // point, so a refusal leaves every original
    // standing; the renames themselves publish
    // sequentially, so an IO failure mid-publish can
    // leave a partially pinned set (each rename is
    // atomic, the set is not).
    for (name, mut tmp) in staged {
        let archive = dir.join(&name);
        publish_temp(tmp.path(), &archive, ctx.owner())?;
        tmp.disarm();
        if sidecars.contains(&format!("{name}.sha256")) {
            write_sha256_sidecar(&archive, ctx.owner())?;
        }
    }
    for (name, bytes) in &planned_sidecars {
        write_atomic_as(&dir.join(name), bytes, ctx.owner())?;
    }
    let mut pinned = 0usize;
    for name in entries(&dir)? {
        let path = dir.join(&name);
        if is_symlink(&path) {
            // The link's own mtime pins without
            // following it (the KIWIROOT link shape).
            set_mtime(&path, epoch)?;
            pinned += 1;
        } else if path.is_dir() {
            // A top-level directory pins its own mtime;
            // its contents are not artifact files.
            set_mtime(&path, epoch)?;
            pinned += 1;
        } else if path.is_file() {
            if hardlinked(&path) {
                return Err(format!(
                    "top-level {name} is hardlinked; refusing instead of \
                     pinning the shared inode through another name"
                ));
            }
            pin_file(&path, epoch)?;
            pinned += 1;
        } else {
            return Err(format!(
                "top-level {name} is not a regular file; refusing instead \
                 of leaving a special file unpinned"
            ));
        }
    }
    record_pin(ctx, &dir, pinned, Vec::new());
    Ok(())
}

/// Pin one archive file's internal bytes into `out`
/// by its kiwi type suffix, sniffing the appx/wsl
/// container shape (zip package or root tar.gz).
fn kiwi_pin_archive_file(
    archive: &Path,
    out: std::fs::File,
    name: &str,
    epoch: u64,
) -> Result<(), String> {
    if name.ends_with(".docker.tar") {
        kiwi_pin_container(archive, out, epoch, false, name)
    } else if name.ends_with(".oci.tar") {
        kiwi_pin_container(archive, out, epoch, true, name)
    } else if name.ends_with(".tbz") {
        let magic = kiwi_sniff(archive, name)?;
        if !(magic.starts_with(b"BZh") && magic.get(3).is_some_and(|b| (b'1'..=b'9').contains(b))) {
            return Err(format!(
                "kiwi archive {name} is not a bzip2 root archive; refusing \
                 the unmodelled tbz shape"
            ));
        }
        let file = std::fs::File::open(archive)
            .map_err(|error| io_error("cannot open", archive, &error))?;
        let decoder = bzip2::read::MultiBzDecoder::new(file);
        let mut encoder = bzip2::write::BzEncoder::new(out, bzip2::Compression::new(9));
        kiwi_pin_root_tar(decoder, &mut encoder, epoch, name)?;
        encoder
            .finish()
            .map_err(|error| format!("cannot recompress {name}: {error}"))?;
        Ok(())
    } else {
        // appx/wsl: a zip package or a root tar.gz.
        let magic = kiwi_sniff(archive, name)?;
        if magic.starts_with(b"PK\x03\x04") || magic.starts_with(b"PK\x05\x06") {
            kiwi_pin_zip(archive, out, epoch, name)
        } else if magic.starts_with(&[0x1f, 0x8b]) {
            let file = std::fs::File::open(archive)
                .map_err(|error| io_error("cannot open", archive, &error))?;
            kiwi_pin_root_tar_gz(file, out, epoch, name).map(|_| ())
        } else {
            Err(format!(
                "kiwi archive {name} is neither a zip package nor a root \
                 tar.gz; refusing the unmodelled shape"
            ))
        }
    }
}

fn kiwi_sniff(archive: &Path, name: &str) -> Result<Vec<u8>, String> {
    let mut file =
        std::fs::File::open(archive).map_err(|error| io_error("cannot open", archive, &error))?;
    let mut magic = vec![0u8; 8];
    let mut read = 0usize;
    while read < magic.len() {
        let count = file
            .read(&mut magic[read..])
            .map_err(|error| io_error("cannot read", archive, &error))?;
        if count == 0 {
            break;
        }
        read += count;
    }
    magic.truncate(read);
    if magic.is_empty() {
        return Err(format!("kiwi archive {name} is empty; refusing"));
    }
    Ok(magic)
}

/// Civil date/time for an epoch second, UTC.
fn kiwi_civil(epoch: u64) -> (u64, u64, u64, u64, u64, u64) {
    let days = (epoch / 86_400) as i64;
    let secs = epoch % 86_400;
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        y as u64,
        m as u64,
        d as u64,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
    )
}

fn kiwi_epoch_rfc3339(epoch: u64) -> String {
    let (year, month, day, hour, minute, second) = kiwi_civil(epoch);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// A reader that hashes and counts what passes.
struct KiwiHashReader<R> {
    inner: R,
    hasher: Sha256,
    total: u64,
}

impl<R: Read> Read for KiwiHashReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.hasher.update(&buffer[..read]);
        self.total = self.total.saturating_add(read as u64);
        Ok(read)
    }
}

/// A writer that hashes and counts what passes.
struct KiwiHashWriter<W> {
    inner: W,
    hasher: Sha256,
    total: u64,
}

impl<W: Write> Write for KiwiHashWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.hasher.update(&buffer[..written]);
        self.total = self.total.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn kiwi_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Parse a tar numeric field: octal, or GNU base-256
/// for values octal cannot carry.
fn kiwi_tar_number(field: &[u8], label: &str) -> Result<u64, String> {
    if field.first().is_some_and(|byte| byte & 0x80 != 0) {
        if field[0] & 0x40 != 0 {
            return Err(format!("{label}: negative tar numeric field; refusing"));
        }
        let mut value: u64 = u64::from(field[0] & 0x7f);
        for byte in &field[1..] {
            value = value
                .checked_mul(256)
                .and_then(|value| value.checked_add(u64::from(*byte)))
                .ok_or_else(|| format!("{label}: tar numeric field overflows; refusing"))?;
        }
        return Ok(value);
    }
    let mut value: u64 = 0;
    let mut seen = false;
    for byte in field {
        match byte {
            b'0'..=b'7' => {
                seen = true;
                value = value
                    .checked_mul(8)
                    .and_then(|value| value.checked_add(u64::from(byte - b'0')))
                    .ok_or_else(|| format!("{label}: tar numeric field overflows; refusing"))?;
            }
            0 | b' ' if seen => break,
            0 | b' ' => {}
            _ => {
                return Err(format!("{label}: tar numeric field is not octal; refusing"));
            }
        }
    }
    Ok(value)
}

/// Write a tar numeric field as zero-padded octal.
fn kiwi_tar_write_number(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}");
    field[..width].copy_from_slice(&text.as_bytes()[text.len() - width..]);
    field[width] = 0;
}

/// Recompute a tar header checksum in place.
fn kiwi_tar_checksum(header: &mut [u8; 512]) {
    header[148..156].fill(b' ');
    let sum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
    let text = format!("{sum:06o}");
    header[148..154].copy_from_slice(text.as_bytes());
    header[154] = 0;
    header[155] = b' ';
}

/// Pin one PAX extended-header payload: timestamp
/// records past the epoch clamp to it (pre-epoch
/// values carry verbatim, as the shared judge admits
/// them), uname/gname/comment
/// records drop, every other record carries verbatim
/// (xattrs, sparse maps, path/linkpath included).
/// Repeated keys refuse like the shared pax judge —
/// readers resolve them first-record or last-record, so
/// carrying both pins a layer that reads differently
/// per reader — and per-member records (path, linkpath,
/// size) in a global header refuse, since nothing here
/// applies them to the members they would rename.
fn kiwi_pin_pax(
    payload: &[u8],
    epoch: u64,
    global: bool,
    label: &str,
) -> Result<(Vec<u8>, Option<u64>), String> {
    let mut out = Vec::new();
    let mut size_override = None;
    let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let space = rest
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or_else(|| format!("{label}: malformed pax record; refusing"))?;
        let length: usize = std::str::from_utf8(&rest[..space])
            .ok()
            .and_then(|text| text.parse().ok())
            .ok_or_else(|| format!("{label}: malformed pax record length; refusing"))?;
        if length <= space + 1 || length > rest.len() || rest[length - 1] != b'\n' {
            return Err(format!("{label}: malformed pax record; refusing"));
        }
        let record = &rest[space + 1..length - 1];
        let equals = record
            .iter()
            .position(|byte| *byte == b'=')
            .ok_or_else(|| format!("{label}: pax record carries no key; refusing"))?;
        let key = &record[..equals];
        let value = &record[equals + 1..];
        rest = &rest[length..];
        if seen.len() >= MAX_PAX_RECORDS {
            return Err(format!("{label}: pax records over the bound; refusing"));
        }
        if !seen.insert(key) {
            return Err(format!(
                "{label}: repeated pax record key {}; refusing",
                String::from_utf8_lossy(key)
            ));
        }
        if global && matches!(key, b"path" | b"linkpath" | b"size") {
            return Err(format!(
                "{label}: global pax header carries per-member record {}; \
                 refusing",
                String::from_utf8_lossy(key)
            ));
        }
        if let Ok(key_text) = std::str::from_utf8(key)
            && !pax_numeric_value_plain(key_text, value)
        {
            return Err(format!(
                "{label}: unreadable numeric pax record {key_text}; refusing"
            ));
        }
        match key {
            b"uname" | b"gname" | b"comment" => continue,
            b"size" => {
                let text = std::str::from_utf8(value)
                    .map_err(|_| format!("{label}: pax size is not text; refusing"))?;
                size_override = Some(
                    text.parse()
                        .map_err(|_| format!("{label}: pax size {text:?}; refusing"))?,
                );
                kiwi_pax_record(&mut out, record);
            }
            b"mtime" | b"atime" | b"ctime" => {
                let over = pax_timestamp_past_epoch(value, epoch).ok_or_else(|| {
                    format!(
                        "{label}: pax timestamp {:?}; refusing",
                        String::from_utf8_lossy(value)
                    )
                })?;
                let pinned: Vec<u8> = if over {
                    format!("{key}={epoch}", key = String::from_utf8_lossy(key)).into_bytes()
                } else {
                    record.to_vec()
                };
                kiwi_pax_record(&mut out, &pinned);
            }
            _ => kiwi_pax_record(&mut out, record),
        }
    }
    Ok((out, size_override))
}

fn kiwi_pax_record(out: &mut Vec<u8>, record: &[u8]) {
    // Record length includes its own decimal digits,
    // the space, the record, and the newline.
    let mut length = record.len() + 2;
    loop {
        let digits = length.to_string().len();
        if record.len() + 2 + digits == length {
            break;
        }
        length = record.len() + 2 + digits;
    }
    out.extend_from_slice(length.to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(record);
    out.push(b'\n');
}

/// Pin a root/layer tar stream raw: headers rewrite
/// in place (mtime clamps to the epoch, uname/gname
/// empty), payloads and entry shapes carry verbatim,
/// the ending canonicalises to two zero blocks.
/// Returns (input sha256, output sha256, output
/// bytes) over the uncompressed tar streams.
fn kiwi_pin_root_tar(
    reader: impl Read,
    writer: impl Write,
    epoch: u64,
    label: &str,
) -> Result<(String, String, u64), String> {
    let mut reader = KiwiHashReader {
        inner: reader,
        hasher: Sha256::new(),
        total: 0,
    };
    let mut writer = KiwiHashWriter {
        inner: writer,
        hasher: Sha256::new(),
        total: 0,
    };
    let mut members = 0usize;
    // A pax `size` record overrides the next member's
    // header size (the header field cannot carry it);
    // the payload copies by the effective size.
    let mut pending_size: Option<u64> = None;
    loop {
        let mut header = [0u8; 512];
        let mut filled = 0usize;
        while filled < 512 {
            let read = reader
                .read(&mut header[filled..])
                .map_err(|error| format!("{label}: cannot read tar member: {error}"))?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        if filled == 0 {
            return Err(format!(
                "{label}: tar stream ends without end blocks; refusing"
            ));
        }
        if filled < 512 {
            return Err(format!("{label}: truncated tar header; refusing"));
        }
        if reader.total > TOOL_FILE_CAP {
            return Err(format!(
                "{label}: tar expands past the {TOOL_FILE_CAP} byte bound; refusing"
            ));
        }
        if header.iter().all(|byte| *byte == 0) {
            // End blocks: the rest must be zero padding.
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let read = reader
                    .read(&mut buffer)
                    .map_err(|error| format!("{label}: cannot read tar tail: {error}"))?;
                if read == 0 {
                    break;
                }
                if reader.total > TOOL_FILE_CAP {
                    return Err(format!(
                        "{label}: tar expands past the {TOOL_FILE_CAP} byte bound; refusing"
                    ));
                }
                if buffer[..read].iter().any(|byte| *byte != 0) {
                    return Err(format!(
                        "{label}: non-zero bytes after the tar end blocks; refusing"
                    ));
                }
            }
            if members == 0 {
                return Err(format!("{label}: tar carries no members; refusing"));
            }
            writer
                .write_all(&[0u8; 1024])
                .map_err(|error| format!("{label}: cannot write tar end blocks: {error}"))?;
            break;
        }
        members += 1;
        if members > KIWI_PIN_MEMBER_CAP {
            return Err(format!(
                "{label}: tar carries over {KIWI_PIN_MEMBER_CAP} members; refusing"
            ));
        }
        // Header checksum judges the shape whole before
        // any field rewrites; the signed-byte variant
        // old writers emitted judges too.
        let stored = kiwi_tar_number(&header[148..156], label)?;
        let unsigned: u64 = header
            .iter()
            .enumerate()
            .map(|(index, byte)| {
                if (148..156).contains(&index) {
                    u64::from(b' ')
                } else {
                    u64::from(*byte)
                }
            })
            .sum();
        let signed: i64 = header
            .iter()
            .enumerate()
            .map(|(index, byte)| {
                if (148..156).contains(&index) {
                    i64::from(b' ')
                } else {
                    i64::from(*byte as i8)
                }
            })
            .sum();
        if stored != unsigned && i64::try_from(stored).ok() != Some(signed) {
            return Err(format!(
                "{label}: tar member {members} header checksum does not \
                 match; refusing the unmodelled shape"
            ));
        }
        let size = kiwi_tar_number(&header[124..136], label)?;
        let mtime = kiwi_tar_number(&header[136..148], label)?;
        let typeflag = header[156];
        let padded = size
            .checked_add(511)
            .map(|size| size / 512 * 512)
            .ok_or_else(|| format!("{label}: tar member size overflows; refusing"))?;
        if typeflag == b'x' || typeflag == b'g' {
            if size > KIWI_PIN_JSON_CAP {
                return Err(format!(
                    "{label}: pax header over the {KIWI_PIN_JSON_CAP} byte \
                     bound; refusing"
                ));
            }
            let mut payload = vec![0u8; size as usize];
            reader
                .read_exact(&mut payload)
                .map_err(|error| format!("{label}: truncated pax header: {error}"))?;
            let mut padding = vec![0u8; (padded - size) as usize];
            reader
                .read_exact(&mut padding)
                .map_err(|error| format!("{label}: truncated pax header: {error}"))?;
            let (pinned, size_override) = kiwi_pin_pax(&payload, epoch, typeflag == b'g', label)?;
            kiwi_tar_write_number(&mut header[124..136], pinned.len() as u64);
            kiwi_tar_write_number(&mut header[136..148], mtime.min(epoch));
            header[265..297].fill(0);
            header[297..329].fill(0);
            kiwi_tar_checksum(&mut header);
            writer
                .write_all(&header)
                .and_then(|_| writer.write_all(&pinned))
                .map_err(|error| format!("{label}: cannot write pax header: {error}"))?;
            let pad = (512 - pinned.len() % 512) % 512;
            writer
                .write_all(&vec![0u8; pad])
                .map_err(|error| format!("{label}: cannot write pax header: {error}"))?;
            if typeflag == b'x' {
                pending_size = size_override;
            }
            continue;
        }
        let effective_size = pending_size.take().unwrap_or(size);
        let padded = effective_size
            .checked_add(511)
            .map(|size| size / 512 * 512)
            .ok_or_else(|| format!("{label}: tar member size overflows; refusing"))?;
        kiwi_tar_write_number(&mut header[136..148], mtime.min(epoch));
        header[265..297].fill(0);
        header[297..329].fill(0);
        // Old GNU headers carry atime/ctime where ustar
        // carries the name prefix; pin those fields too
        // when the GNU magic names them.
        if &header[257..265] == b"ustar  \0" {
            for range in [345..357, 357..369] {
                if header[range.clone()].iter().any(|byte| *byte != 0) {
                    let stamp = kiwi_tar_number(&header[range.clone()], label)?;
                    kiwi_tar_write_number(&mut header[range], stamp.min(epoch));
                }
            }
        }
        kiwi_tar_checksum(&mut header);
        writer
            .write_all(&header)
            .map_err(|error| format!("{label}: cannot write tar member: {error}"))?;
        let copied = std::io::copy(&mut reader.by_ref().take(padded), &mut writer)
            .map_err(|error| format!("{label}: cannot copy tar member payload: {error}"))?;
        if copied != padded {
            return Err(format!("{label}: truncated tar member payload; refusing"));
        }
        if reader.total > TOOL_FILE_CAP {
            return Err(format!(
                "{label}: tar expands past the {TOOL_FILE_CAP} byte bound; refusing"
            ));
        }
    }
    writer
        .flush()
        .map_err(|error| format!("{label}: cannot finish tar stream: {error}"))?;
    Ok((
        kiwi_hex(&reader.hasher.finalize()),
        kiwi_hex(&writer.hasher.finalize()),
        writer.total,
    ))
}

/// Pin a root tar.gz stream: gzip header mtime at
/// the epoch, no filename, fixed level, root tar pin
/// inside. Returns the root tar pin record.
fn kiwi_pin_root_tar_gz(
    reader: impl Read,
    writer: impl Write,
    epoch: u64,
    label: &str,
) -> Result<(String, String, u64), String> {
    let decoder = flate2::read::MultiGzDecoder::new(reader);
    let mut encoder = flate2::GzBuilder::new()
        .mtime(epoch as u32)
        .write(writer, flate2::Compression::new(6));
    let record = kiwi_pin_root_tar(decoder, &mut encoder, epoch, label)?;
    encoder
        .finish()
        .map_err(|error| format!("{label}: cannot recompress gzip: {error}"))?;
    Ok(record)
}

/// Read one bounded JSON document from a spool file.
fn kiwi_read_json(path: &Path, label: &str) -> Result<serde_json::Value, String> {
    let size = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    if size > KIWI_PIN_JSON_CAP {
        return Err(format!(
            "{label}: json document over the {KIWI_PIN_JSON_CAP} byte bound; refusing"
        ));
    }
    let bytes = std::fs::read(path).map_err(|error| io_error("cannot read", path, &error))?;
    crate::reproducible::judge_duplicate_json_keys(&bytes, label)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("{label}: json does not parse: {error}; refusing"))
}

/// Read one bounded legacy text member whole.
fn kiwi_read_bounded(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    if size > KIWI_PIN_JSON_CAP {
        return Err(format!(
            "{label}: member over the {KIWI_PIN_JSON_CAP} byte bound; refusing"
        ));
    }
    std::fs::read(path).map_err(|error| io_error("cannot read", path, &error))
}

/// Whether a JSON key names a timestamp field the pin
/// models: `created` and its annotation spelling,
/// build/creation/modification stamps, and the
/// `_time`/`_date`/`-time`/`-date` families.
/// `created_by` names a command, not a stamp.
fn kiwi_is_time_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower == "created_by" {
        return false;
    }
    matches!(
        lower.as_str(),
        "created"
            | "created_at"
            | "creation_time"
            | "build_time"
            | "buildtime"
            | "timestamp"
            | "date"
            | "time"
            | "modified"
            | "modification_time"
            | "generated"
            | "generation_time"
    ) || lower.ends_with(".created")
        || lower.contains("timestamp")
        || lower.ends_with("_time")
        || lower.ends_with("_date")
        || lower.ends_with("-time")
        || lower.ends_with("-date")
}

/// Pin one timestamp field value at the epoch in its
/// own shape: an RFC 3339 or ISO date string, an
/// epoch-digit string, or an epoch number. Another
/// shape in a modelled timestamp position refuses.
fn kiwi_pin_time_value(
    value: &mut serde_json::Value,
    epoch: u64,
    label: &str,
    key: &str,
) -> Result<(), String> {
    match value {
        serde_json::Value::String(text) => {
            let trimmed = text.trim();
            if !trimmed.is_empty()
                && trimmed.bytes().all(|byte| byte.is_ascii_digit())
                && (9..=11).contains(&trimmed.len())
            {
                *text = epoch.to_string();
                Ok(())
            } else if pc_contains_timestamp_shape(trimmed) {
                *text = kiwi_epoch_rfc3339(epoch);
                Ok(())
            } else {
                Err(format!(
                    "{label}: {key} is not a modelled timestamp value; refusing"
                ))
            }
        }
        serde_json::Value::Number(number) => {
            if number
                .as_u64()
                .is_some_and(|value| (100_000_000..=99_999_999_999).contains(&value))
            {
                *value = serde_json::Value::from(epoch);
                Ok(())
            } else {
                Err(format!(
                    "{label}: {key} is not a modelled timestamp value; refusing"
                ))
            }
        }
        _ => Err(format!("{label}: {key} is not a timestamp value; refusing")),
    }
}

/// Walk a JSON document pinning every modelled
/// timestamp field at the epoch. In `strict` mode (a
/// legacy layer `json`, unreferenced writer metadata)
/// a timestamp-shaped string under any other key also
/// refuses; in a modelled config the recipe's own
/// strings (environment, commands, tags) stand.
fn kiwi_pin_time_fields(
    value: &mut serde_json::Value,
    epoch: u64,
    label: &str,
    strict: bool,
) -> Result<(), String> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, entry) in map.iter_mut() {
                if kiwi_is_time_key(key) {
                    kiwi_pin_time_value(entry, epoch, label, key)?;
                } else {
                    kiwi_pin_time_fields(entry, epoch, label, strict)?;
                }
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for entry in items {
                kiwi_pin_time_fields(entry, epoch, label, strict)?;
            }
            Ok(())
        }
        serde_json::Value::String(text) if strict && pc_contains_timestamp_shape(text) => Err(
            format!("{label}: unmodelled timestamp string {text:?}; refusing"),
        ),
        _ => Ok(()),
    }
}

/// Canonical JSON bytes: object keys sort bytewise at
/// every depth, compact rendering. Key order and
/// whitespace a writer perturbed converge.
fn kiwi_canonical_json(value: &serde_json::Value) -> Vec<u8> {
    fn sorted(value: &serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                let mut out = serde_json::Map::new();
                for key in keys {
                    out.insert(key.clone(), sorted(&map[key]));
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.iter().map(sorted).collect())
            }
            other => other.clone(),
        }
    }
    serde_json::to_vec(&sorted(value)).unwrap_or_default()
}

fn kiwi_json_object<'a>(
    value: &'a mut serde_json::Value,
    label: &str,
) -> Result<&'a mut serde_json::Map<String, serde_json::Value>, String> {
    value
        .as_object_mut()
        .ok_or_else(|| format!("{label}: json document is not an object; refusing"))
}

/// Pin a `created` string field at the epoch when it
/// travels; a non-string shape refuses by name.
fn kiwi_pin_created_field(
    object: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    epoch: u64,
    label: &str,
) -> Result<(), String> {
    if let Some(value) = object.get_mut(key) {
        if !value.is_string() {
            return Err(format!(
                "{label}: {key} is not a timestamp string; refusing"
            ));
        }
        *value = serde_json::Value::String(kiwi_epoch_rfc3339(epoch));
    }
    Ok(())
}

/// Pin every modelled timestamp entry of a
/// labels/annotations map when it travels: the
/// `org.opencontainers.image.created` entry and any
/// sibling build/creation stamp beside it.
fn kiwi_pin_created_annotation(
    object: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    epoch: u64,
    label: &str,
) -> Result<(), String> {
    if let Some(map) = object.get_mut(key) {
        let map = map
            .as_object_mut()
            .ok_or_else(|| format!("{label}: {key} is not an object; refusing"))?;
        for (entry_key, entry) in map.iter_mut() {
            if kiwi_is_time_key(entry_key) {
                kiwi_pin_time_value(entry, epoch, label, entry_key)?;
            }
        }
    }
    Ok(())
}

/// Pin one image config document: created stamps at
/// the epoch, diff_ids recomputed over the pinned
/// layers. `diffs` pairs each layer's original
/// diff_id with its pinned diff_id in manifest order;
/// an original diff_id naming other bytes refuses.
fn kiwi_pin_config(
    value: &mut serde_json::Value,
    epoch: u64,
    diffs: &[(String, String)],
    label: &str,
) -> Result<(), String> {
    // Every modelled timestamp field pins, not only
    // the top-level `created`: a sibling build stamp
    // in the config or its labels carries no wall
    // time past the pin.
    kiwi_pin_time_fields(value, epoch, label, false)?;
    let object = kiwi_json_object(value, label)?;
    kiwi_pin_created_field(object, "created", epoch, label)?;
    if let Some(config) = object.get_mut("config") {
        let config = config
            .as_object_mut()
            .ok_or_else(|| format!("{label}: config is not an object; refusing"))?;
        kiwi_pin_created_annotation(config, "Labels", epoch, label)?;
    }
    if let Some(history) = object.get_mut("history") {
        let history = history
            .as_array_mut()
            .ok_or_else(|| format!("{label}: history is not an array; refusing"))?;
        for entry in history {
            let entry = entry
                .as_object_mut()
                .ok_or_else(|| format!("{label}: history entry is not an object; refusing"))?;
            kiwi_pin_created_field(entry, "created", epoch, label)?;
        }
    }
    if diffs.is_empty() && !object.contains_key("rootfs") {
        return Ok(());
    }
    let rootfs = object
        .get_mut("rootfs")
        .ok_or_else(|| format!("{label}: config carries no rootfs for its layers; refusing"))?;
    let rootfs = rootfs
        .as_object_mut()
        .ok_or_else(|| format!("{label}: rootfs is not an object; refusing"))?;
    if let Some(kind) = rootfs.get("type")
        && kind.as_str() != Some("layers")
    {
        return Err(format!(
            "{label}: rootfs type {kind} is not layers; refusing"
        ));
    }
    let diff_ids = rootfs
        .get_mut("diff_ids")
        .ok_or_else(|| format!("{label}: rootfs carries no diff_ids; refusing"))?;
    let diff_ids = diff_ids
        .as_array_mut()
        .ok_or_else(|| format!("{label}: diff_ids is not an array; refusing"))?;
    if diff_ids.len() != diffs.len() {
        return Err(format!(
            "{label}: config carries {} diff_ids for {} layers; refusing",
            diff_ids.len(),
            diffs.len()
        ));
    }
    for (slot, (original, pinned)) in diff_ids.iter_mut().zip(diffs) {
        let named = slot
            .as_str()
            .ok_or_else(|| format!("{label}: diff_id is not a string; refusing"))?;
        if named != format!("sha256:{original}") {
            return Err(format!(
                "{label}: diff_id {named} does not name the layer bytes \
                 sha256:{original}; refusing instead of re-pointing it"
            ));
        }
        *slot = serde_json::Value::String(format!("sha256:{pinned}"));
    }
    Ok(())
}

/// One spooled container wrapper: member files on
/// disk under a private temp directory, explicit
/// directory members named.
struct KiwiWrapper {
    tmp: TempDir,
    files: BTreeMap<String, PathBuf>,
    dirs: std::collections::BTreeSet<String>,
    counter: usize,
}

impl KiwiWrapper {
    fn new_spool(&mut self) -> Result<PathBuf, String> {
        self.counter += 1;
        let path = self.tmp.0.join(format!("spool-{}", self.counter));
        Ok(path)
    }

    fn spool_bytes(&mut self, bytes: &[u8]) -> Result<PathBuf, String> {
        let path = self.new_spool()?;
        std::fs::write(&path, bytes).map_err(|error| io_error("cannot create", &path, &error))?;
        Ok(path)
    }
}

/// Judge one wrapper member name through the shared
/// archive-name judge: a bounded relative path of plain
/// components, no escape, no backslash separator shape,
/// strict UTF-8.
fn kiwi_member_name(raw: &str, label: &str) -> Result<String, String> {
    judge_wrapper_member_name(raw.as_bytes()).map_err(|class| {
        format!("{label}: archive member {raw:?} is not judgeable ({class}); refusing")
    })
}

/// Spool a container wrapper tar whole, judging
/// member shapes: regular files and directories
/// only, duplicates refuse, sizes bounded.
fn kiwi_spool_wrapper(archive: &Path, label: &str) -> Result<KiwiWrapper, String> {
    let file =
        std::fs::File::open(archive).map_err(|error| io_error("cannot open", archive, &error))?;
    let mut reader = tar::Archive::new(file);
    let tmp = TempDir::new("kiwi-wrapper")?;
    let mut wrapper = KiwiWrapper {
        tmp,
        files: BTreeMap::new(),
        dirs: std::collections::BTreeSet::new(),
        counter: 0,
    };
    let mut total: u64 = 0;
    let mut names = WrapperNameIndex::new();
    let entries = reader
        .entries()
        .map_err(|error| format!("{label}: cannot list archive members: {error}"))?;
    for entry in entries {
        let mut entry =
            entry.map_err(|error| format!("{label}: cannot list archive members: {error}"))?;
        let raw = entry.path_bytes().into_owned();
        if raw == b"." || raw == b"./" {
            continue;
        }
        let name = judge_wrapper_member_name(&raw).map_err(|class| {
            format!("{label}: archive member is not judgeable ({class}); refusing")
        })?;
        judge_pax_plain(&mut entry).map_err(|refusal| {
            format!(
                "{label}: archive member {name} carries {}; refusing",
                refusal.reason()
            )
        })?;
        if wrapper.files.len() + wrapper.dirs.len() >= KIWI_PIN_MEMBER_CAP {
            return Err(format!(
                "{label}: archive carries over {KIWI_PIN_MEMBER_CAP} members; refusing"
            ));
        }
        let entry_type = entry.header().entry_type();
        // The shared name index is the duplicate/ancestor
        // judge; the maps below only carry the spool for
        // wrapper rendering, so they insert directly
        // instead of re-judging duplicates a second way.
        if entry_type.is_dir() {
            names
                .record(&name, true)
                .map_err(|class| format!("{label}: archive member {name}: {class}; refusing"))?;
            wrapper.dirs.insert(name);
        } else if entry_type.is_file() {
            names
                .record(&name, false)
                .map_err(|class| format!("{label}: archive member {name}: {class}; refusing"))?;
            let spool = wrapper.new_spool()?;
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&spool)
                .map_err(|error| io_error("cannot create", &spool, &error))?;
            copy_member_bounded(&mut entry, &mut out, &mut total, TOOL_FILE_CAP)
                .map_err(|error| format!("{label}: member {name}: {error}; refusing"))?;
            wrapper.files.insert(name, spool);
        } else {
            return Err(format!(
                "{label}: archive member {name} is not a regular file or \
                 directory; refusing the unmodelled member shape"
            ));
        }
    }
    if wrapper.files.is_empty() {
        return Err(format!(
            "{label}: archive carries no file members; refusing"
        ));
    }
    Ok(wrapper)
}

/// Write the pinned wrapper: members sorted bytewise,
/// owners zeroed, names empty, directory/file modes
/// 0755/0644, member mtimes at the epoch. Parent
/// directories derive from the file members; explicit
/// empty directories carry.
fn kiwi_write_wrapper(
    files: &BTreeMap<String, PathBuf>,
    dirs: &std::collections::BTreeSet<String>,
    out: std::fs::File,
    epoch: u64,
    label: &str,
) -> Result<(), String> {
    let mut members: BTreeMap<String, Option<&PathBuf>> = BTreeMap::new();
    for dir in dirs {
        members.insert(dir.clone(), None);
    }
    for (name, spool) in files {
        let mut parent = name.as_str();
        while let Some((head, _)) = parent.rsplit_once('/') {
            members.entry(head.to_owned()).or_insert(None);
            parent = head;
        }
        members.insert(name.clone(), Some(spool));
    }
    let mut builder = tar::Builder::new(out);
    for (name, spool) in &members {
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(epoch);
        header.set_username("").ok();
        header.set_groupname("").ok();
        match spool {
            None => {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(0o755);
                header.set_size(0);
                builder
                    .append_data(&mut header, format!("{name}/"), std::io::empty())
                    .map_err(|error| format!("{label}: cannot retar member {name}: {error}"))?;
            }
            Some(spool) => {
                let size = std::fs::metadata(spool).map(|meta| meta.len()).unwrap_or(0);
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(0o644);
                header.set_size(size);
                let mut payload = std::fs::File::open(spool)
                    .map_err(|error| io_error("cannot open", spool, &error))?;
                builder
                    .append_data(&mut header, name, &mut payload)
                    .map_err(|error| format!("{label}: cannot retar member {name}: {error}"))?;
            }
        }
    }
    builder
        .finish()
        .map_err(|error| format!("{label}: cannot finish archive: {error}"))
}

/// One pinned layer: original and pinned diff_ids,
/// the pinned spool, whether the stored shape is
/// gzip, and the stored bytes' digest and size.
struct KiwiPinnedLayer {
    diff_in: String,
    diff_out: String,
    spool: PathBuf,
    gzip: bool,
    stored_digest: String,
    stored_size: u64,
}

/// Pin one layer spool into a fresh spool, preserving
/// the stored compression shape (plain tar or
/// tar+gzip); any other compression refuses by name.
fn kiwi_pin_layer(
    wrapper: &mut KiwiWrapper,
    source: &Path,
    epoch: u64,
    label: &str,
) -> Result<KiwiPinnedLayer, String> {
    let magic = kiwi_sniff(source, label)?;
    let spool = wrapper.new_spool()?;
    let out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&spool)
        .map_err(|error| io_error("cannot create", &spool, &error))?;
    let file =
        std::fs::File::open(source).map_err(|error| io_error("cannot open", source, &error))?;
    let (diff_in, diff_out, gzip) = if magic.starts_with(&[0x1f, 0x8b]) {
        let (diff_in, diff_out, _) = kiwi_pin_root_tar_gz(file, out, epoch, label)?;
        (diff_in, diff_out, true)
    } else if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Err(format!(
            "{label}: zstd-compressed layer has no modelled deterministic \
             recompress; refusing"
        ));
    } else if magic.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        return Err(format!(
            "{label}: xz-compressed layer has no modelled deterministic \
             recompress; refusing"
        ));
    } else if magic.starts_with(b"BZh") {
        return Err(format!(
            "{label}: bzip2-compressed layer is not a modelled container \
             layer shape; refusing"
        ));
    } else {
        let (diff_in, diff_out, _) = kiwi_pin_root_tar(file, out, epoch, label)?;
        (diff_in, diff_out, false)
    };
    let stored_digest = sha256_hex(&spool)?;
    let stored_size = std::fs::metadata(&spool)
        .map(|meta| meta.len())
        .unwrap_or(0);
    Ok(KiwiPinnedLayer {
        diff_in,
        diff_out,
        spool,
        gzip,
        stored_digest,
        stored_size,
    })
}

/// Whether a member path names a content-addressed
/// blob, returning its digest.
fn kiwi_blob_digest(name: &str) -> Option<&str> {
    let digest = name.strip_prefix("blobs/sha256/")?;
    if digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(digest)
    } else {
        None
    }
}

/// Verify a blob member's bytes against the digest
/// its name or descriptor carries.
fn kiwi_verify_blob(
    path: &Path,
    digest: &str,
    size: Option<u64>,
    label: &str,
) -> Result<(), String> {
    if let Some(size) = size {
        let actual = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
        if actual != size {
            return Err(format!(
                "{label}: blob sha256:{digest} carries {actual} bytes for a \
                 {size} byte descriptor; refusing"
            ));
        }
    }
    let actual = sha256_hex(path)?;
    if actual != digest {
        return Err(format!(
            "{label}: blob bytes hash to sha256:{actual}, not the named \
             sha256:{digest}; refusing instead of re-pointing it"
        ));
    }
    Ok(())
}

/// A descriptor digest string judged whole:
/// `sha256:<64 hex>` only.
fn kiwi_descriptor_digest(
    value: Option<&serde_json::Value>,
    label: &str,
) -> Result<String, String> {
    let digest = value
        .and_then(|value| value.as_str())
        .ok_or_else(|| format!("{label}: descriptor carries no digest string; refusing"))?;
    let hex = digest
        .strip_prefix("sha256:")
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| format!("{label}: descriptor digest {digest} is not sha256; refusing"))?;
    Ok(hex.to_owned())
}

fn kiwi_descriptor_size(value: Option<&serde_json::Value>, label: &str) -> Result<u64, String> {
    value
        .and_then(|value| value.as_u64())
        .ok_or_else(|| format!("{label}: descriptor carries no size; refusing"))
}

/// Pin a docker/oci container archive: spool the
/// wrapper, pin layers and configs, recompute every
/// digest that names them, rewrite the wrapper
/// sorted at the epoch.
fn kiwi_pin_container(
    archive: &Path,
    out: std::fs::File,
    epoch: u64,
    oci: bool,
    label: &str,
) -> Result<(), String> {
    let mut wrapper = kiwi_spool_wrapper(archive, label)?;
    // A modern docker save carries both graphs
    // (manifest.json beside index.json/oci-layout
    // naming the same blobs); pin both and merge, so
    // neither graph rides unpinned. A suffix naming
    // one shape while the archive carries only the
    // other refuses by name.
    let has_docker = wrapper.files.contains_key("manifest.json");
    let has_oci = wrapper.files.contains_key("index.json");
    let files = match (has_docker, has_oci) {
        (true, true) => {
            let mut files = kiwi_pin_docker(&mut wrapper, epoch, label, true)?;
            for (path, spool) in kiwi_pin_oci(&mut wrapper, epoch, label, true)? {
                kiwi_insert_final(&mut files, path, spool, label)?;
            }
            files
        }
        (true, false) if !oci => kiwi_pin_docker(&mut wrapper, epoch, label, false)?,
        (false, true) if oci => kiwi_pin_oci(&mut wrapper, epoch, label, false)?,
        _ => {
            return Err(format!(
                "{label}: archive carries {} shape for a {} name; refusing",
                if has_docker {
                    "docker manifest.json"
                } else if has_oci {
                    "oci index.json"
                } else {
                    "neither docker nor oci"
                },
                if oci { "oci" } else { "docker" }
            ));
        }
    };
    kiwi_write_wrapper(&files, &wrapper.dirs, out, epoch, label)
}

/// Pin the layers one image references, each unique
/// layer member once. Returns per-path pinned layers.
fn kiwi_pin_layers(
    wrapper: &mut KiwiWrapper,
    paths: &[String],
    epoch: u64,
    label: &str,
) -> Result<BTreeMap<String, std::rc::Rc<KiwiPinnedLayer>>, String> {
    let mut pinned: BTreeMap<String, std::rc::Rc<KiwiPinnedLayer>> = BTreeMap::new();
    for path in paths {
        if pinned.contains_key(path) {
            continue;
        }
        let source =
            wrapper.files.get(path).cloned().ok_or_else(|| {
                format!("{label}: archive carries no layer member {path}; refusing")
            })?;
        if let Some(digest) = kiwi_blob_digest(path) {
            kiwi_verify_blob(&source, digest, None, label)?;
        }
        let layer = kiwi_pin_layer(wrapper, &source, epoch, &format!("{label} layer {path}"))?;
        pinned.insert(path.clone(), std::rc::Rc::new(layer));
    }
    Ok(pinned)
}

/// The final member path for a pinned layer: a
/// content-addressed blob renames to its pinned
/// digest, any other path stands.
fn kiwi_layer_final_path(path: &str, layer: &KiwiPinnedLayer) -> String {
    if kiwi_blob_digest(path).is_some() {
        format!("blobs/sha256/{}", layer.stored_digest)
    } else {
        path.to_owned()
    }
}

/// Pin one config member against its layers' diffs.
/// Returns (final path, canonical bytes spool).
fn kiwi_pin_config_member(
    wrapper: &mut KiwiWrapper,
    path: &str,
    diffs: &[(String, String)],
    epoch: u64,
    label: &str,
) -> Result<(String, PathBuf), String> {
    let source = wrapper
        .files
        .get(path)
        .cloned()
        .ok_or_else(|| format!("{label}: archive carries no config member {path}; refusing"))?;
    if let Some(digest) = kiwi_blob_digest(path) {
        kiwi_verify_blob(&source, digest, None, label)?;
    }
    let mut config = kiwi_read_json(&source, &format!("{label} config {path}"))?;
    kiwi_pin_config(&mut config, epoch, diffs, &format!("{label} config {path}"))?;
    let bytes = kiwi_canonical_json(&config);
    let digest = kiwi_hex(&Sha256::digest(&bytes));
    let final_path = if kiwi_blob_digest(path).is_some() {
        format!("blobs/sha256/{digest}")
    } else {
        // The docker config name is its digest:
        // `<64 hex>.json` renames to the pinned digest,
        // verified against the original bytes first.
        let (dir, base) = match path.rsplit_once('/') {
            Some((dir, base)) => (format!("{dir}/"), base),
            None => (String::new(), path),
        };
        match base.strip_suffix(".json") {
            Some(stem) if stem.len() == 64 && stem.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
                kiwi_verify_blob(&source, stem, None, label)?;
                format!("{dir}{digest}.json")
            }
            _ => path.to_owned(),
        }
    };
    let spool = wrapper.spool_bytes(&bytes)?;
    Ok((final_path, spool))
}

/// Insert one final member, judging convergence: two
/// members landing on one path must carry one spool
/// shape, never silently overwrite.
fn kiwi_insert_final(
    files: &mut BTreeMap<String, PathBuf>,
    path: String,
    spool: PathBuf,
    label: &str,
) -> Result<(), String> {
    if let Some(existing) = files.get(&path) {
        if sha256_hex(existing)? != sha256_hex(&spool)? {
            return Err(format!(
                "{label}: two members pin onto {path} with different bytes; refusing"
            ));
        }
        return Ok(());
    }
    files.insert(path, spool);
    Ok(())
}

/// Docker save shape: manifest.json entries naming
/// config and layer members, legacy layer `json`/
/// `VERSION` and `repositories` members beside them.
/// Every member must be accounted for; an unmodelled
/// member refuses by name instead of riding unpinned.
fn kiwi_pin_docker(
    wrapper: &mut KiwiWrapper,
    epoch: u64,
    label: &str,
    hybrid: bool,
) -> Result<BTreeMap<String, PathBuf>, String> {
    let manifest_path = wrapper
        .files
        .get("manifest.json")
        .cloned()
        .ok_or_else(|| format!("{label}: docker archive carries no manifest.json; refusing"))?;
    let mut manifest = kiwi_read_json(&manifest_path, &format!("{label} manifest.json"))?;
    let entries = manifest
        .as_array_mut()
        .ok_or_else(|| format!("{label}: manifest.json is not an array; refusing"))?;
    if entries.is_empty() {
        return Err(format!("{label}: manifest.json names no image; refusing"));
    }
    // Judge the entries whole before pinning anything.
    struct DockerEntry {
        config: String,
        layers: Vec<String>,
    }
    let mut judged: Vec<DockerEntry> = Vec::new();
    let mut referenced: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::from(["manifest.json".to_owned()]);
    for entry in entries.iter() {
        let entry = entry
            .as_object()
            .ok_or_else(|| format!("{label}: manifest entry is not an object; refusing"))?;
        if entry.contains_key("LayerSources") {
            return Err(format!(
                "{label}: manifest LayerSources descriptors are unmodelled; refusing"
            ));
        }
        let config = entry
            .get("Config")
            .and_then(|value| value.as_str())
            .ok_or_else(|| format!("{label}: manifest entry carries no Config; refusing"))?;
        let config = kiwi_member_name(config, label)?;
        let layers = entry
            .get("Layers")
            .and_then(|value| value.as_array())
            .ok_or_else(|| format!("{label}: manifest entry carries no Layers; refusing"))?;
        let mut layer_paths = Vec::new();
        for layer in layers {
            let layer = layer
                .as_str()
                .ok_or_else(|| format!("{label}: manifest layer is not a path; refusing"))?;
            layer_paths.push(kiwi_member_name(layer, label)?);
        }
        referenced.insert(config.clone());
        referenced.extend(layer_paths.iter().cloned());
        judged.push(DockerEntry {
            config,
            layers: layer_paths,
        });
    }
    // Unreferenced members: only the legacy shapes the
    // pin models may ride. A legacy `json`/`VERSION`
    // rides only in the layer-directory shape
    // (`<layer>/json`, `<layer>/VERSION`); the same
    // name at another depth is an unmodelled member.
    for name in wrapper.files.keys() {
        if referenced.contains(name) {
            continue;
        }
        let layer_member = |leaf: &str| {
            name.strip_suffix(leaf).is_some_and(|dir| {
                !dir.is_empty()
                    && !dir.contains('/')
                    && dir != "."
                    && dir
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            })
        };
        let legacy = name == "repositories"
            || layer_member("/VERSION")
            || layer_member("/json")
            || (hybrid
                && (name == "index.json"
                    || name == "oci-layout"
                    || kiwi_blob_digest(name).is_some()));
        if !legacy {
            return Err(format!(
                "{label}: archive member {name} is not named by manifest.json \
                 and is not a modelled legacy member; refusing"
            ));
        }
    }
    let all_layers: Vec<String> = judged
        .iter()
        .flat_map(|entry| entry.layers.iter().cloned())
        .collect();
    let pinned_layers = kiwi_pin_layers(wrapper, &all_layers, epoch, label)?;
    // Configs pin once each; one config beside two
    // different layer stacks refuses.
    let mut pinned_configs: BTreeMap<String, (String, PathBuf)> = BTreeMap::new();
    let mut config_diffs: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for entry in &judged {
        let mut diffs: Vec<(String, String)> = Vec::new();
        for path in &entry.layers {
            let layer = pinned_layers
                .get(path)
                .ok_or_else(|| format!("{label}: layer {path} carries no pinned form; refusing"))?;
            diffs.push((layer.diff_in.clone(), layer.diff_out.clone()));
        }
        if let Some(seen) = config_diffs.get(&entry.config) {
            if *seen != diffs {
                return Err(format!(
                    "{label}: config {} names two different layer stacks; refusing",
                    entry.config
                ));
            }
            continue;
        }
        config_diffs.insert(entry.config.clone(), diffs.clone());
        let pinned = kiwi_pin_config_member(wrapper, &entry.config, &diffs, epoch, label)?;
        pinned_configs.insert(entry.config.clone(), pinned);
    }
    // Rewrite the manifest entries onto final paths.
    for (entry, judged_entry) in entries.iter_mut().zip(&judged) {
        let entry = entry.as_object_mut().ok_or_else(|| {
            format!(
                "{label}: manifest entry for config {} is not an object; refusing",
                judged_entry.config
            )
        })?;
        let config_final = pinned_configs
            .get(&judged_entry.config)
            .map(|pinned| pinned.0.clone())
            .ok_or_else(|| {
                format!(
                    "{label}: config {} carries no pinned form; refusing",
                    judged_entry.config
                )
            })?;
        entry.insert("Config".into(), serde_json::Value::String(config_final));
        let mut layer_finals = Vec::new();
        for path in &judged_entry.layers {
            let layer = pinned_layers
                .get(path)
                .ok_or_else(|| format!("{label}: layer {path} carries no pinned form; refusing"))?;
            layer_finals.push(serde_json::Value::String(kiwi_layer_final_path(
                path, layer,
            )));
        }
        entry.insert("Layers".into(), serde_json::Value::Array(layer_finals));
    }
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (path, layer) in &pinned_layers {
        kiwi_insert_final(
            &mut files,
            kiwi_layer_final_path(path, layer),
            layer.spool.clone(),
            label,
        )?;
    }
    for (path, spool) in pinned_configs.values() {
        kiwi_insert_final(&mut files, path.clone(), spool.clone(), label)?;
    }
    // Legacy members judge whole: a layer `json`
    // pins every modelled timestamp field and refuses
    // an unmodelled timestamp string, `VERSION`
    // carries only its declared version text, and
    // `repositories` is a judged tag map rendered
    // canonical with no timestamp string travelling.
    let legacy: Vec<String> = wrapper
        .files
        .keys()
        .filter(|name| !referenced.contains(*name))
        .filter(|name| {
            !(hybrid
                && (name.as_str() == "index.json"
                    || name.as_str() == "oci-layout"
                    || kiwi_blob_digest(name).is_some()))
        })
        .cloned()
        .collect();
    for name in legacy {
        let source =
            wrapper.files.get(&name).cloned().ok_or_else(|| {
                format!("{label}: legacy member {name} carries no spool; refusing")
            })?;
        let member_label = format!("{label} member {name}");
        if name.ends_with("/json") {
            let mut document = kiwi_read_json(&source, &member_label)?;
            kiwi_json_object(&mut document, &member_label)?;
            kiwi_pin_time_fields(&mut document, epoch, &member_label, true)?;
            let spool = wrapper.spool_bytes(&kiwi_canonical_json(&document))?;
            kiwi_insert_final(&mut files, name, spool, label)?;
        } else if name.ends_with("/VERSION") {
            let bytes = kiwi_read_bounded(&source, &member_label)?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| format!("{member_label}: VERSION is not UTF-8 text; refusing"))?;
            let version = text.trim();
            let declared = !version.is_empty()
                && version.chars().all(|c| c.is_ascii_digit() || c == '.')
                && !version.starts_with('.')
                && !version.ends_with('.')
                && !version.contains("..");
            if !declared {
                return Err(format!(
                    "{member_label}: unmodelled VERSION content; refusing \
                     instead of carrying it verbatim"
                ));
            }
            kiwi_insert_final(&mut files, name, source, label)?;
        } else {
            // `repositories`: a repository-to-tag-to-layer
            // map, judged whole and rendered canonical.
            let document = kiwi_read_json(&source, &member_label)?;
            let object = document.as_object().ok_or_else(|| {
                format!("{member_label}: repositories is not an object; refusing")
            })?;
            for (repository, tags) in object {
                let tags = tags.as_object().ok_or_else(|| {
                    format!(
                        "{member_label}: repositories entry {repository:?} \
                         is not a tag map; refusing"
                    )
                })?;
                for (tag, layer) in tags {
                    let layer = layer.as_str().ok_or_else(|| {
                        format!(
                            "{member_label}: repositories tag {tag:?} does \
                             not name a layer; refusing"
                        )
                    })?;
                    if pc_contains_timestamp_shape(repository)
                        || pc_contains_timestamp_shape(tag)
                        || pc_contains_timestamp_shape(layer)
                    {
                        return Err(format!(
                            "{member_label}: unmodelled timestamp in \
                             repositories; refusing"
                        ));
                    }
                }
            }
            let spool = wrapper.spool_bytes(&kiwi_canonical_json(&document))?;
            kiwi_insert_final(&mut files, name, spool, label)?;
        }
    }
    let manifest_spool = wrapper.spool_bytes(&kiwi_canonical_json(&manifest))?;
    kiwi_insert_final(&mut files, "manifest.json".into(), manifest_spool, label)?;
    Ok(files)
}

/// OCI layout shape: index.json descriptors naming
/// manifest blobs, each manifest naming config and
/// layer blobs. Digests and sizes recompute bottom
/// up; nested indexes, subjects, foreign layers, and
/// unreferenced blobs refuse by name.
fn kiwi_pin_oci(
    wrapper: &mut KiwiWrapper,
    epoch: u64,
    label: &str,
    hybrid: bool,
) -> Result<BTreeMap<String, PathBuf>, String> {
    const MANIFEST_TYPES: &[&str] = &[
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ];
    const CONFIG_TYPES: &[&str] = &[
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json",
    ];
    let layout_path = wrapper
        .files
        .get("oci-layout")
        .cloned()
        .ok_or_else(|| format!("{label}: oci archive carries no oci-layout; refusing"))?;
    let mut layout = kiwi_read_json(&layout_path, &format!("{label} oci-layout"))?;
    let layout_object = kiwi_json_object(&mut layout, &format!("{label} oci-layout"))?;
    if layout_object
        .get("imageLayoutVersion")
        .and_then(|value| value.as_str())
        .is_none()
    {
        return Err(format!(
            "{label}: oci-layout carries no imageLayoutVersion; refusing"
        ));
    }
    let index_path = wrapper
        .files
        .get("index.json")
        .cloned()
        .ok_or_else(|| format!("{label}: oci archive carries no index.json; refusing"))?;
    let mut index = kiwi_read_json(&index_path, &format!("{label} index.json"))?;
    let index_object = kiwi_json_object(&mut index, &format!("{label} index.json"))?;
    if index_object.get("schemaVersion").and_then(|v| v.as_u64()) != Some(2) {
        return Err(format!(
            "{label}: index.json schemaVersion is not 2; refusing"
        ));
    }
    if let Some(media_type) = index_object.get("mediaType") {
        let media_type = media_type.as_str().unwrap_or_default();
        if !matches!(
            media_type,
            "application/vnd.oci.image.index.v1+json"
                | "application/vnd.docker.distribution.manifest.list.v2+json"
        ) {
            return Err(format!(
                "{label}: index mediaType {media_type} is unmodelled; refusing"
            ));
        }
    }
    if index_object.contains_key("subject") || index_object.contains_key("artifactType") {
        return Err(format!(
            "{label}: index subject/artifactType shapes are unmodelled; refusing"
        ));
    }
    kiwi_pin_created_annotation(index_object, "annotations", epoch, label)?;
    let descriptors = index_object
        .get_mut("manifests")
        .and_then(|value| value.as_array_mut())
        .ok_or_else(|| format!("{label}: index.json carries no manifests; refusing"))?;
    if descriptors.is_empty() {
        return Err(format!("{label}: index.json names no manifest; refusing"));
    }
    // Judge and pin each manifest blob once.
    let mut referenced: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::from(["oci-layout".to_owned(), "index.json".to_owned()]);
    let mut pinned_manifests: BTreeMap<String, (String, u64, PathBuf)> = BTreeMap::new();
    let mut final_files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut descriptor_digests: Vec<String> = Vec::new();
    for descriptor in descriptors.iter() {
        let descriptor = descriptor
            .as_object()
            .ok_or_else(|| format!("{label}: index descriptor is not an object; refusing"))?;
        let media_type = descriptor
            .get("mediaType")
            .and_then(|value| value.as_str())
            .ok_or_else(|| format!("{label}: index descriptor carries no mediaType; refusing"))?;
        if !MANIFEST_TYPES.contains(&media_type) {
            return Err(format!(
                "{label}: index descriptor mediaType {media_type} is not an \
                 image manifest; refusing the unmodelled shape"
            ));
        }
        if descriptor.contains_key("artifactType") {
            return Err(format!(
                "{label}: index descriptor artifactType is unmodelled; refusing"
            ));
        }
        let digest = kiwi_descriptor_digest(descriptor.get("digest"), label)?;
        let size = kiwi_descriptor_size(descriptor.get("size"), label)?;
        descriptor_digests.push(digest.clone());
        referenced.insert(format!("blobs/sha256/{digest}"));
        if pinned_manifests.contains_key(&digest) {
            continue;
        }
        let manifest_member = format!("blobs/sha256/{digest}");
        let manifest_source = wrapper
            .files
            .get(&manifest_member)
            .cloned()
            .ok_or_else(|| {
                format!("{label}: archive carries no manifest blob sha256:{digest}; refusing")
            })?;
        kiwi_verify_blob(&manifest_source, &digest, Some(size), label)?;
        let mut manifest = kiwi_read_json(
            &manifest_source,
            &format!("{label} manifest sha256:{digest}"),
        )?;
        let manifest_label = format!("{label} manifest sha256:{digest}");
        let manifest_object = kiwi_json_object(&mut manifest, &manifest_label)?;
        if manifest_object
            .get("schemaVersion")
            .and_then(|v| v.as_u64())
            != Some(2)
        {
            return Err(format!(
                "{manifest_label}: schemaVersion is not 2; refusing"
            ));
        }
        if manifest_object.contains_key("subject") || manifest_object.contains_key("artifactType") {
            return Err(format!(
                "{manifest_label}: subject/artifactType manifests are \
                 unmodelled; refusing"
            ));
        }
        kiwi_pin_created_annotation(manifest_object, "annotations", epoch, &manifest_label)?;
        // Config descriptor.
        let config_descriptor = manifest_object
            .get("config")
            .and_then(|value| value.as_object())
            .ok_or_else(|| format!("{manifest_label}: carries no config descriptor; refusing"))?
            .clone();
        let config_type = config_descriptor
            .get("mediaType")
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        if !CONFIG_TYPES.contains(&config_type) {
            return Err(format!(
                "{manifest_label}: config mediaType {config_type} is \
                 unmodelled; refusing"
            ));
        }
        let config_digest =
            kiwi_descriptor_digest(config_descriptor.get("digest"), &manifest_label)?;
        let config_size = kiwi_descriptor_size(config_descriptor.get("size"), &manifest_label)?;
        let config_member = format!("blobs/sha256/{config_digest}");
        referenced.insert(config_member.clone());
        let config_source = wrapper.files.get(&config_member).cloned().ok_or_else(|| {
            format!(
                "{manifest_label}: archive carries no config blob sha256:{config_digest}; refusing"
            )
        })?;
        kiwi_verify_blob(
            &config_source,
            &config_digest,
            Some(config_size),
            &manifest_label,
        )?;
        // Layer descriptors, judged by media type.
        let layer_descriptors = manifest_object
            .get("layers")
            .and_then(|value| value.as_array())
            .ok_or_else(|| format!("{manifest_label}: carries no layers; refusing"))?
            .clone();
        struct OciLayer {
            member: String,
            gzip: bool,
        }
        let mut judged_layers: Vec<OciLayer> = Vec::new();
        for layer in &layer_descriptors {
            let layer = layer.as_object().ok_or_else(|| {
                format!("{manifest_label}: layer descriptor is not an object; refusing")
            })?;
            let media_type = layer
                .get("mediaType")
                .and_then(|value| value.as_str())
                .unwrap_or_default();
            let gzip = match media_type {
                "application/vnd.oci.image.layer.v1.tar"
                | "application/vnd.docker.image.rootfs.diff.tar" => false,
                "application/vnd.oci.image.layer.v1.tar+gzip"
                | "application/vnd.docker.image.rootfs.diff.tar.gzip" => true,
                other => {
                    return Err(format!(
                        "{manifest_label}: layer mediaType {other} is \
                         unmodelled; refusing instead of carrying its \
                         bytes unpinned"
                    ));
                }
            };
            if layer.contains_key("urls") {
                return Err(format!(
                    "{manifest_label}: foreign layer urls are unmodelled; refusing"
                ));
            }
            let layer_digest = kiwi_descriptor_digest(layer.get("digest"), &manifest_label)?;
            let layer_size = kiwi_descriptor_size(layer.get("size"), &manifest_label)?;
            let member = format!("blobs/sha256/{layer_digest}");
            referenced.insert(member.clone());
            let source = wrapper.files.get(&member).cloned().ok_or_else(|| {
                format!("{manifest_label}: archive carries no layer blob sha256:{layer_digest}; refusing")
            })?;
            kiwi_verify_blob(&source, &layer_digest, Some(layer_size), &manifest_label)?;
            judged_layers.push(OciLayer { member, gzip });
        }
        let layer_paths: Vec<String> = judged_layers
            .iter()
            .map(|layer| layer.member.clone())
            .collect();
        let pinned_layers = kiwi_pin_layers(wrapper, &layer_paths, epoch, label)?;
        for judged in &judged_layers {
            let layer = pinned_layers.get(&judged.member).ok_or_else(|| {
                format!(
                    "{manifest_label}: layer {} carries no pinned form; refusing",
                    judged.member
                )
            })?;
            if layer.gzip != judged.gzip {
                return Err(format!(
                    "{manifest_label}: layer {} stored shape does not match \
                     its mediaType; refusing",
                    judged.member
                ));
            }
            kiwi_insert_final(
                &mut final_files,
                kiwi_layer_final_path(&judged.member, layer),
                layer.spool.clone(),
                label,
            )?;
        }
        let mut diffs: Vec<(String, String)> = Vec::new();
        for path in &layer_paths {
            let layer = pinned_layers.get(path).ok_or_else(|| {
                format!("{manifest_label}: layer {path} carries no pinned form; refusing")
            })?;
            diffs.push((layer.diff_in.clone(), layer.diff_out.clone()));
        }
        let (config_final, config_spool) =
            kiwi_pin_config_member(wrapper, &config_member, &diffs, epoch, label)?;
        let config_final_digest = kiwi_blob_digest(&config_final)
            .map(str::to_owned)
            .ok_or_else(|| {
                format!(
                    "{manifest_label}: pinned config {config_final} is not a blob \
                     member; refusing"
                )
            })?;
        let config_final_size = std::fs::metadata(&config_spool)
            .map(|meta| meta.len())
            .map_err(|error| {
                format!(
                    "{manifest_label}: cannot size pinned config {config_final}: \
                     {error}; refusing"
                )
            })?;
        kiwi_insert_final(&mut final_files, config_final, config_spool, label)?;
        // Rewrite the manifest descriptors.
        let manifest_object = kiwi_json_object(&mut manifest, &manifest_label)?;
        let config = manifest_object
            .get_mut("config")
            .and_then(|value| value.as_object_mut())
            .ok_or_else(|| {
                format!("{manifest_label}: config descriptor is not an object; refusing")
            })?;
        config.insert(
            "digest".into(),
            serde_json::Value::String(format!("sha256:{config_final_digest}")),
        );
        config.insert("size".into(), serde_json::Value::from(config_final_size));
        kiwi_pin_created_annotation(config, "annotations", epoch, &manifest_label)?;
        let layers = manifest_object
            .get_mut("layers")
            .and_then(|value| value.as_array_mut())
            .ok_or_else(|| format!("{manifest_label}: layers is not an array; refusing"))?;
        for (slot, path) in layers.iter_mut().zip(&layer_paths) {
            let layer = pinned_layers.get(path).ok_or_else(|| {
                format!("{manifest_label}: layer {path} carries no pinned form; refusing")
            })?;
            let slot = slot.as_object_mut().ok_or_else(|| {
                format!("{manifest_label}: layer descriptor for {path} is not an object; refusing")
            })?;
            slot.insert(
                "digest".into(),
                serde_json::Value::String(format!("sha256:{}", layer.stored_digest)),
            );
            slot.insert("size".into(), serde_json::Value::from(layer.stored_size));
            kiwi_pin_created_annotation(slot, "annotations", epoch, &manifest_label)?;
        }
        let manifest_bytes = kiwi_canonical_json(&manifest);
        let manifest_digest = kiwi_hex(&Sha256::digest(&manifest_bytes));
        let manifest_size = manifest_bytes.len() as u64;
        let manifest_spool = wrapper.spool_bytes(&manifest_bytes)?;
        kiwi_insert_final(
            &mut final_files,
            format!("blobs/sha256/{manifest_digest}"),
            manifest_spool.clone(),
            label,
        )?;
        pinned_manifests.insert(digest, (manifest_digest, manifest_size, manifest_spool));
    }
    for name in wrapper.files.keys() {
        if !referenced.contains(name)
            && !(hybrid && kiwi_blob_digest(name).is_none() && name != "index.json")
        {
            return Err(format!(
                "{label}: archive member {name} is not named by index.json; \
                 refusing instead of carrying it unpinned"
            ));
        }
    }
    // Rewrite the index descriptors onto pinned
    // manifest digests and sizes.
    let index_object = kiwi_json_object(&mut index, &format!("{label} index.json"))?;
    let descriptors = index_object
        .get_mut("manifests")
        .and_then(|value| value.as_array_mut())
        .ok_or_else(|| format!("{label}: index.json manifests is not an array; refusing"))?;
    for (slot, digest) in descriptors.iter_mut().zip(&descriptor_digests) {
        let (final_digest, final_size, _) = pinned_manifests.get(digest).ok_or_else(|| {
            format!("{label}: manifest sha256:{digest} carries no pinned form; refusing")
        })?;
        let slot = slot.as_object_mut().ok_or_else(|| {
            format!("{label}: index descriptor for sha256:{digest} is not an object; refusing")
        })?;
        slot.insert(
            "digest".into(),
            serde_json::Value::String(format!("sha256:{final_digest}")),
        );
        slot.insert("size".into(), serde_json::Value::from(*final_size));
        kiwi_pin_created_annotation(slot, "annotations", epoch, label)?;
    }
    let layout_spool = wrapper.spool_bytes(&kiwi_canonical_json(&layout))?;
    kiwi_insert_final(&mut final_files, "oci-layout".into(), layout_spool, label)?;
    let index_spool = wrapper.spool_bytes(&kiwi_canonical_json(&index))?;
    kiwi_insert_final(&mut final_files, "index.json".into(), index_spool, label)?;
    Ok(final_files)
}

/// DOS date/time for an epoch, clamped to the DOS
/// range (1980..2107); the UT/NTFS extras carry the
/// exact epoch beside it.
fn kiwi_dos_datetime(epoch: u64) -> zip::DateTime {
    let clamped = epoch.clamp(315_532_800, 4_354_819_198);
    let (year, month, day, hour, minute, second) = kiwi_civil(clamped);
    zip::DateTime::from_date_and_time(
        year as u16,
        month as u8,
        day as u8,
        hour as u8,
        minute as u8,
        second as u8,
    )
    .unwrap_or_default()
}

/// Whether a payload head carries an unmodelled
/// archive/compression magic (xz, zstd, 7z, rar, zip,
/// cab, lz4): its internal timestamps cannot pin, so
/// it refuses by name wherever it rides, plain member
/// or wrapped inside a modelled compression alike.
fn kiwi_unmodelled_magic(head: &[u8]) -> bool {
    head.starts_with(b"\xfd7zXZ\x00")
        || head.starts_with(b"\x28\xb5\x2f\xfd")
        || head.starts_with(b"7z\xbc\xaf\x27\x1c")
        || head.starts_with(b"Rar!")
        || head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
        || head.starts_with(b"MSCF")
        || head.starts_with(b"\x04\x22\x4d\x18")
        || head.starts_with(b"\x02\x21\x4c\x18")
}

/// Pin one nested archive member of a zip package
/// into a fresh spool: root tar/tar.gz/tbz through
/// the root pin, a plain gzip/bzip2 payload through
/// a header-pinned recompress. A nested archive
/// under an unmodelled compression (zip, xz, zstd,
/// lzma, 7z, rar, cab, lz4, brotli), by name or by
/// content magic, refuses by name instead of
/// carrying its internal timestamps. Other members
/// return `None` (carry).
fn kiwi_pin_zip_nested(
    tmp: &TempDir,
    counter: &mut usize,
    name: &str,
    source: &Path,
    epoch: u64,
    label: &str,
) -> Result<Option<PathBuf>, String> {
    let lower = name.to_ascii_lowercase();
    let unmodelled = [
        ".zip",
        ".appx",
        ".wsl",
        ".jar",
        ".tar.xz",
        ".txz",
        ".tar.zst",
        ".tzst",
        ".xz",
        ".zst",
        ".lzma",
        ".tar.lzma",
        ".7z",
        ".rar",
        ".cab",
        ".lz4",
        ".tar.lz4",
        ".br",
        ".tar.br",
        ".taz",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix));
    if unmodelled {
        return Err(format!(
            "{label}: nested archive member {name} is unmodelled; refusing"
        ));
    }
    // Content magic judges beside the name: an xz,
    // zstd, 7z, rar, zip, cab, or lz4 payload under a
    // plain member name refuses the same way, and a
    // gzip, bzip2, or tar payload under a plain name
    // pins through its modelled pin.
    let head = {
        let mut file =
            std::fs::File::open(source).map_err(|error| io_error("cannot open", source, &error))?;
        let mut head = vec![0u8; 512];
        let mut read = 0usize;
        while read < head.len() {
            let count = file
                .read(&mut head[read..])
                .map_err(|error| io_error("cannot read", source, &error))?;
            if count == 0 {
                break;
            }
            read += count;
        }
        head.truncate(read);
        head
    };
    let refuse_magic = kiwi_unmodelled_magic(&head);
    if refuse_magic {
        return Err(format!(
            "{label}: nested archive member {name} is unmodelled; refusing"
        ));
    }
    let kind = if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        "tar.gz"
    } else if lower.ends_with(".tar.bz2")
        || lower.ends_with(".tar.bz")
        || lower.ends_with(".tbz")
        || lower.ends_with(".tbz2")
    {
        "tbz"
    } else if lower.ends_with(".tar") {
        "tar"
    } else if lower.ends_with(".gz") {
        "gz"
    } else if lower.ends_with(".bz2") || lower.ends_with(".bz") {
        "bz2"
    } else if head.starts_with(&[0x1f, 0x8b]) {
        "gz"
    } else if head.starts_with(b"BZh")
        && head.get(3).is_some_and(|byte| (b'1'..=b'9').contains(byte))
    {
        "bz2"
    } else if head.len() >= 265 && &head[257..262] == b"ustar" {
        "tar"
    } else {
        return Ok(None);
    };
    *counter += 1;
    let spool = tmp.0.join(format!("nested-{counter}"));
    let out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&spool)
        .map_err(|error| io_error("cannot create", &spool, &error))?;
    let file =
        std::fs::File::open(source).map_err(|error| io_error("cannot open", source, &error))?;
    let member_label = format!("{label} member {name}");
    match kind {
        "tar.gz" => {
            kiwi_pin_root_tar_gz(file, out, epoch, &member_label)?;
        }
        "tar" => {
            kiwi_pin_root_tar(file, out, epoch, &member_label)?;
        }
        "tbz" => {
            let decoder = bzip2::read::MultiBzDecoder::new(file);
            let mut encoder = bzip2::write::BzEncoder::new(out, bzip2::Compression::new(9));
            kiwi_pin_root_tar(decoder, &mut encoder, epoch, &member_label)?;
            encoder
                .finish()
                .map_err(|error| format!("{member_label}: cannot recompress: {error}"))?;
        }
        "gz" | "bz2" => {
            // A plain gzip/bzip2 payload judges its
            // inner bytes whole: an unmodelled archive
            // or a nested compression inside refuses
            // instead of carrying its internal stamps
            // under a pinned header, and a root tar
            // inside pins through the root pin whatever
            // the member name spells.
            *counter += 1;
            let inner_path = tmp.0.join(format!("nested-inner-{counter}"));
            {
                let mut inner = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&inner_path)
                    .map_err(|error| io_error("cannot create", &inner_path, &error))?;
                if kind == "gz" {
                    let mut decoder = flate2::read::MultiGzDecoder::new(file);
                    copy_expanded_bounded(&mut decoder, &mut inner, TOOL_FILE_CAP)
                        .map_err(|error| format!("{member_label}: {error}"))?;
                } else {
                    let mut decoder = bzip2::read::MultiBzDecoder::new(file);
                    copy_expanded_bounded(&mut decoder, &mut inner, TOOL_FILE_CAP)
                        .map_err(|error| format!("{member_label}: {error}"))?;
                }
            }
            let inner_head = {
                let mut inner = std::fs::File::open(&inner_path)
                    .map_err(|error| io_error("cannot open", &inner_path, &error))?;
                let mut head = vec![0u8; 512];
                let mut read = 0usize;
                while read < head.len() {
                    let count = inner
                        .read(&mut head[read..])
                        .map_err(|error| io_error("cannot read", &inner_path, &error))?;
                    if count == 0 {
                        break;
                    }
                    read += count;
                }
                head.truncate(read);
                head
            };
            let nested_compression = inner_head.starts_with(&[0x1f, 0x8b])
                || (inner_head.starts_with(b"BZh")
                    && inner_head
                        .get(3)
                        .is_some_and(|byte| (b'1'..=b'9').contains(byte)));
            if kiwi_unmodelled_magic(&inner_head) || nested_compression {
                return Err(format!(
                    "{label}: nested archive member {name} wraps an \
                     unmodelled archive payload; refusing"
                ));
            }
            let inner = std::fs::File::open(&inner_path)
                .map_err(|error| io_error("cannot open", &inner_path, &error))?;
            let inner_is_tar = inner_head.len() >= 265 && &inner_head[257..262] == b"ustar";
            if kind == "gz" {
                let mut encoder = flate2::GzBuilder::new()
                    .mtime(epoch as u32)
                    .write(out, flate2::Compression::new(6));
                if inner_is_tar {
                    kiwi_pin_root_tar(inner, &mut encoder, epoch, &member_label)?;
                } else {
                    let mut inner = inner;
                    std::io::copy(&mut inner, &mut encoder)
                        .map_err(|error| format!("{member_label}: {error}"))?;
                }
                encoder
                    .finish()
                    .map_err(|error| format!("{member_label}: cannot recompress: {error}"))?;
            } else {
                let mut encoder = bzip2::write::BzEncoder::new(out, bzip2::Compression::new(9));
                if inner_is_tar {
                    kiwi_pin_root_tar(inner, &mut encoder, epoch, &member_label)?;
                } else {
                    let mut inner = inner;
                    std::io::copy(&mut inner, &mut encoder)
                        .map_err(|error| format!("{member_label}: {error}"))?;
                }
                encoder
                    .finish()
                    .map_err(|error| format!("{member_label}: cannot recompress: {error}"))?;
            }
        }
        other => {
            return Err(format!(
                "{label}: nested archive member {name} carries unmodelled \
                 kind {other}; refusing"
            ));
        }
    }
    Ok(Some(spool))
}

/// Pin an appx/wsl zip package: members sort
/// bytewise, DOS and UT/NTFS timestamps pin at the
/// epoch, other extra fields and comments drop,
/// external attributes and the stored/deflate choice
/// stay, deflate recompresses at a fixed level, and
/// nested root archives pin inside. Encrypted,
/// unsupported-compression, special-file, duplicate,
/// escaping, and signed-appx shapes refuse by name.
/// Zip64 and data-descriptor inputs judge through
/// the reader and rewrite canonical (zip64 only
/// where a member size requires it).
fn kiwi_pin_zip(archive: &Path, out: std::fs::File, epoch: u64, label: &str) -> Result<(), String> {
    let file =
        std::fs::File::open(archive).map_err(|error| io_error("cannot open", archive, &error))?;
    let mut reader = zip::ZipArchive::new(file)
        .map_err(|error| format!("{label}: cannot read zip package: {error}; refusing"))?;
    if reader.is_empty() {
        return Err(format!("{label}: zip package carries no members; refusing"));
    }
    if reader.len() > KIWI_PIN_MEMBER_CAP {
        return Err(format!(
            "{label}: zip carries over {KIWI_PIN_MEMBER_CAP} members; refusing"
        ));
    }
    struct ZipMember {
        name: String,
        spool: PathBuf,
        method: zip::CompressionMethod,
        mode: u32,
    }
    let tmp = TempDir::new("kiwi-zip")?;
    let mut counter = 0usize;
    let mut members: Vec<ZipMember> = Vec::new();
    let mut names = WrapperNameIndex::new();
    let mut total: u64 = 0;
    for index in 0..reader.len() {
        let mut member = reader
            .by_index(index)
            .map_err(|error| format!("{label}: cannot read zip member {index}: {error}"))?;
        let raw = member.name_raw().to_vec();
        let name = String::from_utf8(raw)
            .map_err(|_| format!("{label}: zip member {index} name is not utf-8; refusing"))?;
        let is_dir = name.ends_with('/');
        let judged = kiwi_member_name(&name, label)?;
        let name = if is_dir {
            format!("{judged}/")
        } else {
            judged.clone()
        };
        names
            .record(&judged, is_dir)
            .map_err(|class| format!("{label}: zip member {name}: {class}; refusing"))?;
        let base = name.rsplit('/').next().unwrap_or(&name);
        if matches!(
            base,
            "AppxSignature.p7x" | "AppxBlockMap.xml" | "CodeIntegrity.cat"
        ) {
            return Err(format!(
                "{label}: signed appx member {name} is unmodelled; \
                 pinning would invalidate the signature, refusing"
            ));
        }
        if member.encrypted() {
            return Err(format!("{label}: zip member {name} is encrypted; refusing"));
        }
        let method = member.compression();
        if !matches!(
            method,
            zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
        ) {
            return Err(format!(
                "{label}: zip member {name} compression {method:?} is \
                 unmodelled; refusing"
            ));
        }
        if let Some(mode) = member.unix_mode() {
            let kind = mode & 0o170000;
            if kind != 0 && !matches!(kind, 0o100000 | 0o040000 | 0o120000) {
                return Err(format!(
                    "{label}: zip member {name} is a special file shape; refusing"
                ));
            }
        }
        counter += 1;
        let spool = tmp.0.join(format!("member-{counter}"));
        {
            let mut spool_file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&spool)
                .map_err(|error| io_error("cannot create", &spool, &error))?;
            copy_member_bounded(&mut member, &mut spool_file, &mut total, TOOL_FILE_CAP)
                .map_err(|error| format!("{label}: zip member {name}: {error}; refusing"))?;
        }
        // Pin member mode deterministically: source
        // system/attributes vary by host (a DOS-made
        // member reads back 0664), so normalise to
        // unix kind + exec bit only.
        let source_mode = member.unix_mode().unwrap_or(0);
        let mode = if is_dir {
            0o040755
        } else if source_mode & 0o170000 == 0o120000 {
            0o120777
        } else if source_mode & 0o111 != 0 {
            0o100755
        } else {
            0o100644
        };
        drop(member);
        let spool = if is_dir {
            spool
        } else {
            kiwi_pin_zip_nested(&tmp, &mut counter, &name, &spool, epoch, label)?.unwrap_or(spool)
        };
        members.push(ZipMember {
            name,
            spool,
            method,
            mode,
        });
    }
    members.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    let ntfs_ticks = (epoch + 11_644_473_600) * 10_000_000;
    let mut writer = zip::ZipWriter::new(out).set_auto_large_file();
    for member in &members {
        let size = std::fs::metadata(&member.spool)
            .map(|meta| meta.len())
            .unwrap_or(0);
        let mut options = zip::write::FullFileOptions::default()
            .compression_method(member.method)
            .last_modified_time(kiwi_dos_datetime(epoch))
            .external_attributes(member.mode << 16)
            .system(zip::System::Unix)
            .large_file(size >= u64::from(u32::MAX));
        if member.method == zip::CompressionMethod::Deflated {
            options = options.compression_level(Some(6));
        }
        let options = options
            .with_extended_timestamp(Some(epoch as u32), None, None)
            .and_then(|options| options.with_ntfs_times(ntfs_ticks, ntfs_ticks, ntfs_ticks))
            .map_err(|error| format!("{label}: cannot pin zip member {}: {error}", member.name))?;
        writer.start_file(&member.name, options).map_err(|error| {
            format!("{label}: cannot write zip member {}: {error}", member.name)
        })?;
        let mut payload = std::fs::File::open(&member.spool)
            .map_err(|error| io_error("cannot open", &member.spool, &error))?;
        std::io::copy(&mut payload, &mut writer).map_err(|error| {
            format!("{label}: cannot write zip member {}: {error}", member.name)
        })?;
    }
    writer
        .finish()
        .map_err(|error| format!("{label}: cannot finish zip package: {error}"))?;
    Ok(())
}

// ---- end kiwi archive-internal pin ----

fn kiwi_archive_pin(ctx: &mut Context<'_>, dir: &PosixPath, epoch: u64) -> Result<(), String> {
    kiwi_internal_archive_pin(ctx, dir, epoch)
}

/// One machine record for a pin pass: how many
/// entries pinned and every shape left standing,
/// named. Only the productcompose tree pin records a
/// skip (a pool-hardlinked tree file whose bytes need
/// no rewrite keeps the pool mtime, the declared pool
/// shape); the kiwi archive pin and the top-level pin
/// refuse an as-found shape by name instead of
/// recording and passing it.
fn record_pin(ctx: &mut Context<'_>, dir: &Path, pinned: usize, skipped: Vec<String>) {
    ctx.line(
        serde_json::json!({
            "record": "output-pin",
            "dir": dir.file_name().map(|name| name.to_string_lossy().into_owned()),
            "pinned": pinned,
            "skipped_as_found": skipped,
        })
        .to_string(),
    );
}

fn hardlinked(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path)
            .map(|meta| meta.nlink() > 1)
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        // Fail closed: an unjudgeable link count
        // refuses like a shared inode.
        std::fs::File::open(path)
            .and_then(|file| winapi_util::file::information(&file))
            .map(|info| info.number_of_links() > 1)
            .unwrap_or(true)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

/// One judged top-level entry of the final output pin.
enum TopPin {
    /// A regular file: mode 0644 and the epoch mtime.
    File(PathBuf),
    /// A symlink or directory: its own mtime at the
    /// epoch, never followed into.
    Mtime(PathBuf),
}

/// Whether a top-level name carries an archive or
/// checksum/signature record shape: as a symlink or a
/// directory it cannot pin writer-owned (the record
/// bytes do not travel with the link, and a directory
/// pins only its wrapper mtime), so it refuses the
/// same as the regular-file shape judges elsewhere.
/// A signature naming a sibling entry refuses too.
fn top_record_shape(name: &str, siblings: &[String]) -> bool {
    kiwi_archive_variant(name)
        || checksum_record_name(name).is_some()
        || signature_record_stem(name).is_some_and(|stem| {
            siblings.iter().any(|sibling| sibling == stem)
                || kiwi_archive_variant(stem)
                || checksum_record_name(stem).is_some()
        })
}

/// Judge every top-level entry of one final-pin
/// directory whole before any byte pins: a regular
/// file pins mode and mtime, a plain symlink or
/// directory pins its own mtime without following
/// it, and a special file, a hardlinked file (a
/// shared inode pinning would stamp through another
/// name), or an archive/record-shaped symlink or
/// directory refuses by name. Every directory,
/// primary or beside, must carry an artifact file or
/// link; a directory carrying only subdirectories
/// carries no artifact and refuses.
fn judge_top_level(dir: &Path, primary: bool) -> Result<Vec<TopPin>, String> {
    let names = entries(dir)?;
    let mut judged = Vec::new();
    let mut artifacts = 0usize;
    for name in &names {
        let path = dir.join(name);
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| io_error("cannot stat", &path, &error))?;
        if metadata.file_type().is_symlink() {
            if top_record_shape(name, &names) {
                return Err(format!(
                    "top-level {name} is a symlink with an archive or \
                     checksum/signature record shape; refusing instead \
                     of publishing the link unpinned"
                ));
            }
            artifacts += 1;
            judged.push(TopPin::Mtime(path));
        } else if metadata.is_dir() {
            if top_record_shape(name, &names) {
                return Err(format!(
                    "top-level {name} is a directory with an archive or \
                     checksum/signature record shape; refusing instead \
                     of pinning its wrapper mtime alone"
                ));
            }
            judged.push(TopPin::Mtime(path));
        } else if !metadata.is_file() {
            return Err(format!(
                "top-level {name} is not a regular file; refusing \
                 instead of leaving a special file unpinned"
            ));
        } else if hardlinked(&path) {
            return Err(format!(
                "top-level {name} is hardlinked; refusing instead of \
                 pinning the shared inode through another name"
            ));
        } else {
            artifacts += 1;
            judged.push(TopPin::File(path));
        }
    }
    if artifacts == 0 {
        return Err(format!(
            "{} output directory {} is empty: no top-level artifact \
             files; refusing",
            if primary { "primary" } else { "beside" },
            dir.display()
        ));
    }
    Ok(judged)
}

/// Pin the judged top-level entries of one directory.
/// Returns how many entries pinned.
fn pin_top_level(judged: &[TopPin], epoch: u64) -> Result<usize, String> {
    let mut pinned = 0;
    for entry in judged {
        match entry {
            TopPin::File(path) => pin_file(path, epoch)?,
            TopPin::Mtime(path) => set_mtime(path, epoch)?,
        }
        pinned += 1;
    }
    Ok(pinned)
}

fn output_pin(
    ctx: &mut Context<'_>,
    dirs: &[PosixPath],
    epoch: u64,
    tree: bool,
) -> Result<(), String> {
    // Every directory judges whole first: a missing
    // or empty beside directory, or an unpinned shape
    // in any directory, refuses before the primary
    // directory pins anything.
    let mut resolved = Vec::new();
    for dir in dirs {
        let dir = ctx.resolve_dir(dir)?;
        if !dir.is_dir() {
            return Err(format!(
                "output directory {} is missing; refusing instead of \
                 pinning the remaining directories alone",
                dir.display()
            ));
        }
        resolved.push(dir);
    }
    if tree {
        for dir in &resolved {
            let (pinned, skipped) = pin_tree(dir, epoch, ctx.owner())?;
            record_pin(ctx, dir, pinned, skipped);
        }
    } else {
        let mut judged = Vec::new();
        for (index, dir) in resolved.iter().enumerate() {
            judged.push(judge_top_level(dir, index == 0)?);
        }
        for (dir, judged) in resolved.iter().zip(&judged) {
            let pinned = pin_top_level(judged, epoch)?;
            record_pin(ctx, dir, pinned, Vec::new());
        }
    }
    Ok(())
}

/// Productcompose tree pin: top-level modes pin, every
/// file/directory/symlink mtime stamps at the epoch
/// except a hardlinked tree file, whose shared inode
/// stays the pool's, and the modelled internal bytes
/// (repodata, media/content stamps, report stamps, iso
/// volume and record dates, checksum sidecars naming a
/// pinned file) pin to the epoch or refuse by name.
/// As-found shapes that cannot pin writer-owned (a
/// top-level symlink or hardlinked regular file, a
/// special file anywhere, an empty output, a
/// hardlinked file whose bytes would be rewritten)
/// refuse instead of recording and passing: a recorded
/// skip would publish bytes the epoch does not pin.
/// Planning is whole-tree first: every rewrite is
/// computed and judged before any byte is published, so
/// a refusal leaves the output as found. The publish
/// itself renames sequentially, so an IO failure
/// mid-publish can leave a partially pinned tree (each
/// file publish is atomic, the tree is not).
fn pin_tree(
    dir: &Path,
    epoch: u64,
    owner: Option<(u32, u32)>,
) -> Result<(usize, Vec<String>), String> {
    let PcTree {
        dirs,
        symlinks,
        files,
    } = pc_collect(dir)?;
    if files.is_empty() {
        return Err(format!(
            "productcompose output {} is empty: no regular files; refusing",
            dir.display()
        ));
    }
    // A signature or key naming a modelled file
    // cannot regenerate over the pinned bytes the way
    // a checksum sidecar does; it refuses by name
    // instead of travelling stale beside them.
    for file in &files {
        if file.kind == PcKind::Signature {
            pc_judge_signature(file, &files)?;
        }
    }
    let mut rewrites: BTreeMap<PathBuf, PcRewrite> = BTreeMap::new();
    let mut open_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
    // Phase 1: modelled internal bytes except repomd
    // (which records the pinned data files) and checksum
    // sidecars (which record every pinned file).
    for file in &files {
        match file.kind {
            PcKind::Iso => {
                let patches = pc_pin_iso(&file.path, &file.rel, epoch)?;
                if pc_iso_patches_differ(&file.path, &patches)? {
                    rewrites.insert(file.path.clone(), PcRewrite::Iso(patches));
                }
            }
            PcKind::Report | PcKind::Media | PcKind::Content => {
                let bytes = pc_read_bounded(&file.path, &file.rel)?;
                let text = pc_utf8(&bytes, &file.rel)?;
                let pinned = match file.kind {
                    PcKind::Report => pc_pin_report(text, epoch, &file.rel)?,
                    PcKind::Media => pc_pin_media(text, epoch, &file.rel)?,
                    _ => pc_pin_content(text, epoch, &file.rel)?,
                };
                if pinned.as_bytes() != bytes.as_slice() {
                    rewrites.insert(file.path.clone(), PcRewrite::Bytes(pinned.into_bytes()));
                }
            }
            PcKind::Repodata { gz } => {
                let bytes = pc_read_bounded(&file.path, &file.rel)?;
                if gz {
                    let (open, canonical) = pc_gzip_open(&bytes, &file.rel, epoch)?;
                    let pinned_open = pc_pin_xml(
                        pc_utf8(&open, &file.rel)?,
                        epoch,
                        PcXml::Repodata,
                        &file.rel,
                    )?
                    .into_bytes();
                    let pinned = pc_gzip_pinned(
                        &bytes,
                        &pinned_open,
                        canonical,
                        epoch,
                        pinned_open != open,
                        &file.rel,
                    )?;
                    open_bytes.insert(file.path.clone(), pinned_open);
                    if pinned != bytes {
                        rewrites.insert(file.path.clone(), PcRewrite::Bytes(pinned));
                    }
                } else {
                    let pinned = pc_pin_xml(
                        pc_utf8(&bytes, &file.rel)?,
                        epoch,
                        PcXml::Repodata,
                        &file.rel,
                    )?;
                    if pinned.as_bytes() != bytes.as_slice() {
                        rewrites.insert(file.path.clone(), PcRewrite::Bytes(pinned.into_bytes()));
                    }
                }
            }
            PcKind::Plain
            | PcKind::Repomd { .. }
            | PcKind::Checksum(_)
            | PcKind::ChecksumUnmodelled
            | PcKind::Signature => {}
        }
    }
    // Phase 2: repomd records the pinned data files:
    // timestamp/revision pin, and each data entry naming
    // a tree file regenerates its checksum, open
    // checksum, and sizes over the pinned bytes.
    for file in &files {
        let PcKind::Repomd { gz } = file.kind else {
            continue;
        };
        let bytes = pc_read_bounded(&file.path, &file.rel)?;
        let (open, canonical) = if gz {
            pc_gzip_open(&bytes, &file.rel, epoch)?
        } else {
            (bytes.clone(), true)
        };
        let pinned = pc_pin_xml(pc_utf8(&open, &file.rel)?, epoch, PcXml::Repomd, &file.rel)?;
        let pinned = pc_repomd_data_updates(&pinned, file, &files, &rewrites, &open_bytes)?;
        let pinned_open = pinned.into_bytes();
        let pinned = if gz {
            pc_gzip_pinned(
                &bytes,
                &pinned_open,
                canonical,
                epoch,
                pinned_open != open,
                &file.rel,
            )?
        } else {
            pinned_open
        };
        if pinned != bytes {
            rewrites.insert(file.path.clone(), PcRewrite::Bytes(pinned));
        }
    }
    // Phase 3: checksum sidecars naming a pinned file
    // regenerate; an unmodelled shape naming one refuses.
    // A sidecar naming another sidecar settles by
    // iteration, bounded by the sidecar count plus a
    // confirming pass: a self-naming or cyclic sidecar
    // changes every pass and refuses instead of
    // publishing digests that name other bytes.
    // An unmodelled-algorithm record cannot
    // regenerate: naming a modelled or rewritten file
    // refuses, naming only plain unchanged bytes it
    // stands.
    for file in &files {
        if file.kind == PcKind::ChecksumUnmodelled {
            pc_judge_unmodelled_checksum(file, &files, &rewrites)?;
        }
    }
    let checksum_files: Vec<&PcFile> = files
        .iter()
        .filter(|file| matches!(file.kind, PcKind::Checksum(_)))
        .collect();
    let mut converged = checksum_files.is_empty();
    for _ in 0..=checksum_files.len() + 1 {
        let mut changed = false;
        for file in &checksum_files {
            let PcKind::Checksum(algo) = file.kind else {
                return Err(format!(
                    "{}: checksum sidecar carries an unmodelled kind; refusing",
                    file.rel
                ));
            };
            let original = pc_read_bounded(&file.path, &file.rel)?;
            let planned = pc_pin_checksum(
                pc_utf8(&original, &file.rel)?,
                file,
                algo,
                &files,
                &rewrites,
            )?;
            let current = match rewrites.get(&file.path) {
                Some(PcRewrite::Bytes(bytes)) => bytes.clone(),
                _ => original.clone(),
            };
            if planned != current {
                changed = true;
                if planned == original {
                    rewrites.remove(&file.path);
                } else {
                    rewrites.insert(file.path.clone(), PcRewrite::Bytes(planned));
                }
            }
        }
        if !changed {
            converged = true;
            break;
        }
    }
    if !converged {
        let names: Vec<&str> = checksum_files
            .iter()
            .take(8)
            .map(|file| file.rel.as_str())
            .collect();
        return Err(format!(
            "checksum sidecars {} do not converge (self-naming or \
             cyclic sidecar shape); refusing instead of publishing \
             stale digests",
            names.join(", ")
        ));
    }
    // A hardlinked file whose bytes would be rewritten
    // cannot pin: the shared inode is the pool's, and
    // replacing the name would break the pool shape the
    // tree declares. Plain hardlinked files with no
    // internal rewrite keep the pool mtime below.
    for path in rewrites.keys() {
        if let Some(file) = files.iter().find(|file| &file.path == path)
            && file.hardlinked
        {
            return Err(format!(
                "{}: hardlinked modelled file needs an internal rewrite; refusing",
                file.rel
            ));
        }
    }
    // Publish the planned rewrites atomically, modes
    // preserved; the stamp pass below pins top modes.
    for (path, rewrite) in &rewrites {
        let file = files
            .iter()
            .find(|file| &file.path == path)
            .ok_or_else(|| {
                format!(
                    "{}: planned rewrite names no collected file; refusing",
                    path.display()
                )
            })?;
        match rewrite {
            PcRewrite::Bytes(bytes) => {
                pc_write_atomic_mode(path, bytes, file.mode, owner)?;
            }
            PcRewrite::Iso(patches) => {
                pc_publish_iso(path, patches, file.mode, owner)?;
            }
        }
    }
    let mut pinned = 0;
    let mut skipped = Vec::new();
    for file in &files {
        if file.hardlinked {
            if skipped.len() < 100 {
                skipped.push(format!(
                    "{}: hardlinked, shared inode left as found",
                    file.rel
                ));
            }
            continue;
        }
        if file.top {
            set_mode(&file.path, 0o644)?;
        }
        set_mtime(&file.path, epoch)?;
        pinned += 1;
    }
    for link in &symlinks {
        set_mtime(link, epoch)?;
        pinned += 1;
    }
    let mut dirs = dirs;
    dirs.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
    for (path, top) in &dirs {
        if *top {
            set_mode(path, 0o755)?;
        }
        set_mtime(path, epoch)?;
        pinned += 1;
    }
    set_mtime(dir, epoch)?;
    Ok((pinned, skipped))
}

// ===== productcompose internal pin =====
// Clearly delimited functions for the tree pin's
// internal-byte modelling. Everything `pc_`-prefixed
// below, up to `milestone_stamps`, is this pin.

/// Bound for one modelled text/gzip file, compressed
/// and expanded alike. Repodata for a full product fits
/// far below it; past it the shape refuses by name
/// instead of growing memory without bound. Iso images
/// stream and carry no size bound, only a patch bound.
const PC_MODELLED_BOUND: u64 = 256 * 1024 * 1024;
/// Bound for tree entries walked in one pin.
const PC_TREE_ENTRY_BOUND: usize = 4_000_000;
/// Bound for iso date patches collected in one image.
const PC_ISO_PATCH_BOUND: usize = 4_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PcAlgo {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl PcAlgo {
    fn digest_len(self) -> usize {
        match self {
            PcAlgo::Md5 => 32,
            PcAlgo::Sha1 => 40,
            PcAlgo::Sha224 => 56,
            PcAlgo::Sha256 => 64,
            PcAlgo::Sha384 => 96,
            PcAlgo::Sha512 => 128,
        }
    }

    /// Every modelled algorithm, for an inferred-algorithm
    /// sums record whose lines name their own digest length.
    const ALL: [PcAlgo; 6] = [
        PcAlgo::Md5,
        PcAlgo::Sha1,
        PcAlgo::Sha224,
        PcAlgo::Sha256,
        PcAlgo::Sha384,
        PcAlgo::Sha512,
    ];

    fn from_digest_len(len: usize) -> Option<PcAlgo> {
        PcAlgo::ALL
            .into_iter()
            .find(|algo| algo.digest_len() == len)
    }

    fn from_name(name: &str) -> Option<PcAlgo> {
        match name.to_ascii_lowercase().as_str() {
            "md5" => Some(PcAlgo::Md5),
            "sha1" => Some(PcAlgo::Sha1),
            "sha224" => Some(PcAlgo::Sha224),
            "sha256" => Some(PcAlgo::Sha256),
            "sha384" => Some(PcAlgo::Sha384),
            "sha512" => Some(PcAlgo::Sha512),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PcKind {
    Plain,
    Iso,
    Report,
    Repomd {
        gz: bool,
    },
    Repodata {
        gz: bool,
    },
    Media,
    Content,
    /// A checksum record in a modelled algorithm
    /// (`None` for an inferred-algorithm sums record
    /// whose lines name their own digest length): it
    /// regenerates over the pinned bytes.
    Checksum(Option<PcAlgo>),
    /// A checksum record in an unmodelled algorithm
    /// (blake2, sha3, and kin): naming a modelled or
    /// rewritten file refuses, naming only plain
    /// unchanged bytes it stands.
    ChecksumUnmodelled,
    /// A signature or key record (`.asc`, `.sig`,
    /// `.gpg`, `.sign`, `.key`): it cannot regenerate
    /// over pinned bytes, so naming a modelled file
    /// refuses; naming only plain unchanged bytes it
    /// stands.
    Signature,
}

#[derive(Debug)]
struct PcFile {
    path: PathBuf,
    rel: String,
    top: bool,
    mode: u32,
    hardlinked: bool,
    kind: PcKind,
}

enum PcRewrite {
    Bytes(Vec<u8>),
    Iso(BTreeMap<u64, Vec<u8>>),
}

/// Walk the output tree once, judging every shape that
/// cannot pin writer-owned. Returns directories (with
/// their top-level flag), plain symlinks, and regular
/// files classified by modelled shape.
struct PcTree {
    dirs: Vec<(PathBuf, bool)>,
    symlinks: Vec<PathBuf>,
    files: Vec<PcFile>,
}

fn pc_collect(dir: &Path) -> Result<PcTree, String> {
    fn walk(
        path: &Path,
        rel: &str,
        top: bool,
        count: &mut usize,
        dirs: &mut Vec<(PathBuf, bool)>,
        symlinks: &mut Vec<PathBuf>,
        files: &mut Vec<PcFile>,
    ) -> Result<(), String> {
        for name in entries(path)? {
            *count += 1;
            if *count > PC_TREE_ENTRY_BOUND {
                return Err(format!(
                    "productcompose output exceeds the {PC_TREE_ENTRY_BOUND} entry bound; refusing"
                ));
            }
            let child = path.join(&name);
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let metadata = std::fs::symlink_metadata(&child)
                .map_err(|error| io_error("cannot stat", &child, &error))?;
            if metadata.file_type().is_symlink() {
                if top {
                    return Err(format!("{child_rel}: top-level symlink; refusing"));
                }
                if pc_classify(&child_rel, &name)? != PcKind::Plain {
                    return Err(format!(
                        "{child_rel}: symlink with a modelled internal shape; refusing"
                    ));
                }
                symlinks.push(child);
            } else if metadata.is_dir() {
                dirs.push((child.clone(), top));
                walk(&child, &child_rel, false, count, dirs, symlinks, files)?;
            } else if metadata.is_file() {
                let kind = pc_classify(&child_rel, &name)?;
                let linked = hardlinked(&child);
                if top && linked {
                    return Err(format!(
                        "{child_rel}: top-level hardlinked regular file; refusing"
                    ));
                }
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    metadata.permissions().mode() & 0o7777
                };
                #[cfg(not(unix))]
                let mode = 0o644;
                files.push(PcFile {
                    path: child,
                    rel: child_rel,
                    top,
                    mode,
                    hardlinked: linked,
                    kind,
                });
            } else {
                return Err(format!("{child_rel}: special file; refusing"));
            }
        }
        Ok(())
    }
    let mut dirs = Vec::new();
    let mut symlinks = Vec::new();
    let mut files = Vec::new();
    walk(dir, "", true, &mut 0, &mut dirs, &mut symlinks, &mut files)?;
    Ok(PcTree {
        dirs,
        symlinks,
        files,
    })
}

/// Signature and key suffixes: a record over another
/// file's bytes that pinning cannot regenerate.
const PC_SIGNATURE_SUFFIXES: &[&str] = &[".asc", ".sig", ".gpg", ".sign", ".key", ".minisig"];

/// The stem a signature/key name records over, when it
/// carries a signature suffix.
fn pc_signature_stem<'a>(rel: &'a str, name: &str) -> Option<&'a str> {
    let lower = name.to_ascii_lowercase();
    PC_SIGNATURE_SUFFIXES
        .iter()
        .find(|suffix| lower.ends_with(*suffix))
        .map(|suffix| &rel[..rel.len() - suffix.len()])
}

/// Judge a signature/key record against the tree: one
/// naming a modelled file (whose bytes pin or whose
/// record regenerates), or naming a modelled shape
/// outright, refuses by name because the signature
/// cannot regenerate over the pinned bytes. One
/// naming only plain unchanged bytes stands.
fn pc_judge_signature(file: &PcFile, files: &[PcFile]) -> Result<(), String> {
    let name = file
        .path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Some(stem) = pc_signature_stem(&file.rel, &name) else {
        return Ok(());
    };
    let target = files
        .iter()
        .find(|candidate| candidate.rel.eq_ignore_ascii_case(stem));
    let stem_name = stem.rsplit('/').next().unwrap_or(stem).to_ascii_lowercase();
    let modelled_stem = stem_name == "repomd.xml"
        || stem_name == "repomd.xml.gz"
        || stem_name.ends_with(".iso")
        || stem_name.ends_with(".report")
        || checksum_record_name(&stem_name).is_some()
        || (stem_name.ends_with(".xml.gz")
            && stem.split('/').any(|component| component == "repodata"));
    if target.is_some_and(|target| target.kind != PcKind::Plain) || modelled_stem {
        return Err(format!(
            "{}: signature/key naming pinned {}; refusing instead of \
             travelling stale beside the pinned bytes",
            file.rel,
            target.map_or(stem, |target| target.rel.as_str())
        ));
    }
    Ok(())
}

/// Classify one regular file by its modelled internal
/// shape. Repodata carries modelled XML only: a
/// signature or key in repodata, repodata under an
/// unmodelled compression, another repodata gzip
/// payload, and a plain non-XML repodata member all
/// refuse by name instead of passing with content
/// timestamps or a travelling signature unpinned.
fn pc_classify(rel: &str, name: &str) -> Result<PcKind, String> {
    let lower = name.to_ascii_lowercase();
    match checksum_record_name(name) {
        Some(ChecksumRecordName::Modelled { algo, .. }) => {
            return Ok(PcKind::Checksum(algo));
        }
        Some(ChecksumRecordName::Unmodelled { .. }) => {
            return Ok(PcKind::ChecksumUnmodelled);
        }
        None => {}
    }
    let components: Vec<&str> = rel.split('/').collect();
    let in_repodata = components[..components.len() - 1].contains(&"repodata");
    if pc_signature_stem(rel, name).is_some() {
        if in_repodata {
            return Err(format!(
                "{rel}: signature/key beside pinned repodata cannot \
                 regenerate over the pinned bytes; refusing"
            ));
        }
        return Ok(PcKind::Signature);
    }
    if lower.ends_with(".iso") {
        return Ok(PcKind::Iso);
    }
    if lower.ends_with(".report") {
        return Ok(PcKind::Report);
    }
    if in_repodata {
        let (base, gz) = match lower.strip_suffix(".gz") {
            Some(base) => (base, true),
            None => (lower.as_str(), false),
        };
        if let Some(stem) = base.strip_suffix(".xml") {
            if stem == "repomd" {
                return Ok(PcKind::Repomd { gz });
            }
            // Primary/filelists/other/updateinfo and any
            // sibling repodata XML (susedata, appdata,
            // group) pin the same modelled timestamp
            // positions; changelog dates stand.
            let _ = stem;
            return Ok(PcKind::Repodata { gz });
        }
        return Err(format!(
            "{rel}: unmodelled repodata content (modelled XML only); \
             refusing instead of passing it unpinned"
        ));
    }
    if components.len() >= 2 && components[components.len() - 2] == "media.1" && lower == "media" {
        return Ok(PcKind::Media);
    }
    if lower == "content" && components.len() <= 2 {
        return Ok(PcKind::Content);
    }
    Ok(PcKind::Plain)
}

fn pc_read_bounded(path: &Path, rel: &str) -> Result<Vec<u8>, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| io_error("cannot stat", path, &error))?;
    if metadata.len() > PC_MODELLED_BOUND {
        return Err(format!(
            "{rel}: modelled file exceeds the {PC_MODELLED_BOUND} byte bound; refusing"
        ));
    }
    let bytes = std::fs::read(path).map_err(|error| io_error("cannot read", path, &error))?;
    if bytes.len() as u64 > PC_MODELLED_BOUND {
        return Err(format!(
            "{rel}: modelled file exceeds the {PC_MODELLED_BOUND} byte bound; refusing"
        ));
    }
    Ok(bytes)
}

fn pc_utf8<'a>(bytes: &'a [u8], rel: &str) -> Result<&'a str, String> {
    std::str::from_utf8(bytes)
        .map_err(|_| format!("{rel}: modelled file is not UTF-8 text; refusing"))
}

/// Civil UTC components of an epoch: year, month, day,
/// hour, minute, second, weekday (Sunday 0).
fn pc_epoch_civil(epoch: u64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let days = (epoch / 86_400) as i64;
    let secs = epoch % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if month <= 2 {
        year += 1;
    }
    (
        year,
        month,
        day,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
        (days + 4).rem_euclid(7) as u32,
    )
}

fn pc_valid_components(month: u32, day: u32, hour: u32, minute: u32, second: u32) -> bool {
    (1..=12).contains(&month) && (1..=31).contains(&day) && hour < 24 && minute < 60 && second < 61
}

/// Pin one timestamp value to the epoch, rendered in
/// the shape it arrived in: epoch digits, a compact
/// date/datetime, an ISO date/datetime, or an RFC 2822
/// date. Another shape in a modelled timestamp position
/// refuses by name instead of passing unpinned.
fn pc_pin_time_value(value: &str, epoch: u64, rel: &str, what: &str) -> Result<String, String> {
    let trimmed = value.trim();
    let lead = &value[..value.len() - value.trim_start().len()];
    let trail = &value[value.trim_end().len()..];
    let (year, month, day, hour, minute, second, weekday) = pc_epoch_civil(epoch);
    let refuse = || format!("{rel}: unmodelled {what} timestamp value {trimmed:?}; refusing");
    let rendered = if !trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        let digits =
            |range: std::ops::Range<usize>| -> u32 { trimmed[range].parse().unwrap_or(99) };
        match trimmed.len() {
            4 => format!("{year:04}"),
            8 if pc_valid_components(digits(4..6), digits(6..8), 0, 0, 0) => {
                format!("{year:04}{month:02}{day:02}")
            }
            9..=11 => epoch.to_string(),
            14 if pc_valid_components(
                digits(4..6),
                digits(6..8),
                digits(8..10),
                digits(10..12),
                digits(12..14),
            ) =>
            {
                format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}")
            }
            16 if pc_valid_components(
                digits(4..6),
                digits(6..8),
                digits(8..10),
                digits(10..12),
                digits(12..14),
            ) =>
            {
                format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}00")
            }
            _ => return Err(refuse()),
        }
    } else if let Some(rendered) = pc_render_iso(trimmed, (year, month, day, hour, minute, second))
    {
        rendered
    } else if trimmed.contains(',')
        && [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ]
        .iter()
        .any(|name| trimmed.contains(name))
    {
        let months = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let weekdays = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        let zone = trimmed.rsplit(' ').next().unwrap_or("GMT");
        let zone = if ["GMT", "UTC", "+0000", "-0000"].contains(&zone) {
            zone
        } else {
            "GMT"
        };
        format!(
            "{}, {day:02} {} {year:04} {hour:02}:{minute:02}:{second:02} {zone}",
            weekdays[weekday as usize],
            months[(month - 1) as usize]
        )
    } else {
        return Err(refuse());
    };
    Ok(format!("{lead}{rendered}{trail}"))
}

/// Render the epoch in an ISO date/datetime value's
/// shape, or `None` when the value is not that shape.
fn pc_render_iso(value: &str, epoch: (i64, u32, u32, u32, u32, u32)) -> Option<String> {
    let bytes = value.as_bytes();
    let digit = |index: usize| bytes.get(index).is_some_and(|byte| byte.is_ascii_digit());
    let number =
        |start: usize, len: usize| -> Option<u32> { value.get(start..start + len)?.parse().ok() };
    if bytes.len() < 10
        || !(0..4).all(&digit)
        || bytes[4] != b'-'
        || !(5..7).all(&digit)
        || bytes[7] != b'-'
        || !(8..10).all(&digit)
        || !pc_valid_components(number(5, 2)?, number(8, 2)?, 0, 0, 0)
    {
        return None;
    }
    let (year, month, day, hour, minute, second) = epoch;
    let date = format!("{year:04}-{month:02}-{day:02}");
    if bytes.len() == 10 {
        return Some(date);
    }
    if !(bytes[10] == b'T' || bytes[10] == b' ')
        || bytes.len() < 16
        || !(11..13).all(&digit)
        || bytes[13] != b':'
        || !(14..16).all(&digit)
    {
        return None;
    }
    let separator = bytes[10] as char;
    let mut index = 16;
    let mut has_seconds = false;
    let mut fraction = 0usize;
    if bytes.get(index) == Some(&b':') {
        if bytes.len() < index + 3 || !(index + 1..index + 3).all(&digit) {
            return None;
        }
        has_seconds = true;
        index += 3;
        if bytes.get(index) == Some(&b'.') {
            let start = index + 1;
            index = start;
            while digit(index) {
                index += 1;
            }
            if index == start {
                return None;
            }
            fraction = index - start;
        }
    }
    if !pc_valid_components(
        number(5, 2)?,
        number(8, 2)?,
        number(11, 2)?,
        number(14, 2)?,
        if has_seconds { number(17, 2)? } else { 0 },
    ) {
        return None;
    }
    let zone = &value[index..];
    let zone = match zone {
        "" => "",
        "Z" | "z" => "Z",
        _ if (zone.starts_with('+') || zone.starts_with('-'))
            && zone[1..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b':') =>
        {
            "Z"
        }
        _ => return None,
    };
    let mut rendered = format!("{date}{separator}{hour:02}:{minute:02}");
    if has_seconds {
        rendered.push_str(&format!(":{second:02}"));
        if fraction > 0 {
            rendered.push('.');
            rendered.extend(std::iter::repeat_n('0', fraction));
        }
    }
    rendered.push_str(zone);
    Some(rendered)
}

/// Whether text carries an ISO date/datetime shape: a
/// timestamp the modelled positions did not claim.
fn pc_contains_timestamp_shape(text: &str) -> bool {
    let bytes = text.as_bytes();
    let digit = |index: usize| bytes.get(index).is_some_and(|byte| byte.is_ascii_digit());
    (0..bytes.len().saturating_sub(9)).any(|index| {
        (index..index + 4).all(&digit)
            && bytes[index + 4] == b'-'
            && (index + 5..index + 7).all(&digit)
            && bytes[index + 7] == b'-'
            && (index + 8..index + 10).all(&digit)
            && (index == 0 || !digit(index - 1))
            && bytes
                .get(index + 10)
                .is_none_or(|byte| !byte.is_ascii_digit())
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PcXml {
    Repomd,
    Repodata,
    Report,
}

fn pc_local_name(name: &str) -> String {
    name.rsplit(':').next().unwrap_or(name).to_ascii_lowercase()
}

fn pc_is_time_name(name: &str) -> bool {
    matches!(
        name,
        "date"
            | "time"
            | "timestamp"
            | "buildtime"
            | "build_time"
            | "created"
            | "creation_time"
            | "generated"
            | "generation_time"
            | "modified"
            | "modification_time"
    ) || name.contains("timestamp")
        || name.ends_with("_date")
        || name.ends_with("_time")
}

/// Pin the modelled timestamp attributes and elements
/// of one XML document. The scanner judges plausible
/// well-formed shapes and fails closed on malformed
/// markup; it rewrites only the claimed values, every
/// other byte stands. A report additionally refuses an
/// ISO timestamp shape outside the claimed positions.
/// Changelog dates in repodata are source-derived
/// inputs and stand.
fn pc_pin_xml(text: &str, epoch: u64, mode: PcXml, rel: &str) -> Result<String, String> {
    let malformed = |what: &str| format!("{rel}: malformed XML ({what}); refusing");
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut stack: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'<' {
            let end = text[index..]
                .find('<')
                .map(|offset| index + offset)
                .unwrap_or(bytes.len());
            let run = &text[index..end];
            if mode == PcXml::Report && pc_contains_timestamp_shape(run) {
                return Err(format!(
                    "{rel}: unmodelled report timestamp in text; refusing"
                ));
            }
            out.push_str(run);
            index = end;
            continue;
        }
        if text[index..].starts_with("<!--") {
            let end = text[index + 4..]
                .find("-->")
                .map(|offset| index + 4 + offset + 3)
                .ok_or_else(|| malformed("unclosed comment"))?;
            if mode == PcXml::Report && pc_contains_timestamp_shape(&text[index + 4..end - 3]) {
                return Err(format!(
                    "{rel}: unmodelled report timestamp in comment; refusing"
                ));
            }
            out.push_str(&text[index..end]);
            index = end;
            continue;
        }
        if text[index..].starts_with("<![CDATA[") {
            let end = text[index + 9..]
                .find("]]>")
                .map(|offset| index + 9 + offset + 3)
                .ok_or_else(|| malformed("unclosed CDATA"))?;
            if mode == PcXml::Report && pc_contains_timestamp_shape(&text[index + 9..end - 3]) {
                return Err(format!(
                    "{rel}: unmodelled report timestamp in CDATA; refusing"
                ));
            }
            out.push_str(&text[index..end]);
            index = end;
            continue;
        }
        if text[index..].starts_with("<?") {
            let end = text[index + 2..]
                .find("?>")
                .map(|offset| index + 2 + offset + 2)
                .ok_or_else(|| malformed("unclosed processing instruction"))?;
            if mode == PcXml::Report && pc_contains_timestamp_shape(&text[index + 2..end - 2]) {
                return Err(format!(
                    "{rel}: unmodelled report timestamp in processing \
                     instruction; refusing"
                ));
            }
            out.push_str(&text[index..end]);
            index = end;
            continue;
        }
        if text[index..].starts_with("<!") {
            let end = text[index..]
                .find('>')
                .map(|offset| index + offset + 1)
                .ok_or_else(|| malformed("unclosed declaration"))?;
            if text[index..end].contains('[') {
                return Err(format!(
                    "{rel}: unmodelled XML declaration with an internal subset; refusing"
                ));
            }
            out.push_str(&text[index..end]);
            index = end;
            continue;
        }
        if text[index..].starts_with("</") {
            let end = text[index..]
                .find('>')
                .map(|offset| index + offset + 1)
                .ok_or_else(|| malformed("unclosed closing tag"))?;
            let name = text[index + 2..end - 1].trim();
            if stack.pop().as_deref() != Some(name) {
                return Err(malformed("mismatched closing tag"));
            }
            out.push_str(&text[index..end]);
            index = end;
            continue;
        }
        // Start tag: parse the name and quoted attributes,
        // keeping value spans so unclaimed bytes stand.
        let mut cursor = index + 1;
        let name_start = cursor;
        while cursor < bytes.len()
            && (bytes[cursor].is_ascii_alphanumeric()
                || matches!(bytes[cursor], b'_' | b'-' | b'.' | b':'))
        {
            cursor += 1;
        }
        if cursor == name_start {
            return Err(malformed("tag with no name"));
        }
        let element = &text[name_start..cursor];
        let mut attrs: Vec<(String, usize, usize)> = Vec::new();
        let self_closing = loop {
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if text[cursor..].starts_with("/>") {
                cursor += 2;
                break true;
            }
            if bytes.get(cursor) == Some(&b'>') {
                cursor += 1;
                break false;
            }
            let attr_start = cursor;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric()
                    || matches!(bytes[cursor], b'_' | b'-' | b'.' | b':'))
            {
                cursor += 1;
            }
            if cursor == attr_start {
                return Err(malformed("attribute with no name"));
            }
            let attr = text[attr_start..cursor].to_owned();
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if bytes.get(cursor) != Some(&b'=') {
                return Err(malformed("attribute with no value"));
            }
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            let quote = *bytes
                .get(cursor)
                .ok_or_else(|| malformed("truncated tag"))?;
            if quote != b'"' && quote != b'\'' {
                return Err(malformed("unquoted attribute value"));
            }
            cursor += 1;
            let value_start = cursor;
            while cursor < bytes.len() && bytes[cursor] != quote {
                if bytes[cursor] == b'<' {
                    return Err(malformed("markup in attribute value"));
                }
                cursor += 1;
            }
            if cursor >= bytes.len() {
                return Err(malformed("unclosed attribute value"));
            }
            attrs.push((attr, value_start, cursor));
            cursor += 1;
        };
        let tag_end = cursor;
        let mut copied = index;
        for (attr, value_start, value_end) in &attrs {
            let value = &text[*value_start..*value_end];
            let pinned = pc_pin_xml_attr(mode, element, attr, value, epoch, rel)?;
            match pinned {
                Some(pinned) => {
                    out.push_str(&text[copied..*value_start]);
                    out.push_str(&pinned);
                    copied = *value_end;
                }
                None => {
                    if mode == PcXml::Report && pc_contains_timestamp_shape(value) {
                        return Err(format!(
                            "{rel}: unmodelled report timestamp in attribute {attr}; refusing"
                        ));
                    }
                }
            }
        }
        out.push_str(&text[copied..tag_end]);
        index = tag_end;
        if self_closing {
            continue;
        }
        // A modelled timestamp element pins its text
        // whole; nested markup there is unmodelled.
        let local = pc_local_name(element);
        let text_pin = match mode {
            PcXml::Repomd if local == "timestamp" => Some(false),
            PcXml::Repomd if local == "revision" => Some(true),
            PcXml::Repodata if local == "timestamp" => Some(false),
            PcXml::Report if pc_is_time_name(&local) => Some(false),
            _ => None,
        };
        if let Some(revision) = text_pin {
            let close = format!("</{element}");
            let close_start = text[index..]
                .find(&close)
                .map(|offset| index + offset)
                .ok_or_else(|| malformed("unclosed timestamp element"))?;
            let inner = &text[index..close_start];
            if inner.contains('<') {
                return Err(format!(
                    "{rel}: unmodelled nested markup in <{element}>; refusing"
                ));
            }
            if revision {
                // A revision pins only when it is
                // epoch-shaped; a version-shaped revision
                // is a declared input and stands.
                let trimmed = inner.trim();
                let epoch_shaped = (9..=10).contains(&trimmed.len())
                    && trimmed.bytes().all(|byte| byte.is_ascii_digit())
                    && trimmed
                        .parse::<u64>()
                        .is_ok_and(|value| (100_000_000..=4_102_444_800).contains(&value));
                if epoch_shaped {
                    out.push_str(&pc_pin_time_value(inner, epoch, rel, "revision")?);
                } else {
                    out.push_str(inner);
                }
            } else if inner.trim().is_empty() {
                out.push_str(inner);
            } else {
                out.push_str(&pc_pin_time_value(inner, epoch, rel, &local)?);
            }
            index = close_start;
        }
        stack.push(element.to_owned());
    }
    if !stack.is_empty() {
        return Err(malformed("unclosed element"));
    }
    Ok(out)
}

fn pc_pin_xml_attr(
    mode: PcXml,
    element: &str,
    attr: &str,
    value: &str,
    epoch: u64,
    rel: &str,
) -> Result<Option<String>, String> {
    let element = pc_local_name(element);
    let attr_local = pc_local_name(attr);
    let claimed = match mode {
        PcXml::Repomd => attr_local == "timestamp",
        PcXml::Repodata => {
            element != "changelog"
                && ((element == "time" && (attr_local == "file" || attr_local == "build"))
                    || ((element == "issued" || element == "updated") && attr_local == "date")
                    || attr_local == "timestamp")
        }
        PcXml::Report => {
            pc_is_time_name(&attr_local) || (pc_is_time_name(&element) && attr_local == "value")
        }
    };
    if claimed {
        Ok(Some(pc_pin_time_value(value, epoch, rel, &attr_local)?))
    } else {
        Ok(None)
    }
}

fn pc_map_lines(
    text: &str,
    mut map: impl FnMut(&str) -> Result<String, String>,
) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (body, ending) = if let Some(body) = line.strip_suffix("\r\n") {
            (body, "\r\n")
        } else if let Some(body) = line.strip_suffix('\n') {
            (body, "\n")
        } else {
            (line, "")
        };
        out.push_str(&map(body)?);
        out.push_str(ending);
    }
    Ok(out)
}

/// Pin a labelled timestamp line (`TIMESTAMP value`,
/// `date: value`, `build_time=value`), preserving the
/// label and separator. Returns `None` for another line.
fn pc_pin_labelled_line(
    line: &str,
    epoch: u64,
    rel: &str,
    labels: &[&str],
) -> Result<Option<String>, String> {
    let trimmed = line.trim_start();
    let indent = &line[..line.len() - trimmed.len()];
    let key_end = trimmed
        .find(|character: char| character.is_whitespace() || character == ':' || character == '=')
        .unwrap_or(trimmed.len());
    let key = trimmed[..key_end].to_ascii_lowercase();
    if !labels.contains(&key.as_str()) {
        return Ok(None);
    }
    let rest = &trimmed[key_end..];
    let value_start = rest
        .find(|character: char| !character.is_whitespace() && character != ':' && character != '=')
        .unwrap_or(rest.len());
    let (prefix, value) = rest.split_at(value_start);
    if value.trim().is_empty() {
        return Err(format!(
            "{rel}: labelled timestamp line with no value; refusing"
        ));
    }
    Ok(Some(format!(
        "{indent}{}{prefix}{}",
        &trimmed[..key_end],
        pc_pin_time_value(value, epoch, rel, &key)?
    )))
}

const PC_TIME_LABELS: &[&str] = &[
    "timestamp",
    "date",
    "time",
    "buildtime",
    "build_time",
    "created",
    "generated",
    "modified",
];

fn pc_pin_report(text: &str, epoch: u64, rel: &str) -> Result<String, String> {
    if text.trim_start().starts_with('<') {
        return pc_pin_xml(text, epoch, PcXml::Report, rel);
    }
    pc_map_lines(text, |line| {
        if let Some(pinned) = pc_pin_labelled_line(line, epoch, rel, PC_TIME_LABELS)? {
            return Ok(pinned);
        }
        if pc_contains_timestamp_shape(line) {
            return Err(format!(
                "{rel}: unmodelled report timestamp in text; refusing"
            ));
        }
        Ok(line.to_owned())
    })
}

/// `media.1/media`: vendor, product, medium number, and
/// a timestamp line. The timestamp line pins in its own
/// shape; another ISO timestamp shape refuses.
fn pc_pin_media(text: &str, epoch: u64, rel: &str) -> Result<String, String> {
    pc_map_lines(text, |line| {
        if let Some(pinned) = pc_pin_labelled_line(line, epoch, rel, PC_TIME_LABELS)? {
            return Ok(pinned);
        }
        let trimmed = line.trim();
        let bare_stamp = (!trimmed.is_empty()
            && trimmed.bytes().all(|byte| byte.is_ascii_digit())
            && matches!(trimmed.len(), 8 | 9..=11 | 14 | 16))
            || pc_render_iso(trimmed, {
                let (year, month, day, hour, minute, second, _) = pc_epoch_civil(epoch);
                (year, month, day, hour, minute, second)
            })
            .is_some();
        if bare_stamp {
            return pc_pin_time_value(line, epoch, rel, "media");
        }
        if pc_contains_timestamp_shape(line) {
            return Err(format!(
                "{rel}: unmodelled media timestamp in text; refusing"
            ));
        }
        Ok(line.to_owned())
    })
}

/// The medium `content` file: `KEY value` lines, of
/// which the timestamp keys pin.
fn pc_pin_content(text: &str, epoch: u64, rel: &str) -> Result<String, String> {
    pc_map_lines(text, |line| {
        if let Some(pinned) = pc_pin_labelled_line(line, epoch, rel, PC_TIME_LABELS)? {
            return Ok(pinned);
        }
        if pc_contains_timestamp_shape(line) {
            return Err(format!(
                "{rel}: unmodelled content timestamp in text; refusing"
            ));
        }
        Ok(line.to_owned())
    })
}

enum PcHasher {
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Sha224(sha2::Sha224),
    Sha256(Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
}

impl PcHasher {
    fn new(algo: PcAlgo) -> PcHasher {
        match algo {
            PcAlgo::Md5 => PcHasher::Md5(md5::Md5::new()),
            PcAlgo::Sha1 => PcHasher::Sha1(sha1::Sha1::new()),
            PcAlgo::Sha224 => PcHasher::Sha224(sha2::Sha224::new()),
            PcAlgo::Sha256 => PcHasher::Sha256(Sha256::new()),
            PcAlgo::Sha384 => PcHasher::Sha384(sha2::Sha384::new()),
            PcAlgo::Sha512 => PcHasher::Sha512(sha2::Sha512::new()),
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            PcHasher::Md5(hasher) => hasher.update(bytes),
            PcHasher::Sha1(hasher) => hasher.update(bytes),
            PcHasher::Sha224(hasher) => hasher.update(bytes),
            PcHasher::Sha256(hasher) => hasher.update(bytes),
            PcHasher::Sha384(hasher) => hasher.update(bytes),
            PcHasher::Sha512(hasher) => hasher.update(bytes),
        }
    }

    fn finalize_hex(self) -> String {
        let digest: Vec<u8> = match self {
            PcHasher::Md5(hasher) => hasher.finalize().to_vec(),
            PcHasher::Sha1(hasher) => hasher.finalize().to_vec(),
            PcHasher::Sha224(hasher) => hasher.finalize().to_vec(),
            PcHasher::Sha256(hasher) => hasher.finalize().to_vec(),
            PcHasher::Sha384(hasher) => hasher.finalize().to_vec(),
            PcHasher::Sha512(hasher) => hasher.finalize().to_vec(),
        };
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

fn pc_digest_bytes(algo: PcAlgo, bytes: &[u8]) -> String {
    let mut hasher = PcHasher::new(algo);
    hasher.update(bytes);
    hasher.finalize_hex()
}

/// Stream a file, applying iso date patches when given,
/// into a sink. Bounded memory at any image size.
fn pc_stream_patched(
    path: &Path,
    patches: Option<&BTreeMap<u64, Vec<u8>>>,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let mut file =
        std::fs::File::open(path).map_err(|error| io_error("cannot open", path, &error))?;
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut offset = 0u64;
    let mut pending: Vec<(&u64, &Vec<u8>)> = patches
        .map(|patches| patches.iter().collect())
        .unwrap_or_default();
    pending.reverse();
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| io_error("cannot read", path, &error))?;
        if read == 0 {
            break;
        }
        let chunk = &mut buffer[..read];
        let chunk_end = offset + read as u64;
        while let Some((patch_offset, patch)) = pending.last() {
            let patch_end = *patch_offset + patch.len() as u64;
            if patch_end <= offset {
                pending.pop();
                continue;
            }
            if **patch_offset >= chunk_end {
                break;
            }
            let start = patch_offset.saturating_sub(offset) as usize;
            let skip = offset.saturating_sub(**patch_offset) as usize;
            let take = (patch.len() - skip).min(read - start);
            chunk[start..start + take].copy_from_slice(&patch[skip..skip + take]);
            if patch_end <= chunk_end {
                pending.pop();
            } else {
                break;
            }
        }
        sink(chunk)?;
        offset = chunk_end;
    }
    Ok(())
}

fn pc_final_digest(
    file: &PcFile,
    algo: PcAlgo,
    rewrites: &BTreeMap<PathBuf, PcRewrite>,
) -> Result<String, String> {
    match rewrites.get(&file.path) {
        Some(PcRewrite::Bytes(bytes)) => Ok(pc_digest_bytes(algo, bytes)),
        Some(PcRewrite::Iso(patches)) => {
            let mut hasher = PcHasher::new(algo);
            pc_stream_patched(&file.path, Some(patches), &mut |chunk| {
                hasher.update(chunk);
                Ok(())
            })?;
            Ok(hasher.finalize_hex())
        }
        None => {
            let mut hasher = PcHasher::new(algo);
            pc_stream_patched(&file.path, None, &mut |chunk| {
                hasher.update(chunk);
                Ok(())
            })?;
            Ok(hasher.finalize_hex())
        }
    }
}

fn pc_final_size(file: &PcFile, rewrites: &BTreeMap<PathBuf, PcRewrite>) -> Result<u64, String> {
    match rewrites.get(&file.path) {
        Some(PcRewrite::Bytes(bytes)) => Ok(bytes.len() as u64),
        _ => std::fs::metadata(&file.path)
            .map(|metadata| metadata.len())
            .map_err(|error| io_error("cannot stat", &file.path, &error)),
    }
}

/// Decompress a gzip file whole under the modelled
/// bound, judging every member header. Returns the open
/// bytes and whether the file already is the canonical
/// single member (epoch header mtime, no name, comment,
/// or extra field) the pin would write.
fn pc_gzip_open(bytes: &[u8], rel: &str, epoch: u64) -> Result<(Vec<u8>, bool), String> {
    let mut remaining = bytes;
    let mut open = Vec::new();
    let mut canonical = true;
    let mut members = 0usize;
    while !remaining.is_empty() {
        members += 1;
        if members > 4096 {
            return Err(format!(
                "{rel}: gzip member count exceeds the 4096 bound; refusing"
            ));
        }
        if remaining.len() < 18
            || remaining[0] != 0x1f
            || remaining[1] != 0x8b
            || remaining[2] != 8
            || remaining[3] & 0xe0 != 0
        {
            return Err(format!("{rel}: unmodelled gzip header shape; refusing"));
        }
        let mtime = u32::from_le_bytes(
            remaining[4..8]
                .try_into()
                .map_err(|_| format!("{rel}: unmodelled gzip header shape; refusing"))?,
        );
        canonical &= remaining[3] == 0
            && u64::from(mtime) == epoch
            && remaining[8] == 0
            && remaining[9] == 255;
        let mut decoder = flate2::bufread::GzDecoder::new(remaining);
        let allowance = PC_MODELLED_BOUND + 1 - open.len() as u64;
        decoder
            .by_ref()
            .take(allowance)
            .read_to_end(&mut open)
            .map_err(|error| format!("{rel}: malformed gzip member: {error}; refusing"))?;
        if open.len() as u64 > PC_MODELLED_BOUND {
            return Err(format!(
                "{rel}: expanded gzip exceeds the {PC_MODELLED_BOUND} byte bound; refusing"
            ));
        }
        remaining = decoder.into_inner();
    }
    if members == 0 {
        return Err(format!("{rel}: empty gzip file; refusing"));
    }
    Ok((open, canonical && members == 1))
}

/// The pinned gzip bytes: the original when it already
/// is canonical and its content stands, otherwise one
/// deterministic member (epoch header mtime, no name or
/// comment) at the default compression level.
fn pc_gzip_pinned(
    original: &[u8],
    pinned_open: &[u8],
    canonical: bool,
    epoch: u64,
    open_changed: bool,
    rel: &str,
) -> Result<Vec<u8>, String> {
    if canonical && !open_changed {
        return Ok(original.to_vec());
    }
    let mut encoder = flate2::GzBuilder::new()
        .mtime(epoch.min(u64::from(u32::MAX)) as u32)
        .write(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(pinned_open)
        .map_err(|error| format!("{rel}: cannot recompress gzip member: {error}; refusing"))?;
    encoder
        .finish()
        .map_err(|error| format!("{rel}: cannot recompress gzip member: {error}; refusing"))
}

fn pc_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve a name a checksum or repomd entry carries to
/// a collected tree file: relative to the naming file's
/// directory, by basename beside it, or by tree-relative
/// path.
fn pc_resolve_named<'a>(naming: &PcFile, name: &str, files: &'a [PcFile]) -> Option<&'a PcFile> {
    if name.contains("://") {
        return None;
    }
    let dir = naming.path.parent().unwrap_or(Path::new("."));
    let basename = name.rsplit('/').next().unwrap_or(name);
    for candidate in [
        pc_normalize_path(&dir.join(name)),
        pc_normalize_path(&dir.join(basename)),
    ] {
        if let Some(file) = files
            .iter()
            .find(|file| pc_normalize_path(&file.path) == candidate)
        {
            return Some(file);
        }
    }
    let suffix = format!("/{name}");
    let mut matches = files
        .iter()
        .filter(|file| file.rel == name || file.rel.ends_with(&suffix));
    match (matches.next(), matches.next()) {
        (Some(file), None) => Some(file),
        _ => None,
    }
}

/// Find `needle` in XML text outside comments, CDATA
/// sections, and processing instructions: a shape
/// embedded in a comment is a judged position, never
/// a rewrite target. Returns the byte offset.
fn pc_find_outside_markup(text: &str, needle: &str) -> Option<usize> {
    let mut cursor = 0usize;
    loop {
        let found = text[cursor..].find(needle).map(|offset| cursor + offset)?;
        // Walk markup from the cursor to the match,
        // skipping comment/CDATA/PI spans whole.
        let mut at = cursor;
        let mut inside = false;
        while at < found {
            let rest = &text[at..];
            let span = if rest.starts_with("<!--") {
                rest.find("-->").map(|end| end + 3)
            } else if rest.starts_with("<![CDATA[") {
                rest.find("]]>").map(|end| end + 3)
            } else if rest.starts_with("<?") {
                rest.find("?>").map(|end| end + 2)
            } else {
                None
            };
            match span {
                Some(len) if at + len > found => {
                    inside = true;
                    at += len;
                    break;
                }
                Some(len) => at += len,
                None => {
                    at += rest.find('<').filter(|offset| *offset > 0).unwrap_or(1);
                }
            }
        }
        if !inside {
            return Some(found);
        }
        cursor = at.max(found + needle.len());
        if cursor >= text.len() {
            return None;
        }
    }
}

/// Decode a repomd href for tree resolution:
/// percent-encoding and the XML entities (named and
/// numeric) decode to the name they spell. `None`
/// for a malformed encoding, which the caller
/// refuses when it names a tree shape.
fn pc_decode_href(href: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(href.len());
    let raw = href.as_bytes();
    let mut at = 0usize;
    while at < raw.len() {
        match raw[at] {
            b'%' => {
                let hex = href.get(at + 1..at + 3)?;
                bytes.push(u8::from_str_radix(hex, 16).ok()?);
                at += 3;
            }
            b'&' => {
                let end = href[at..].find(';').map(|offset| at + offset)?;
                let entity = &href[at + 1..end];
                let decoded = match entity {
                    "amp" => "&".to_owned(),
                    "lt" => "<".to_owned(),
                    "gt" => ">".to_owned(),
                    "quot" => "\"".to_owned(),
                    "apos" => "'".to_owned(),
                    _ => {
                        let code = if let Some(hex) = entity.strip_prefix("#x") {
                            u32::from_str_radix(hex, 16).ok()?
                        } else {
                            entity.strip_prefix('#')?.parse().ok()?
                        };
                        char::from_u32(code)?.to_string()
                    }
                };
                bytes.extend_from_slice(decoded.as_bytes());
                at = end + 1;
            }
            byte => {
                bytes.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(bytes).ok()
}

/// End of the comment/CDATA/PI span containing `pos`,
/// or `None` when `pos` is outside markup or the
/// span is unterminated (unclosed markup is refused
/// before attribute judging runs).
fn pc_markup_span_end(text: &str, pos: usize) -> Option<usize> {
    let mut at = 0usize;
    while let Some(open) = text[at..].find("<").map(|offset| at + offset) {
        if open > pos {
            return None;
        }
        let rest = &text[open..];
        let span = if rest.starts_with("<!--") {
            rest.find("-->").map(|end| end + 3)
        } else if rest.starts_with("<![CDATA[") {
            rest.find("]]>").map(|end| end + 3)
        } else if rest.starts_with("<?") {
            rest.find("?>").map(|end| end + 2)
        } else {
            None
        };
        match span {
            Some(len) if open + len > pos => return Some(open + len),
            Some(len) => at = open + len,
            None => at = open + 1,
        }
        if at > pos {
            return None;
        }
    }
    None
}

/// One attribute value of an XML block, judged at a
/// real attribute position (whitespace before the
/// name, outside comments), never a comment-embedded
/// or suffix-matched shape. Any whitespace spelling
/// around the `=` (space, tab, newline) and an
/// uppercase attribute spelling judge as the same
/// attribute instead of standing stale.
fn pc_xml_attr(block: &str, attr: &str) -> Option<String> {
    let lower = block.to_ascii_lowercase();
    let needle = attr.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(found) = lower[cursor..].find(&needle).map(|offset| cursor + offset) {
        // A candidate inside a comment/CDATA/PI is a
        // judged position, never a rewrite target: the
        // first outside-markup occurrence of this exact
        // spelling decides.
        let exact = &block[found..found + needle.len()];
        match pc_find_outside_markup(&block[cursor..], exact).map(|offset| cursor + offset) {
            Some(outside) if outside == found => {}
            Some(outside) => {
                cursor = outside;
                continue;
            }
            // Only a decoy in this spelling: skip the
            // whole markup span holding it (a second
            // decoy in another case inside the same span
            // is still a decoy), then keep searching; a
            // later candidate may be the real attribute.
            None => {
                cursor = pc_markup_span_end(block, found).unwrap_or(found + needle.len());
                continue;
            }
        }
        cursor = found + needle.len();
        let before = block[..found].chars().next_back();
        if !before.is_some_and(|c| c.is_whitespace()) {
            continue;
        }
        let rest = block[found + needle.len()..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let mut chars = rest.chars();
        let Some(quote @ ('"' | '\'')) = chars.next() else {
            continue;
        };
        let value = chars.as_str();
        if let Some(close) = value.find(quote) {
            return Some(value[..close].to_owned());
        }
        return None;
    }
    None
}

/// Regenerate the checksum/size records of every repomd
/// data entry naming a tree file, over its pinned
/// bytes. An entry naming no tree file stands (its
/// timestamp already pinned); an unmodelled checksum
/// type on a named entry refuses.
fn pc_repomd_data_updates(
    text: &str,
    repomd: &PcFile,
    files: &[PcFile],
    rewrites: &BTreeMap<PathBuf, PcRewrite>,
    open_bytes: &BTreeMap<PathBuf, Vec<u8>>,
) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while let Some(found) = pc_find_outside_markup(&text[cursor..], "<data") {
        let start = cursor + found;
        let after = text[start + 5..].chars().next();
        if !after.is_some_and(|character| character.is_whitespace() || character == '>') {
            out.push_str(&text[cursor..start + 5]);
            cursor = start + 5;
            continue;
        }
        let end = pc_find_outside_markup(&text[start..], "</data>")
            .map(|offset| start + offset + "</data>".len())
            .ok_or_else(|| format!("{}: malformed repomd data entry; refusing", repomd.rel))?;
        let block = &text[start..end];
        let href = pc_xml_attr(block, "href");
        // An encoded href resolves by the name it
        // spells; a malformed encoding naming a tree
        // shape refuses instead of standing stale.
        let target = match href.as_deref() {
            None => None,
            Some(href) => match pc_decode_href(href) {
                Some(decoded) => pc_resolve_named(repomd, &decoded, files),
                None if href.contains("repodata")
                    || ["repomd", "primary", "filelists", "other", "updateinfo"]
                        .iter()
                        .any(|stem| href.contains(stem)) =>
                {
                    return Err(format!(
                        "{}: unmodelled encoded repomd href {href:?}; refusing",
                        repomd.rel
                    ));
                }
                // A malformed encoding naming no tree
                // shape stands as an external entry.
                None => None,
            },
        };
        out.push_str(&text[cursor..start]);
        match target {
            None => out.push_str(block),
            Some(target) => {
                let mut updated = block.to_owned();
                for (element, open) in [("checksum", false), ("open-checksum", true)] {
                    updated = pc_repomd_checksum_element(
                        &updated, element, open, repomd, target, rewrites, open_bytes,
                    )?;
                }
                for (element, open) in [("size", false), ("open-size", true)] {
                    let size = if open {
                        match open_bytes.get(&target.path) {
                            Some(bytes) => bytes.len() as u64,
                            None => pc_final_size(target, rewrites)?,
                        }
                    } else {
                        pc_final_size(target, rewrites)?
                    };
                    updated =
                        pc_replace_element_text(&updated, element, &size.to_string(), repomd)?;
                }
                out.push_str(&updated);
            }
        }
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    Ok(out)
}

fn pc_replace_element_text(
    block: &str,
    element: &str,
    value: &str,
    repomd: &PcFile,
) -> Result<String, String> {
    let open = format!("<{element}");
    let Some(start) = pc_find_outside_markup(block, &open).filter(|start| {
        block[start + open.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_whitespace() || c == '>' || c == '/')
    }) else {
        return Ok(block.to_owned());
    };
    let tag_end = block[start..]
        .find('>')
        .map(|offset| start + offset + 1)
        .ok_or_else(|| format!("{}: malformed repomd <{element}>; refusing", repomd.rel))?;
    if block[start..tag_end].ends_with("/>") {
        return Err(format!(
            "{}: unmodelled empty repomd <{element}/>; refusing",
            repomd.rel
        ));
    }
    let close = format!("</{element}>");
    let close_start = pc_find_outside_markup(&block[tag_end..], &close)
        .map(|offset| tag_end + offset)
        .ok_or_else(|| format!("{}: malformed repomd <{element}>; refusing", repomd.rel))?;
    Ok(format!(
        "{}{}{}",
        &block[..tag_end],
        value,
        &block[close_start..]
    ))
}

fn pc_repomd_checksum_element(
    block: &str,
    element: &str,
    open: bool,
    repomd: &PcFile,
    target: &PcFile,
    rewrites: &BTreeMap<PathBuf, PcRewrite>,
    open_bytes: &BTreeMap<PathBuf, Vec<u8>>,
) -> Result<String, String> {
    let needle = format!("<{element}");
    let Some(start) = pc_find_outside_markup(block, &needle).filter(|start| {
        block[start + needle.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_whitespace() || c == '>' || c == '/')
    }) else {
        return Ok(block.to_owned());
    };
    let tag_end = block[start..]
        .find('>')
        .map(|offset| start + offset)
        .ok_or_else(|| format!("{}: malformed repomd <{element}>; refusing", repomd.rel))?;
    let tag = &block[start..tag_end];
    let algo_name = pc_xml_attr(tag, "type");
    let algo = algo_name
        .as_deref()
        .and_then(PcAlgo::from_name)
        .ok_or_else(|| {
            format!(
                "{}: unmodelled repomd checksum type {:?}; refusing",
                repomd.rel, algo_name
            )
        })?;
    let digest = if open {
        match open_bytes.get(&target.path) {
            Some(bytes) => pc_digest_bytes(algo, bytes),
            None => pc_final_digest(target, algo, rewrites)?,
        }
    } else {
        pc_final_digest(target, algo, rewrites)?
    };
    pc_replace_element_text(block, element, &digest, repomd)
}

/// Judge an unmodelled-algorithm checksum record: it
/// cannot regenerate, so a stem or line naming a
/// modelled or rewritten file refuses by name; a
/// record naming only plain unchanged bytes stands.
fn pc_judge_unmodelled_checksum(
    file: &PcFile,
    files: &[PcFile],
    rewrites: &BTreeMap<PathBuf, PcRewrite>,
) -> Result<(), String> {
    let name = file
        .path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = match checksum_record_name(&name) {
        Some(ChecksumRecordName::Unmodelled { stem }) => stem,
        _ => None,
    };
    let dir = file.path.parent().unwrap_or(Path::new("."));
    let stem_modelled = stem.as_deref().is_some_and(|stem| {
        files.iter().any(|candidate| {
            candidate.path == dir.join(stem)
                && candidate.path != file.path
                && (candidate.kind != PcKind::Plain || rewrites.contains_key(&candidate.path))
        }) || checksum_record_name(stem).is_some()
    });
    let bytes = pc_read_bounded(&file.path, &file.rel)?;
    let modelled_names: Vec<String> = files
        .iter()
        .filter(|candidate| {
            candidate.kind != PcKind::Plain || rewrites.contains_key(&candidate.path)
        })
        .filter_map(|candidate| {
            candidate
                .path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .collect();
    let names_modelled = modelled_names.iter().any(|modelled| {
        bytes
            .windows(modelled.len())
            .any(|window| window == modelled.as_bytes())
    });
    if stem_modelled || names_modelled {
        return Err(format!(
            "{}: unmodelled checksum algorithm naming a pinned file; \
             refusing instead of travelling stale",
            file.rel
        ));
    }
    Ok(())
}

/// Regenerate a checksum record's lines naming a
/// modelled or rewritten file, including another
/// checksum record (the iteration in the tree pin
/// settles chains). Modelled shapes: the
/// `sha256sum` line, the BSD line, a `name: digest`
/// line, and a bare digest beside its file; an
/// inferred-algorithm sums record (`checksums.txt`)
/// reads each line's algorithm from its digest
/// length. An unmodelled line naming a pinned file,
/// a bare digest in a sums record beside modelled
/// files, and a line naming a missing modelled file
/// refuse; a record naming only plain unchanged
/// files stands.
fn pc_pin_checksum(
    text: &str,
    file: &PcFile,
    algo: Option<PcAlgo>,
    files: &[PcFile],
    rewrites: &BTreeMap<PathBuf, PcRewrite>,
) -> Result<Vec<u8>, String> {
    let name = file
        .path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = match checksum_record_name(&name) {
        Some(ChecksumRecordName::Modelled { stem, .. }) => stem,
        _ => Some(name.clone()),
    };
    let dir = file.path.parent().unwrap_or(Path::new("."));
    let stem_target = stem.as_deref().and_then(|stem| {
        files
            .iter()
            .find(|candidate| candidate.path == dir.join(stem) && candidate.path != file.path)
            .or_else(|| {
                let prefix = format!("{stem}.");
                let mut matches = files.iter().filter(|candidate| {
                    candidate.path != file.path
                        && candidate.path.parent() == Some(dir)
                        && candidate.path.file_name().is_some_and(|candidate| {
                            candidate.to_string_lossy().starts_with(&prefix)
                        })
                        && candidate.kind != PcKind::Plain
                        && !matches!(candidate.kind, PcKind::Checksum(_))
                });
                match (matches.next(), matches.next()) {
                    (Some(candidate), None) => Some(candidate),
                    _ => None,
                }
            })
    });
    let stem_modelled = stem_target.is_some_and(|target| target.kind != PcKind::Plain);
    let modelled_names: Vec<String> = files
        .iter()
        .filter(|candidate| candidate.kind != PcKind::Plain)
        .filter_map(|candidate| {
            candidate
                .path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .collect();
    let any_modelled = files.iter().any(|candidate| {
        candidate.path != file.path
            && (candidate.kind != PcKind::Plain || rewrites.contains_key(&candidate.path))
    });
    let hex_algo = |value: &str| -> Option<PcAlgo> {
        if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        match algo {
            Some(algo) if value.len() == algo.digest_len() => Some(algo),
            Some(_) => None,
            None => PcAlgo::from_digest_len(value.len()),
        }
    };
    let pinned = pc_map_lines(text, |line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(line.to_owned());
        }
        // Bare digest beside its file.
        if let Some(line_algo) = hex_algo(trimmed) {
            return match stem_target {
                Some(target)
                    if target.kind != PcKind::Plain || rewrites.contains_key(&target.path) =>
                {
                    Ok(line.replacen(trimmed, &pc_final_digest(target, line_algo, rewrites)?, 1))
                }
                Some(_) => Ok(line.to_owned()),
                None if stem.is_none() && any_modelled => Err(format!(
                    "{}: bare digest in a sums record beside a pinned \
                     file cannot be judged; refusing",
                    file.rel
                )),
                None if stem.as_deref().is_some_and(|stem| stem.contains('.')) => Err(format!(
                    "{}: checksum for missing modelled file {}; refusing",
                    file.rel,
                    stem.as_deref().unwrap_or_default()
                )),
                None => Ok(line.to_owned()),
            };
        }
        // BSD shape: SHA256 (name) = digest.
        let bsd = (|| {
            let open = trimmed.find(" (")?;
            let close = trimmed.find(") = ")?;
            let digest = trimmed[close + 4..].trim();
            let line_algo = PcAlgo::from_name(&trimmed[..open])?;
            if algo.is_none_or(|want| want == line_algo)
                && digest.len() == line_algo.digest_len()
                && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                Some((
                    digest.to_owned(),
                    trimmed[open + 2..close].to_owned(),
                    line_algo,
                ))
            } else {
                None
            }
        })();
        // sha256sum shape: digest, separator, name.
        let standard = (|| {
            let (digest, rest) = trimmed.split_once(char::is_whitespace)?;
            let name = rest
                .trim_start()
                .strip_prefix('*')
                .unwrap_or(rest.trim_start());
            let line_algo = hex_algo(digest)?;
            if name.is_empty() {
                return None;
            }
            Some((digest.to_owned(), name.trim().to_owned(), line_algo))
        })();
        // name: digest shape.
        let colon = (|| {
            let (name, digest) = trimmed.rsplit_once(": ")?;
            let line_algo = hex_algo(digest.trim())?;
            Some((digest.trim().to_owned(), name.trim().to_owned(), line_algo))
        })();
        match bsd.or(standard).or(colon) {
            Some((digest, named, line_algo)) => match pc_resolve_named(file, &named, files) {
                Some(target)
                    if target.kind != PcKind::Plain || rewrites.contains_key(&target.path) =>
                {
                    Ok(line.replacen(&digest, &pc_final_digest(target, line_algo, rewrites)?, 1))
                }
                Some(_) => Ok(line.to_owned()),
                None if stem_modelled
                    || modelled_names
                        .iter()
                        .any(|modelled| named.rsplit('/').next() == Some(modelled))
                    || checksum_record_name(named.rsplit('/').next().unwrap_or(&named))
                        .is_some_and(|record| match record {
                            ChecksumRecordName::Modelled { stem, .. }
                            | ChecksumRecordName::Unmodelled { stem } => {
                                stem.is_none()
                                    || stem.as_deref().is_some_and(|stem| {
                                        modelled_names.iter().any(|modelled| modelled == stem)
                                    })
                            }
                        }) =>
                {
                    Err(format!(
                        "{}: checksum names missing modelled file {named}; refusing",
                        file.rel
                    ))
                }
                None => Ok(line.to_owned()),
            },
            None => {
                if stem_modelled
                    || modelled_names
                        .iter()
                        .any(|modelled| line.contains(modelled.as_str()))
                {
                    Err(format!(
                        "{}: unmodelled checksum format naming a pinned file; refusing",
                        file.rel
                    ))
                } else {
                    Ok(line.to_owned())
                }
            }
        }
    })?;
    Ok(pinned.into_bytes())
}

/// Publish bytes atomically at `path`, preserving its
/// mode and handing it to the operation identity.
fn pc_write_atomic_mode(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<(), String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let (tmp, mut file) = exclusive_temp_file(dir, "write")
        .map_err(|error| io_error("cannot write", path, &error))?;
    let mut tmp = TempFile::new(tmp);
    let write = (|| -> Result<(), String> {
        file.write_all(bytes)
            .map_err(|error| io_error("cannot write", tmp.path(), &error))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(|error| io_error("cannot write", tmp.path(), &error))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        file.sync_all()
            .map_err(|error| io_error("cannot write", tmp.path(), &error))?;
        drop(file);
        Ok(())
    })();
    write?;
    let published = publish_temp(tmp.path(), path, owner);
    if published.is_ok() {
        tmp.disarm();
    }
    published
}

/// Publish the patched iso atomically: stream the
/// original through the date patches into a same-dir
/// temporary, mode preserved, then rename.
fn pc_publish_iso(
    path: &Path,
    patches: &BTreeMap<u64, Vec<u8>>,
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<(), String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let (tmp, mut file) = exclusive_temp_file(dir, "write")
        .map_err(|error| io_error("cannot write", path, &error))?;
    let mut tmp = TempFile::new(tmp);
    let write = (|| -> Result<(), String> {
        pc_stream_patched(path, Some(patches), &mut |chunk| {
            file.write_all(chunk)
                .map_err(|error| io_error("cannot write", tmp.path(), &error))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(|error| io_error("cannot write", tmp.path(), &error))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        file.sync_all()
            .map_err(|error| io_error("cannot write", tmp.path(), &error))?;
        drop(file);
        Ok(())
    })();
    write?;
    let published = publish_temp(tmp.path(), path, owner);
    if published.is_ok() {
        tmp.disarm();
    }
    published
}

fn pc_iso_patch(
    patches: &mut BTreeMap<u64, Vec<u8>>,
    offset: u64,
    bytes: &[u8],
    rel: &str,
) -> Result<(), String> {
    if patches.len() >= PC_ISO_PATCH_BOUND {
        return Err(format!(
            "{rel}: iso date patches exceed the {PC_ISO_PATCH_BOUND} bound; refusing"
        ));
    }
    match patches.get(&offset) {
        Some(existing) if existing.as_slice() != bytes => Err(format!(
            "{rel}: conflicting iso date patches at {offset}; refusing"
        )),
        Some(_) => Ok(()),
        None => {
            patches.insert(offset, bytes.to_vec());
            Ok(())
        }
    }
}

fn pc_iso_field<'a, const N: usize>(
    bytes: &'a [u8],
    rel: &str,
    what: &str,
) -> Result<&'a [u8; N], String> {
    bytes.try_into().map_err(|_| {
        format!(
            "{rel}: unmodelled iso {what} (field length {} != {N}); refusing",
            bytes.len()
        )
    })
}

fn pc_iso_both32(bytes: &[u8], rel: &str, what: &str) -> Result<u32, String> {
    let bytes: &[u8; 8] = pc_iso_field(bytes, rel, what)?;
    let little = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let big = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if little != big {
        return Err(format!(
            "{rel}: unmodelled iso {what} (both-endian halves disagree); refusing"
        ));
    }
    Ok(little)
}

fn pc_iso_both16(bytes: &[u8], rel: &str, what: &str) -> Result<u16, String> {
    let bytes: &[u8; 4] = pc_iso_field(bytes, rel, what)?;
    let little = u16::from_le_bytes([bytes[0], bytes[1]]);
    let big = u16::from_be_bytes([bytes[2], bytes[3]]);
    if little != big {
        return Err(format!(
            "{rel}: unmodelled iso {what} (both-endian halves disagree); refusing"
        ));
    }
    Ok(little)
}

/// Parse one iso directory record: pin its date and any
/// Rock Ridge TF timestamps in its system use area,
/// queue subdirectories and CE continuation areas, and
/// judge the extent shape. The record bytes are the
/// record alone; `absolute` is its file offset.
#[allow(clippy::too_many_arguments)]
fn pc_iso_record(
    record: &[u8],
    absolute: u64,
    rel: &str,
    file_len: u64,
    record_date: &[u8; 7],
    descriptor_date: &[u8; 17],
    patches: &mut BTreeMap<u64, Vec<u8>>,
    dirs: &mut Vec<(u32, u32)>,
    continuations: &mut Vec<(u64, u64)>,
    queue_directory: bool,
) -> Result<(), String> {
    if record.len() < 34 || usize::from(record[0]) != record.len() {
        return Err(format!("{rel}: unmodelled iso directory record; refusing"));
    }
    let extent = pc_iso_both32(&record[2..10], rel, "record extent")?;
    let size = pc_iso_both32(&record[10..18], rel, "record size")?;
    pc_iso_both16(&record[28..32], rel, "record volume sequence")?;
    if record[26] != 0 || record[27] != 0 {
        return Err(format!("{rel}: unmodelled interleaved iso file; refusing"));
    }
    let name_len = usize::from(record[32]);
    if name_len == 0 || 33 + name_len > record.len() {
        return Err(format!("{rel}: unmodelled iso record name; refusing"));
    }
    let name = &record[33..33 + name_len];
    pc_iso_patch(patches, absolute + 18, record_date, rel)?;
    let flags = record[25];
    if flags & 0b0000_0010 != 0 {
        if size == 0 || size % 2048 != 0 {
            return Err(format!(
                "{rel}: unmodelled iso directory size {size}; refusing"
            ));
        }
        if u64::from(extent) * 2048 + u64::from(size) > file_len {
            return Err(format!("{rel}: truncated iso directory; refusing"));
        }
        if queue_directory || (name != [0] && name != [1]) {
            dirs.push((extent, size));
        }
    } else if size > 0 && u64::from(extent) * 2048 + u64::from(size) > file_len {
        return Err(format!("{rel}: truncated iso file extent; refusing"));
    }
    let system_use = 33 + name_len + usize::from(name_len % 2 == 0);
    if system_use < record.len() {
        pc_iso_system_use(
            &record[system_use..],
            absolute + system_use as u64,
            rel,
            record_date,
            descriptor_date,
            patches,
            continuations,
        )?;
    }
    Ok(())
}

/// Parse a Rock Ridge system use area: TF timestamps
/// pin, CE continuation areas queue, every other entry
/// skips by its declared length. Malformed entry shape
/// refuses instead of guessing where timestamps hide.
fn pc_iso_system_use(
    area: &[u8],
    absolute: u64,
    rel: &str,
    record_date: &[u8; 7],
    descriptor_date: &[u8; 17],
    patches: &mut BTreeMap<u64, Vec<u8>>,
    continuations: &mut Vec<(u64, u64)>,
) -> Result<(), String> {
    let mut cursor = 0usize;
    while cursor < area.len() {
        if area[cursor..].iter().all(|byte| *byte == 0) {
            break;
        }
        if area.len() - cursor < 4 {
            return Err(format!("{rel}: unmodelled iso system use area; refusing"));
        }
        let signature = &area[cursor..cursor + 2];
        let entry_len = usize::from(area[cursor + 2]);
        if entry_len < 4 || cursor + entry_len > area.len() {
            return Err(format!("{rel}: unmodelled iso system use entry; refusing"));
        }
        let entry = &area[cursor..cursor + entry_len];
        match signature {
            b"ST" => break,
            b"TF" => {
                if entry[3] != 1 || entry_len < 5 {
                    return Err(format!("{rel}: unmodelled Rock Ridge TF entry; refusing"));
                }
                let flags = entry[4];
                let count = (0..7).filter(|bit| flags & (1 << bit) != 0).count();
                let stamp_len = if flags & 0x80 != 0 { 17 } else { 7 };
                if entry_len != 5 + count * stamp_len {
                    return Err(format!("{rel}: unmodelled Rock Ridge TF entry; refusing"));
                }
                for index in 0..count {
                    let offset = absolute + (cursor + 5 + index * stamp_len) as u64;
                    if stamp_len == 17 {
                        pc_iso_patch(patches, offset, descriptor_date, rel)?;
                    } else {
                        pc_iso_patch(patches, offset, record_date, rel)?;
                    }
                }
            }
            b"CE" => {
                if entry[3] != 1 || entry_len != 28 {
                    return Err(format!("{rel}: unmodelled Rock Ridge CE entry; refusing"));
                }
                let block = pc_iso_both32(&entry[4..12], rel, "CE block")?;
                let offset = pc_iso_both32(&entry[12..20], rel, "CE offset")?;
                let length = pc_iso_both32(&entry[20..28], rel, "CE length")?;
                continuations.push((
                    u64::from(block) * 2048 + u64::from(offset),
                    u64::from(length),
                ));
            }
            _ => {}
        }
        cursor += entry_len;
    }
    Ok(())
}

/// Pin an iso image's internal dates: primary and
/// supplementary (Joliet) volume descriptor creation,
/// modification, expiration, and effective dates (an
/// unspecified expiration/effective field stands),
/// every directory record date in both trees, and Rock
/// Ridge TF timestamps including CE continuation areas.
/// A boot descriptor or descriptor application data
/// carrying a timestamp shape (or a nonzero boot
/// system-use tail) refuses as unmodelled.
/// Descriptor and record shape judges whole: bad magic,
/// a truncated image, an unmodelled descriptor (UDF
/// recognition included), or a malformed record refuses
/// by name. Returns the date patches by file offset;
/// the caller streams the patched image out atomically.
/// Judge an unmodelled iso descriptor region (boot
/// record, application use) for a timestamp shape:
/// an ISO date or a compact descriptor datetime
/// refuses by name instead of carrying verbatim.
fn pc_iso_judge_dates(bytes: &[u8], rel: &str, what: &str) -> Result<(), String> {
    let text = String::from_utf8_lossy(bytes);
    let compact = text.as_bytes().windows(14).any(|window| {
        window.iter().all(|byte| byte.is_ascii_digit())
            && (window.starts_with(b"19") || window.starts_with(b"20"))
            && pc_valid_components(
                std::str::from_utf8(&window[4..6])
                    .unwrap_or("99")
                    .parse()
                    .unwrap_or(99),
                std::str::from_utf8(&window[6..8])
                    .unwrap_or("99")
                    .parse()
                    .unwrap_or(99),
                std::str::from_utf8(&window[8..10])
                    .unwrap_or("99")
                    .parse()
                    .unwrap_or(99),
                std::str::from_utf8(&window[10..12])
                    .unwrap_or("99")
                    .parse()
                    .unwrap_or(99),
                std::str::from_utf8(&window[12..14])
                    .unwrap_or("99")
                    .parse()
                    .unwrap_or(99),
            )
    });
    // A compact calendar date and a bounded epoch
    // second, each standing as its own token, are the
    // same stamp in a shorter spelling.
    let bytes = text.as_bytes();
    let token = |start: usize, len: usize| {
        (start == 0 || !bytes[start - 1].is_ascii_digit())
            && bytes
                .get(start + len)
                .is_none_or(|byte| !byte.is_ascii_digit())
    };
    let short_date = bytes.windows(8).enumerate().any(|(start, window)| {
        window.iter().all(|byte| byte.is_ascii_digit())
            && (window.starts_with(b"19") || window.starts_with(b"20"))
            && token(start, 8)
            && pc_valid_components(
                std::str::from_utf8(&window[4..6])
                    .unwrap_or("99")
                    .parse()
                    .unwrap_or(99),
                std::str::from_utf8(&window[6..8])
                    .unwrap_or("99")
                    .parse()
                    .unwrap_or(99),
                0,
                0,
                0,
            )
    });
    let epoch_text = bytes.windows(10).enumerate().any(|(start, window)| {
        window.iter().all(|byte| byte.is_ascii_digit())
            && token(start, 10)
            && std::str::from_utf8(window)
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|value| (1_000_000_000..=4_102_444_800).contains(&value))
    });
    if compact || short_date || epoch_text || pc_contains_timestamp_shape(&text) {
        return Err(format!("{rel}: unmodelled iso {what} timestamp; refusing"));
    }
    Ok(())
}

fn pc_pin_iso(path: &Path, rel: &str, epoch: u64) -> Result<BTreeMap<u64, Vec<u8>>, String> {
    use std::io::{Seek, SeekFrom};
    let (year, month, day, hour, minute, second, _) = pc_epoch_civil(epoch);
    if !(1900..=2155).contains(&year) {
        return Err(format!(
            "{rel}: epoch year {year} is outside the iso date range; refusing"
        ));
    }
    let record_date: [u8; 7] = [
        (year - 1900) as u8,
        month as u8,
        day as u8,
        hour as u8,
        minute as u8,
        second as u8,
        0,
    ];
    let mut descriptor_date = [0u8; 17];
    descriptor_date[..16].copy_from_slice(
        format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}00").as_bytes(),
    );
    let mut file =
        std::fs::File::open(path).map_err(|error| io_error("cannot open", path, &error))?;
    let file_len = file
        .metadata()
        .map_err(|error| io_error("cannot stat", path, &error))?
        .len();
    if file_len < 19 * 2048 || file_len % 2048 != 0 {
        return Err(format!(
            "{rel}: unmodelled iso shape (truncated or not sector-sized); refusing"
        ));
    }
    let sectors = file_len / 2048;
    let read_at = |file: &mut std::fs::File, offset: u64, len: usize| {
        let mut buffer = vec![0u8; len];
        file.seek(SeekFrom::Start(offset))
            .map_err(|error| io_error("cannot read", path, &error))?;
        file.read_exact(&mut buffer)
            .map_err(|error| io_error("cannot read", path, &error))?;
        Ok::<Vec<u8>, String>(buffer)
    };
    let mut patches = BTreeMap::new();
    let mut dirs: Vec<(u32, u32)> = Vec::new();
    let mut continuations: Vec<(u64, u64)> = Vec::new();
    let mut primary = false;
    let mut terminated = false;
    for sector in 16..sectors.min(16 + 256) {
        let descriptor = read_at(&mut file, sector * 2048, 2048)?;
        if &descriptor[1..6] != b"CD001" {
            return Err(format!(
                "{rel}: unmodelled iso volume descriptor {:?}; refusing",
                String::from_utf8_lossy(&descriptor[1..6])
            ));
        }
        if descriptor[6] != 1 {
            return Err(format!(
                "{rel}: unmodelled iso volume descriptor version {}; refusing",
                descriptor[6]
            ));
        }
        match descriptor[0] {
            0 => {
                // Boot record: the boot system
                // identifier and identifier judge for a
                // timestamp shape, the catalog pointer
                // stands, and the reserved system-use
                // tail must be zero -- a nonzero tail is
                // an unmodelled shape that can carry a
                // stamp the pin cannot judge.
                pc_iso_judge_dates(&descriptor[7..71], rel, "boot descriptor")?;
                if descriptor[75..].iter().any(|byte| *byte != 0) {
                    return Err(format!(
                        "{rel}: unmodelled iso boot descriptor system use; \
                         refusing"
                    ));
                }
            }
            1 | 2 => {
                // The identifier fields (system, volume,
                // volume set, publisher, preparer,
                // application, and the copyright/abstract/
                // bibliographic file names) and the
                // application-use area carry no modelled
                // stamp; a timestamp shape in any of them
                // refuses instead of carrying verbatim.
                // A Joliet descriptor spells its
                // identifiers UTF-16, judged zero-stripped
                // beside the raw bytes. A binary epoch in
                // application data carries no shape the
                // pin can judge and stands as that bound.
                for (field_start, field_end) in [
                    (8usize, 40usize),
                    (40, 72),
                    (190, 318),
                    (318, 446),
                    (446, 574),
                    (574, 702),
                    (702, 739),
                    (739, 776),
                    (776, 813),
                ] {
                    let field = &descriptor[field_start..field_end];
                    pc_iso_judge_dates(field, rel, "descriptor identifier")?;
                    let stripped: Vec<u8> =
                        field.iter().copied().filter(|byte| *byte != 0).collect();
                    pc_iso_judge_dates(&stripped, rel, "descriptor identifier")?;
                }
                pc_iso_judge_dates(&descriptor[883..1395], rel, "application data")?;
                if descriptor[0] == 1 {
                    primary = true;
                }
                let volume_sectors = pc_iso_both32(&descriptor[80..88], rel, "volume size")?;
                if u64::from(volume_sectors) > sectors {
                    return Err(format!("{rel}: truncated iso volume; refusing"));
                }
                if pc_iso_both16(&descriptor[128..132], rel, "logical block size")? != 2048 {
                    return Err(format!(
                        "{rel}: unmodelled iso logical block size; refusing"
                    ));
                }
                for (index, field) in [813usize, 830, 847, 864].iter().enumerate() {
                    let current = &descriptor[*field..*field + 17];
                    let unspecified =
                        current[..16].iter().all(|byte| *byte == b'0') && current[16] == 0;
                    // Creation and modification always
                    // pin; an unspecified expiration or
                    // effective date is a declared shape,
                    // not a wall stamp, and stands.
                    if index >= 2 && unspecified {
                        continue;
                    }
                    pc_iso_patch(
                        &mut patches,
                        sector * 2048 + *field as u64,
                        &descriptor_date,
                        rel,
                    )?;
                }
                let root_len = usize::from(descriptor[156]);
                if root_len < 34 || 156 + root_len > 2048 {
                    return Err(format!(
                        "{rel}: unmodelled iso root directory record; refusing"
                    ));
                }
                pc_iso_record(
                    &descriptor[156..156 + root_len],
                    sector * 2048 + 156,
                    rel,
                    file_len,
                    &record_date,
                    &descriptor_date,
                    &mut patches,
                    &mut dirs,
                    &mut continuations,
                    true,
                )?;
            }
            255 => {
                terminated = true;
                break;
            }
            kind => {
                return Err(format!(
                    "{rel}: unmodelled iso volume descriptor type {kind}; refusing"
                ));
            }
        }
    }
    if !primary || !terminated {
        return Err(format!(
            "{rel}: unmodelled iso shape (no primary descriptor or terminator); refusing"
        ));
    }
    let mut visited: std::collections::BTreeSet<(u32, u32)> = Default::default();
    while let Some((extent, size)) = dirs.pop() {
        if !visited.insert((extent, size)) {
            continue;
        }
        for sector_offset in (0..size).step_by(2048) {
            let sector = read_at(
                &mut file,
                u64::from(extent) * 2048 + u64::from(sector_offset),
                2048,
            )?;
            let mut cursor = 0usize;
            while cursor < 2048 {
                let record_len = usize::from(sector[cursor]);
                if record_len == 0 {
                    break;
                }
                if record_len < 34 || cursor + record_len > 2048 {
                    return Err(format!("{rel}: unmodelled iso directory record; refusing"));
                }
                pc_iso_record(
                    &sector[cursor..cursor + record_len],
                    u64::from(extent) * 2048 + u64::from(sector_offset) + cursor as u64,
                    rel,
                    file_len,
                    &record_date,
                    &descriptor_date,
                    &mut patches,
                    &mut dirs,
                    &mut continuations,
                    false,
                )?;
                cursor += record_len;
            }
        }
    }
    let mut visited_continuations: std::collections::BTreeSet<(u64, u64)> = Default::default();
    let mut continuation_bytes = 0u64;
    while let Some((offset, length)) = continuations.pop() {
        if !visited_continuations.insert((offset, length)) {
            continue;
        }
        continuation_bytes += length;
        if length > 16 * 1024 * 1024 || continuation_bytes > 64 * 1024 * 1024 {
            return Err(format!(
                "{rel}: iso continuation areas exceed the modelled bound; refusing"
            ));
        }
        if offset + length > file_len {
            return Err(format!("{rel}: truncated iso continuation area; refusing"));
        }
        let area = read_at(&mut file, offset, length as usize)?;
        pc_iso_system_use(
            &area,
            offset,
            rel,
            &record_date,
            &descriptor_date,
            &mut patches,
            &mut continuations,
        )?;
    }
    Ok(patches)
}

fn pc_iso_patches_differ(path: &Path, patches: &BTreeMap<u64, Vec<u8>>) -> Result<bool, String> {
    use std::io::{Seek, SeekFrom};
    let mut file =
        std::fs::File::open(path).map_err(|error| io_error("cannot open", path, &error))?;
    for (offset, patch) in patches {
        let mut current = vec![0u8; patch.len()];
        file.seek(SeekFrom::Start(*offset))
            .map_err(|error| io_error("cannot read", path, &error))?;
        file.read_exact(&mut current)
            .map_err(|error| io_error("cannot read", path, &error))?;
        if current != *patch {
            return Ok(true);
        }
    }
    Ok(false)
}

fn milestone_stamps(
    ctx: &mut Context<'_>,
    dir: &PosixPath,
    milestone: &str,
    epoch: Option<u64>,
) -> Result<(), String> {
    let dir = ctx.resolve_dir(dir)?;
    for name in entries(&dir)? {
        let path = dir.join(&name);
        let stem = if let Some(stem) = name.strip_suffix(".iso") {
            Some(stem.to_owned())
        } else if let Some(stem) = name.strip_suffix(".report") {
            Some(stem.to_owned())
        } else if path.is_dir() && !is_symlink(&path) {
            Some(name.clone())
        } else {
            None
        };
        let Some(stem) = stem else { continue };
        let stamp = sanitised_bare_join(&dir, &format!("{stem}.milestone"))
            .map_err(|error| error.to_string())?;
        // Publish by rename over any existing stamp,
        // handed to the operation identity before the
        // rename; a failed write or hand-over leaves
        // the old stamp standing.
        write_atomic_as(&stamp, format!("{milestone}\n").as_bytes(), ctx.owner())?;
        if let Some(epoch) = epoch {
            pin_file(&stamp, epoch)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        exclusive_temp_dir(&std::env::temp_dir(), name).unwrap()
    }

    fn posix(path: &str) -> PosixPath {
        PosixPath::new(path).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_tool_spawn_retries_text_file_busy() {
        use std::os::unix::fs::PermissionsExt;
        // A just-written tool whose write fd is still held
        // (inherited by a forked sibling under parallel
        // load) refuses exec with ETXTBSY transiently; the
        // bounded-tool spawn retries like every other host
        // spawn instead of failing the step.
        let root = temp_root("image-tool-busy");
        let stub = root.join("generate_sbom");
        std::fs::write(
            &stub,
            "#!/bin/sh
echo ok
",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let writer = std::fs::OpenOptions::new().write(true).open(&stub).unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            drop(writer);
        });
        let output = run_bounded_tool(
            stub.to_str().unwrap(),
            &[],
            &[],
            None,
            None,
            None,
            Duration::from_secs(5),
            None,
        )
        .unwrap();
        releaser.join().unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "ok
"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn expanded_copy_bound_is_cumulative_across_members() {
        // Two gzip members, each under the bound alone,
        // over it together: the cumulative expansion
        // refuses, and exactly-at-bound passes whole.
        let member = |data: &[u8]| {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(data).unwrap();
            encoder.finish().unwrap()
        };
        let mut archive = member(&[b'a'; 600]);
        archive.extend(member(&[b'b'; 600]));
        let mut out = Vec::new();
        let error = copy_expanded_bounded(
            flate2::read::MultiGzDecoder::new(archive.as_slice()),
            &mut out,
            1000,
        )
        .unwrap_err();
        assert!(error.contains("1000 byte bound"), "{error}");
        assert_eq!(out.len(), 1001);
        let mut out = Vec::new();
        let copied = copy_expanded_bounded(
            flate2::read::MultiGzDecoder::new(archive.as_slice()),
            &mut out,
            1200,
        )
        .unwrap();
        assert_eq!(copied, 1200);
        assert_eq!(out.len(), 1200);
        // A ceiling limit must not wrap the one-past read
        // limit to zero and copy nothing.
        let mut out = Vec::new();
        let copied = copy_expanded_bounded(
            flate2::read::MultiGzDecoder::new(archive.as_slice()),
            &mut out,
            u64::MAX,
        )
        .unwrap();
        assert_eq!(copied, 1200);
    }

    #[test]
    fn package_record_summary_may_contain_pipes() {
        let records = parse_package_records(
            "demo|(none)|1.0|1|x86_64|A | B | C\n",
            PackageQuery::Summaries,
        )
        .unwrap();
        assert_eq!(records[0]["summary"], "A | B | C");
        assert!(parse_package_records("demo|1.0\n", PackageQuery::Summaries).is_err());
    }

    #[test]
    fn output_pin_and_milestone_stamp_the_tree() {
        let root = temp_root("pin");
        let other = root.join("OTHER");
        std::fs::create_dir_all(other.join("product")).unwrap();
        std::fs::write(
            other.join("image.iso"),
            minimal_iso(124, "2024010203040500"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                other.join("image.iso"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        std::fs::write(other.join("product/file"), b"data").unwrap();
        let env = BTreeMap::new();
        run_image_operation(
            &ImageOperation::OutputPin {
                dirs: vec![posix("/OTHER")],
                epoch: 1_767_225_600,
                tree: true,
            },
            &root,
            &env,
        )
        .unwrap();
        run_image_operation(
            &ImageOperation::Milestone {
                dir: posix("/OTHER"),
                milestone: "Beta1".into(),
                epoch: Some(1_767_225_600),
            },
            &root,
            &env,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(other.join("image.milestone")).unwrap(),
            "Beta1\n"
        );
        assert!(other.join("product.milestone").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let meta = std::fs::metadata(other.join("image.iso")).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o644);
            assert_eq!(meta.mtime(), 1_767_225_600);
            let tree = std::fs::metadata(other.join("product/file")).unwrap();
            assert_eq!(tree.mtime(), 1_767_225_600);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn container_postprocess_writes_the_containerinfo_record() {
        let root = temp_root("postprocess");
        let dir = root.join("OTHER/kiwi");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("image.docker.tar"), b"tar").unwrap();
        let env = BTreeMap::new();
        let log = run_image_operation(
            &ImageOperation::KiwiContainerPostprocess {
                dir: posix("/OTHER/kiwi"),
                containerinfo: serde_json::json!({
                    "name": "image",
                    "buildtime": 1_767_225_600u64,
                }),
                sbom: None,
            },
            &root,
            &env,
        )
        .unwrap();
        assert!(log.contains("containerinfo_record"), "{log}");
        let info = std::fs::read_to_string(dir.join("image.docker.containerinfo")).unwrap();
        assert!(info.contains("\"file\" : \"image.docker.tar\""), "{info}");
        assert!(info.contains("\"buildtime\" : 1767225600"), "{info}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn archive_pin_retars_sorted_and_pinned() {
        let root = temp_root("retar");
        let archive = root.join("image.oci.tar");
        {
            let file = std::fs::File::create(&archive).unwrap();
            let mut builder = tar::Builder::new(file);
            for (path, data) in [
                ("oci-layout", b"{}".as_slice()),
                ("index.json", b"{}".as_slice()),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o600);
                header.set_mtime(42);
                builder.append_data(&mut header, path, data).unwrap();
            }
            builder.finish().unwrap();
        }
        let env = BTreeMap::new();
        run_image_operation(
            &ImageOperation::ArchivePin {
                archive: posix("/image.oci.tar"),
                epoch: 1_767_225_600,
                oci: true,
            },
            &root,
            &env,
        )
        .unwrap();
        let file = std::fs::File::open(&archive).unwrap();
        let mut reader = tar::Archive::new(file);
        let mut seen = Vec::new();
        for entry in reader.entries().unwrap() {
            let entry = entry.unwrap();
            seen.push((
                entry.path().unwrap().to_string_lossy().into_owned(),
                entry.header().mtime().unwrap(),
                entry.header().mode().unwrap(),
            ));
        }
        assert_eq!(
            seen,
            [
                ("index.json".to_owned(), 1_767_225_600, 0o644),
                ("oci-layout".to_owned(), 1_767_225_600, 0o644),
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn retar_pinned_judges_member_names_and_ancestors() {
        // The wrapper retar judges like the kiwi wrapper:
        // non-UTF-8 names refuse instead of lossy-rewriting,
        // escaping and overlong names refuse, and a file
        // where a later member needs a directory (or the
        // reverse) refuses instead of retarring a wrapper
        // no extractor can land whole.
        fn write_members(root: &Path, members: &[(&[u8], bool)]) -> PathBuf {
            let archive = root.join("wrapper.tar");
            let mut bytes = Vec::new();
            for (name, directory) in members {
                if name.len() > 100 {
                    // GNU longname entry carrying the name.
                    let mut long = tar::Header::new_gnu();
                    long.set_entry_type(tar::EntryType::GNULongName);
                    long.set_size(name.len() as u64 + 1);
                    long.set_mode(0o644);
                    long.set_path("././@LongLink").unwrap();
                    long.set_cksum();
                    bytes.extend_from_slice(long.as_bytes());
                    bytes.extend_from_slice(name);
                    bytes.push(0);
                    bytes.resize(bytes.len().next_multiple_of(512), 0);
                }
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(if *directory {
                    tar::EntryType::Directory
                } else {
                    tar::EntryType::Regular
                });
                header.set_size(if *directory { 0 } else { 1 });
                header.set_mode(0o644);
                // Raw name bytes into the ustar name field:
                // set_path would refuse the escaping shapes
                // this test exists to judge.
                let field = &mut header.as_mut_bytes()[..100];
                field.fill(0);
                let take = name.len().min(100);
                field[..take].copy_from_slice(&name[..take]);
                header.set_cksum();
                bytes.extend_from_slice(header.as_bytes());
                if !directory {
                    bytes.extend_from_slice(b"x");
                    bytes.resize(bytes.len().next_multiple_of(512), 0);
                }
            }
            bytes.resize(bytes.len() + 1024, 0);
            std::fs::write(&archive, bytes).unwrap();
            archive
        }
        let cases: &[&[(&[u8], bool)]] = &[
            &[(b"a\xff", false)],
            &[(b"../escape", false)],
            &[(b"/absolute", false)],
            &[(b"a", false), (b"a/b", false)],
            &[(b"a/b", false), (b"a", false)],
            &[(b"a//b", false)],
            &[(b"a\\b", false)],
        ];
        for (index, members) in cases.iter().enumerate() {
            let root = temp_root(&format!("retar-judge-{index}"));
            let archive = write_members(&root, members);
            let error = retar_pinned(&archive, 1_767_225_600, None).unwrap_err();
            assert!(!error.is_empty(), "case {index}");
            let _ = std::fs::remove_dir_all(&root);
        }
        // Overlong name past the shared member-name bound.
        let root = temp_root("retar-judge-long");
        let long = "a/".repeat(2100) + "f";
        let archive = write_members(&root, &[(long.as_bytes(), false)]);
        assert!(retar_pinned(&archive, 1_767_225_600, None).is_err());
        let _ = std::fs::remove_dir_all(&root);
        // Explicit directory over implied ancestor stands.
        let root = temp_root("retar-judge-ok");
        let archive = write_members(&root, &[(b"a/b", false), (b"a", true)]);
        retar_pinned(&archive, 1_767_225_600, None).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn member_spool_accounting_counts_copied_bytes() {
        // The running total accounts copied bytes against
        // what remains of the cap, so a member whose
        // declared size understates its stream (pax size,
        // deflate expansion) still refuses at the bound.
        let mut total = 0u64;
        let mut spool = Vec::new();
        assert_eq!(
            copy_member_bounded(&b"123456"[..], &mut spool, &mut total, 10).unwrap(),
            6
        );
        assert_eq!(total, 6);
        assert!(copy_member_bounded(&b"12345"[..], &mut spool, &mut total, 10).is_err());
        assert_eq!(total, 6);
        assert_eq!(
            copy_member_bounded(&b"1234"[..], &mut spool, &mut total, 10).unwrap(),
            4
        );
        assert_eq!(total, 10);
        assert!(copy_member_bounded(&b"1"[..], &mut spool, &mut total, 10).is_err());
        let mut total = 0u64;
        assert!(copy_member_bounded(&b"12345678901"[..], &mut spool, &mut total, 10).is_err());
        // A ceiling cap must not wrap the one-past read
        // limit to zero and spool nothing.
        let mut total = 0u64;
        let mut spool = Vec::new();
        assert_eq!(
            copy_member_bounded(&b"abc"[..], &mut spool, &mut total, u64::MAX).unwrap(),
            3
        );
        assert_eq!(spool, b"abc");
    }

    #[test]
    fn kiwi_wrapper_and_zip_judge_ancestors_both_orders() {
        // The kiwi tar spool and the zip pin judge
        // duplicate/ancestor shapes through the shared
        // wrapper index, in either member order.
        fn tar_members(root: &Path, members: &[(&str, bool)]) -> PathBuf {
            let mut builder = tar::Builder::new(Vec::new());
            for (name, directory) in members {
                let mut header = tar::Header::new_ustar();
                header.set_entry_type(if *directory {
                    tar::EntryType::Directory
                } else {
                    tar::EntryType::Regular
                });
                header.set_size(if *directory { 0 } else { 1 });
                header.set_mode(0o644);
                builder
                    .append_data(
                        &mut header,
                        name,
                        if *directory { &b""[..] } else { &b"x"[..] },
                    )
                    .unwrap();
            }
            let archive = root.join("wrapper.tar");
            std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();
            archive
        }
        for (index, members) in [
            &[("a", false), ("a/b", false)][..],
            &[("a/b", false), ("a", false)][..],
            &[("a", false), ("a", false)][..],
        ]
        .iter()
        .enumerate()
        {
            let root = temp_root(&format!("kiwi-ancestor-{index}"));
            let archive = tar_members(&root, members);
            assert!(
                kiwi_spool_wrapper(&archive, "test").is_err(),
                "case {index}"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
        let root = temp_root("kiwi-ancestor-ok");
        let archive = tar_members(&root, &[("a/b", false), ("a", true)]);
        kiwi_spool_wrapper(&archive, "test").unwrap();
        let _ = std::fs::remove_dir_all(&root);

        fn zip_members(root: &Path, members: &[&str]) -> PathBuf {
            use std::io::Write as _;
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            for name in members {
                writer
                    .start_file(
                        *name,
                        zip::write::FullFileOptions::default()
                            .compression_method(zip::CompressionMethod::Stored),
                    )
                    .unwrap();
                writer.write_all(b"x").unwrap();
            }
            let archive = root.join("package.zip");
            std::fs::write(&archive, writer.finish().unwrap().into_inner()).unwrap();
            archive
        }
        for (index, members) in [&["a", "a/b"][..], &["a/b", "a"][..]].iter().enumerate() {
            let root = temp_root(&format!("zip-ancestor-{index}"));
            let archive = zip_members(&root, members);
            let out = std::fs::File::create(root.join("pinned.zip")).unwrap();
            assert!(
                kiwi_pin_zip(&archive, out, 1_767_225_600, "test").is_err(),
                "case {index}"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
        let root = temp_root("zip-ancestor-ok");
        let archive = zip_members(&root, &["a/b", "a/"]);
        let out = std::fs::File::create(root.join("pinned.zip")).unwrap();
        kiwi_pin_zip(&archive, out, 1_767_225_600, "test").unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn root_tar_pin_refuses_repeated_and_global_pax_records() {
        // The root-tar rewrite judges pax like the shared
        // layer: repeated keys refuse instead of pinning
        // a layer readers resolve differently, and a
        // global header's per-member records refuse
        // instead of carrying unapplied.
        fn pax_payload(records: &[(&str, &str)]) -> Vec<u8> {
            let mut payload = Vec::new();
            for (key, value) in records {
                let body = format!("{key}={value}\n");
                let mut length = body.len() + 2;
                loop {
                    let record = format!("{length} {body}");
                    if record.len() == length {
                        payload.extend_from_slice(record.as_bytes());
                        break;
                    }
                    length = record.len();
                }
            }
            payload
        }
        fn header(typeflag: u8, size: u64, name: &str) -> [u8; 512] {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            kiwi_tar_write_number(&mut header[100..108], 0o644);
            kiwi_tar_write_number(&mut header[108..116], 0);
            kiwi_tar_write_number(&mut header[116..124], 0);
            kiwi_tar_write_number(&mut header[124..136], size);
            kiwi_tar_write_number(&mut header[136..148], 0);
            header[156] = typeflag;
            header[257..263].copy_from_slice(b"ustar\0");
            kiwi_tar_checksum(&mut header);
            header
        }
        fn layer(typeflag: u8, records: &[(&str, &str)]) -> Vec<u8> {
            let payload = pax_payload(records);
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&header(typeflag, payload.len() as u64, "pax"));
            bytes.extend_from_slice(&payload);
            bytes.resize(bytes.len().next_multiple_of(512), 0);
            bytes.extend_from_slice(&header(b'0', 1, "a"));
            bytes.extend_from_slice(b"x");
            bytes.resize(bytes.len().next_multiple_of(512), 0);
            bytes.resize(bytes.len() + 1024, 0);
            bytes
        }
        for (index, (typeflag, records)) in [
            (b'x', &[("path", "clean"), ("path", "../../escape")][..]),
            (b'x', &[("size", "1"), ("size", "999999999")][..]),
            (b'g', &[("path", "renamed")][..]),
            (b'g', &[("size", "999999999")][..]),
            (b'x', &[("size", "99999999999999999999999999")][..]),
        ]
        .iter()
        .enumerate()
        {
            let bytes = layer(*typeflag, records);
            let mut pinned = Vec::new();
            assert!(
                kiwi_pin_root_tar(&bytes[..], &mut pinned, 1_767_225_600, "test").is_err(),
                "case {index}"
            );
        }
        let bytes = layer(b'x', &[("path", "a/b"), ("size", "1")]);
        let mut pinned = Vec::new();
        kiwi_pin_root_tar(&bytes[..], &mut pinned, 1_767_225_600, "test").unwrap();
        // Pre-epoch timestamps stand like the shared
        // judge admits them: never past the epoch bound,
        // they carry verbatim in per-member and global
        // headers, including a negative fraction at a
        // zero epoch.
        for (typeflag, epoch) in [(b'x', 1_767_225_600u64), (b'g', 1_767_225_600), (b'x', 0)] {
            let bytes = layer(typeflag, &[("mtime", "-1.5"), ("atime", "-0.5")]);
            let mut pinned = Vec::new();
            kiwi_pin_root_tar(&bytes[..], &mut pinned, epoch, "test").unwrap();
            let pinned = String::from_utf8_lossy(&pinned);
            assert!(pinned.contains("mtime=-1.5"), "{pinned}");
            assert!(pinned.contains("atime=-0.5"), "{pinned}");
        }
    }

    #[test]
    fn spool_loops_account_copied_bytes_not_declared_sizes() {
        // A pax size record carries the member size the
        // header field understates as zero: retar and the
        // kiwi spool copy the whole member, accounting
        // copied bytes. A zip member whose central
        // directory understates its size refuses mid-copy
        // instead of spooling past the accounting.
        fn pax_sized_archive(root: &Path) -> PathBuf {
            let payload = b"9 size=5\n";
            let mut bytes = Vec::new();
            let mut pax = tar::Header::new_ustar();
            pax.set_entry_type(tar::EntryType::XHeader);
            pax.set_size(payload.len() as u64);
            pax.set_mode(0o644);
            pax.set_path("pax").unwrap();
            pax.set_cksum();
            bytes.extend_from_slice(pax.as_bytes());
            bytes.extend_from_slice(payload);
            bytes.resize(bytes.len().next_multiple_of(512), 0);
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(0);
            header.set_mode(0o644);
            header.set_path("a").unwrap();
            header.set_cksum();
            bytes.extend_from_slice(header.as_bytes());
            bytes.extend_from_slice(b"hello");
            bytes.resize(bytes.len().next_multiple_of(512), 0);
            bytes.resize(bytes.len() + 1024, 0);
            let archive = root.join("wrapper.tar");
            std::fs::write(&archive, bytes).unwrap();
            archive
        }
        let root = temp_root("spool-pax-size");
        let archive = pax_sized_archive(&root);
        let wrapper = kiwi_spool_wrapper(&archive, "test").unwrap();
        assert_eq!(
            std::fs::read(wrapper.files.get("a").unwrap()).unwrap(),
            b"hello"
        );
        drop(wrapper);
        retar_pinned(&archive, 1_767_225_600, None).unwrap();
        let file = std::fs::File::open(&archive).unwrap();
        let mut reader = tar::Archive::new(file);
        let mut entry = reader.entries().unwrap().next().unwrap().unwrap();
        assert_eq!(entry.header().size().unwrap(), 5);
        let mut content = Vec::new();
        entry.read_to_end(&mut content).unwrap();
        assert_eq!(content, b"hello");
        let _ = std::fs::remove_dir_all(&root);

        let root = temp_root("spool-zip-understated");
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .start_file(
                "a",
                zip::write::FullFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )
            .unwrap();
        {
            use std::io::Write as _;
            writer.write_all(&vec![b'x'; 1000]).unwrap();
        }
        let mut bytes = writer.finish().unwrap().into_inner();
        // Understate the central-directory uncompressed
        // size: the spool must still copy and account the
        // whole deflate stream.
        let central = bytes
            .windows(4)
            .position(|window| window == b"PK\x01\x02")
            .unwrap();
        bytes[central + 24..central + 28].copy_from_slice(&1u32.to_le_bytes());
        let archive = root.join("package.zip");
        std::fs::write(&archive, bytes).unwrap();
        // The reader refuses a stream larger than its
        // declared size mid-copy, so an understated
        // member cannot spool past the accounting.
        let pinned_path = root.join("pinned.zip");
        let out = std::fs::File::create(&pinned_path).unwrap();
        let error = kiwi_pin_zip(&archive, out, 1_767_225_600, "test").unwrap_err();
        assert!(error.contains("test: zip member a:"), "{error}");
        assert!(error.contains("; refusing"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sbom_failure_preserves_existing_sidecar() {
        let root = temp_root("sbom-preserve");
        std::fs::write(root.join("image.docker.tar"), b"tar").unwrap();
        std::fs::write(root.join("image.docker.cdx.json"), b"existing").unwrap();
        let env = BTreeMap::from([(
            "BUILDCRAB_GENERATE_SBOM".to_owned(),
            "/bin/false".to_owned(),
        )]);
        let error = run_image_operation(
            &ImageOperation::SbomGenerate {
                target: SbomTarget::Archive {
                    archive: posix("/image.docker.tar"),
                    archive_flag: "--container-docker-archive".into(),
                    outputs: vec![("cyclonedx".into(), posix("/image.docker.cdx.json"))],
                },
                spec: SbomSpec {
                    dist: None,
                    configdir: None,
                    arch: None,
                    vcs: None,
                    disturl: None,
                    buildtime: None,
                    no_files_generation: false,
                    formats: vec!["cyclonedx".into()],
                    exclusive: false,
                },
            },
            &root,
            &env,
        )
        .unwrap_err();
        assert!(error.contains("preserved"), "{error}");
        assert_eq!(
            std::fs::read(root.join("image.docker.cdx.json")).unwrap(),
            b"existing"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn sbom_restore_preserves_symlink_and_refuses_unreadable_sidecar() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("sbom-restore");
        std::fs::write(root.join("image.docker.tar"), b"tar").unwrap();
        // A generator that succeeds for cyclonedx and
        // fails for spdx, so the second format's failure
        // restores the first format's sidecar.
        let tool = root.join("generate_sbom");
        std::fs::write(
            &tool,
            "#!/bin/sh\ncase \"$*\" in *spdx*) exit 1;; *) echo '{\"a\":1}';; esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let env = BTreeMap::from([(
            "BUILDCRAB_GENERATE_SBOM".to_owned(),
            tool.to_string_lossy().into_owned(),
        )]);
        let spec = SbomSpec {
            dist: None,
            configdir: None,
            arch: None,
            vcs: None,
            disturl: None,
            buildtime: None,
            no_files_generation: false,
            formats: vec!["cyclonedx".into(), "spdx".into()],
            exclusive: false,
        };
        let operation = ImageOperation::SbomGenerate {
            target: SbomTarget::Archive {
                archive: posix("/image.docker.tar"),
                archive_flag: "--container-docker-archive".into(),
                outputs: vec![
                    ("cyclonedx".into(), posix("/image.docker.cdx.json")),
                    ("spdx".into(), posix("/image.docker.spdx.json")),
                ],
            },
            spec: spec.clone(),
        };
        // A pre-existing symlink sidecar restores as a
        // symlink to the same target, never deleted and
        // never written through.
        std::fs::write(root.join("target.json"), b"existing").unwrap();
        std::os::unix::fs::symlink("target.json", root.join("image.docker.cdx.json")).unwrap();
        let error = run_image_operation(&operation, &root, &env).unwrap_err();
        assert!(error.contains("generate_sbom failed"), "{error}");
        assert_eq!(
            std::fs::read_link(root.join("image.docker.cdx.json")).unwrap(),
            PathBuf::from("target.json")
        );
        assert_eq!(
            std::fs::read(root.join("target.json")).unwrap(),
            b"existing"
        );
        assert!(!root.join("image.docker.spdx.json").exists());
        // An unreadable sidecar refuses before anything
        // overwrites it; its bytes and mode stand.
        std::fs::remove_file(root.join("image.docker.cdx.json")).unwrap();
        std::fs::write(root.join("image.docker.cdx.json"), b"existing").unwrap();
        std::fs::set_permissions(
            root.join("image.docker.cdx.json"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let error = run_image_operation(&operation, &root, &env).unwrap_err();
        assert!(error.contains("cannot be read to preserve"), "{error}");
        std::fs::set_permissions(
            root.join("image.docker.cdx.json"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert_eq!(
            std::fs::read(root.join("image.docker.cdx.json")).unwrap(),
            b"existing"
        );
        // A hardlinked sidecar refuses the same way.
        std::fs::hard_link(
            root.join("image.docker.cdx.json"),
            root.join("image.docker.cdx-alias.json"),
        )
        .unwrap();
        let error = run_image_operation(&operation, &root, &env).unwrap_err();
        assert!(error.contains("hardlinked"), "{error}");
        assert_eq!(
            std::fs::read(root.join("image.docker.cdx.json")).unwrap(),
            b"existing"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn kiwi_postprocess_failure_restores_the_whole_set() {
        let root = temp_root("postprocess-restore");
        let dir = root.join("OTHER/kiwi");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("image.docker.tar"), b"tar").unwrap();
        std::fs::write(dir.join("target.json"), b"existing").unwrap();
        std::os::unix::fs::symlink("target.json", dir.join("image.docker.cdx.json")).unwrap();
        // The SBOM step fails after the containerinfo
        // landed: the containerinfo clears and the
        // pre-existing symlink sidecar stands.
        let env = BTreeMap::from([(
            "BUILDCRAB_GENERATE_SBOM".to_owned(),
            "/bin/false".to_owned(),
        )]);
        let error = run_image_operation(
            &ImageOperation::KiwiContainerPostprocess {
                dir: posix("/OTHER/kiwi"),
                containerinfo: serde_json::json!({"name": "image"}),
                sbom: Some(SbomSpec {
                    dist: None,
                    configdir: None,
                    arch: None,
                    vcs: None,
                    disturl: None,
                    buildtime: None,
                    no_files_generation: false,
                    formats: vec!["cyclonedx".into()],
                    exclusive: false,
                }),
            },
            &root,
            &env,
        )
        .unwrap_err();
        assert!(error.contains("generate_sbom failed"), "{error}");
        assert!(!dir.join("image.docker.containerinfo").exists());
        assert_eq!(
            std::fs::read_link(dir.join("image.docker.cdx.json")).unwrap(),
            PathBuf::from("target.json")
        );
        assert_eq!(std::fs::read(dir.join("target.json")).unwrap(), b"existing");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn failed_restore_is_named_failed_never_restored() {
        let root = temp_root("restore-failed");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::write(root.join("a/kept.json"), b"new").unwrap();
        std::fs::write(root.join("b/kept.json"), b"new").unwrap();
        let made = vec![
            MadeFile {
                path: root.join("a/kept.json"),
                replaced: Replaced::Bytes {
                    bytes: b"old".to_vec(),
                    mode: None,
                    owner: None,
                },
            },
            // The backup is missing, so this restore
            // cannot succeed.
            MadeFile {
                path: root.join("b/kept.json"),
                replaced: Replaced::Backup {
                    backup: root.join("b/kept.json.backup"),
                    owner: None,
                },
            },
        ];
        let env = BTreeMap::new();
        let mut ctx = Context {
            root: &root,
            env: &env,
            log: String::new(),
            identity: None,
        };
        let failures = rollback_record(&mut ctx, "sbom-generate", &made);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("b/kept.json"), "{failures:?}");
        let record: serde_json::Value =
            serde_json::from_str(ctx.log.lines().next().unwrap()).unwrap();
        assert_eq!(
            record["restored"],
            serde_json::json!([root.join("a/kept.json").display().to_string()])
        );
        assert_eq!(
            record["restore_failed"],
            serde_json::json!([root.join("b/kept.json").display().to_string()])
        );
        assert_eq!(std::fs::read(root.join("a/kept.json")).unwrap(), b"old");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn output_pin_refuses_as_found_shapes() {
        use std::os::unix::fs::MetadataExt;
        // Pin-or-refuse after every writer: a top-level
        // symlink pins its own mtime without following
        // it, a top-level directory pins its mtime, and
        // a hardlinked, special, empty, or
        // missing-beside shape refuses by name instead
        // of recording and passing.
        let epoch = 1_767_225_600u64;
        let run = |root: &Path, dirs: &[&str]| {
            run_image_operation(
                &ImageOperation::OutputPin {
                    dirs: dirs.iter().map(|dir| posix(dir)).collect(),
                    epoch,
                    tree: false,
                },
                root,
                &BTreeMap::new(),
            )
        };
        let root = temp_root("pin-top-level");
        let dir = root.join("OTHER");
        let beside = root.join("beside");
        std::fs::create_dir_all(dir.join("build")).unwrap();
        std::fs::create_dir_all(&beside).unwrap();
        std::fs::write(dir.join("plain"), b"x").unwrap();
        std::fs::write(beside.join("sidecar"), b"y").unwrap();
        set_mtime(&dir.join("plain"), 42).unwrap();
        std::os::unix::fs::symlink("plain", dir.join("link")).unwrap();
        set_mtime(&dir.join("link"), 42).unwrap();
        set_mtime(&dir.join("build"), 42).unwrap();
        let log = run(&root, &["/OTHER", "/beside"]).unwrap();
        assert!(!log.contains("left as found"), "{log}");
        assert_eq!(
            std::fs::symlink_metadata(dir.join("link")).unwrap().mtime(),
            epoch as i64,
            "symlink mtime pins without following it"
        );
        assert_eq!(
            std::fs::metadata(dir.join("build")).unwrap().mtime(),
            epoch as i64,
            "top-level directory mtime pins"
        );
        assert_eq!(
            std::fs::metadata(dir.join("plain")).unwrap().mtime(),
            epoch as i64
        );
        let _ = std::fs::remove_dir_all(&root);
        // Each unpinned shape refuses by name, and the
        // refusal pins nothing in the directory.
        for shape in [
            "hardlink",
            "fifo",
            "empty",
            "missing-beside",
            "empty-beside",
        ] {
            let root = temp_root(&format!("pin-refuse-{shape}"));
            let dir = root.join("OTHER");
            std::fs::create_dir_all(&dir).unwrap();
            if shape != "empty" {
                std::fs::write(dir.join("plain"), b"x").unwrap();
                set_mtime(&dir.join("plain"), 42).unwrap();
            }
            let dirs: &[&str] = match shape {
                "hardlink" => {
                    std::fs::hard_link(dir.join("plain"), dir.join("shared")).unwrap();
                    &["/OTHER"]
                }
                "fifo" => {
                    let status = Command::new("mkfifo")
                        .arg(dir.join("pipe"))
                        .status()
                        .unwrap();
                    assert!(status.success());
                    &["/OTHER"]
                }
                "missing-beside" => &["/OTHER", "/beside"],
                "empty-beside" => {
                    std::fs::create_dir_all(root.join("beside")).unwrap();
                    &["/OTHER", "/beside"]
                }
                _ => &["/OTHER"],
            };
            let error = run(&root, dirs).unwrap_err();
            let needle = match shape {
                "hardlink" => "shared",
                "fifo" => "pipe",
                "empty" => "empty",
                _ => "beside",
            };
            assert!(error.contains(needle), "{shape}: {error}");
            if shape != "empty" {
                assert_eq!(
                    std::fs::metadata(dir.join("plain")).unwrap().mtime(),
                    42,
                    "{shape}: refusal pins nothing"
                );
            }
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_ancestor_escaping_root_refuses() {
        let root = temp_root("ancestor-escape");
        let outside = temp_root("ancestor-outside");
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
        let env = BTreeMap::new();
        let error = run_image_operation(
            &ImageOperation::OutputPin {
                dirs: vec![posix("/escape/sub")],
                epoch: 1_767_225_600,
                tree: false,
            },
            &root,
            &env,
        )
        .unwrap_err();
        assert!(error.contains("resolves outside"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn kiwi_bundle_failure_preserves_target() {
        let root = temp_root("bundle-preserve");
        let target = root.join("kiwi");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("image.raw"), b"only copy").unwrap();
        let env = BTreeMap::new();
        let error = run_image_operation(
            &ImageOperation::KiwiBundle {
                target: posix("/kiwi"),
                bundle_id: "test".into(),
            },
            &root,
            &env,
        )
        .unwrap_err();
        assert!(error.contains("bundle staging preserved"), "{error}");
        assert_eq!(
            std::fs::read(target.join("image.raw")).unwrap(),
            b"only copy"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn kiwi_bundle_conflict_on_second_member_preserves_target() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("bundle-conflict");
        let target = root.join("kiwi");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("a.txt"), b"old a").unwrap();
        std::fs::create_dir_all(target.join("b.txt")).unwrap();
        // Stub kiwi-ng: write both bundle members into
        // the --bundle-dir it is handed.
        let stub_dir = root.join("stub");
        std::fs::create_dir_all(&stub_dir).unwrap();
        let stub = stub_dir.join("kiwi-ng");
        std::fs::write(
            &stub,
            "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = --bundle-dir ]; then dir=$2; fi\n  shift\ndone\nprintf 'new a' > \"$dir/a.txt\"\nprintf 'new b' > \"$dir/b.txt\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            "PATH".to_owned(),
            format!(
                "{}:{}",
                stub_dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        let error = run_image_operation(
            &ImageOperation::KiwiBundle {
                target: posix("/kiwi"),
                bundle_id: "test".into(),
            },
            &root,
            &env,
        )
        .unwrap_err();
        assert!(error.contains("existing directory"), "{error}");
        assert_eq!(std::fs::read(target.join("a.txt")).unwrap(), b"old a");
        assert!(target.join("b.txt").is_dir());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn kiwi_bundle_staged_directory_refuses_before_moving() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("bundle-staged-dir");
        let target = root.join("kiwi");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("a.txt"), b"old a").unwrap();
        std::fs::write(target.join("b.txt"), b"old b").unwrap();
        let stub_dir = root.join("stub");
        std::fs::create_dir_all(&stub_dir).unwrap();
        let stub = stub_dir.join("kiwi-ng");
        std::fs::write(
            &stub,
            "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = --bundle-dir ]; then dir=$2; fi\n  shift\ndone\nmkdir \"$dir/a.txt\"\nprintf 'new b' > \"$dir/b.txt\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            "PATH".to_owned(),
            format!(
                "{}:{}",
                stub_dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        let error = run_image_operation(
            &ImageOperation::KiwiBundle {
                target: posix("/kiwi"),
                bundle_id: "test".into(),
            },
            &root,
            &env,
        )
        .unwrap_err();
        assert!(error.contains("is a directory"), "{error}");
        assert_eq!(std::fs::read(target.join("a.txt")).unwrap(), b"old a");
        assert_eq!(std::fs::read(target.join("b.txt")).unwrap(), b"old b");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bundle_commit_failure_after_first_move_rolls_back() {
        let root = temp_root("bundle-rollback");
        let staging = root.join("staging");
        let target = root.join("target");
        let backup = root.join("backup");
        std::fs::create_dir_all(staging.join("sub")).unwrap();
        std::fs::write(staging.join("sub/inner"), b"new").unwrap();
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("sub"), b"old sub").unwrap();
        std::fs::write(target.join("b.txt"), b"old b").unwrap();
        std::fs::write(target.join("stale.txt"), b"stale").unwrap();
        std::fs::create_dir_all(&backup).unwrap();
        // A staged directory moves in first, then the
        // second source is missing: the directory
        // renames back to staging and every backed-up
        // original restores, stale file included.
        let moves = vec![
            (staging.join("sub"), target.join("sub")),
            (staging.join("missing"), target.join("b.txt")),
        ];
        let error = commit_bundle_moves(&moves, &[target.join("stale.txt")], &backup).unwrap_err();
        assert!(error.contains("cannot move bundle file"), "{error}");
        assert_eq!(std::fs::read(target.join("sub")).unwrap(), b"old sub");
        assert_eq!(std::fs::read(target.join("b.txt")).unwrap(), b"old b");
        assert_eq!(std::fs::read(target.join("stale.txt")).unwrap(), b"stale");
        assert_eq!(std::fs::read(staging.join("sub/inner")).unwrap(), b"new");
        // Failure while clearing stale files rolls the
        // replacements and the already-cleared stale
        // file back the same way.
        let moves = vec![(staging.join("sub"), target.join("sub"))];
        let error = commit_bundle_moves(
            &moves,
            &[target.join("stale.txt"), target.join("missing-stale")],
            &backup,
        )
        .unwrap_err();
        assert!(error.contains("stale"), "{error}");
        assert_eq!(std::fs::read(target.join("sub")).unwrap(), b"old sub");
        assert_eq!(std::fs::read(target.join("stale.txt")).unwrap(), b"stale");
        assert_eq!(std::fs::read(staging.join("sub/inner")).unwrap(), b"new");
        // A restore that cannot land reports the backup
        // path still holding the old file.
        let failures = rollback_bundle(
            &[],
            &[(backup.join("kept"), root.join("no-such-dir/b.txt"))],
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0].contains(&backup.join("kept").display().to_string()),
            "{failures:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn container_postprocess_empty_xzdec_output_removed() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("xzdec-empty");
        let dir = root.join("OTHER/kiwi");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("image.docker.tar.xz"), b"xz").unwrap();
        let stub_dir = root.join("stub");
        std::fs::create_dir_all(&stub_dir).unwrap();
        let stub = stub_dir.join("xzdec");
        std::fs::write(&stub, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            "PATH".to_owned(),
            format!(
                "{}:{}",
                stub_dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        let error = run_image_operation(
            &ImageOperation::KiwiContainerPostprocess {
                dir: posix("/OTHER/kiwi"),
                containerinfo: serde_json::json!({"name": "image"}),
                sbom: None,
            },
            &root,
            &env,
        )
        .unwrap_err();
        assert!(error.contains("empty archive"), "{error}");
        assert!(!dir.join("image.docker.tar").exists(), "empty tar removed");
        assert!(dir.join("image.docker.tar.xz").exists(), "xz stands");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn build_user_identity_reaches_tools_and_published_files() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // The declared identity spawns every external
        // tool and owns every published file, so a
        // root engine leaves outputs the build user can
        // still update. The test identity is the test
        // process's own, which the drop can always take.
        let identity = ToolIdentity::new(
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
            None,
        );
        let root = temp_root("image-identity");
        let stub_dir = root.join("stubs");
        std::fs::create_dir_all(&stub_dir).unwrap();
        let log = root.join("uids.log");
        for tool in ["skopeo", "umoci", "rpm", "generate_sbom"] {
            let stub = stub_dir.join(tool);
            std::fs::write(
                &stub,
                format!(
                    "#!/bin/sh\nprintf '{tool} %s\\n' \"$(id -u)\" >> {}\n\
                     case \"$0\" in\n\
                     *umoci) mkdir -p \"$5/rootfs\" ;;\n\
                     *rpm) printf 'demo|0|1|1|noarch||MIT\\n' ;;\n\
                     *generate_sbom) printf '{{\"uid\":%s}}\\n' \"$(id -u)\" ;;\n\
                     esac\n",
                    log.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(root.join("image.tar"), "archive").unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            "PATH".to_owned(),
            format!(
                "{}:{}",
                stub_dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        env.insert(
            "BUILDCRAB_GENERATE_SBOM".to_owned(),
            stub_dir
                .join("generate_sbom")
                .to_string_lossy()
                .into_owned(),
        );
        run_image_operation_as(
            &ImageOperation::PackageLists {
                jobs: vec![PackageListJob {
                    source: PackageSource::Archive {
                        archive: posix("/image.tar"),
                        transport: "docker-archive".into(),
                    },
                    query: PackageQuery::Packages,
                    output: Some(posix("/image.packages")),
                    rootless: true,
                    nested_chroot: false,
                }],
            },
            &root,
            &env,
            Some(identity.clone()),
        )
        .unwrap();
        run_image_operation_as(
            &ImageOperation::SbomGenerate {
                target: SbomTarget::Archive {
                    archive: posix("/image.tar"),
                    archive_flag: "--container-docker-archive".into(),
                    outputs: vec![("spdx".into(), posix("/image.spdx.json"))],
                },
                spec: SbomSpec {
                    dist: None,
                    configdir: None,
                    arch: None,
                    vcs: None,
                    disturl: None,
                    buildtime: None,
                    no_files_generation: false,
                    formats: vec!["spdx".into()],
                    exclusive: false,
                },
            },
            &root,
            &env,
            Some(identity.clone()),
        )
        .unwrap();
        let uids = std::fs::read_to_string(&log).unwrap();
        for tool in ["skopeo", "umoci", "rpm", "generate_sbom"] {
            assert!(
                uids.contains(&format!("{tool} {}\n", identity.uid)),
                "{tool} identity: {uids}"
            );
        }
        for sidecar in ["image.packages", "image.spdx.json"] {
            let metadata = std::fs::metadata(root.join(sidecar)).unwrap();
            assert_eq!(
                (metadata.uid(), metadata.gid()),
                (identity.uid, identity.gid),
                "{sidecar} owner"
            );
            // The build user can update its own output.
            std::fs::write(root.join(sidecar), "updated").unwrap();
        }
        // A different identity without the drop helper
        // refuses instead of inheriting supplementary
        // groups.
        let foreign = ToolIdentity::new(identity.uid + 4242, identity.gid, None);
        let error = match run_bounded_tool_as(
            "true",
            &[],
            &[],
            None,
            None,
            None,
            Duration::from_secs(5),
            None,
            Some(&foreign),
        ) {
            Ok(_) => panic!("foreign identity without helper must refuse"),
            Err(error) => error,
        };
        assert!(error.contains("supplementary groups"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn identity_drop_helper_protocol_and_denial_cap() {
        // A foreign identity routes through the helper
        // with the EXEC_AS_TOKEN protocol: uid, gid,
        // report descriptor, environment descriptor,
        // then the program. The environment itself
        // never appears in argv. The fake helper is the
        // feature-gated Rust binary, installed under a
        // mode name: it records its argv beside itself,
        // applies the carried environment, and runs the
        // program, so the spawn shape is pinned at this
        // layer; the setgroups/setgid/setuid sequence
        // itself is the engine helper's.
        let root = temp_root("image-identity-helper");
        let log = root.join("helper.log");
        let helper = crate::test_helper::install_fake_helper(
            "buildcrab-core-fake-exec-helper",
            &root,
            "helper",
        );
        let identity = ToolIdentity::new(
            rustix::process::geteuid().as_raw() + 4242,
            rustix::process::getegid().as_raw(),
            Some(helper),
        );
        let output = run_bounded_tool_as(
            "/usr/bin/printenv",
            &["MARKER".into()],
            &[
                ("HELPER_LOG".into(), log.to_string_lossy().into_owned()),
                ("MARKER".into(), "yes".into()),
            ],
            None,
            None,
            None,
            Duration::from_secs(10),
            None,
            Some(&identity),
        )
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), "yes\n");
        let recorded = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(lines[0], EXEC_AS_TOKEN, "{recorded}");
        assert_eq!(lines[1], identity.uid.to_string(), "{recorded}");
        assert_eq!(lines[2], identity.gid.to_string(), "{recorded}");
        let report_fd: i32 = lines[3].parse().expect("report descriptor number");
        let env_fd: i32 = lines[4].parse().expect("env descriptor number");
        assert!(
            report_fd > 2 && env_fd > 2 && report_fd != env_fd,
            "descriptors above the standard three and distinct, \
             not paths or entries: {recorded}"
        );
        assert!(
            !lines.contains(&"MARKER=yes"),
            "env entry must not travel in argv: {recorded}"
        );
        assert!(
            lines.contains(&"helper-env:unset"),
            "helper environment clear, tool env only on the descriptor: {recorded}"
        );
        assert!(
            lines
                .windows(2)
                .any(|pair| pair == ["--", "/usr/bin/printenv"]),
            "separator before program: {recorded}"
        );
        // A direct launch (no identity drop) carries
        // the tool environment in its own process
        // environment, unchanged.
        let direct = run_bounded_tool_as(
            "/usr/bin/printenv",
            &["MARKER".into()],
            &[("MARKER".into(), "direct".into())],
            None,
            None,
            None,
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&direct.stdout), "direct\n");
        // A denial report past the cap surfaces capped,
        // never materialised whole into the error.
        let denial = crate::test_helper::install_fake_helper(
            "buildcrab-core-fake-exec-helper",
            &root,
            "denial-helper",
        );
        let identity = ToolIdentity::new(identity.uid, identity.gid, Some(denial));
        let error = run_bounded_tool_as(
            "true",
            &[],
            &[],
            None,
            None,
            None,
            Duration::from_secs(10),
            None,
            Some(&identity),
        )
        .err()
        .expect("denial is an error");
        assert!(
            error.starts_with("cannot run true as the build user: xxx"),
            "{}",
            &error[..error.len().min(80)]
        );
        assert!(
            error.len() <= DENIAL_REPORT_CAP as usize + 64,
            "denial capped: {} bytes",
            error.len()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn identity_drop_helper_child_inherits_no_handoff() {
        // Production closes both inherited handoff
        // descriptors before executing the step, so the
        // step cannot forge a refusal report or read the
        // carried environment. The fake helper matches:
        // the probe step's open descriptors carry neither
        // handoff number the helper recorded.
        let root = temp_root("image-identity-handoff");
        let helper = crate::test_helper::install_fake_helper(
            "buildcrab-core-fake-exec-helper",
            &root,
            "helper",
        );
        let probe = crate::test_helper::install_fake_helper(
            "buildcrab-core-fake-exec-helper",
            &root,
            "probe",
        );
        let identity = ToolIdentity::new(
            rustix::process::geteuid().as_raw() + 4242,
            rustix::process::getegid().as_raw(),
            Some(helper),
        );
        let output = run_bounded_tool_as(
            &probe.to_string_lossy(),
            &[],
            &[("MARKER".into(), "yes".into())],
            None,
            None,
            None,
            Duration::from_secs(10),
            None,
            Some(&identity),
        )
        .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let recorded = std::fs::read_to_string(root.join("helper.log")).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        let report_fd: i32 = lines[3].parse().expect("report descriptor number");
        let env_fd: i32 = lines[4].parse().expect("env descriptor number");
        let fds: Vec<i32> = stdout
            .lines()
            .find_map(|line| line.strip_prefix("fds:"))
            .unwrap_or_else(|| panic!("probe descriptor line: {stdout}"))
            .split(',')
            .filter(|fd| !fd.is_empty())
            .map(|fd| fd.parse().expect("descriptor number"))
            .collect();
        // Stdout produced this output, so a real
        // enumeration includes it; without that, an
        // empty list would pass the negative
        // assertions below vacuously.
        assert!(fds.contains(&1), "probe list includes stdout: {fds:?}");
        assert!(
            !fds.contains(&report_fd) && !fds.contains(&env_fd),
            "step inherited handoff descriptors \
             report={report_fd} env={env_fd} open={fds:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn exec_as_env_writer_rejects_unserialisable_and_oversized() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let helper = Path::new("/bin/true");
        let pair = |key: Vec<u8>, value: Vec<u8>| {
            vec![(OsString::from_vec(key), OsString::from_vec(value))]
        };
        for (env, what) in [
            (pair(b"K\0EY".to_vec(), b"v".to_vec()), "NUL in key"),
            (pair(b"KEY".to_vec(), b"v\0x".to_vec()), "NUL in value"),
            (pair(b"K=EY".to_vec(), b"v".to_vec()), "`=` in key"),
            (pair(Vec::new(), b"v".to_vec()), "empty key"),
        ] {
            let error = exec_as_command(helper, 0, 0, &env)
                .err()
                .expect("unserialisable env refuses");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{what}");
        }
        // Separators count: `K=` + value + NUL is the
        // serialised size, so a value filling the bound
        // exactly passes and one byte more refuses
        // before anything is written.
        let exact = pair(b"K".to_vec(), vec![b'v'; EXEC_AS_ENV_LIMIT - 3]);
        let (_command, mut handoff) =
            exec_as_command(helper, 0, 0, &exact).expect("exact bound passes");
        handoff.close_inherited();
        let over = pair(b"K".to_vec(), vec![b'v'; EXEC_AS_ENV_LIMIT - 2]);
        let error = exec_as_command(helper, 0, 0, &over)
            .err()
            .expect("oversized env refuses");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("carried bound"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn identity_report_removed_on_setup_failure() {
        // The identity report exists before stdin opens
        // and before the stdout temporary is created;
        // either setup failure removes it instead of
        // leaving it in the shared temporary directory.
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("image-identity-setup");
        let helper = root.join("helper");
        std::fs::write(&helper, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let identity = ToolIdentity::new(
            rustix::process::geteuid().as_raw() + 4242,
            rustix::process::getegid().as_raw(),
            Some(helper),
        );
        let reports = || {
            let prefixes = [
                format!(".buildcrab-identity-report-{}-", std::process::id()),
                format!(".buildcrab-identity-env-{}-", std::process::id()),
            ];
            std::fs::read_dir(std::env::temp_dir())
                .expect("list the shared temporary directory")
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name().is_some_and(|name| {
                        let name = name.to_string_lossy();
                        prefixes.iter().any(|prefix| name.starts_with(prefix))
                    })
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        let before = reports();
        // Failed stdin open.
        let missing = root.join("missing-input");
        let error = run_bounded_tool_as(
            "true",
            &[],
            &[],
            None,
            Some(&missing),
            None,
            Duration::from_secs(5),
            None,
            Some(&identity),
        )
        .err()
        .expect("missing stdin input is an error");
        assert!(error.contains("cannot open"), "{error}");
        // Failed stdout temporary creation.
        let unwritable = root.join("no-such-dir").join("out");
        let error = run_bounded_tool_as(
            "true",
            &[],
            &[],
            None,
            None,
            Some(&unwritable),
            Duration::from_secs(5),
            None,
            Some(&identity),
        )
        .err()
        .expect("uncreatable stdout temporary is an error");
        assert!(error.contains("cannot create"), "{error}");
        // A parallel test's in-flight report settles;
        // a leaked one never does.
        let mut leaked = reports();
        for _ in 0..200 {
            leaked = reports().difference(&before).cloned().collect();
            if leaked.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            leaked.is_empty(),
            "identity report/env temporary leaked: {leaked:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn hand_over_failure_leaves_the_original_standing() {
        // Publishing hands the temporary to the identity
        // before the rename, so a denied hand-over
        // (foreign uid under a non-root engine) fails
        // with the pre-existing sidecar untouched and
        // no temporary left beside it; rollback never
        // has to restore a replaced original.
        if rustix::process::geteuid().as_raw() == 0 {
            return;
        }
        let root = temp_root("image-hand-over");
        let sidecar = root.join("image.spdx.json");
        std::fs::write(&sidecar, "original").unwrap();
        let foreign = Some((
            rustix::process::geteuid().as_raw() + 4242,
            rustix::process::getegid().as_raw(),
        ));
        let error = write_atomic_as(&sidecar, b"replacement", foreign).unwrap_err();
        assert!(error.contains("cannot hand"), "{error}");
        assert_eq!(std::fs::read_to_string(&sidecar).unwrap(), "original");
        assert_eq!(entries(&root).unwrap(), ["image.spdx.json"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn transformed_publish_hands_over_before_rename() {
        // Every engine-created transformed output
        // publishes through the owner-aware helper: the
        // kiwi archive beside its build-user sidecar,
        // the retarred oci wrapper, and the milestone
        // stamp. A denied hand-over (foreign uid under
        // a non-root engine) fails before the rename,
        // so each original stands and no temporary
        // remains; publishing engine-owned beside a
        // build-user sidecar is the shape refused.
        if rustix::process::geteuid().as_raw() == 0 {
            return;
        }
        let foreign = ToolIdentity::new(
            rustix::process::geteuid().as_raw() + 4242,
            rustix::process::getegid().as_raw(),
            None,
        );
        // Kiwi archive and its sha256 sidecar.
        let fixture = kiwi_docker_fixture("2027-06-01T12:00:00Z", 1_800_000_000, "alice", false);
        let (root, archive) = kiwi_pin_dir("kiwi-pin-owner", "img.docker.tar", &fixture);
        std::fs::write(root.join("OTHER/img.docker.tar.sha256"), "stale\n").unwrap();
        let error = run_image_operation_as(
            &ImageOperation::KiwiArchivePin {
                dir: posix("/OTHER"),
                epoch: KIWI_EPOCH,
            },
            &root,
            &BTreeMap::new(),
            Some(foreign.clone()),
        )
        .unwrap_err();
        assert!(error.contains("cannot hand"), "{error}");
        assert!(
            std::fs::read(&archive).unwrap() == fixture,
            "archive original stands"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("OTHER/img.docker.tar.sha256")).unwrap(),
            "stale\n",
            "sidecar original stands"
        );
        assert_eq!(
            entries(&root.join("OTHER")).unwrap(),
            ["img.docker.tar", "img.docker.tar.sha256"]
        );
        let _ = std::fs::remove_dir_all(&root);
        // Retarred oci wrapper.
        let root = temp_root("retar-owner");
        let bytes = kiwi_tar(&[
            kiwi_member("oci-layout", 42, b"{}"),
            kiwi_member("index.json", 42, b"{}"),
        ]);
        std::fs::write(root.join("image.oci.tar"), &bytes).unwrap();
        let error = run_image_operation_as(
            &ImageOperation::ArchivePin {
                archive: posix("/image.oci.tar"),
                epoch: KIWI_EPOCH,
                oci: true,
            },
            &root,
            &BTreeMap::new(),
            Some(foreign.clone()),
        )
        .unwrap_err();
        assert!(error.contains("cannot hand"), "{error}");
        assert!(
            std::fs::read(root.join("image.oci.tar")).unwrap() == bytes,
            "wrapper original stands"
        );
        assert_eq!(entries(&root).unwrap(), ["image.oci.tar"]);
        let _ = std::fs::remove_dir_all(&root);
        // Milestone stamp.
        let root = temp_root("milestone-owner");
        let other = root.join("OTHER");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("disc.iso"), b"iso").unwrap();
        std::fs::write(other.join("disc.milestone"), "old\n").unwrap();
        let error = run_image_operation_as(
            &ImageOperation::Milestone {
                dir: posix("/OTHER"),
                milestone: "Beta1".into(),
                epoch: Some(KIWI_EPOCH),
            },
            &root,
            &BTreeMap::new(),
            Some(foreign),
        )
        .unwrap_err();
        assert!(error.contains("cannot hand"), "{error}");
        assert_eq!(
            std::fs::read_to_string(other.join("disc.milestone")).unwrap(),
            "old\n",
            "stamp original stands"
        );
        assert_eq!(entries(&other).unwrap(), ["disc.iso", "disc.milestone"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn failed_multi_output_sbom_restores_owner_contents_and_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // The first format publishes over a pre-existing
        // build-user sidecar, the second fails: rollback
        // restores the original bytes, mode, and owner,
        // verified, and the failed format's sidecar
        // never stands.
        let root = temp_root("sbom-rollback-owner");
        std::fs::write(root.join("image.tar"), "archive").unwrap();
        let sidecar = root.join("image.spdx.json");
        std::fs::write(&sidecar, "original\n").unwrap();
        std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o640)).unwrap();
        let stub_dir = root.join("stubs");
        std::fs::create_dir_all(&stub_dir).unwrap();
        let stub = stub_dir.join("generate_sbom");
        std::fs::write(
            &stub,
            "#!/bin/sh\n\
             case \" $* \" in\n\
             *' cyclonedx '*) exit 1 ;;\n\
             *) printf '{\"ok\":true}\n' ;;\n\
             esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let identity = ToolIdentity::new(
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
            None,
        );
        let mut env = BTreeMap::new();
        env.insert(
            "BUILDCRAB_GENERATE_SBOM".to_owned(),
            stub.to_string_lossy().into_owned(),
        );
        let error = run_image_operation_as(
            &ImageOperation::SbomGenerate {
                target: SbomTarget::Archive {
                    archive: posix("/image.tar"),
                    archive_flag: "--container-docker-archive".into(),
                    outputs: vec![
                        ("spdx".into(), posix("/image.spdx.json")),
                        ("cyclonedx".into(), posix("/image.cdx.json")),
                    ],
                },
                spec: SbomSpec {
                    dist: None,
                    configdir: None,
                    arch: None,
                    vcs: None,
                    disturl: None,
                    buildtime: None,
                    no_files_generation: false,
                    formats: vec!["spdx".into(), "cyclonedx".into()],
                    exclusive: false,
                },
            },
            &root,
            &env,
            Some(identity.clone()),
        )
        .unwrap_err();
        assert!(
            error.contains("generate_sbom failed for cyclonedx"),
            "{error}"
        );
        assert!(
            !error.contains("rollback incomplete"),
            "rollback verified whole: {error}"
        );
        assert_eq!(std::fs::read_to_string(&sidecar).unwrap(), "original\n");
        let metadata = std::fs::metadata(&sidecar).unwrap();
        assert_eq!(
            metadata.permissions().mode() & 0o7777,
            0o640,
            "mode restored"
        );
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (identity.uid, identity.gid),
            "owner restored"
        );
        assert!(
            !root.join("image.cdx.json").exists(),
            "failed format absent"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rollback_to_an_unreadable_mode_verifies_contents_first() {
        use std::os::unix::fs::PermissionsExt;
        // A captured sidecar mode with no read bit for
        // its owner: the restore lands the bytes and
        // the mode exactly, and the record says so.
        // Verifying contents after the mode lands
        // reads the file back through that mode and
        // reports a landed restore failed.
        for mode in [0o000, 0o200] {
            let root = temp_root("rollback-unreadable-mode");
            let sidecar = root.join("image.spdx.json");
            std::fs::write(&sidecar, "new\n").unwrap();
            let made = vec![MadeFile {
                path: sidecar.clone(),
                replaced: Replaced::Bytes {
                    bytes: b"old\n".to_vec(),
                    mode: Some(mode),
                    owner: None,
                },
            }];
            let outcome = restore_made(&made);
            assert!(
                outcome.failures.is_empty(),
                "mode {mode:o}: {:?}",
                outcome.failures
            );
            assert_eq!(outcome.restored.len(), 1, "mode {mode:o}");
            assert!(outcome.failed.is_empty(), "mode {mode:o}");
            let metadata = std::fs::symlink_metadata(&sidecar).unwrap();
            assert_eq!(
                metadata.permissions().mode() & 0o7777,
                mode,
                "mode restored"
            );
            std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(std::fs::read_to_string(&sidecar).unwrap(), "old\n");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[cfg(unix)]
    #[test]
    fn helper_program_resolution_canonicalizes_and_searches_path() {
        use std::os::unix::fs::PermissionsExt;
        // The helper launches with a cleared
        // environment and copies by name, so naming
        // resolves to the absolute program now: a
        // separator name canonicalizes, a bare name is
        // found on PATH, and a name nothing resolves
        // stays as named to fail closed at launch.
        let root = temp_root("helper-resolution");
        let program = root.join("named-helper");
        std::fs::write(&program, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let plain = root.join("plain-file");
        std::fs::write(&plain, "not a program\n").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = root.join("link-helper");
        std::os::unix::fs::symlink(&program, &link).unwrap();
        let canonical = std::fs::canonicalize(&program).unwrap();
        let path = Some(root.clone().into_os_string());
        assert_eq!(
            resolve_helper_program_on(PathBuf::from("named-helper"), path.clone()),
            canonical,
            "bare name found on PATH"
        );
        assert_eq!(
            resolve_helper_program_on(link, None),
            canonical,
            "separator name canonicalizes"
        );
        assert_eq!(
            resolve_helper_program_on(PathBuf::from("plain-file"), path.clone()),
            PathBuf::from("plain-file"),
            "a non-executable PATH namesake is not the helper"
        );
        assert_eq!(
            resolve_helper_program_on(PathBuf::from("absent-helper"), path),
            PathBuf::from("absent-helper"),
            "unresolvable stays as named"
        );
        assert_eq!(
            resolve_helper_program_on(root.join("absent-helper"), None),
            root.join("absent-helper"),
            "a separator name that does not exist yet stays as named"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rollback_to_a_foreign_owner_never_reports_a_wrong_owner_restored() {
        use std::os::unix::fs::MetadataExt;
        // A captured sidecar owned by neither the engine
        // nor the operation identity: restore hands it
        // back to that owner (root engine) or fails
        // naming the restore (non-root engine, hand-over
        // denied before the rename, the new file still
        // standing). It never restores the bytes under
        // the engine owner and reports success. The
        // symlink shape carries its owner the same way.
        let root = temp_root("rollback-foreign-owner");
        let foreign = (
            rustix::process::geteuid().as_raw() + 4242,
            rustix::process::getegid().as_raw(),
        );
        let sidecar = root.join("image.spdx.json");
        std::fs::write(&sidecar, "new\n").unwrap();
        let link = root.join("image.cdx.json");
        std::fs::write(&link, "new\n").unwrap();
        let made = vec![
            MadeFile {
                path: sidecar.clone(),
                replaced: Replaced::Bytes {
                    bytes: b"old\n".to_vec(),
                    mode: Some(0o640),
                    owner: Some(foreign),
                },
            },
            MadeFile {
                path: link.clone(),
                replaced: Replaced::Symlink {
                    target: PathBuf::from("image.spdx.json"),
                    owner: Some(foreign),
                },
            },
        ];
        let outcome = restore_made(&made);
        if rustix::process::geteuid().as_raw() == 0 {
            assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
            assert_eq!(outcome.restored.len(), 2, "{:?}", outcome.restored);
            assert_eq!(std::fs::read_to_string(&sidecar).unwrap(), "old\n");
            let metadata = std::fs::symlink_metadata(&sidecar).unwrap();
            assert_eq!((metadata.uid(), metadata.gid()), foreign, "file owner");
            let metadata = std::fs::symlink_metadata(&link).unwrap();
            assert_eq!((metadata.uid(), metadata.gid()), foreign, "link owner");
            assert_eq!(
                std::fs::read_link(&link).unwrap(),
                PathBuf::from("image.spdx.json")
            );
        } else {
            assert_eq!(outcome.failed.len(), 2, "{:?}", outcome.failed);
            assert!(outcome.restored.is_empty(), "{:?}", outcome.restored);
            assert_eq!(outcome.failures.len(), 2, "{:?}", outcome.failures);
            // The denied hand-over leaves what stood
            // before rollback, never a wrong-owner copy
            // of the original.
            assert_eq!(std::fs::read_to_string(&sidecar).unwrap(), "new\n");
        }
        // Capture records the owner it found.
        let captured = capture_replaced(&sidecar).unwrap();
        match captured {
            Replaced::Bytes { owner, .. } => {
                let metadata = std::fs::metadata(&sidecar).unwrap();
                assert_eq!(owner, Some((metadata.uid(), metadata.gid())));
            }
            _ => panic!("regular file captures as bytes"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn staged_container_handed_to_build_user_under_restrictive_umask() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // The umask is process-global, so the restrictive
        // shape runs in a child test process, single
        // threaded, as the relative-log test does.
        if std::env::var_os("BUILDCRAB_STAGED_CONT_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg(
                    "image_operation::tests::\
                     staged_container_handed_to_build_user_under_restrictive_umask",
                )
                .arg("--exact")
                .arg("--test-threads=1")
                .env("BUILDCRAB_STAGED_CONT_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child failed: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            // libtest exits 0 when `--exact` selects zero
            // tests, so the exit status alone would let a
            // rename silently skip the child assertions:
            // the summary must report the one selected
            // test ran.
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
                "child selected no test: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let previous = rustix::process::umask(rustix::fs::Mode::from_bits_truncate(0o077));
        assert_eq!(current_umask(), 0o077, "restrictive umask in child");
        let root = temp_root("staged-cont-umask");
        // The shared staging creation both the .tar and
        // the gzip branch use hands the file to the
        // identity: a root engine lands it foreign-owned
        // at 0600, a non-root engine is denied naming
        // the staged file, never a silent engine-owned
        // 0600 the build user cannot read.
        let foreign = (
            rustix::process::geteuid().as_raw() + 4242,
            rustix::process::getegid().as_raw(),
        );
        for name in ["cont-tar", "cont-gzip"] {
            let container = root.join(name);
            match create_staged_container(&container, Some(foreign)) {
                Ok(out) => {
                    drop(out);
                    assert_eq!(
                        rustix::process::geteuid().as_raw(),
                        0,
                        "only a root engine hands over"
                    );
                    let metadata = std::fs::metadata(&container).unwrap();
                    assert_eq!((metadata.uid(), metadata.gid()), foreign, "{name} owner");
                    assert_eq!(metadata.permissions().mode() & 0o777, 0o600, "{name} mode");
                }
                Err(error) => {
                    assert_ne!(rustix::process::geteuid().as_raw(), 0, "{error}");
                    assert!(error.contains("cannot hand"), "{name}: {error}");
                    assert!(error.contains(name), "{name}: {error}");
                }
            }
        }
        // Both archive branches end to end under the
        // restrictive umask: the staged cont the
        // build-user skopeo reads is owner-readable
        // 0600, and the sidecar publishes.
        let stub_dir = root.join("stubs");
        std::fs::create_dir_all(&stub_dir).unwrap();
        let log = root.join("skopeo.log");
        let skopeo = stub_dir.join("skopeo");
        std::fs::write(
            &skopeo,
            format!(
                "#!/bin/sh\n\
                 for arg in \"$@\"; do case \"$arg\" in *:*/cont) path=${{arg#*:}} ;; esac; done\n\
                 stat -c '%u %g %a' \"$path\" >> {}\n\
                 test -r \"$path\"\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&skopeo, std::fs::Permissions::from_mode(0o755)).unwrap();
        for tool in ["umoci", "rpm"] {
            let stub = stub_dir.join(tool);
            std::fs::write(
                &stub,
                if tool == "umoci" {
                    "#!/bin/sh\nmkdir -p \"$5/rootfs\"\n"
                } else {
                    "#!/bin/sh\nprintf 'demo|0|1|1|noarch||MIT\\n'\n"
                },
            )
            .unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(root.join("image.tar"), "archive").unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(b"archive").unwrap();
        std::fs::write(root.join("image.tar.gz"), encoder.finish().unwrap()).unwrap();
        let identity = ToolIdentity::new(
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
            None,
        );
        let mut env = BTreeMap::new();
        env.insert(
            "PATH".to_owned(),
            format!(
                "{}:{}",
                stub_dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        for archive in ["/image.tar", "/image.tar.gz"] {
            run_image_operation_as(
                &ImageOperation::PackageLists {
                    jobs: vec![PackageListJob {
                        source: PackageSource::Archive {
                            archive: posix(archive),
                            transport: "docker-archive".into(),
                        },
                        query: PackageQuery::Packages,
                        output: Some(posix("/image.packages")),
                        rootless: true,
                        nested_chroot: false,
                    }],
                },
                &root,
                &env,
                Some(identity.clone()),
            )
            .unwrap_or_else(|error| panic!("{archive} under umask 0077: {error}"));
            assert!(root.join("image.packages").exists(), "{archive} sidecar");
        }
        let recorded = std::fs::read_to_string(&log).unwrap();
        let expected = format!("{} {} 600\n", identity.uid, identity.gid);
        assert_eq!(recorded, expected.repeat(2), "staged cont owner/mode");
        let _ = rustix::process::umask(previous);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_tool_separates_stderr_and_times_out() {
        let output = run_bounded_tool(
            "sh",
            &["-c".into(), "echo out; echo err >&2".into()],
            &[],
            None,
            None,
            None,
            Duration::from_secs(10),
            None,
        )
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), "out\n");
        assert_eq!(output.stderr, "err\n");
        let error = run_bounded_tool(
            "sh",
            &["-c".into(), "sleep 5".into()],
            &[],
            None,
            None,
            None,
            Duration::from_millis(100),
            None,
        )
        .err()
        .expect("timeout is an error");
        assert!(error.contains("timed out"), "{error}");
        // A grandchild holding stdout after the tool
        // exits dies with the process group instead of
        // blocking the reader join for its whole sleep.
        let started = Instant::now();
        let output = run_bounded_tool(
            "sh",
            &["-c".into(), "sleep 30 & echo done".into()],
            &[],
            None,
            None,
            None,
            Duration::from_secs(10),
            None,
        )
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), "done\n");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "grandchild held the capture for {:?}",
            started.elapsed()
        );
        // A `setsid` grandchild escapes the group kill
        // and holds stdout and stdin past the tool's
        // exit: the join bound expires, the pipes close,
        // and the run refuses instead of hanging or
        // publishing a partial capture.
        let dir = temp_root("bounded-setsid");
        let started = Instant::now();
        let error = run_bounded_tool(
            "sh",
            &[
                "-c".into(),
                "python3 -c 'import os,time; os.setsid(); open(\"pid\",\"w\").write(str(os.getpid())); time.sleep(30)' & while [ ! -f pid ]; do sleep 0.01; done; echo done".into(),
            ],
            &[],
            Some(vec![b'x'; 1024 * 1024]),
            None,
            None,
            Duration::from_secs(10),
            Some(&dir),
        )
        .err()
        .expect("held pipes are an error");
        assert!(error.contains("held its pipes"), "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "setsid grandchild held the joins for {:?}",
            started.elapsed()
        );
        let pid = std::fs::read_to_string(dir.join("pid")).unwrap();
        let _ = Command::new("kill").arg(pid.trim()).status();
        let _ = std::fs::remove_dir_all(&dir);
        // Overflow is judged after exit and drain too: a
        // tool that spews past the capture bound and
        // exits between polls refuses, never publishing
        // the truncated capture as whole.
        let error = run_bounded_tool(
            "sh",
            &[
                "-c".into(),
                format!("head -c {} /dev/zero", TOOL_STDOUT_CAP + 1),
            ],
            &[],
            None,
            None,
            None,
            Duration::from_secs(30),
            None,
        )
        .err()
        .expect("overflow is an error");
        assert!(error.contains("capture bound"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn final_component_directory_symlink_escapes_refuse() {
        let root = temp_root("image-final-link");
        let outside = temp_root("image-final-outside");
        std::fs::write(outside.join("image.iso"), b"iso").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("OTHER")).unwrap();
        let env = BTreeMap::new();
        // Milestone, pin, bundle, and kiwi archive pin
        // all traverse the named directory: a final
        // link out refuses before any write.
        for operation in [
            ImageOperation::Milestone {
                dir: posix("/OTHER"),
                milestone: "Beta1".into(),
                epoch: None,
            },
            ImageOperation::OutputPin {
                dirs: vec![posix("/OTHER")],
                epoch: 1_767_225_600,
                tree: true,
            },
            ImageOperation::KiwiArchivePin {
                dir: posix("/OTHER"),
                epoch: 1_767_225_600,
            },
            ImageOperation::KiwiBundle {
                target: posix("/OTHER"),
                bundle_id: "image".into(),
            },
        ] {
            let error = run_image_operation(&operation, &root, &env).unwrap_err();
            assert!(error.contains("resolves outside"), "{operation:?}: {error}");
        }
        assert!(!outside.join("image.milestone").exists());
        // Kiwi repos: sources/repos is the final link out.
        std::fs::create_dir_all(root.join("SOURCES")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("SOURCES/repos")).unwrap();
        let error = run_image_operation(
            &ImageOperation::KiwiReposPrep {
                sources: posix("/SOURCES"),
                repositories: vec!["repo".into()],
            },
            &root,
            &env,
        )
        .unwrap_err();
        assert!(error.contains("resolves outside"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn archive_pin_set_mode_never_follows_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("pin-nofollow");
        let outside = root.join("outside.tar");
        std::fs::write(&outside, b"tar").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = root.join("link.tar");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(pin_file(&link, 1_767_225_600).is_err());
        assert_eq!(
            std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn archive_pin_hardlinked_refuses() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // A hardlinked archive refuses by name with
        // and without the OCI retar: retar never
        // replaces the shared name and the pin never
        // chmods or stamps the shared inode, so the
        // outside name keeps bytes, mode, and mtime,
        // and no unpinned wrapper publishes under the
        // declared epoch.
        for oci in [false, true] {
            let root = temp_root(&format!("pin-hardlink-{oci}"));
            let outside = root.parent().unwrap().join(format!(
                "{}-outside.tar",
                root.file_name().unwrap().to_string_lossy()
            ));
            std::fs::write(&outside, b"outside").unwrap();
            std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
            set_mtime(&outside, 42).unwrap();
            let archive = root.join("archive.tar");
            std::fs::hard_link(&outside, &archive).unwrap();
            let error = run_image_operation(
                &ImageOperation::ArchivePin {
                    archive: posix("/archive.tar"),
                    epoch: 1_767_225_600,
                    oci,
                },
                &root,
                &BTreeMap::new(),
            )
            .unwrap_err();
            assert!(error.contains("archive.tar"), "oci={oci}: {error}");
            assert!(error.contains("hardlinked"), "oci={oci}: {error}");
            assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
            let outside_meta = std::fs::metadata(&outside).unwrap();
            assert_eq!(outside_meta.permissions().mode() & 0o777, 0o600);
            assert_eq!(outside_meta.mtime(), 42);
            let archive_meta = std::fs::metadata(&archive).unwrap();
            assert_eq!(archive_meta.ino(), outside_meta.ino());
            assert_eq!(archive_meta.nlink(), 2);
            let _ = std::fs::remove_file(&outside);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[cfg(unix)]
    #[test]
    fn archive_pin_non_regular_refuses() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        // A non-regular archive (directory or fifo)
        // refuses by name with and without the OCI
        // retar: retar never opens it and the pin
        // never chmods or stamps it.
        for oci in [false, true] {
            for shape in ["directory", "fifo"] {
                let root = temp_root(&format!("pin-non-regular-{shape}-{oci}"));
                let archive = root.join("archive.tar");
                let mode = if shape == "directory" {
                    std::fs::create_dir(&archive).unwrap();
                    0o755
                } else {
                    let status = Command::new("mkfifo").arg(&archive).status().unwrap();
                    assert!(status.success(), "mkfifo fixture failed with {status}");
                    0o600
                };
                std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(mode)).unwrap();
                set_mtime(&archive, 42).unwrap();
                let error = run_image_operation(
                    &ImageOperation::ArchivePin {
                        archive: posix("/archive.tar"),
                        epoch: 1_767_225_600,
                        oci,
                    },
                    &root,
                    &BTreeMap::new(),
                )
                .unwrap_err();
                assert!(error.contains("archive.tar"), "{shape} oci={oci}: {error}");
                assert!(
                    error.contains("not a regular file"),
                    "{shape} oci={oci}: {error}"
                );
                let meta = std::fs::symlink_metadata(&archive).unwrap();
                assert_eq!(meta.permissions().mode() & 0o777, mode);
                assert_eq!(meta.mtime(), 42);
                if shape == "directory" {
                    assert!(meta.is_dir());
                } else {
                    assert!(meta.file_type().is_fifo());
                }
                let _ = std::fs::remove_dir_all(&root);
            }
        }
    }

    // ---- kiwi archive-internal pin ----

    const KIWI_EPOCH: u64 = 1_767_225_600;

    fn kiwi_sha(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    struct KiwiMember {
        name: &'static str,
        mode: u32,
        uid: u64,
        mtime: u64,
        uname: &'static str,
        kind: tar::EntryType,
        link: &'static str,
        data: &'static [u8],
    }

    fn kiwi_member(name: &'static str, mtime: u64, data: &'static [u8]) -> KiwiMember {
        KiwiMember {
            name,
            mode: 0o644,
            uid: 0,
            mtime,
            uname: "root",
            kind: tar::EntryType::Regular,
            link: "",
            data,
        }
    }

    fn kiwi_tar(members: &[KiwiMember]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for member in members {
            let mut header = tar::Header::new_gnu();
            header.set_mode(member.mode);
            header.set_uid(member.uid);
            header.set_gid(member.uid);
            header.set_mtime(member.mtime);
            header.set_username(member.uname).unwrap();
            header.set_groupname(member.uname).unwrap();
            header.set_entry_type(member.kind);
            if !member.link.is_empty() {
                header.set_link_name(member.link).unwrap();
            }
            let data: &[u8] = if member.kind.is_file() {
                member.data
            } else {
                &[]
            };
            header.set_size(data.len() as u64);
            builder.append_data(&mut header, member.name, data).unwrap();
        }
        builder.finish().unwrap();
        builder.into_inner().unwrap()
    }

    fn kiwi_layer(wall: u64, uname: &'static str) -> Vec<u8> {
        let mut hostname = kiwi_member("etc/hostname", wall, b"host\n");
        hostname.uid = 1000;
        hostname.uname = uname;
        let mut tool = kiwi_member("usr/bin/tool", 1_000_000_000, b"tool");
        tool.mode = 0o4755;
        let mut link = kiwi_member("etc/link", wall, b"");
        link.kind = tar::EntryType::Symlink;
        link.link = "hostname";
        link.mode = 0o777;
        let mut hard = kiwi_member("etc/hard", wall, b"");
        hard.kind = tar::EntryType::Link;
        hard.link = "etc/hostname";
        kiwi_tar(&[hostname, tool, link, hard])
    }

    fn kiwi_gzip(data: &[u8], mtime: u32) -> Vec<u8> {
        let mut encoder = flate2::GzBuilder::new()
            .mtime(mtime)
            .filename("layer.tar")
            .write(Vec::new(), flate2::Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn kiwi_run_pin(root: &Path) -> Result<String, String> {
        run_image_operation(
            &ImageOperation::KiwiArchivePin {
                dir: posix("/OTHER"),
                epoch: KIWI_EPOCH,
            },
            root,
            &BTreeMap::new(),
        )
    }

    fn kiwi_pin_dir(name: &str, archive_name: &str, bytes: &[u8]) -> (PathBuf, PathBuf) {
        let root = temp_root(name);
        let dir = root.join("OTHER");
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join(archive_name);
        std::fs::write(&archive, bytes).unwrap();
        (root, archive)
    }

    fn kiwi_wrapper_members(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
        let mut archive = tar::Archive::new(bytes);
        let mut members = BTreeMap::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            if entry.header().entry_type().is_dir() {
                continue;
            }
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            members.insert(path, data);
        }
        members
    }

    fn kiwi_docker_fixture(created: &str, wall: u64, uname: &'static str, flip: bool) -> Vec<u8> {
        let layer = kiwi_layer(wall, uname);
        let config = if flip {
            format!(
                "{{\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"sha256:{}\"]}},\
                 \"history\":[{{\"created\":\"{created}\",\"created_by\":\"kiwi\"}}],\
                 \"created\":\"{created}\",\"architecture\":\"x86_64\",\"os\":\"linux\",\
                 \"config\":{{\"Labels\":{{\"org.opencontainers.image.created\":\"{created}\"}}}}}}",
                kiwi_sha(&layer)
            )
        } else {
            format!(
                "{{\"architecture\":\"x86_64\",\"created\":\"{created}\",\"os\":\"linux\",\
                 \"config\":{{\"Labels\":{{\"org.opencontainers.image.created\":\"{created}\"}} }},\
                 \"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"sha256:{}\"]}},\
                 \"history\":[{{\"created_by\":\"kiwi\",\"created\":\"{created}\"}}]}}",
                kiwi_sha(&layer)
            )
        };
        let config_name = format!("{}.json", kiwi_sha(config.as_bytes()));
        let manifest = format!(
            "[{{\"Config\":\"{config_name}\",\"RepoTags\":[\"img:latest\"],\
             \"Layers\":[\"layer1/layer.tar\"]}}]"
        );
        let legacy = format!("{{\"created\":\"{created}\",\"architecture\":\"x86_64\"}}");
        let mut members = vec![
            kiwi_member(
                "manifest.json",
                wall,
                Box::leak(manifest.into_boxed_str()).as_bytes(),
            ),
            kiwi_member(
                Box::leak(config_name.into_boxed_str()),
                wall,
                Box::leak(config.into_boxed_str()).as_bytes(),
            ),
            kiwi_member(
                "layer1/layer.tar",
                wall,
                Box::leak(layer.into_boxed_slice()),
            ),
            kiwi_member("layer1/VERSION", wall, b"1.0\n"),
            kiwi_member(
                "layer1/json",
                wall,
                Box::leak(legacy.into_boxed_str()).as_bytes(),
            ),
        ];
        if flip {
            members.reverse();
        }
        kiwi_tar(&members)
    }

    #[test]
    fn kiwi_internal_docker_pin_is_deterministic() {
        let mut pinned = Vec::new();
        for (index, fixture) in [
            kiwi_docker_fixture("2027-06-01T12:00:00Z", 1_800_000_000, "alice", false),
            kiwi_docker_fixture("2027-07-02T13:00:00.123456789Z", 1_810_000_000, "bob", true),
        ]
        .iter()
        .enumerate()
        {
            let (root, archive) =
                kiwi_pin_dir(&format!("kiwi-docker-{index}"), "img.docker.tar", fixture);
            std::fs::write(
                root.join("OTHER/img.docker.tar.sha256"),
                "stale  img.docker.tar\n",
            )
            .unwrap();
            kiwi_run_pin(&root).unwrap();
            let bytes = std::fs::read(&archive).unwrap();
            let sidecar =
                std::fs::read_to_string(root.join("OTHER/img.docker.tar.sha256")).unwrap();
            assert_eq!(
                sidecar,
                format!("{}  img.docker.tar\n", kiwi_sha(&bytes)),
                "sidecar regenerated over pinned bytes"
            );
            pinned.push(bytes);
            let _ = std::fs::remove_dir_all(&root);
        }
        assert_eq!(
            pinned[0], pinned[1],
            "perturbed docker archives pin identical"
        );
        let members = kiwi_wrapper_members(&pinned[0]);
        let manifest: serde_json::Value =
            serde_json::from_slice(&members["manifest.json"]).unwrap();
        let config_name = manifest[0]["Config"].as_str().unwrap();
        let config_bytes = &members[config_name];
        assert_eq!(
            config_name,
            format!("{}.json", kiwi_sha(config_bytes)),
            "config member renamed to its pinned digest"
        );
        let config: serde_json::Value = serde_json::from_slice(config_bytes).unwrap();
        assert_eq!(config["created"], "2026-01-01T00:00:00Z");
        assert_eq!(config["history"][0]["created"], "2026-01-01T00:00:00Z");
        assert_eq!(
            config["config"]["Labels"]["org.opencontainers.image.created"],
            "2026-01-01T00:00:00Z"
        );
        let layer = &members["layer1/layer.tar"];
        assert_eq!(
            config["rootfs"]["diff_ids"][0],
            format!("sha256:{}", kiwi_sha(layer)),
            "diff_id recomputed over pinned layer"
        );
        let legacy: serde_json::Value = serde_json::from_slice(&members["layer1/json"]).unwrap();
        assert_eq!(legacy["created"], "2026-01-01T00:00:00Z");
        let mut archive = tar::Archive::new(layer.as_slice());
        let mut seen = BTreeMap::new();
        for entry in archive.entries().unwrap() {
            let entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            seen.insert(
                path,
                (
                    entry.header().mtime().unwrap(),
                    entry.header().uid().unwrap(),
                    entry.header().username().unwrap().unwrap_or("").to_owned(),
                    entry.header().mode().unwrap(),
                    entry.header().entry_type(),
                    entry
                        .header()
                        .link_name()
                        .unwrap()
                        .map(|name| name.to_string_lossy().into_owned()),
                ),
            );
        }
        assert_eq!(seen["etc/hostname"].0, KIWI_EPOCH, "wall mtime clamps");
        assert_eq!(seen["etc/hostname"].1, 1000, "owner uid preserved");
        assert_eq!(seen["etc/hostname"].2, "", "uname pinned empty");
        assert_eq!(
            seen["usr/bin/tool"].0, 1_000_000_000,
            "older mtime preserved"
        );
        assert_eq!(seen["usr/bin/tool"].3, 0o4755, "mode preserved");
        assert!(seen["etc/link"].4.is_symlink());
        assert_eq!(seen["etc/link"].5.as_deref(), Some("hostname"));
        assert!(seen["etc/hard"].4.is_hard_link());
        assert_eq!(seen["etc/hard"].5.as_deref(), Some("etc/hostname"));
    }

    fn kiwi_oci_fixture(created: &str, wall: u64, uname: &'static str, flip: bool) -> Vec<u8> {
        let layer = kiwi_layer(wall, uname);
        let layer_gz = kiwi_gzip(&layer, wall as u32);
        let config = format!(
            "{{\"architecture\":\"x86_64\",\"created\":\"{created}\",\"os\":\"linux\",\
             \"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"sha256:{}\"]}},\
             \"history\":[{{\"created\":\"{created}\"}}]}}",
            kiwi_sha(&layer)
        );
        let manifest = format!(
            "{{\"schemaVersion\":2,\
             \"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
             \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{}\",\"size\":{}}},\
             \"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+gzip\",\
             \"digest\":\"sha256:{}\",\"size\":{}}}]}}",
            kiwi_sha(config.as_bytes()),
            config.len(),
            kiwi_sha(&layer_gz),
            layer_gz.len()
        );
        let index = format!(
            "{{\"schemaVersion\":2,\
             \"mediaType\":\"application/vnd.oci.image.index.v1+json\",\
             \"manifests\":[{{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
             \"digest\":\"sha256:{}\",\"size\":{},\
             \"annotations\":{{\"org.opencontainers.image.created\":\"{created}\"}}}}]}}",
            kiwi_sha(manifest.as_bytes()),
            manifest.len()
        );
        let blob = |bytes: Vec<u8>| -> (&'static str, &'static [u8]) {
            let name = format!("blobs/sha256/{}", kiwi_sha(&bytes));
            (
                Box::leak(name.into_boxed_str()),
                Box::leak(bytes.into_boxed_slice()),
            )
        };
        let (config_name, config_data) = blob(config.into_bytes());
        let (layer_name, layer_data) = blob(layer_gz);
        let (manifest_name, manifest_data) = blob(manifest.into_bytes());
        let mut members = vec![
            kiwi_member("oci-layout", wall, b"{\"imageLayoutVersion\":\"1.0.0\"}"),
            kiwi_member(
                "index.json",
                wall,
                Box::leak(index.into_boxed_str()).as_bytes(),
            ),
            kiwi_member(config_name, wall, config_data),
            kiwi_member(layer_name, wall, layer_data),
            kiwi_member(manifest_name, wall, manifest_data),
        ];
        if flip {
            members.reverse();
        }
        kiwi_tar(&members)
    }

    #[test]
    fn kiwi_internal_oci_pin_is_deterministic() {
        let mut pinned = Vec::new();
        for (index, fixture) in [
            kiwi_oci_fixture("2027-06-01T12:00:00Z", 1_800_000_000, "alice", false),
            kiwi_oci_fixture("2027-07-02T13:00:00Z", 1_810_000_000, "bob", true),
        ]
        .iter()
        .enumerate()
        {
            let (root, archive) =
                kiwi_pin_dir(&format!("kiwi-oci-{index}"), "img.oci.tar", fixture);
            kiwi_run_pin(&root).unwrap();
            pinned.push(std::fs::read(&archive).unwrap());
            let _ = std::fs::remove_dir_all(&root);
        }
        assert_eq!(pinned[0], pinned[1], "perturbed oci archives pin identical");
        let members = kiwi_wrapper_members(&pinned[0]);
        let index: serde_json::Value = serde_json::from_slice(&members["index.json"]).unwrap();
        let descriptor = &index["manifests"][0];
        assert_eq!(
            descriptor["annotations"]["org.opencontainers.image.created"],
            "2026-01-01T00:00:00Z"
        );
        let manifest_name = format!(
            "blobs/sha256/{}",
            descriptor["digest"]
                .as_str()
                .unwrap()
                .strip_prefix("sha256:")
                .unwrap()
        );
        let manifest_bytes = &members[&manifest_name];
        assert_eq!(
            descriptor["size"].as_u64().unwrap(),
            manifest_bytes.len() as u64
        );
        let manifest: serde_json::Value = serde_json::from_slice(manifest_bytes).unwrap();
        {
            let field = "config";
            let digest = manifest[field]["digest"].as_str().unwrap();
            let blob = &members[&format!("blobs/sha256/{}", &digest[7..])];
            assert_eq!(kiwi_sha(blob), &digest[7..]);
            assert_eq!(manifest[field]["size"].as_u64().unwrap(), blob.len() as u64);
        }
        let layer_digest = manifest["layers"][0]["digest"].as_str().unwrap();
        let layer_gz = &members[&format!("blobs/sha256/{}", &layer_digest[7..])];
        assert_eq!(kiwi_sha(layer_gz), &layer_digest[7..]);
        assert_eq!(
            manifest["layers"][0]["size"].as_u64().unwrap(),
            layer_gz.len() as u64
        );
        assert_eq!(
            &layer_gz[4..8],
            &(KIWI_EPOCH as u32).to_le_bytes(),
            "gzip mtime"
        );
        assert_eq!(layer_gz[3] & 0x08, 0, "gzip carries no filename");
        let mut layer = Vec::new();
        flate2::read::GzDecoder::new(layer_gz.as_slice())
            .read_to_end(&mut layer)
            .unwrap();
        let config_digest = manifest["config"]["digest"].as_str().unwrap();
        let config: serde_json::Value =
            serde_json::from_slice(&members[&format!("blobs/sha256/{}", &config_digest[7..])])
                .unwrap();
        assert_eq!(config["created"], "2026-01-01T00:00:00Z");
        assert_eq!(
            config["rootfs"]["diff_ids"][0],
            format!("sha256:{}", kiwi_sha(&layer))
        );
    }

    #[test]
    fn kiwi_internal_tbz_and_zip_pin_deterministic() {
        // tbz: perturbed wall mtimes, owner names, and
        // bzip2 level converge; member order is the
        // declared root order and stays.
        let mut pinned = Vec::new();
        for (index, (wall, uname, level)) in
            [(1_800_000_000u64, "alice", 1u32), (1_810_000_000, "bob", 9)]
                .iter()
                .enumerate()
        {
            let root_tar = kiwi_layer(*wall, uname);
            let mut encoder =
                bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(*level));
            encoder.write_all(&root_tar).unwrap();
            let fixture = encoder.finish().unwrap();
            let (root, archive) = kiwi_pin_dir(&format!("kiwi-tbz-{index}"), "img.tbz", &fixture);
            kiwi_run_pin(&root).unwrap();
            pinned.push(std::fs::read(&archive).unwrap());
            let _ = std::fs::remove_dir_all(&root);
        }
        assert_eq!(pinned[0], pinned[1], "perturbed tbz archives pin identical");
        let mut root_tar = Vec::new();
        bzip2::read::BzDecoder::new(pinned[0].as_slice())
            .read_to_end(&mut root_tar)
            .unwrap();
        let mut archive = tar::Archive::new(root_tar.as_slice());
        let first = archive.entries().unwrap().next().unwrap().unwrap();
        assert_eq!(first.path().unwrap().to_string_lossy(), "etc/hostname");
        assert_eq!(first.header().mtime().unwrap(), KIWI_EPOCH);

        // appx zip: perturbed member order, DOS times,
        // UT extras, and the nested root tar.gz converge.
        let mut pinned = Vec::new();
        for index in 0..2 {
            let wall = if index == 0 {
                1_800_000_000
            } else {
                1_810_000_000
            };
            let nested = kiwi_gzip(&kiwi_layer(wall, "alice"), wall as u32);
            let manifest: &[u8] = b"<Package/>";
            let logo: &[u8] = b"logo";
            let entries: Vec<(&str, &[u8], zip::CompressionMethod)> = if index == 0 {
                vec![
                    ("install.tar.gz", &nested, zip::CompressionMethod::Deflated),
                    (
                        "AppxManifest.xml",
                        manifest,
                        zip::CompressionMethod::Deflated,
                    ),
                    ("assets/logo.txt", logo, zip::CompressionMethod::Stored),
                ]
            } else {
                vec![
                    ("assets/logo.txt", logo, zip::CompressionMethod::Stored),
                    (
                        "AppxManifest.xml",
                        manifest,
                        zip::CompressionMethod::Deflated,
                    ),
                    ("install.tar.gz", &nested, zip::CompressionMethod::Deflated),
                ]
            };
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            for (name, data, method) in entries {
                let mut options = zip::write::FullFileOptions::default().compression_method(method);
                if method == zip::CompressionMethod::Deflated {
                    options = options.compression_level(Some(1));
                }
                let options = options
                    .unix_permissions(0o644)
                    .last_modified_time(
                        zip::DateTime::from_date_and_time(2027, 6, 1 + index as u8, 12, 0, 0)
                            .unwrap(),
                    )
                    .with_extended_timestamp(Some(wall as u32), None, None)
                    .unwrap();
                writer.start_file(name, options).unwrap();
                writer.write_all(data).unwrap();
            }
            let fixture = writer.finish().unwrap().into_inner();
            let (root, archive) = kiwi_pin_dir(&format!("kiwi-appx-{index}"), "img.appx", &fixture);
            kiwi_run_pin(&root).unwrap();
            pinned.push(std::fs::read(&archive).unwrap());
            let _ = std::fs::remove_dir_all(&root);
        }
        assert_eq!(
            pinned[0], pinned[1],
            "perturbed appx archives pin identical"
        );
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(pinned[0].clone())).unwrap();
        let names: Vec<String> = (0..archive.len())
            .map(|index| {
                archive
                    .by_index(index)
                    .unwrap()
                    .name()
                    .unwrap()
                    .into_owned()
            })
            .collect();
        assert_eq!(
            names,
            ["AppxManifest.xml", "assets/logo.txt", "install.tar.gz"],
            "zip members sort bytewise"
        );
        for index in 0..archive.len() {
            let member = archive.by_index(index).unwrap();
            let modified = member.last_modified().unwrap();
            assert_eq!(
                (
                    modified.year(),
                    modified.month(),
                    modified.day(),
                    modified.hour(),
                    modified.minute(),
                    modified.second()
                ),
                (2026, 1, 1, 0, 0, 0),
                "DOS timestamp pins at the epoch"
            );
            let ut = member.extra_data_fields().find_map(|field| match field {
                zip::ExtraField::ExtendedTimestamp(timestamp) => timestamp.mod_time(),
                _ => None,
            });
            assert_eq!(ut, Some(KIWI_EPOCH as u32), "UT extra pins at the epoch");
            assert_eq!(member.unix_mode().unwrap() & 0o777, 0o644);
        }
        let mut nested = Vec::new();
        archive
            .by_name("install.tar.gz")
            .unwrap()
            .read_to_end(&mut nested)
            .unwrap();
        assert_eq!(&nested[4..8], &(KIWI_EPOCH as u32).to_le_bytes());
        let mut root_tar = Vec::new();
        flate2::read::GzDecoder::new(nested.as_slice())
            .read_to_end(&mut root_tar)
            .unwrap();
        let mut tar = tar::Archive::new(root_tar.as_slice());
        let first = tar.entries().unwrap().next().unwrap().unwrap();
        assert_eq!(first.header().mtime().unwrap(), KIWI_EPOCH);

        // wsl root tar.gz shape pins the same way.
        let fixture = kiwi_gzip(&kiwi_layer(1_800_000_000, "alice"), 1_800_000_000);
        let (root, archive) = kiwi_pin_dir("kiwi-wsl", "img.wsl", &fixture);
        kiwi_run_pin(&root).unwrap();
        let bytes = std::fs::read(&archive).unwrap();
        assert_eq!(&bytes[4..8], &(KIWI_EPOCH as u32).to_le_bytes());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn kiwi_legacy_nested_sidecar_and_duplicate_shapes_judge_whole() {
        // Legacy docker members: every timestamp field
        // of a layer `json` pins, VERSION and
        // repositories judge as declared text, and a
        // legacy member outside the layer-directory
        // shape, an unmodelled timestamp, or a
        // duplicate JSON key refuses by name.
        let wall = "2027-06-01T12:00:00Z";
        let docker = |legacy: Vec<KiwiMember>| -> Vec<u8> {
            let layer = kiwi_layer(1_800_000_000, "alice");
            let config = format!(
                "{{\"architecture\":\"x86_64\",\"created\":\"{wall}\",\
                 \"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"sha256:{}\"]}}}}",
                kiwi_sha(&layer)
            );
            let manifest = "[{\"Config\":\"cfg.json\",\"RepoTags\":[\"img:latest\"],\
                            \"Layers\":[\"layer1/layer.tar\"]}]";
            let mut members = vec![
                kiwi_member("manifest.json", 1_800_000_000, manifest.as_bytes()),
                kiwi_member(
                    "cfg.json",
                    1_800_000_000,
                    Box::leak(config.into_boxed_str()).as_bytes(),
                ),
                kiwi_member(
                    "layer1/layer.tar",
                    1_800_000_000,
                    Box::leak(layer.into_boxed_slice()),
                ),
            ];
            members.extend(legacy);
            kiwi_tar(&members)
        };
        let legacy_json = format!(
            "{{\"created\":\"{wall}\",\"build_time\":1800000000,\
             \"config\":{{\"Labels\":{{\"org.opencontainers.image.created\":\"{wall}\"}}}} ,\
             \"history\":[{{\"created\":\"{wall}\"}}]}}"
        );
        let fixture = docker(vec![
            kiwi_member("layer1/VERSION", 1_800_000_000, b"1.0\n"),
            kiwi_member(
                "layer1/json",
                1_800_000_000,
                Box::leak(legacy_json.into_boxed_str()).as_bytes(),
            ),
            kiwi_member(
                "repositories",
                1_800_000_000,
                b"{\"img\":{\"latest\":\"layer1\"}}",
            ),
        ]);
        let (root, archive) = kiwi_pin_dir("kiwi-legacy-pin", "img.docker.tar", &fixture);
        kiwi_run_pin(&root).unwrap();
        let members = kiwi_wrapper_members(&std::fs::read(&archive).unwrap());
        let legacy: serde_json::Value = serde_json::from_slice(&members["layer1/json"]).unwrap();
        assert_eq!(legacy["created"], "2026-01-01T00:00:00Z");
        assert_eq!(legacy["build_time"], KIWI_EPOCH);
        assert_eq!(
            legacy["config"]["Labels"]["org.opencontainers.image.created"],
            "2026-01-01T00:00:00Z"
        );
        assert_eq!(legacy["history"][0]["created"], "2026-01-01T00:00:00Z");
        let _ = std::fs::remove_dir_all(&root);
        for (shape, legacy, needle) in [
            (
                "deep-json",
                vec![kiwi_member("a/b/json", 1_800_000_000, b"{}")],
                "a/b/json",
            ),
            (
                "version-stamp",
                vec![kiwi_member(
                    "layer1/VERSION",
                    1_800_000_000,
                    b"built 2027-06-01T12:00:00Z\n",
                )],
                "VERSION",
            ),
            (
                "repositories-stamp",
                vec![kiwi_member(
                    "repositories",
                    1_800_000_000,
                    b"{\"img\":{\"latest\":\"2027-06-01T12:00:00Z\"}}",
                )],
                "repositories",
            ),
            (
                "json-note-stamp",
                vec![kiwi_member(
                    "layer1/json",
                    1_800_000_000,
                    Box::leak(format!("{{\"note\":\"built {wall}\"}}").into_boxed_str()).as_bytes(),
                )],
                "layer1/json",
            ),
            (
                "json-duplicate",
                vec![kiwi_member(
                    "layer1/json",
                    1_800_000_000,
                    b"{\"created\":\"2027-06-01T12:00:00Z\",\"created\":\"2027-06-01T12:00:00Z\"}",
                )],
                "duplicate",
            ),
        ] {
            let fixture = docker(legacy);
            let (root, archive) =
                kiwi_pin_dir(&format!("kiwi-legacy-{shape}"), "img.docker.tar", &fixture);
            let error = kiwi_run_pin(&root).unwrap_err();
            assert!(error.contains(needle), "{shape}: {error}");
            assert_eq!(std::fs::read(&archive).unwrap(), fixture, "{shape}");
            let _ = std::fs::remove_dir_all(&root);
        }
        // A duplicate key in the manifest refuses too:
        // canonical JSON never silently collapses it.
        let layer = kiwi_layer(1_800_000_000, "alice");
        let config = format!(
            "{{\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"sha256:{}\"]}}}}",
            kiwi_sha(&layer)
        );
        let fixture = kiwi_tar(&[
            kiwi_member(
                "manifest.json",
                1_800_000_000,
                b"[{\"Config\":\"cfg.json\",\"Config\":\"cfg.json\",\"Layers\":[\"layer1/layer.tar\"]}]",
            ),
            kiwi_member(
                "cfg.json",
                1_800_000_000,
                Box::leak(config.into_boxed_str()).as_bytes(),
            ),
            kiwi_member(
                "layer1/layer.tar",
                1_800_000_000,
                Box::leak(layer.into_boxed_slice()),
            ),
        ]);
        let (root, _archive) = kiwi_pin_dir("kiwi-duplicate-manifest", "img.docker.tar", &fixture);
        let error = kiwi_run_pin(&root).unwrap_err();
        assert!(error.contains("duplicate"), "{error}");
        let _ = std::fs::remove_dir_all(&root);

        // Zip nested archive compression variants and
        // archive-magic payloads refuse by name.
        for (shape, member, payload) in [
            ("tar-xz", "root.tar.xz", b"xz-bytes".as_slice()),
            ("tar-zst", "root.tar.zst", b"zst-bytes".as_slice()),
            ("xz", "data.xz", b"xz-bytes".as_slice()),
            ("zst", "data.zst", b"zst-bytes".as_slice()),
            (
                "xz-magic",
                "payload.bin",
                b"\xfd7zXZ\x00\x00\x01".as_slice(),
            ),
            (
                "zstd-magic",
                "payload.bin",
                b"\x28\xb5\x2f\xfd\x00".as_slice(),
            ),
        ] {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            writer
                .start_file(member, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(payload).unwrap();
            let fixture = writer.finish().unwrap().into_inner();
            let (root, archive) = kiwi_pin_dir(&format!("kiwi-zip-{shape}"), "img.appx", &fixture);
            let error = kiwi_run_pin(&root).unwrap_err();
            assert!(error.contains(member), "{shape}: {error}");
            assert_eq!(std::fs::read(&archive).unwrap(), fixture, "{shape}");
            let _ = std::fs::remove_dir_all(&root);
        }

        // Checksum sidecars beyond `.sha256` naming a
        // pinned archive regenerate; a signature
        // sidecar and an archive-name variant beside
        // the modelled archive refuse.
        let root_tar = kiwi_layer(1_800_000_000, "alice");
        let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(9));
        encoder.write_all(&root_tar).unwrap();
        let fixture = encoder.finish().unwrap();
        let (root, archive) = kiwi_pin_dir("kiwi-sidecars", "img.tbz", &fixture);
        std::fs::write(
            root.join("OTHER/img.tbz.sha512"),
            format!("{}  img.tbz\n", "0".repeat(128)),
        )
        .unwrap();
        std::fs::write(
            root.join("OTHER/SHA256SUMS"),
            format!(
                "{}  img.tbz\n{}  notes.txt\n",
                "0".repeat(64),
                "1".repeat(64)
            ),
        )
        .unwrap();
        std::fs::write(root.join("OTHER/notes.txt"), b"notes").unwrap();
        kiwi_run_pin(&root).unwrap();
        let pinned = std::fs::read(&archive).unwrap();
        let sha512 = std::fs::read_to_string(root.join("OTHER/img.tbz.sha512")).unwrap();
        assert_eq!(
            sha512,
            format!("{}  img.tbz\n", pc_digest_bytes(PcAlgo::Sha512, &pinned)),
            "sha512 sidecar regenerated"
        );
        let sums = std::fs::read_to_string(root.join("OTHER/SHA256SUMS")).unwrap();
        assert!(
            sums.contains(&format!("{}  img.tbz", kiwi_sha(&pinned))),
            "SHA256SUMS regenerated: {sums}"
        );
        assert!(
            sums.contains(&format!("{}  notes.txt", "1".repeat(64))),
            "plain record stands: {sums}"
        );
        let _ = std::fs::remove_dir_all(&root);
        for (shape, extra, needle) in [
            ("signature", "img.tbz.asc", "img.tbz.asc"),
            ("variant-gz", "img.docker.tar.gz", "img.docker.tar.gz"),
            ("variant-upper", "other.TBZ", "other.TBZ"),
            ("variant-tar", "other.tar", "other.tar"),
        ] {
            let (root, archive) =
                kiwi_pin_dir(&format!("kiwi-sidecar-{shape}"), "img.tbz", &fixture);
            std::fs::write(root.join("OTHER").join(extra), b"extra").unwrap();
            let error = kiwi_run_pin(&root).unwrap_err();
            assert!(error.contains(needle), "{shape}: {error}");
            assert_eq!(std::fs::read(&archive).unwrap(), fixture, "{shape}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn kiwi_internal_unmodelled_shapes_refuse_by_name() {
        // Docker manifest naming a layer the archive
        // does not carry.
        let manifest = "[{\"Config\":\"cfg.json\",\"RepoTags\":null,\
                        \"Layers\":[\"layer1/layer.tar\"]}]";
        let config = "{\"architecture\":\"x86_64\",\"rootfs\":{\"type\":\"layers\",\
                      \"diff_ids\":[\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"]}}";
        let fixture = kiwi_tar(&[
            kiwi_member("manifest.json", 1_800_000_000, manifest.as_bytes()),
            kiwi_member("cfg.json", 1_800_000_000, config.as_bytes()),
        ]);
        let (root, archive) = kiwi_pin_dir("kiwi-refuse-docker", "img.docker.tar", &fixture);
        let error = kiwi_run_pin(&root).unwrap_err();
        assert!(error.contains("layer1/layer.tar"), "{error}");
        assert_eq!(
            std::fs::read(&archive).unwrap(),
            fixture,
            "refusal leaves bytes"
        );
        let _ = std::fs::remove_dir_all(&root);

        // OCI zstd layer: no deterministic recompress
        // modelled, refuses by media type.
        let layer = b"not-zstd";
        let config = "{\"architecture\":\"x86_64\",\"rootfs\":{\"type\":\"layers\",\
                      \"diff_ids\":[\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"]}}";
        let manifest = format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
             \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{}\",\"size\":{}}},\
             \"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+zstd\",\
             \"digest\":\"sha256:{}\",\"size\":{}}}]}}",
            kiwi_sha(config.as_bytes()),
            config.len(),
            kiwi_sha(layer),
            layer.len()
        );
        let index = format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\
             \"manifests\":[{{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
             \"digest\":\"sha256:{}\",\"size\":{}}}]}}",
            kiwi_sha(manifest.as_bytes()),
            manifest.len()
        );
        let blob = |bytes: &[u8]| -> &'static str {
            Box::leak(format!("blobs/sha256/{}", kiwi_sha(bytes)).into_boxed_str())
        };
        let fixture = kiwi_tar(&[
            kiwi_member(
                "oci-layout",
                1_800_000_000,
                b"{\"imageLayoutVersion\":\"1.0.0\"}",
            ),
            kiwi_member(
                "index.json",
                1_800_000_000,
                Box::leak(index.into_boxed_str()).as_bytes(),
            ),
            kiwi_member(blob(config.as_bytes()), 1_800_000_000, config.as_bytes()),
            kiwi_member(blob(layer), 1_800_000_000, layer),
            kiwi_member(
                blob(manifest.as_bytes()),
                1_800_000_000,
                Box::leak(manifest.into_boxed_str()).as_bytes(),
            ),
        ]);
        let (root, archive) = kiwi_pin_dir("kiwi-refuse-oci", "img.oci.tar", &fixture);
        let error = kiwi_run_pin(&root).unwrap_err();
        assert!(error.contains("zstd"), "{error}");
        assert_eq!(std::fs::read(&archive).unwrap(), fixture);
        let _ = std::fs::remove_dir_all(&root);

        // Signed appx: pinning would invalidate the
        // signature, so the shape refuses by name.
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .start_file(
                "AppxSignature.p7x",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        writer.write_all(b"sig").unwrap();
        let fixture = writer.finish().unwrap().into_inner();
        let (root, archive) = kiwi_pin_dir("kiwi-refuse-appx", "img.appx", &fixture);
        let error = kiwi_run_pin(&root).unwrap_err();
        assert!(error.contains("AppxSignature.p7x"), "{error}");
        assert_eq!(std::fs::read(&archive).unwrap(), fixture);
        let _ = std::fs::remove_dir_all(&root);

        // A tbz that is not bzip2 refuses by name.
        let (root, archive) = kiwi_pin_dir("kiwi-refuse-tbz", "img.tbz", b"plain");
        let error = kiwi_run_pin(&root).unwrap_err();
        assert!(error.contains("img.tbz"), "{error}");
        assert_eq!(std::fs::read(&archive).unwrap(), b"plain");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn kiwi_internal_top_level_special_and_hardlink_refuse() {
        let root_tar = kiwi_layer(1_800_000_000, "alice");
        let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(9));
        encoder.write_all(&root_tar).unwrap();
        let fixture = encoder.finish().unwrap();
        for shape in ["hardlink", "fifo"] {
            let (root, archive) = kiwi_pin_dir(&format!("kiwi-top-{shape}"), "img.tbz", &fixture);
            if shape == "hardlink" {
                std::fs::write(root.join("pool"), b"pool").unwrap();
                std::fs::hard_link(root.join("pool"), root.join("OTHER/img.packages")).unwrap();
            } else {
                let status = Command::new("mkfifo")
                    .arg(root.join("OTHER/img.packages"))
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            let error = kiwi_run_pin(&root).unwrap_err();
            assert!(error.contains("img.packages"), "{shape}: {error}");
            assert_eq!(
                std::fs::read(&archive).unwrap(),
                fixture,
                "{shape}: refusal leaves the archive standing"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn kiwi_internal_pax_and_hybrid_shapes_pin() {
        // PAX header: mtime clamps, uname drops, xattr
        // records carry, and a pax size override (header
        // size zero) still copies the payload whole.
        fn raw_header(name: &str, size: u64, mtime: u64, typeflag: u8) -> [u8; 512] {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            let field = |header: &mut [u8; 512], range: std::ops::Range<usize>, value: u64| {
                let width = range.end - range.start - 1;
                let text = format!("{value:0width$o}");
                header[range.start..range.start + width].copy_from_slice(text.as_bytes());
            };
            field(&mut header, 100..108, 0o644);
            field(&mut header, 108..116, 1000);
            field(&mut header, 116..124, 1000);
            field(&mut header, 124..136, size);
            field(&mut header, 136..148, mtime);
            header[156] = typeflag;
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            header[265..270].copy_from_slice(b"alice");
            header[148..156].fill(b' ');
            let sum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
            header[148..154].copy_from_slice(format!("{sum:06o}").as_bytes());
            header[154] = 0;
            header[155] = b' ';
            header
        }
        let record = |text: &str| -> String {
            let mut length = text.len() + 2;
            loop {
                let digits = length.to_string().len();
                if text.len() + 2 + digits == length {
                    break;
                }
                length = text.len() + 2 + digits;
            }
            format!("{length} {text}\n")
        };
        let pax = format!(
            "{}{}{}{}",
            record("mtime=1800000000.5"),
            record("uname=alice"),
            record("SCHILY.xattr.user.test=wallvalue"),
            record("size=5")
        );
        let mut tar = Vec::new();
        tar.extend(raw_header(
            "PaxHeaders/hostname",
            pax.len() as u64,
            1_800_000_000,
            b'x',
        ));
        tar.extend(pax.as_bytes());
        tar.resize(tar.len() + (512 - pax.len() % 512) % 512, 0);
        tar.extend(raw_header("etc/hostname", 0, 1_800_000_000, b'0'));
        tar.extend(b"host\n");
        tar.resize(tar.len() + 507, 0);
        tar.extend([0u8; 1024]);
        let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(9));
        encoder.write_all(&tar).unwrap();
        let fixture = encoder.finish().unwrap();
        let (root, archive) = kiwi_pin_dir("kiwi-pax", "img.tbz", &fixture);
        kiwi_run_pin(&root).unwrap();
        let mut pinned = Vec::new();
        bzip2::read::BzDecoder::new(std::fs::read(&archive).unwrap().as_slice())
            .read_to_end(&mut pinned)
            .unwrap();
        let text = String::from_utf8_lossy(&pinned);
        assert!(text.contains("mtime=1767225600"), "{text}");
        assert!(!text.contains("uname=alice"), "{text}");
        assert!(text.contains("SCHILY.xattr.user.test=wallvalue"), "{text}");
        assert!(text.contains("host\n"), "{text}");
        assert!(!text.contains("alice"), "header uname pinned empty: {text}");
        let _ = std::fs::remove_dir_all(&root);

        // Docker+OCI hybrid archive (modern docker
        // save): manifest.json and index.json name the
        // same config/layer blobs; both graphs pin and
        // stay consistent, perturbed arms converge.
        let mut pinned = Vec::new();
        for (arm, (created, wall)) in [
            ("2027-06-01T12:00:00Z", 1_800_000_000u64),
            ("2027-07-02T13:00:00Z", 1_810_000_000),
        ]
        .iter()
        .enumerate()
        {
            let layer = kiwi_layer(*wall, "alice");
            let layer_gz = kiwi_gzip(&layer, *wall as u32);
            let config = format!(
                "{{\"architecture\":\"x86_64\",\"created\":\"{created}\",\
                 \"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"sha256:{}\"]}}}}",
                kiwi_sha(&layer)
            );
            let manifest = format!(
                "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
                 \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
                 \"digest\":\"sha256:{}\",\"size\":{}}},\
                 \"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+gzip\",\
                 \"digest\":\"sha256:{}\",\"size\":{}}}]}}",
                kiwi_sha(config.as_bytes()),
                config.len(),
                kiwi_sha(&layer_gz),
                layer_gz.len()
            );
            let index = format!(
                "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\
                 \"manifests\":[{{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
                 \"digest\":\"sha256:{}\",\"size\":{}}}]}}",
                kiwi_sha(manifest.as_bytes()),
                manifest.len()
            );
            let docker_manifest = format!(
                "[{{\"Config\":\"blobs/sha256/{}\",\"RepoTags\":[\"img:latest\"],\
                 \"Layers\":[\"blobs/sha256/{}\"]}}]",
                kiwi_sha(config.as_bytes()),
                kiwi_sha(&layer_gz)
            );
            let blob = |bytes: Vec<u8>| -> (&'static str, &'static [u8]) {
                let name = format!("blobs/sha256/{}", kiwi_sha(&bytes));
                (
                    Box::leak(name.into_boxed_str()),
                    Box::leak(bytes.into_boxed_slice()),
                )
            };
            let (config_name, config_data) = blob(config.into_bytes());
            let (layer_name, layer_data) = blob(layer_gz);
            let (manifest_name, manifest_data) = blob(manifest.into_bytes());
            let fixture = kiwi_tar(&[
                kiwi_member("oci-layout", *wall, b"{\"imageLayoutVersion\":\"1.0.0\"}"),
                kiwi_member(
                    "index.json",
                    *wall,
                    Box::leak(index.into_boxed_str()).as_bytes(),
                ),
                kiwi_member(
                    "manifest.json",
                    *wall,
                    Box::leak(docker_manifest.into_boxed_str()).as_bytes(),
                ),
                kiwi_member(config_name, *wall, config_data),
                kiwi_member(layer_name, *wall, layer_data),
                kiwi_member(manifest_name, *wall, manifest_data),
            ]);
            let (root, archive) =
                kiwi_pin_dir(&format!("kiwi-hybrid-{arm}"), "img.docker.tar", &fixture);
            kiwi_run_pin(&root).unwrap();
            pinned.push(std::fs::read(&archive).unwrap());
            let _ = std::fs::remove_dir_all(&root);
        }
        assert_eq!(
            pinned[0], pinned[1],
            "perturbed hybrid archives pin identical"
        );
        let members = kiwi_wrapper_members(&pinned[0]);
        let docker_manifest: serde_json::Value =
            serde_json::from_slice(&members["manifest.json"]).unwrap();
        let config_path = docker_manifest[0]["Config"].as_str().unwrap();
        assert_eq!(
            config_path,
            format!("blobs/sha256/{}", kiwi_sha(&members[config_path])),
            "docker manifest config digest recomputed"
        );
        let layer_path = docker_manifest[0]["Layers"][0].as_str().unwrap();
        assert_eq!(
            layer_path,
            format!("blobs/sha256/{}", kiwi_sha(&members[layer_path])),
            "docker manifest layer digest recomputed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn kiwi_archive_pin_hardlinked_and_non_regular_refuse() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        // Pin-or-refuse: a hardlinked or non-regular
        // kiwi archive refuses by name instead of
        // pinning as found; it is never opened or
        // replaced, and the plain artifact beside it
        // does not pin either.
        for shape in ["hardlink", "fifo"] {
            let root = temp_root(&format!("kiwi-pin-{shape}"));
            let dir = root.join("OTHER");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("plain"), b"x").unwrap();
            set_mtime(&dir.join("plain"), 42).unwrap();
            let archive = dir.join("image.oci.tar");
            let outside = root.parent().unwrap().join(format!(
                "{}-outside.tar",
                root.file_name().unwrap().to_string_lossy()
            ));
            if shape == "hardlink" {
                std::fs::write(&outside, b"outside").unwrap();
                std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
                set_mtime(&outside, 42).unwrap();
                std::fs::hard_link(&outside, &archive).unwrap();
            } else {
                let status = Command::new("mkfifo").arg(&archive).status().unwrap();
                assert!(status.success(), "mkfifo fixture failed with {status}");
                std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o600)).unwrap();
                set_mtime(&archive, 42).unwrap();
            }
            let error = run_image_operation(
                &ImageOperation::KiwiArchivePin {
                    dir: posix("/OTHER"),
                    epoch: 1_767_225_600,
                },
                &root,
                &BTreeMap::new(),
            )
            .unwrap_err();
            assert!(error.contains("image.oci.tar"), "{shape}: {error}");
            if shape == "hardlink" {
                assert!(error.contains("hardlinked"), "{shape}: {error}");
                assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
                let outside_meta = std::fs::metadata(&outside).unwrap();
                assert_eq!(outside_meta.permissions().mode() & 0o777, 0o600);
                assert_eq!(outside_meta.mtime(), 42);
                assert_eq!(
                    std::fs::metadata(&archive).unwrap().ino(),
                    outside_meta.ino()
                );
            } else {
                assert!(error.contains("not a regular file"), "{shape}: {error}");
                let meta = std::fs::symlink_metadata(&archive).unwrap();
                assert!(meta.file_type().is_fifo());
                assert_eq!(meta.permissions().mode() & 0o777, 0o600);
                assert_eq!(meta.mtime(), 42);
            }
            assert_eq!(
                std::fs::metadata(dir.join("plain")).unwrap().mtime(),
                42,
                "{shape}: refusal pins nothing"
            );
            let _ = std::fs::remove_file(&outside);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[cfg(unix)]
    #[test]
    fn archive_pin_symlink_and_retar_error_refuse() {
        use std::os::unix::fs::PermissionsExt;
        // A symlinked archive refuses by name,
        // resolving inside the root, outside it, or
        // nowhere, with and without the OCI retar: the
        // link stands, its target keeps mode and
        // bytes, and nothing replaces the link. An OCI
        // wrapper that cannot retar refuses the same
        // way instead of publishing unpinned.
        for (name, target) in [
            ("inside", "real.tar"),
            ("outside", "OUTSIDE"),
            ("dangling", "absent.tar"),
        ] {
            for oci in [false, true] {
                let root = temp_root(&format!("pin-link-{name}"));
                let real = root.join("real.tar");
                std::fs::write(&real, b"tar").unwrap();
                std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
                let outside = root.parent().unwrap().join(format!(
                    "{}-outside.tar",
                    root.file_name().unwrap().to_string_lossy()
                ));
                let target = if target == "OUTSIDE" {
                    format!("../{}", outside.file_name().unwrap().to_string_lossy())
                } else {
                    target.to_owned()
                };
                std::fs::write(&outside, b"outside").unwrap();
                std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
                let link = root.join("link.tar");
                std::os::unix::fs::symlink(&target, &link).unwrap();
                let error = run_image_operation(
                    &ImageOperation::ArchivePin {
                        archive: posix("/link.tar"),
                        epoch: 1_767_225_600,
                        oci,
                    },
                    &root,
                    &BTreeMap::new(),
                )
                .unwrap_err();
                assert!(error.contains("link.tar"), "{name} oci={oci}: {error}");
                assert!(error.contains("symlink"), "{name} oci={oci}: {error}");
                assert!(
                    std::fs::symlink_metadata(&link)
                        .unwrap()
                        .file_type()
                        .is_symlink(),
                    "{name} oci={oci}: link replaced"
                );
                assert_eq!(std::fs::read(&real).unwrap(), b"tar");
                assert_eq!(
                    std::fs::metadata(&real).unwrap().permissions().mode() & 0o777,
                    0o600
                );
                assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
                assert_eq!(
                    std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
                    0o600
                );
                let _ = std::fs::remove_file(&outside);
                let _ = std::fs::remove_dir_all(&root);
            }
        }
        // An OCI archive whose wrapper cannot retar
        // refuses by name; the bytes stand.
        let root = temp_root("pin-retar-error");
        std::fs::write(root.join("image.tar"), b"not a tar wrapper").unwrap();
        set_mtime(&root.join("image.tar"), 42).unwrap();
        let error = run_image_operation(
            &ImageOperation::ArchivePin {
                archive: posix("/image.tar"),
                epoch: 1_767_225_600,
                oci: true,
            },
            &root,
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(error.contains("image.tar"), "{error}");
        assert_eq!(
            std::fs::read(root.join("image.tar")).unwrap(),
            b"not a tar wrapper"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Minimal ISO9660 image: primary + Joliet
    /// supplementary descriptors, a Rock Ridge TF
    /// timestamp on the primary records, wall-clock
    /// descriptor and record dates the pin must erase.
    /// `year` is years since 1900; `stamp` is the
    /// 16-digit descriptor date.
    fn minimal_iso(year: u8, stamp: &str) -> Vec<u8> {
        fn both32(out: &mut [u8], offset: usize, value: u32) {
            out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            out[offset + 4..offset + 8].copy_from_slice(&value.to_be_bytes());
        }
        fn both16(out: &mut [u8], offset: usize, value: u16) {
            out[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
            out[offset + 2..offset + 4].copy_from_slice(&value.to_be_bytes());
        }
        fn record(extent: u32, size: u32, flags: u8, name: &[u8], year: u8, tf: bool) -> Vec<u8> {
            let mut rec = vec![0u8; 33 + name.len()];
            rec[2..6].copy_from_slice(&extent.to_le_bytes());
            rec[6..10].copy_from_slice(&extent.to_be_bytes());
            rec[10..14].copy_from_slice(&size.to_le_bytes());
            rec[14..18].copy_from_slice(&size.to_be_bytes());
            rec[18..25].copy_from_slice(&[year, 1, 2, 3, 4, 5, 4]);
            rec[25] = flags;
            rec[28..30].copy_from_slice(&1u16.to_le_bytes());
            rec[30..32].copy_from_slice(&1u16.to_be_bytes());
            rec[32] = name.len() as u8;
            rec[33..].copy_from_slice(name);
            if rec.len() % 2 == 1 {
                rec.push(0);
            }
            if tf {
                rec.extend_from_slice(b"TF");
                rec.push(12);
                rec.push(1);
                rec.push(0b0000_0010);
                rec.extend_from_slice(&[year, 1, 2, 3, 4, 5, 4]);
            }
            rec[0] = rec.len() as u8;
            rec
        }
        let mut iso = vec![0u8; 22 * 2048];
        for (index, kind, root_extent) in [(16usize, 1u8, 19u32), (17, 2, 20)] {
            let base = index * 2048;
            iso[base] = kind;
            iso[base + 1..base + 6].copy_from_slice(b"CD001");
            iso[base + 6] = 1;
            both32(&mut iso, base + 80, 22);
            both16(&mut iso, base + 120, 1);
            both16(&mut iso, base + 124, 1);
            both16(&mut iso, base + 128, 2048);
            both32(&mut iso, base + 132, 10);
            let root = record(root_extent, 2048, 2, &[0], year, false);
            iso[base + 156..base + 156 + root.len()].copy_from_slice(&root);
            for field in [813usize, 830, 847, 864] {
                iso[base + field..base + field + 16].copy_from_slice(stamp.as_bytes());
                iso[base + field + 16] = 4;
            }
            if kind == 2 {
                iso[base + 88..base + 91].copy_from_slice(b"%/@");
            }
        }
        let term = 18 * 2048;
        iso[term] = 255;
        iso[term + 1..term + 6].copy_from_slice(b"CD001");
        iso[term + 6] = 1;
        // Primary root directory at sector 19.
        let mut offset = 19 * 2048;
        for rec in [
            record(19, 2048, 2, &[0], year, true),
            record(19, 2048, 2, &[1], year, true),
            record(21, 5, 0, b"FILE.TXT;1", year, true),
        ] {
            iso[offset..offset + rec.len()].copy_from_slice(&rec);
            offset += rec.len();
        }
        // Joliet root directory at sector 20.
        let joliet_name: Vec<u8> = "file.txt"
            .encode_utf16()
            .flat_map(|unit| unit.to_be_bytes())
            .collect();
        let mut offset = 20 * 2048;
        for rec in [
            record(20, 2048, 2, &[0], year, false),
            record(20, 2048, 2, &[1], year, false),
            record(21, 5, 0, &joliet_name, year, false),
        ] {
            iso[offset..offset + rec.len()].copy_from_slice(&rec);
            offset += rec.len();
        }
        iso[21 * 2048..21 * 2048 + 5].copy_from_slice(b"hello");
        iso
    }

    #[cfg(unix)]
    #[test]
    fn productcompose_tree_pin_internal_bytes_deterministic() {
        use std::os::unix::fs::PermissionsExt;
        // Two perturbed trees: every modelled internal
        // timestamp differs, the pinned bytes must not.
        let build = |name: &str, wall: u64, year: u8, stamp: &str| {
            let root = temp_root(name);
            let other = root.join("OTHER");
            let repodata = other.join("product/repodata");
            std::fs::create_dir_all(&repodata).unwrap();
            std::fs::create_dir_all(other.join("product/media.1")).unwrap();
            let primary = format!(
                "<metadata packages=\"1\"><package><name>demo</name>\
                 <time file=\"{wall}\" build=\"{wall}\"/></package></metadata>"
            );
            let mut encoder = flate2::GzBuilder::new()
                .mtime(wall as u32)
                .filename("primary.xml")
                .comment("wall")
                .write(Vec::new(), flate2::Compression::fast());
            encoder.write_all(primary.as_bytes()).unwrap();
            std::fs::write(
                repodata.join("abc-primary.xml.gz"),
                encoder.finish().unwrap(),
            )
            .unwrap();
            std::fs::set_permissions(
                repodata.join("abc-primary.xml.gz"),
                std::fs::Permissions::from_mode(0o640),
            )
            .unwrap();
            std::fs::write(
                repodata.join("def-filelists.xml"),
                format!(
                    "<filelists packages=\"1\"><package><version ver=\"1\"/>\
                     <time file=\"{wall}\" build=\"{wall}\"/></package></filelists>"
                ),
            )
            .unwrap();
            std::fs::write(
                repodata.join("repomd.xml"),
                format!(
                    "<repomd><revision>{wall}</revision>\
                     <data type=\"primary\"><checksum type=\"sha256\">{}</checksum>\
                     <open-checksum type=\"sha256\">{}</open-checksum>\
                     <location href=\"repodata/abc-primary.xml.gz\"/>\
                     <timestamp>{wall}</timestamp><size>1</size><open-size>2</open-size></data>\
                     <data type=\"filelists\"><checksum type=\"sha256\">{}</checksum>\
                     <location href=\"repodata/def-filelists.xml\"/>\
                     <timestamp>{wall}</timestamp><size>3</size></data></repomd>",
                    "0".repeat(64),
                    "1".repeat(64),
                    "2".repeat(64)
                ),
            )
            .unwrap();
            std::fs::write(
                other.join("product/media.1/media"),
                format!("openSUSE\nproduct\n1\n{wall}\n"),
            )
            .unwrap();
            std::fs::write(
                other.join("product/content"),
                format!("PRODUCT product\nTIMESTAMP {wall}\n"),
            )
            .unwrap();
            std::fs::write(other.join("disc.iso"), minimal_iso(year, stamp)).unwrap();
            std::fs::set_permissions(
                other.join("disc.iso"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            std::fs::write(
                other.join("disc.iso.sha256"),
                format!("{}  disc.iso\n", "0".repeat(64)),
            )
            .unwrap();
            std::fs::write(
                other.join("disc.iso.sha512"),
                format!("{} *disc.iso\n", "0".repeat(128)),
            )
            .unwrap();
            std::fs::write(other.join("disc.sha256"), format!("{}\n", "0".repeat(64))).unwrap();
            std::fs::write(
                other.join("summary.report"),
                format!(
                    "<report date=\"{wall}\"><timestamp>{wall}</timestamp>\
                     <generated>{stamp}</generated></report>"
                ),
            )
            .unwrap();
            let pool = root.join("pool.rpm");
            std::fs::write(&pool, b"rpm").unwrap();
            set_mtime(&pool, wall).unwrap();
            std::fs::hard_link(&pool, other.join("product/pool.rpm")).unwrap();
            root
        };
        let collect = |dir: &Path| {
            fn walk(dir: &Path, base: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() && !is_symlink(&path) {
                        walk(&path, base, out);
                    } else if path.is_file() && !is_symlink(&path) {
                        out.insert(
                            path.strip_prefix(base)
                                .unwrap()
                                .to_string_lossy()
                                .into_owned(),
                            std::fs::read(&path).unwrap(),
                        );
                    }
                }
            }
            let mut out = BTreeMap::new();
            walk(dir, dir, &mut out);
            out
        };
        let epoch = 1_767_225_600u64;
        let mut pinned_trees = Vec::new();
        for (name, wall, year, stamp) in [
            (
                "pin-internal-a",
                1_700_000_000u64,
                123u8,
                "2023111422132000",
            ),
            ("pin-internal-b", 1_600_000_000, 120, "2020091312264000"),
        ] {
            let root = build(name, wall, year, stamp);
            let log = run_image_operation(
                &ImageOperation::OutputPin {
                    dirs: vec![posix("/OTHER")],
                    epoch,
                    tree: true,
                },
                &root,
                &BTreeMap::new(),
            )
            .unwrap();
            assert!(log.contains("pool.rpm"), "{log}");
            let other = root.join("OTHER");
            // Pool inode untouched.
            assert_eq!(
                std::fs::metadata(root.join("pool.rpm"))
                    .unwrap()
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                wall
            );
            // Repomd regenerated over the pinned data.
            let repomd =
                std::fs::read_to_string(other.join("product/repodata/repomd.xml")).unwrap();
            assert!(
                repomd.contains(&format!("<revision>{epoch}</revision>")),
                "{repomd}"
            );
            assert!(
                repomd.contains(
                    &sha256_hex(&other.join("product/repodata/abc-primary.xml.gz")).unwrap()
                ),
                "{repomd}"
            );
            // Sidecars regenerated over the pinned iso.
            let sidecar = std::fs::read_to_string(other.join("disc.iso.sha256")).unwrap();
            assert!(
                sidecar.starts_with(&sha256_hex(&other.join("disc.iso")).unwrap()),
                "{sidecar}"
            );
            let bare = std::fs::read_to_string(other.join("disc.sha256")).unwrap();
            assert_eq!(
                bare.trim(),
                sha256_hex(&other.join("disc.iso")).unwrap(),
                "bare digest sidecar regenerated"
            );
            // Gzip header pinned, no name or comment.
            let gz = std::fs::read(other.join("product/repodata/abc-primary.xml.gz")).unwrap();
            assert_eq!(&gz[3..4], &[0], "gzip flags");
            assert_eq!(
                u32::from_le_bytes(gz[4..8].try_into().unwrap()),
                epoch as u32,
                "gzip mtime"
            );
            let mut primary = String::new();
            flate2::read::GzDecoder::new(gz.as_slice())
                .read_to_string(&mut primary)
                .unwrap();
            assert!(primary.contains(&format!("file=\"{epoch}\"")), "{primary}");
            // Tree mode preserved, top mode pinned.
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode(&other.join("product/repodata/abc-primary.xml.gz")),
                0o640
            );
            assert_eq!(mode(&other.join("disc.iso")), 0o644);
            pinned_trees.push(collect(&other));
            let _ = std::fs::remove_dir_all(&root);
        }
        for (name, bytes) in &pinned_trees[0] {
            let other = &pinned_trees[1][name];
            assert!(
                bytes == other,
                "pinned bytes differ for {name}: lengths {} vs {}, first diff at {:?}",
                bytes.len(),
                other.len(),
                bytes.iter().zip(other).position(|(a, b)| a != b)
            );
        }
        let report = String::from_utf8(pinned_trees[0]["summary.report"].clone()).unwrap();
        assert!(report.contains("1767225600"), "{report}");
        assert!(report.contains("2026010100000000"), "{report}");
        let iso = &pinned_trees[0]["disc.iso"];
        assert!(
            iso.windows(16).any(|window| window == b"2026010100000000"),
            "iso descriptor date pinned"
        );
        assert!(
            iso.windows(7)
                .any(|window| window == [126, 1, 1, 0, 0, 0, 0]),
            "iso record date pinned"
        );
    }

    #[test]
    fn productcompose_iso_ce_continuation_tf_pins() {
        // A Rock Ridge TF entry carried in a CE
        // continuation area pins like an in-record one.
        let mut iso = minimal_iso(124, "2024010203040500");
        fn record(extent: u32, size: u32, flags: u8, name: &[u8], system_use: &[u8]) -> Vec<u8> {
            let mut rec = vec![0u8; 33 + name.len()];
            rec[2..6].copy_from_slice(&extent.to_le_bytes());
            rec[6..10].copy_from_slice(&extent.to_be_bytes());
            rec[10..14].copy_from_slice(&size.to_le_bytes());
            rec[14..18].copy_from_slice(&size.to_be_bytes());
            rec[18..25].copy_from_slice(&[124, 1, 2, 3, 4, 5, 4]);
            rec[25] = flags;
            rec[28..30].copy_from_slice(&1u16.to_le_bytes());
            rec[30..32].copy_from_slice(&1u16.to_be_bytes());
            rec[32] = name.len() as u8;
            rec[33..].copy_from_slice(name);
            if rec.len() % 2 == 1 {
                rec.push(0);
            }
            rec.extend_from_slice(system_use);
            rec[0] = rec.len() as u8;
            rec
        }
        let mut ce = b"CE".to_vec();
        ce.push(28);
        ce.push(1);
        for value in [21u32, 100, 12] {
            ce.extend_from_slice(&value.to_le_bytes());
            ce.extend_from_slice(&value.to_be_bytes());
        }
        iso[19 * 2048..20 * 2048].fill(0);
        let mut offset = 19 * 2048;
        for rec in [
            record(19, 2048, 2, &[0], &ce),
            record(19, 2048, 2, &[1], &[]),
            record(21, 5, 0, b"FILE.TXT;1", &[]),
        ] {
            iso[offset..offset + rec.len()].copy_from_slice(&rec);
            offset += rec.len();
        }
        let tf_at = 21 * 2048 + 100;
        iso[tf_at..tf_at + 2].copy_from_slice(b"TF");
        iso[tf_at + 2] = 12;
        iso[tf_at + 3] = 1;
        iso[tf_at + 4] = 0b0000_0010;
        iso[tf_at + 5..tf_at + 12].copy_from_slice(&[124, 1, 2, 3, 4, 5, 4]);
        let root = temp_root("pin-iso-ce");
        let path = root.join("disc.iso");
        std::fs::write(&path, &iso).unwrap();
        let patches = pc_pin_iso(&path, "disc.iso", 1_767_225_600).unwrap();
        assert_eq!(
            patches.get(&((tf_at + 5) as u64)).map(Vec::as_slice),
            Some([126, 1, 1, 0, 0, 0, 0].as_slice()),
            "CE TF timestamp pinned"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pc_xml_attr_skips_case_differing_markup_decoy() {
        let block = r#"<!-- href="decoy" --><location HREF = "repodata/primary.xml.gz"/>"#;
        assert_eq!(
            pc_xml_attr(block, "href").as_deref(),
            Some("repodata/primary.xml.gz")
        );
        assert_eq!(pc_xml_attr(r#"<!-- href="decoy" -->"#, "href"), None);
        // Two decoys in different cases inside one span:
        // neither is judged outside markup.
        assert_eq!(pc_xml_attr(r#"<!-- href="a" HREF="b" -->"#, "href"), None);
        assert_eq!(
            pc_xml_attr(r#"<?pi href="a" HREF="b"?><location href="real"/>"#, "href").as_deref(),
            Some("real")
        );
        assert_eq!(
            pc_xml_attr(r#"<![CDATA[href="a" HREF="b"]]>"#, "href"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn productcompose_repomd_encoded_href_and_comment_positions() {
        // Percent-encoded and XML-entity hrefs resolve
        // to the tree file they name and regenerate;
        // comment-embedded data/checksum shapes are
        // judged positions, never rewritten.
        let epoch = 1_767_225_600u64;
        for (shape, file_name, href) in [
            (
                "percent",
                "abc-primary.xml.gz",
                "repodata/abc%2Dprimary.xml.gz",
            ),
            (
                "entity",
                "a&b-primary.xml.gz",
                "repodata/a&amp;b-primary.xml.gz",
            ),
        ] {
            let root = temp_root(&format!("pin-repomd-{shape}"));
            let repodata = root.join("OTHER/product/repodata");
            std::fs::create_dir_all(&repodata).unwrap();
            let primary = "<metadata><package><time file=\"1700000000\" \
                           build=\"1700000000\"/></package></metadata>";
            let mut encoder = flate2::GzBuilder::new()
                .mtime(1_700_000_000)
                .write(Vec::new(), flate2::Compression::fast());
            encoder.write_all(primary.as_bytes()).unwrap();
            std::fs::write(repodata.join(file_name), encoder.finish().unwrap()).unwrap();
            let fake = format!(
                "<!-- <data><checksum type=\"sha256\">{}</checksum></data> -->",
                "9".repeat(64)
            );
            std::fs::write(
                repodata.join("repomd.xml"),
                format!(
                    "<repomd>{fake}<data type=\"primary\">\
                     <!-- <checksum type=\"sha256\">{}</checksum> -->\
                     <checksum type=\"sha256\">{}</checksum>\
                     <location href=\"{href}\"/>\
                     <timestamp>1700000000</timestamp><size>1</size></data></repomd>",
                    "8".repeat(64),
                    "0".repeat(64)
                ),
            )
            .unwrap();
            run_image_operation(
                &ImageOperation::OutputPin {
                    dirs: vec![posix("/OTHER")],
                    epoch,
                    tree: true,
                },
                &root,
                &BTreeMap::new(),
            )
            .unwrap();
            let repomd = std::fs::read_to_string(repodata.join("repomd.xml")).unwrap();
            assert!(
                repomd.contains(&sha256_hex(&repodata.join(file_name)).unwrap()),
                "{shape}: checksum regenerated: {repomd}"
            );
            assert!(repomd.contains(&fake), "{shape}: comment stands: {repomd}");
            assert!(
                repomd.contains(&"8".repeat(64)),
                "{shape}: in-block comment stands: {repomd}"
            );
            assert!(
                repomd.contains(&format!("<timestamp>{epoch}</timestamp>")),
                "{shape}: {repomd}"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
        // A legitimate sidecar chain settles and both
        // digests name the published bytes.
        let root = temp_root("pin-checksum-chain");
        let other = root.join("OTHER");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("disc.iso"), minimal_iso(124, "2024010203040500")).unwrap();
        std::fs::write(
            other.join("b.sha256"),
            format!("{}  disc.iso\n", "0".repeat(64)),
        )
        .unwrap();
        std::fs::write(
            other.join("a.sha256"),
            format!("{}  b.sha256\n", "1".repeat(64)),
        )
        .unwrap();
        run_image_operation(
            &ImageOperation::OutputPin {
                dirs: vec![posix("/OTHER")],
                epoch,
                tree: true,
            },
            &root,
            &BTreeMap::new(),
        )
        .unwrap();
        let b = std::fs::read_to_string(other.join("b.sha256")).unwrap();
        assert!(
            b.starts_with(&sha256_hex(&other.join("disc.iso")).unwrap()),
            "{b}"
        );
        let a = std::fs::read_to_string(other.join("a.sha256")).unwrap();
        assert!(
            a.starts_with(&sha256_hex(&other.join("b.sha256")).unwrap()),
            "{a}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn productcompose_tree_pin_refuses_as_found_and_unmodelled() {
        let epoch = 1_767_225_600u64;
        let run = |root: &Path| {
            run_image_operation(
                &ImageOperation::OutputPin {
                    dirs: vec![posix("/OTHER")],
                    epoch,
                    tree: true,
                },
                root,
                &BTreeMap::new(),
            )
        };
        let case = |name: &str, setup: &dyn Fn(&Path, &Path), needle: &str| {
            let root = temp_root(name);
            let other = root.join("OTHER");
            std::fs::create_dir_all(&other).unwrap();
            setup(&root, &other);
            let error = run(&root).unwrap_err();
            assert!(error.contains(needle), "{name}: {error}");
            let _ = std::fs::remove_dir_all(&root);
        };
        case("pin-refuse-empty", &|_root, _other| {}, "empty");
        // A top-level symlink has no Windows spelling;
        // the remaining cases stay cross-platform.
        #[cfg(unix)]
        case(
            "pin-refuse-top-link",
            &|_root, other| {
                std::fs::write(other.join("disc.iso"), minimal_iso(124, "2024010203040500"))
                    .unwrap();
                std::os::unix::fs::symlink("disc.iso", other.join("link.iso")).unwrap();
            },
            "link.iso",
        );
        case(
            "pin-refuse-top-hardlink",
            &|root, other| {
                let pool = root.join("pool.iso");
                std::fs::write(&pool, minimal_iso(124, "2024010203040500")).unwrap();
                std::fs::hard_link(&pool, other.join("disc.iso")).unwrap();
            },
            "disc.iso",
        );
        // A fifo fixture needs mkfifo, unix-only.
        #[cfg(unix)]
        case(
            "pin-refuse-fifo",
            &|_root, other| {
                std::fs::create_dir_all(other.join("product")).unwrap();
                let status = std::process::Command::new("mkfifo")
                    .arg(other.join("product/pipe"))
                    .status()
                    .unwrap();
                assert!(status.success());
            },
            "pipe",
        );
        case(
            "pin-refuse-bad-iso",
            &|_root, other| {
                std::fs::write(other.join("disc.iso"), b"not an iso").unwrap();
            },
            "disc.iso",
        );
        case(
            "pin-refuse-hardlinked-repodata",
            &|root, other| {
                let repodata = other.join("product/repodata");
                std::fs::create_dir_all(&repodata).unwrap();
                let pool = root.join("primary.xml");
                std::fs::write(
                    &pool,
                    "<metadata><package><time file=\"1700000000\" \
                     build=\"1700000000\"/></package></metadata>",
                )
                .unwrap();
                std::fs::hard_link(&pool, repodata.join("abc-primary.xml")).unwrap();
            },
            "abc-primary.xml",
        );
        case(
            "pin-refuse-checksum-shape",
            &|_root, other| {
                std::fs::write(other.join("disc.iso"), minimal_iso(124, "2024010203040500"))
                    .unwrap();
                std::fs::write(other.join("disc.iso.sha256"), "not-a-digest disc.iso\n").unwrap();
            },
            "disc.iso.sha256",
        );
        // A signature or key beside pinned repodata
        // cannot regenerate over the pinned bytes, so
        // it refuses by name instead of travelling
        // stale beside the pinned repomd.
        for (shape, name) in [
            ("repomd-asc", "repomd.xml.asc"),
            ("repomd-key", "repomd.xml.key"),
            ("primary-asc", "abc-primary.xml.gz.asc"),
            ("primary-sig", "abc-primary.xml.gz.sig"),
        ] {
            case(
                &format!("pin-refuse-{shape}"),
                &|_root, other| {
                    let repodata = other.join("product/repodata");
                    std::fs::create_dir_all(&repodata).unwrap();
                    std::fs::write(
                        repodata.join("repomd.xml"),
                        "<repomd><revision>1700000000</revision></repomd>",
                    )
                    .unwrap();
                    std::fs::write(repodata.join(name), "signature").unwrap();
                },
                name,
            );
        }
        // Unmodelled repodata content: only modelled
        // XML pins; another gzip payload or a plain
        // non-XML member refuses by name instead of
        // passing with content timestamps unpinned.
        case(
            "pin-refuse-repodata-yaml-gz",
            &|_root, other| {
                let repodata = other.join("product/repodata");
                std::fs::create_dir_all(&repodata).unwrap();
                let mut encoder = flate2::GzBuilder::new()
                    .mtime(1_700_000_000)
                    .write(Vec::new(), flate2::Compression::fast());
                encoder
                    .write_all(b"document: modulemd\ndata:\n  time: 1700000000\n")
                    .unwrap();
                std::fs::write(repodata.join("modules.yaml.gz"), encoder.finish().unwrap())
                    .unwrap();
            },
            "modules.yaml.gz",
        );
        case(
            "pin-refuse-repodata-plain",
            &|_root, other| {
                let repodata = other.join("product/repodata");
                std::fs::create_dir_all(&repodata).unwrap();
                std::fs::write(repodata.join("primary.sqlite"), b"sqlite").unwrap();
            },
            "primary.sqlite",
        );
        // A checksum sidecar naming itself, or a cycle
        // of sidecars naming each other, never
        // converges: it refuses instead of publishing
        // digests that name other bytes.
        case(
            "pin-refuse-checksum-self",
            &|_root, other| {
                std::fs::write(
                    other.join("a.sha256"),
                    format!("{}  a.sha256\n", "0".repeat(64)),
                )
                .unwrap();
            },
            "cyclic",
        );
        case(
            "pin-refuse-checksum-cycle",
            &|_root, other| {
                std::fs::write(
                    other.join("a.sha256"),
                    format!("{}  b.sha256\n", "0".repeat(64)),
                )
                .unwrap();
                std::fs::write(
                    other.join("b.sha256"),
                    format!("{}  a.sha256\n", "1".repeat(64)),
                )
                .unwrap();
            },
            "cyclic",
        );
        case(
            "pin-refuse-report-comment-stamp",
            &|_root, other| {
                std::fs::write(
                    other.join("summary.report"),
                    "<report><!-- built 2024-01-02 --></report>",
                )
                .unwrap();
            },
            "summary.report",
        );
        case(
            "pin-refuse-report-pi-stamp",
            &|_root, other| {
                std::fs::write(
                    other.join("summary.report"),
                    "<?build 2024-01-02?><report/>",
                )
                .unwrap();
            },
            "summary.report",
        );
        // ISO boot descriptor system use and descriptor
        // application data carry no unjudged timestamp.
        case(
            "pin-refuse-iso-boot-use",
            &|_root, other| {
                let mut iso = minimal_iso(124, "2024010203040500");
                let base = 17 * 2048;
                iso[base] = 0;
                iso[base + 7..base + 30].copy_from_slice(b"EL TORITO SPECIFICATION");
                iso[base + 100] = 1;
                std::fs::write(other.join("disc.iso"), iso).unwrap();
            },
            "disc.iso",
        );
        case(
            "pin-refuse-iso-application-data",
            &|_root, other| {
                let mut iso = minimal_iso(124, "2024010203040500");
                let at = 16 * 2048 + 883;
                iso[at..at + 16].copy_from_slice(b"2024010203040500");
                std::fs::write(other.join("disc.iso"), iso).unwrap();
            },
            "disc.iso",
        );
        case(
            "pin-refuse-report-stamp",
            &|_root, other| {
                std::fs::write(
                    other.join("summary.report"),
                    "<report><note>2024-01-02T03:04:05Z</note></report>",
                )
                .unwrap();
            },
            "summary.report",
        );
    }
    #[test]
    fn kiwi_record_naming_regenerated_sidecars_judges_whole() {
        // A signature over a regenerated sums/sidecar
        // record refuses; a sums line naming another
        // sidecar regenerates over its final bytes; the
        // sums-name spellings regenerate in their
        // modelled shape or refuse naming the archive.
        let root_tar = kiwi_layer(1_800_000_000, "alice");
        let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(9));
        encoder.write_all(&root_tar).unwrap();
        let fixture = encoder.finish().unwrap();
        for (shape, extras, needle) in [
            (
                "sums-asc",
                vec![
                    ("SHA256SUMS", format!("{}  img.tbz\n", "0".repeat(64))),
                    ("SHA256SUMS.asc", "signature".to_owned()),
                ],
                "SHA256SUMS.asc",
            ),
            (
                "sidecar-asc",
                vec![
                    ("img.tbz.sha256", format!("{}  img.tbz\n", "0".repeat(64))),
                    ("img.tbz.sha256.asc", "signature".to_owned()),
                ],
                "img.tbz.sha256.asc",
            ),
            (
                "sha512-asc",
                vec![
                    ("img.tbz.sha512", format!("{}  img.tbz\n", "0".repeat(128))),
                    ("img.tbz.sha512.asc", "signature".to_owned()),
                ],
                "img.tbz.sha512.asc",
            ),
            (
                "checksums-asc",
                vec![
                    ("checksums.txt", format!("{}  img.tbz\n", "0".repeat(64))),
                    ("checksums.txt.asc", "signature".to_owned()),
                ],
                "checksums.txt.asc",
            ),
            (
                "blake2",
                vec![("img.tbz.blake2", format!("{}  img.tbz\n", "0".repeat(64)))],
                "img.tbz.blake2",
            ),
            (
                "blake2sums",
                vec![("blake2sums", format!("{}  img.tbz\n", "0".repeat(64)))],
                "blake2sums",
            ),
            (
                "blake2b512",
                vec![(
                    "img.tbz.blake2b512",
                    format!("{}  img.tbz\n", "0".repeat(64)),
                )],
                "img.tbz.blake2b512",
            ),
            (
                "blake2b",
                vec![("img.tbz.blake2b", format!("{}  img.tbz\n", "0".repeat(64)))],
                "img.tbz.blake2b",
            ),
            (
                "blake2s256",
                vec![(
                    "img.tbz.blake2s256",
                    format!("{}  img.tbz\n", "0".repeat(64)),
                )],
                "img.tbz.blake2s256",
            ),
            (
                "blake2s",
                vec![("img.tbz.blake2s", format!("{}  img.tbz\n", "0".repeat(64)))],
                "img.tbz.blake2s",
            ),
            (
                "b2",
                vec![("img.tbz.b2", format!("{}  img.tbz\n", "0".repeat(64)))],
                "img.tbz.b2",
            ),
            (
                "b2sum",
                vec![("img.tbz.b2sum", format!("{}  img.tbz\n", "0".repeat(64)))],
                "img.tbz.b2sum",
            ),
        ] {
            let (root, archive) =
                kiwi_pin_dir(&format!("kiwi-record-{shape}"), "img.tbz", &fixture);
            for (name, text) in &extras {
                std::fs::write(root.join("OTHER").join(name), text).unwrap();
            }
            let error = kiwi_run_pin(&root).unwrap_err();
            assert!(error.contains(needle), "{shape}: {error}");
            assert_eq!(std::fs::read(&archive).unwrap(), fixture, "{shape}");
            let _ = std::fs::remove_dir_all(&root);
        }
        // Sums naming the archive and its sidecars, in
        // every modelled spelling, regenerate over the
        // final published bytes.
        let (root, archive) = kiwi_pin_dir("kiwi-record-regen", "img.tbz", &fixture);
        let other = root.join("OTHER");
        std::fs::write(
            other.join("img.tbz.sha256"),
            format!("{}  img.tbz\n", "0".repeat(64)),
        )
        .unwrap();
        std::fs::write(
            other.join("img.tbz.sha512"),
            format!("{}  img.tbz\n", "0".repeat(128)),
        )
        .unwrap();
        std::fs::write(
            other.join("SHA256SUMS"),
            format!(
                "{}  img.tbz\n{}  img.tbz.sha512\n{}  img.tbz.sha256\n",
                "0".repeat(64),
                "1".repeat(64),
                "2".repeat(64)
            ),
        )
        .unwrap();
        std::fs::write(
            other.join("SHA256SUMS.txt"),
            format!("{}  img.tbz\n", "0".repeat(64)),
        )
        .unwrap();
        std::fs::write(
            other.join("checksums.txt"),
            format!(
                "{}  img.tbz\n{}  img.tbz.sha512\n",
                "0".repeat(64),
                "0".repeat(128)
            ),
        )
        .unwrap();
        std::fs::write(
            other.join("img.tbz.sha256.txt"),
            format!("{}  img.tbz\n", "0".repeat(64)),
        )
        .unwrap();
        std::fs::write(
            other.join("img.tbz.sha384"),
            format!("{}  img.tbz\n", "0".repeat(96)),
        )
        .unwrap();
        std::fs::write(
            other.join("img.tbz.sha224"),
            format!("{}  img.tbz\n", "0".repeat(56)),
        )
        .unwrap();
        kiwi_run_pin(&root).unwrap();
        let pinned = std::fs::read(&archive).unwrap();
        let sums = std::fs::read_to_string(other.join("SHA256SUMS")).unwrap();
        assert!(
            sums.contains(&format!("{}  img.tbz\n", kiwi_sha(&pinned))),
            "{sums}"
        );
        assert!(
            sums.contains(&format!(
                "{}  img.tbz.sha512",
                kiwi_sha(&std::fs::read(other.join("img.tbz.sha512")).unwrap())
            )),
            "sums line naming a sidecar regenerated: {sums}"
        );
        assert!(
            sums.contains(&format!(
                "{}  img.tbz.sha256",
                kiwi_sha(&std::fs::read(other.join("img.tbz.sha256")).unwrap())
            )),
            "sums line naming the stock sidecar regenerated: {sums}"
        );
        let sums_txt = std::fs::read_to_string(other.join("SHA256SUMS.txt")).unwrap();
        assert!(sums_txt.starts_with(&kiwi_sha(&pinned)), "{sums_txt}");
        let checksums = std::fs::read_to_string(other.join("checksums.txt")).unwrap();
        assert!(
            checksums.contains(&format!("{}  img.tbz\n", kiwi_sha(&pinned))),
            "{checksums}"
        );
        assert!(
            checksums.contains(&format!(
                "{}  img.tbz.sha512",
                pc_digest_bytes(
                    PcAlgo::Sha512,
                    &std::fs::read(other.join("img.tbz.sha512")).unwrap()
                )
            )),
            "inferred-algorithm line naming a sidecar regenerated: {checksums}"
        );
        let sha256_txt = std::fs::read_to_string(other.join("img.tbz.sha256.txt")).unwrap();
        assert!(sha256_txt.starts_with(&kiwi_sha(&pinned)), "{sha256_txt}");
        let sha384 = std::fs::read_to_string(other.join("img.tbz.sha384")).unwrap();
        let expected384: String = sha2::Sha384::digest(&pinned)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(sha384.starts_with(&expected384), "{sha384}");
        let sha224 = std::fs::read_to_string(other.join("img.tbz.sha224")).unwrap();
        let expected224: String = sha2::Sha224::digest(&pinned)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(sha224.starts_with(&expected224), "{sha224}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn kiwi_variant_symlink_and_directory_refuse() {
        let root_tar = kiwi_layer(1_800_000_000, "alice");
        let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(9));
        encoder.write_all(&root_tar).unwrap();
        let fixture = encoder.finish().unwrap();
        for (shape, name, directory) in [
            ("link-tar-xz", "other.tar.xz", false),
            ("link-upper", "other.TBZ", false),
            ("link-sums-txt", "SHA256SUMS.txt", false),
            ("dir-tar-xz", "other.tar.xz", true),
            ("dir-sums", "SHA256SUMS", true),
        ] {
            let (root, archive) =
                kiwi_pin_dir(&format!("kiwi-variant-{shape}"), "img.tbz", &fixture);
            let path = root.join("OTHER").join(name);
            if directory {
                std::fs::create_dir_all(&path).unwrap();
            } else {
                std::os::unix::fs::symlink("img.tbz", &path).unwrap();
            }
            let error = kiwi_run_pin(&root).unwrap_err();
            assert!(error.contains(name), "{shape}: {error}");
            assert_eq!(std::fs::read(&archive).unwrap(), fixture, "{shape}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[cfg(unix)]
    #[test]
    fn output_pin_variant_and_directory_only_shapes_refuse() {
        // The final top-level pin judges variant and
        // record shapes the same as regular files: a
        // variant/record symlink or directory refuses,
        // and a beside directory carrying only a
        // subdirectory carries no artifact.
        let epoch = 1_767_225_600u64;
        let run = |root: &Path, dirs: &[&str]| {
            run_image_operation(
                &ImageOperation::OutputPin {
                    dirs: dirs.iter().map(|dir| posix(dir)).collect(),
                    epoch,
                    tree: false,
                },
                root,
                &BTreeMap::new(),
            )
        };
        for (shape, name, directory) in [
            ("link-tar-xz", "other.tar.xz", false),
            ("link-upper", "other.TBZ", false),
            ("link-sums-txt", "SHA256SUMS.txt", false),
            ("dir-tar-xz", "other.tar.xz", true),
            ("dir-sums-txt", "SHA256SUMS.txt", true),
        ] {
            let root = temp_root(&format!("pin-variant-{shape}"));
            let dir = root.join("OTHER");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("plain"), b"x").unwrap();
            let path = dir.join(name);
            if directory {
                std::fs::create_dir_all(&path).unwrap();
            } else {
                std::os::unix::fs::symlink("plain", &path).unwrap();
            }
            let error = run(&root, &["/OTHER"]).unwrap_err();
            assert!(error.contains(name), "{shape}: {error}");
            let _ = std::fs::remove_dir_all(&root);
        }
        let root = temp_root("pin-beside-directory-only");
        std::fs::create_dir_all(root.join("OTHER")).unwrap();
        std::fs::write(root.join("OTHER/plain"), b"x").unwrap();
        std::fs::create_dir_all(root.join("beside/sub")).unwrap();
        let error = run(&root, &["/OTHER", "/beside"]).unwrap_err();
        assert!(error.contains("beside"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn zip_nested_cab_lz4_and_wrapped_inner_judge() {
        // Cab/lz4 magic under a plain member name, and
        // an unmodelled payload inside a plain gzip,
        // refuse; a plain gzip of a root tar pins the
        // tar inside instead of carrying its stamps.
        for (shape, member, payload) in [
            (
                "cab-magic",
                "payload.bin",
                b"MSCF\x00\x00\x00\x00".as_slice(),
            ),
            (
                "lz4-magic",
                "payload.bin",
                b"\x04\x22\x4d\x18\x64\x40\xa7".as_slice(),
            ),
        ] {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            writer
                .start_file(member, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(payload).unwrap();
            let fixture = writer.finish().unwrap().into_inner();
            let (root, archive) = kiwi_pin_dir(&format!("kiwi-zip-{shape}"), "img.appx", &fixture);
            let error = kiwi_run_pin(&root).unwrap_err();
            assert!(error.contains(member), "{shape}: {error}");
            assert_eq!(std::fs::read(&archive).unwrap(), fixture, "{shape}");
            let _ = std::fs::remove_dir_all(&root);
        }
        let wrapped_xz = kiwi_gzip(b"\xfd7zXZ\x00\x00\x01payload", 1_800_000_000);
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .start_file("data.gz", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(&wrapped_xz).unwrap();
        let fixture = writer.finish().unwrap().into_inner();
        let (root, archive) = kiwi_pin_dir("kiwi-zip-gzip-of-xz", "img.appx", &fixture);
        let error = kiwi_run_pin(&root).unwrap_err();
        assert!(error.contains("data.gz"), "{error}");
        assert_eq!(std::fs::read(&archive).unwrap(), fixture);
        let _ = std::fs::remove_dir_all(&root);
        let wrapped_tar = kiwi_gzip(&kiwi_layer(1_800_000_000, "alice"), 1_800_000_000);
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .start_file("install.gz", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(&wrapped_tar).unwrap();
        let fixture = writer.finish().unwrap().into_inner();
        let (root, archive) = kiwi_pin_dir("kiwi-zip-gzip-of-tar", "img.appx", &fixture);
        kiwi_run_pin(&root).unwrap();
        let mut reader =
            zip::ZipArchive::new(std::io::Cursor::new(std::fs::read(&archive).unwrap())).unwrap();
        let mut member = Vec::new();
        reader
            .by_name("install.gz")
            .unwrap()
            .read_to_end(&mut member)
            .unwrap();
        let mut tar_bytes = Vec::new();
        flate2::read::GzDecoder::new(member.as_slice())
            .read_to_end(&mut tar_bytes)
            .unwrap();
        let mut tar = tar::Archive::new(tar_bytes.as_slice());
        let first = tar.entries().unwrap().next().unwrap().unwrap();
        assert_eq!(first.header().mtime().unwrap(), KIWI_EPOCH);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn productcompose_sums_spellings_and_signature_over_sums_judge() {
        let epoch = 1_767_225_600u64;
        let run = |root: &Path| {
            run_image_operation(
                &ImageOperation::OutputPin {
                    dirs: vec![posix("/OTHER")],
                    epoch,
                    tree: true,
                },
                root,
                &BTreeMap::new(),
            )
        };
        let root = temp_root("pin-sums-spellings");
        let other = root.join("OTHER");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("disc.iso"), minimal_iso(124, "2024010203040500")).unwrap();
        std::fs::write(
            other.join("disc.iso.sha512"),
            format!("{}  disc.iso\n", "0".repeat(128)),
        )
        .unwrap();
        std::fs::write(
            other.join("SHA256SUMS.txt"),
            format!(
                "{}  disc.iso\n{}  disc.iso.sha512\n",
                "0".repeat(64),
                "1".repeat(64)
            ),
        )
        .unwrap();
        std::fs::write(
            other.join("checksums.txt"),
            format!("{}  disc.iso\n", "0".repeat(64)),
        )
        .unwrap();
        std::fs::write(
            other.join("disc.iso.sha256.txt"),
            format!("{}  disc.iso\n", "0".repeat(64)),
        )
        .unwrap();
        std::fs::write(
            other.join("disc.iso.sha384"),
            format!("{}  disc.iso\n", "0".repeat(96)),
        )
        .unwrap();
        run(&root).unwrap();
        let iso_sha = sha256_hex(&other.join("disc.iso")).unwrap();
        let sums = std::fs::read_to_string(other.join("SHA256SUMS.txt")).unwrap();
        assert!(sums.contains(&format!("{iso_sha}  disc.iso\n")), "{sums}");
        assert!(
            sums.contains(&format!(
                "{}  disc.iso.sha512",
                sha256_hex(&other.join("disc.iso.sha512")).unwrap()
            )),
            "sums line naming a sidecar regenerated: {sums}"
        );
        let checksums = std::fs::read_to_string(other.join("checksums.txt")).unwrap();
        assert!(checksums.starts_with(&iso_sha), "{checksums}");
        let sha256_txt = std::fs::read_to_string(other.join("disc.iso.sha256.txt")).unwrap();
        assert!(sha256_txt.starts_with(&iso_sha), "{sha256_txt}");
        let sha384 = std::fs::read_to_string(other.join("disc.iso.sha384")).unwrap();
        let expected384: String =
            sha2::Sha384::digest(std::fs::read(other.join("disc.iso")).unwrap())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
        assert!(sha384.starts_with(&expected384), "{sha384}");
        let _ = std::fs::remove_dir_all(&root);
        for (shape, extras, needle) in [
            (
                "sums-txt-asc",
                vec![
                    ("SHA256SUMS.txt", format!("{}  disc.iso\n", "0".repeat(64))),
                    ("SHA256SUMS.txt.asc", "signature".to_owned()),
                ],
                "SHA256SUMS.txt.asc",
            ),
            (
                "checksums-asc",
                vec![
                    ("checksums.txt", format!("{}  disc.iso\n", "0".repeat(64))),
                    ("checksums.txt.asc", "signature".to_owned()),
                ],
                "checksums.txt.asc",
            ),
            (
                "blake2",
                vec![("disc.iso.blake2", format!("{}  disc.iso\n", "0".repeat(64)))],
                "disc.iso.blake2",
            ),
        ] {
            let root = temp_root(&format!("pin-sums-{shape}"));
            let other = root.join("OTHER");
            std::fs::create_dir_all(&other).unwrap();
            std::fs::write(other.join("disc.iso"), minimal_iso(124, "2024010203040500")).unwrap();
            for (name, text) in &extras {
                std::fs::write(other.join(name), text).unwrap();
            }
            let error = run(&root).unwrap_err();
            assert!(error.contains(needle), "{shape}: {error}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn productcompose_iso_identifier_and_repomd_href_spellings_judge() {
        let epoch = 1_767_225_600u64;
        // A timestamp shape in a descriptor identifier
        // field refuses instead of carrying verbatim.
        for (shape, offset, text) in [
            ("publisher", 318usize, "built 2024-01-02"),
            ("volume", 40usize, "disc20240102030405"),
            ("preparer", 446usize, "epoch 1700000000"),
        ] {
            let root = temp_root(&format!("pin-iso-identifier-{shape}"));
            let other = root.join("OTHER");
            std::fs::create_dir_all(&other).unwrap();
            let mut iso = minimal_iso(124, "2024010203040500");
            let at = 16 * 2048 + offset;
            iso[at..at + text.len()].copy_from_slice(text.as_bytes());
            std::fs::write(other.join("disc.iso"), iso).unwrap();
            let error = run_image_operation(
                &ImageOperation::OutputPin {
                    dirs: vec![posix("/OTHER")],
                    epoch,
                    tree: true,
                },
                &root,
                &BTreeMap::new(),
            )
            .unwrap_err();
            assert!(error.contains("disc.iso"), "{shape}: {error}");
            let _ = std::fs::remove_dir_all(&root);
        }
        // Whitespace around the repomd href `=` (tab,
        // newline) and an uppercase HREF spelling
        // resolve and regenerate like the plain shape.
        for (shape, href_attr) in [
            ("tab", "href\t=\t\"repodata/abc-primary.xml.gz\""),
            ("newline", "href\n=\n\"repodata/abc-primary.xml.gz\""),
            ("upper", "HREF=\"repodata/abc-primary.xml.gz\""),
        ] {
            let root = temp_root(&format!("pin-repomd-href-{shape}"));
            let repodata = root.join("OTHER/product/repodata");
            std::fs::create_dir_all(&repodata).unwrap();
            let primary = "<metadata><package><time file=\"1700000000\" \
                           build=\"1700000000\"/></package></metadata>";
            let mut encoder = flate2::GzBuilder::new()
                .mtime(1_700_000_000)
                .write(Vec::new(), flate2::Compression::fast());
            encoder.write_all(primary.as_bytes()).unwrap();
            std::fs::write(
                repodata.join("abc-primary.xml.gz"),
                encoder.finish().unwrap(),
            )
            .unwrap();
            std::fs::write(
                repodata.join("repomd.xml"),
                format!(
                    "<repomd><data type=\"primary\">\
                     <checksum type=\"sha256\">{}</checksum>\
                     <location {href_attr}/>\
                     <timestamp>1700000000</timestamp><size>1</size></data></repomd>",
                    "0".repeat(64)
                ),
            )
            .unwrap();
            run_image_operation(
                &ImageOperation::OutputPin {
                    dirs: vec![posix("/OTHER")],
                    epoch,
                    tree: true,
                },
                &root,
                &BTreeMap::new(),
            )
            .unwrap();
            let repomd = std::fs::read_to_string(repodata.join("repomd.xml")).unwrap();
            assert!(
                repomd.contains(&sha256_hex(&repodata.join("abc-primary.xml.gz")).unwrap()),
                "{shape}: checksum regenerated: {repomd}"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn productcompose_iso_both_endian_field_length_diagnostic() {
        // A field of the wrong length refuses with its
        // actual length named, shorter or longer alike.
        for (bytes, expected) in [
            (&[0u8; 7][..], "field length 7 != 8"),
            (&[0u8; 9][..], "field length 9 != 8"),
        ] {
            let error = pc_iso_both32(bytes, "disc.iso", "volume size").unwrap_err();
            assert_eq!(
                error,
                format!("disc.iso: unmodelled iso volume size ({expected}); refusing")
            );
        }
        for (bytes, expected) in [
            (&[0u8; 3][..], "field length 3 != 4"),
            (&[0u8; 5][..], "field length 5 != 4"),
        ] {
            let error = pc_iso_both16(bytes, "disc.iso", "logical block size").unwrap_err();
            assert_eq!(
                error,
                format!("disc.iso: unmodelled iso logical block size ({expected}); refusing")
            );
        }
    }
}
