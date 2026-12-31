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

use crate::paths::{
    TempFile, contained_ancestors, contained_dir, contained_path, exclusive_temp_dir,
    exclusive_temp_file, sanitised_bare_join, sanitised_join, set_dir_mode,
    set_file_mode_no_follow,
};

use sha2::{Digest, Sha256};

use crate::runner::{PosixPath, SPAWN_BUSY_WAIT, kill_process_group, spawn_retry_busy_until};

/// Hidden first argv token selecting the identity-drop
/// helper in the engine binary. The helper protocol is
/// `--buildcrab-exec-as <uid> <gid> <report-file>
/// <env-count> <KEY=VALUE>... -- <program> [args...]`;
/// it runs setgroups/setgid/setuid, applies the carried
/// environment, and execs the program.
pub const EXEC_AS_TOKEN: &str = "--buildcrab-exec-as";

/// The identity an operation's external tools spawn as
/// and its published sidecars belong to: the prepared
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
    ArchivePin {
        archive: PosixPath,
        epoch: u64,
        oci: bool,
    },
    /// Pin every kiwi container archive in a directory
    /// and the top-level artifact files beside them.
    KiwiArchivePin { dir: PosixPath, epoch: u64 },
    /// Pin writer-owned output shape at an epoch:
    /// top-level regular files, or the whole product
    /// tree when `tree` is set.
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
    /// published sidecars belong to, when the step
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
/// its published sidecars owned by that identity, so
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
            // non-regular, or hardlinked archive pins as
            // found, recorded, whichever way a link
            // resolves and whether or not it would
            // retar: retar never opens or replaces it
            // and the pin never chmods or stamps through
            // a shared inode, the same record the kiwi
            // archive pin makes.
            let archive = ctx.resolve(archive)?;
            if let Some(detail) = archive_pin_skip_detail(&archive) {
                record_archive_pin_skipped(ctx, &archive, detail.to_owned());
                return Ok(());
            }
            ctx.contained(&archive)?;
            if *oci {
                // A wrapper shape that cannot retar pins
                // as found, recorded, instead of failing
                // the pin whole.
                if let Err(error) = retar_pinned(&archive, *epoch) {
                    record_archive_pin_skipped(ctx, &archive, error);
                }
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

/// Why an archive pins as found instead of retarring
/// and pinning: a symlink (retar would replace the
/// link, the pin would chmod through it), a
/// non-regular file (retar would open a special file,
/// the pin would stamp it), or a hardlink (the pin
/// would chmod and stamp the shared inode through
/// every other name, inside the root or outside it).
/// A missing archive is none of these: it errors as
/// before instead of recording as found.
fn archive_pin_skip_detail(path: &Path) -> Option<&'static str> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() {
        Some("archive is a symlink")
    } else if !metadata.is_file() {
        Some("archive is not a regular file")
    } else if hardlinked(path) {
        Some("archive is hardlinked, shared inode left as found")
    } else {
        None
    }
}

/// One machine record for an archive left as found.
fn record_archive_pin_skipped(ctx: &mut Context<'_>, archive: &Path, detail: String) {
    ctx.line(
        serde_json::json!({
            "record": "archive-pin",
            "archive": archive.file_name().map(|name| name.to_string_lossy().into_owned()),
            "retar": "skipped-as-found",
            "detail": detail,
        })
        .to_string(),
    );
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
/// a build-user sidecar chowns it so the build user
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
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_atomic_as(path, bytes, None)
}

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
/// published sidecar the caller then cannot roll
/// back. The caller's `TempFile` guard removes the
/// temporary on failure and disarms after success.
fn publish_temp(tmp: &Path, path: &Path, identity: Option<(u32, u32)>) -> Result<(), String> {
    hand_over(tmp, identity).map_err(|error| format!("{error} (publishing {})", path.display()))?;
    std::fs::rename(tmp, path).map_err(|error| io_error("cannot publish", path, &error))
}

/// The engine process umask, read without mutating it
/// (Linux `/proc/self/status`); the stock redirect mode
/// for writer-owned sidecars is `0666 & ~umask`.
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
        let path = exclusive_temp_dir(&std::env::temp_dir(), tag)
            .map_err(|error| format!("cannot create temporary directory: {error}"))?;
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
const DENIAL_REPORT_CAP: u64 = 64 * 1024;

fn read_denial_report(report: &Path) -> String {
    std::fs::File::open(report)
        .and_then(|file| {
            let mut bytes = Vec::new();
            file.take(DENIAL_REPORT_CAP).read_to_end(&mut bytes)?;
            Ok(bytes)
        })
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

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
    let mut identity_report: Option<TempFile> = None;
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
    // The helper carries the tool environment in its
    // argv and applies it after the identity switch;
    // its own process environment stays clear, exactly
    // as the in-root executor launches it. A direct
    // tool launch carries the environment itself.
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
                let (report, _file) = exclusive_temp_file(&std::env::temp_dir(), "identity-report")
                    .map_err(|error| format!("cannot create identity-drop report file: {error}"))?;
                let mut command = Command::new(helper);
                command
                    .arg(EXEC_AS_TOKEN)
                    .arg(identity.uid.to_string())
                    .arg(identity.gid.to_string())
                    .arg(&report)
                    .arg(envs.len().to_string());
                for (key, value) in envs {
                    command.arg(format!("{key}={value}"));
                }
                command.arg("--").arg(program).args(args);
                identity_report = Some(TempFile::new(report));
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
    if let Some(report) = &identity_report {
        let denial = read_denial_report(report.path());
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
    let copied =
        std::io::copy(&mut reader.take(limit + 1), out).map_err(|error| error.to_string())?;
    if copied > limit {
        return Err(format!(
            "expanded archive exceeds the {limit} byte bound; refusing"
        ));
    }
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
/// sidecar as the engine identity would leave the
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
/// blob never loads whole.
fn retar_pinned(archive: &Path, epoch: u64) -> Result<(), String> {
    let file =
        std::fs::File::open(archive).map_err(|error| io_error("cannot open", archive, &error))?;
    let mut reader = tar::Archive::new(file);
    let tmp = TempDir::new("retar")?;
    let mut members: Vec<(String, bool, PathBuf)> = Vec::new();
    let entries = reader
        .entries()
        .map_err(|error| format!("cannot list archive {}: {error}", archive.display()))?;
    for (index, entry) in entries.enumerate() {
        let mut entry =
            entry.map_err(|error| format!("cannot list archive {}: {error}", archive.display()))?;
        let path = entry
            .path()
            .map_err(|error| format!("archive member path: {error}"))?
            .to_string_lossy()
            .into_owned();
        let path = path
            .strip_prefix("./")
            .unwrap_or(&path)
            .trim_end_matches('/')
            .to_owned();
        if path.is_empty() || path == "." {
            continue;
        }
        let entry_type = entry.header().entry_type();
        let spool = tmp.0.join(index.to_string());
        if entry_type.is_dir() {
            members.push((path, true, spool));
        } else if entry_type.is_file() {
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&spool)
                .map_err(|error| io_error("cannot create", &spool, &error))?;
            std::io::copy(&mut entry, &mut out)
                .map_err(|error| format!("cannot read archive member {path}: {error}"))?;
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
    if members.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(format!(
            "archive {} carries duplicate members; refusing",
            archive.display()
        ));
    }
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
    let renamed = std::fs::rename(out_path.path(), archive)
        .map_err(|error| io_error("cannot publish", archive, &error));
    if renamed.is_ok() {
        out_path.disarm();
    }
    renamed
}

fn kiwi_archive_pin(ctx: &mut Context<'_>, dir: &PosixPath, epoch: u64) -> Result<(), String> {
    let dir = ctx.resolve_dir(dir)?;
    if !dir.is_dir() {
        return Err(format!("target directory {} is missing", dir.display()));
    }
    let archives = container_archives(&dir)?;
    if archives.is_empty() {
        return Err(format!(
            "no docker/oci container archive in {}",
            dir.display()
        ));
    }
    for archive in &archives {
        // A symlinked, non-regular, or hardlinked
        // archive name pins as found, recorded: retar
        // and the sidecar never read or write through
        // it out of the directory, open a special
        // file, or replace a shared inode's name.
        if is_symlink(archive) || ctx.contained(archive).is_err() {
            record_archive_pin_skipped(
                ctx,
                archive,
                "archive is a symlink or resolves outside the root".to_owned(),
            );
            continue;
        }
        if let Some(detail) = archive_pin_skip_detail(archive) {
            record_archive_pin_skipped(ctx, archive, detail.to_owned());
            continue;
        }
        if let Err(error) = retar_pinned(archive, epoch) {
            record_archive_pin_skipped(ctx, archive, error);
        }
        let sidecar = PathBuf::from(format!("{}.sha256", archive.display()));
        if sidecar.exists() || is_symlink(&sidecar) {
            if !sidecar.is_file() || is_symlink(&sidecar) {
                ctx.line(
                    serde_json::json!({
                        "record": "archive-pin",
                        "sidecar": sidecar.file_name().map(|name| name.to_string_lossy().into_owned()),
                        "sha256": "skipped-as-found",
                        "detail": "sidecar is not a regular file",
                    })
                    .to_string(),
                );
            } else {
                write_sha256_sidecar(archive, ctx.owner())?;
            }
        }
    }
    let (pinned, skipped) = pin_top_level(&dir, epoch)?;
    record_pin(ctx, &dir, pinned, skipped);
    Ok(())
}

/// One machine record for a pin pass: what pinned and
/// every as-found shape left standing, named. A pin
/// never fails on an as-found shape and never skips one
/// silently.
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
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Pin every top-level regular file in `dir` mode 0644
/// and the epoch mtime. Directories stay; symlinks,
/// special files, and hardlinked files (a shared inode
/// pinning would stamp through another name) stay as
/// found and are named in the returned skip list.
/// Returns how many files pinned and the skip list.
fn pin_top_level(dir: &Path, epoch: u64) -> Result<(usize, Vec<String>), String> {
    let mut pinned = 0;
    let mut skipped = Vec::new();
    for name in entries(dir)? {
        let path = dir.join(&name);
        if is_symlink(&path) {
            skipped.push(format!("{name}: symlink left as found"));
            continue;
        }
        if path.is_dir() {
            continue;
        }
        if !path.is_file() {
            skipped.push(format!("{name}: not a regular file, left as found"));
            continue;
        }
        if hardlinked(&path) {
            skipped.push(format!("{name}: hardlinked, shared inode left as found"));
            continue;
        }
        pin_file(&path, epoch)?;
        pinned += 1;
    }
    if pinned == 0 {
        skipped.push("no output files pinned".to_owned());
    }
    Ok((pinned, skipped))
}

fn output_pin(
    ctx: &mut Context<'_>,
    dirs: &[PosixPath],
    epoch: u64,
    tree: bool,
) -> Result<(), String> {
    for (index, dir) in dirs.iter().enumerate() {
        let dir = ctx.resolve_dir(dir)?;
        if !dir.is_dir() {
            if index == 0 {
                return Err(format!("output directory {} is missing", dir.display()));
            }
            // The beside directory may carry nothing in
            // the container shape; recorded, not silent.
            record_pin(
                ctx,
                &dir,
                0,
                vec!["beside directory missing, left as found".to_owned()],
            );
            continue;
        }
        if tree {
            let (pinned, skipped) = pin_tree(&dir, epoch, ctx.owner())?;
            record_pin(ctx, &dir, pinned, skipped);
        } else {
            let (pinned, skipped) = pin_top_level(&dir, epoch)?;
            record_pin(ctx, &dir, pinned, skipped);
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
/// a refusal leaves the output as found.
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
            PcKind::Repodata { gz, modelled } => {
                let bytes = pc_read_bounded(&file.path, &file.rel)?;
                if gz {
                    let (open, canonical) = pc_gzip_open(&bytes, &file.rel, epoch)?;
                    let pinned_open = if modelled {
                        pc_pin_xml(
                            pc_utf8(&open, &file.rel)?,
                            epoch,
                            PcXml::Repodata,
                            &file.rel,
                        )?
                        .into_bytes()
                    } else {
                        open.clone()
                    };
                    let pinned =
                        pc_gzip_pinned(&bytes, &pinned_open, canonical, epoch, pinned_open != open);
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
            PcKind::Plain | PcKind::Repomd { .. } | PcKind::Checksum(_) => {}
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
            pc_gzip_pinned(&bytes, &pinned_open, canonical, epoch, pinned_open != open)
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
    // iteration, bounded by the sidecar count.
    let checksum_files: Vec<&PcFile> = files
        .iter()
        .filter(|file| matches!(file.kind, PcKind::Checksum(_)))
        .collect();
    for _ in 0..=checksum_files.len() {
        let mut changed = false;
        for file in &checksum_files {
            let PcKind::Checksum(algo) = file.kind else {
                unreachable!()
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
            break;
        }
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
            .expect("rewrite names a collected file");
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

// ===== productcompose internal pin (#206 slice B) =====
// Clearly delimited new functions for the tree pin's
// internal-byte modelling. Everything `pc_`-prefixed
// below, up to `milestone_stamps`, is this slice; the
// kiwi archive pin and the top-level pin keep their
// recorded as-found behaviour untouched.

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PcAlgo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl PcAlgo {
    fn digest_len(self) -> usize {
        match self {
            PcAlgo::Md5 => 32,
            PcAlgo::Sha1 => 40,
            PcAlgo::Sha256 => 64,
            PcAlgo::Sha512 => 128,
        }
    }

    fn from_name(name: &str) -> Option<PcAlgo> {
        match name.to_ascii_lowercase().as_str() {
            "md5" => Some(PcAlgo::Md5),
            "sha1" => Some(PcAlgo::Sha1),
            "sha256" => Some(PcAlgo::Sha256),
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
    Repomd { gz: bool },
    Repodata { gz: bool, modelled: bool },
    Media,
    Content,
    Checksum(PcAlgo),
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

/// Classify one regular file by its modelled internal
/// shape. A modelled repodata name under an unmodelled
/// compression refuses by name instead of passing with
/// its timestamps unpinned.
fn pc_classify(rel: &str, name: &str) -> Result<PcKind, String> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "sha256sums" => return Ok(PcKind::Checksum(PcAlgo::Sha256)),
        "sha512sums" => return Ok(PcKind::Checksum(PcAlgo::Sha512)),
        "sha1sums" => return Ok(PcKind::Checksum(PcAlgo::Sha1)),
        "md5sums" => return Ok(PcKind::Checksum(PcAlgo::Md5)),
        _ => {}
    }
    for (suffix, algo) in [
        (".sha256sum", PcAlgo::Sha256),
        (".sha256", PcAlgo::Sha256),
        (".sha512", PcAlgo::Sha512),
        (".sha1", PcAlgo::Sha1),
        (".md5", PcAlgo::Md5),
    ] {
        if lower.ends_with(suffix) {
            return Ok(PcKind::Checksum(algo));
        }
    }
    if lower.ends_with(".iso") {
        return Ok(PcKind::Iso);
    }
    if lower.ends_with(".report") {
        return Ok(PcKind::Report);
    }
    let components: Vec<&str> = rel.split('/').collect();
    if components.len() >= 2 && components[components.len() - 2] == "repodata" {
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
            return Ok(PcKind::Repodata { gz, modelled: true });
        }
        let modelled_stem = ["repomd", "primary", "filelists", "other", "updateinfo"]
            .iter()
            .any(|kind| {
                base == *kind
                    || base.starts_with(&format!("{kind}."))
                    || base.contains(&format!("-{kind}."))
                    || base.contains(&format!("-{kind}-"))
            });
        if modelled_stem {
            return Err(format!(
                "{rel}: modelled repodata under an unmodelled compression; refusing"
            ));
        }
        if gz {
            // Another repodata gzip member: its header
            // pins even where its content shape is not
            // modelled.
            return Ok(PcKind::Repodata {
                gz: true,
                modelled: false,
            });
        }
        return Ok(PcKind::Plain);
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
    Sha256(Sha256),
    Sha512(sha2::Sha512),
}

impl PcHasher {
    fn new(algo: PcAlgo) -> PcHasher {
        match algo {
            PcAlgo::Md5 => PcHasher::Md5(md5::Md5::new()),
            PcAlgo::Sha1 => PcHasher::Sha1(sha1::Sha1::new()),
            PcAlgo::Sha256 => PcHasher::Sha256(Sha256::new()),
            PcAlgo::Sha512 => PcHasher::Sha512(sha2::Sha512::new()),
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            PcHasher::Md5(hasher) => hasher.update(bytes),
            PcHasher::Sha1(hasher) => hasher.update(bytes),
            PcHasher::Sha256(hasher) => hasher.update(bytes),
            PcHasher::Sha512(hasher) => hasher.update(bytes),
        }
    }

    fn finalize_hex(self) -> String {
        let digest: Vec<u8> = match self {
            PcHasher::Md5(hasher) => hasher.finalize().to_vec(),
            PcHasher::Sha1(hasher) => hasher.finalize().to_vec(),
            PcHasher::Sha256(hasher) => hasher.finalize().to_vec(),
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
        let mtime = u32::from_le_bytes(remaining[4..8].try_into().unwrap());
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
) -> Vec<u8> {
    if canonical && !open_changed {
        return original.to_vec();
    }
    let mut encoder = flate2::GzBuilder::new()
        .mtime(epoch.min(u64::from(u32::MAX)) as u32)
        .write(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(pinned_open)
        .expect("gzip into memory cannot fail");
    encoder.finish().expect("gzip into memory cannot fail")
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
    while let Some(found) = text[cursor..].find("<data") {
        let start = cursor + found;
        let after = text[start + 5..].chars().next();
        if !after.is_some_and(|character| character.is_whitespace() || character == '>') {
            out.push_str(&text[cursor..start + 5]);
            cursor = start + 5;
            continue;
        }
        let end = text[start..]
            .find("</data>")
            .map(|offset| start + offset + "</data>".len())
            .ok_or_else(|| format!("{}: malformed repomd data entry; refusing", repomd.rel))?;
        let block = &text[start..end];
        let href = ["href=\"", "href='"].iter().find_map(|needle| {
            block.find(needle).and_then(|at| {
                let rest = &block[at + needle.len()..];
                rest.find(needle.chars().last().unwrap())
                    .map(|close| rest[..close].to_owned())
            })
        });
        let target = href
            .as_deref()
            .and_then(|href| pc_resolve_named(repomd, href, files));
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
    let Some(start) = block.find(&open) else {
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
    let close_start = block[tag_end..]
        .find(&close)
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
    let Some(start) = block.find(&needle) else {
        return Ok(block.to_owned());
    };
    let tag_end = block[start..]
        .find('>')
        .map(|offset| start + offset)
        .ok_or_else(|| format!("{}: malformed repomd <{element}>; refusing", repomd.rel))?;
    let tag = &block[start..tag_end];
    let algo_name = ["type=\"", "type='"].iter().find_map(|needle| {
        tag.find(needle).and_then(|at| {
            let rest = &tag[at + needle.len()..];
            rest.find(needle.chars().last().unwrap())
                .map(|close| rest[..close].to_owned())
        })
    });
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

/// Regenerate a checksum sidecar's records naming a
/// modelled or rewritten file. Modelled shapes: the
/// `sha256sum` line, the BSD line, a `name: digest`
/// line, and a bare digest beside its file. An
/// unmodelled line naming a pinned file refuses; a
/// record naming only plain unchanged files stands.
fn pc_pin_checksum(
    text: &str,
    file: &PcFile,
    algo: PcAlgo,
    files: &[PcFile],
    rewrites: &BTreeMap<PathBuf, PcRewrite>,
) -> Result<Vec<u8>, String> {
    let name = file
        .path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = [".sha256sum", ".sha256", ".sha512", ".sha1", ".md5"]
        .iter()
        .find_map(|suffix| {
            name.to_ascii_lowercase()
                .strip_suffix(suffix)
                .map(|_| name[..name.len() - suffix.len()].to_owned())
        })
        .unwrap_or_else(|| name.clone());
    let dir = file.path.parent().unwrap_or(Path::new("."));
    let stem_target = files
        .iter()
        .find(|candidate| candidate.path == dir.join(&stem) && candidate.path != file.path)
        .or_else(|| {
            let prefix = format!("{stem}.");
            let mut matches = files.iter().filter(|candidate| {
                candidate.path != file.path
                    && candidate.path.parent() == Some(dir)
                    && candidate
                        .path
                        .file_name()
                        .is_some_and(|candidate| candidate.to_string_lossy().starts_with(&prefix))
                    && candidate.kind != PcKind::Plain
                    && !matches!(candidate.kind, PcKind::Checksum(_))
            });
            match (matches.next(), matches.next()) {
                (Some(candidate), None) => Some(candidate),
                _ => None,
            }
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
    let is_hex = |value: &str| {
        value.len() == algo.digest_len() && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    let pinned = pc_map_lines(text, |line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(line.to_owned());
        }
        // Bare digest beside its file.
        if is_hex(trimmed) {
            return match stem_target {
                Some(target)
                    if target.kind != PcKind::Plain || rewrites.contains_key(&target.path) =>
                {
                    Ok(line.replacen(trimmed, &pc_final_digest(target, algo, rewrites)?, 1))
                }
                Some(_) => Ok(line.to_owned()),
                None if stem.contains('.') => Err(format!(
                    "{}: checksum for missing modelled file {stem}; refusing",
                    file.rel
                )),
                None => Ok(line.to_owned()),
            };
        }
        // BSD shape: SHA256 (name) = digest.
        let bsd = (|| {
            let open = trimmed.find(" (")?;
            let close = trimmed.find(") = ")?;
            let digest = &trimmed[close + 4..];
            if PcAlgo::from_name(&trimmed[..open]) == Some(algo) && is_hex(digest.trim()) {
                Some((
                    digest.trim().to_owned(),
                    trimmed[open + 2..close].to_owned(),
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
            if is_hex(digest) && !name.is_empty() {
                Some((digest.to_owned(), name.trim().to_owned()))
            } else {
                None
            }
        })();
        // name: digest shape.
        let colon = (|| {
            let (name, digest) = trimmed.rsplit_once(": ")?;
            if is_hex(digest.trim()) {
                Some((digest.trim().to_owned(), name.trim().to_owned()))
            } else {
                None
            }
        })();
        match bsd.or(standard).or(colon) {
            Some((digest, named)) => match pc_resolve_named(file, &named, files) {
                Some(target)
                    if target.kind != PcKind::Plain || rewrites.contains_key(&target.path) =>
                {
                    Ok(line.replacen(&digest, &pc_final_digest(target, algo, rewrites)?, 1))
                }
                Some(_) => Ok(line.to_owned()),
                None if stem_modelled
                    || modelled_names
                        .iter()
                        .any(|modelled| named.rsplit('/').next() == Some(modelled)) =>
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

fn pc_iso_both32(bytes: &[u8], rel: &str, what: &str) -> Result<u32, String> {
    let little = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let big = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
    if little != big {
        return Err(format!(
            "{rel}: unmodelled iso {what} (both-endian halves disagree); refusing"
        ));
    }
    Ok(little)
}

fn pc_iso_both16(bytes: &[u8], rel: &str, what: &str) -> Result<u16, String> {
    let little = u16::from_le_bytes(bytes[0..2].try_into().unwrap());
    let big = u16::from_be_bytes(bytes[2..4].try_into().unwrap());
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
/// Descriptor and record shape judges whole: bad magic,
/// a truncated image, an unmodelled descriptor (UDF
/// recognition included), or a malformed record refuses
/// by name. Returns the date patches by file offset;
/// the caller streams the patched image out atomically.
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
            0 => {}
            1 | 2 => {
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
        // Publish by rename over any existing stamp; a
        // failed write leaves the old stamp standing.
        write_atomic(&stamp, format!("{milestone}\n").as_bytes())?;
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
    fn output_pin_records_as_found_shapes() {
        let root = temp_root("pin-as-found");
        let dir = root.join("OTHER");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plain"), b"x").unwrap();
        std::fs::write(dir.join("shared"), b"y").unwrap();
        std::fs::hard_link(dir.join("shared"), dir.join("shared-alias")).unwrap();
        std::os::unix::fs::symlink("plain", dir.join("link")).unwrap();
        let env = BTreeMap::new();
        let log = run_image_operation(
            &ImageOperation::OutputPin {
                dirs: vec![posix("/OTHER"), posix("/beside")],
                epoch: 1_767_225_600,
                tree: false,
            },
            &root,
            &env,
        )
        .unwrap();
        assert!(log.contains("skipped_as_found"), "{log}");
        assert!(log.contains("link: symlink left as found"), "{log}");
        assert!(log.contains("hardlinked"), "{log}");
        assert!(log.contains("beside directory missing"), "{log}");
        let _ = std::fs::remove_dir_all(&root);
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
    fn build_user_identity_reaches_tools_and_sidecars() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // The declared identity spawns every external
        // tool and owns every published sidecar, so a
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
        use std::os::unix::fs::PermissionsExt;
        // A foreign identity routes through the helper
        // with the EXEC_AS_TOKEN protocol: uid, gid,
        // report file, env count and entries, then the
        // program. The stub helper records its argv and
        // execs the program, so the spawn shape is
        // pinned at this layer; the setgroups/setgid/
        // setuid sequence itself is the engine helper's.
        let root = temp_root("image-identity-helper");
        let log = root.join("helper.log");
        let helper = root.join("helper");
        // The helper process environment is clear: the
        // stub records to a path baked into the script,
        // never one read from its environment, and
        // records that environment beside the argv.
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$@\" >> {}\n\
                 printf 'helper-env:%s\\n' \"${{MARKER:-unset}}\" >> {}\n\
                 count=$5; shift 5; \
                 while [ \"$count\" -gt 0 ]; do export \"$1\"; shift; count=$((count-1)); done; \
                 shift; exec \"$@\"\n",
                log.display(),
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let identity = ToolIdentity::new(
            rustix::process::geteuid().as_raw() + 4242,
            rustix::process::getegid().as_raw(),
            Some(helper.clone()),
        );
        let output = run_bounded_tool_as(
            "sh",
            &["-c".into(), "echo marker=$MARKER".into()],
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
        assert_eq!(String::from_utf8_lossy(&output.stdout), "marker=yes\n");
        let recorded = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(lines[0], EXEC_AS_TOKEN, "{recorded}");
        assert_eq!(lines[1], identity.uid.to_string(), "{recorded}");
        assert_eq!(lines[2], identity.gid.to_string(), "{recorded}");
        assert_eq!(lines[4], "2", "env count: {recorded}");
        assert!(
            lines.contains(&"MARKER=yes"),
            "env entry carried: {recorded}"
        );
        assert!(
            lines.contains(&"helper-env:unset"),
            "helper environment clear, tool env only in argv: {recorded}"
        );
        assert!(
            lines.windows(2).any(|pair| pair == ["--", "sh"]),
            "separator before program: {recorded}"
        );
        // A direct launch (no identity drop) carries
        // the tool environment in its own process
        // environment, unchanged.
        let direct = run_bounded_tool_as(
            "sh",
            &["-c".into(), "echo marker=$MARKER".into()],
            &[("MARKER".into(), "direct".into())],
            None,
            None,
            None,
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&direct.stdout), "marker=direct\n");
        // A denial report past the cap surfaces capped,
        // never materialised whole into the error.
        std::fs::write(
            &helper,
            "#!/bin/sh\nhead -c 200000 /dev/zero | tr '\\0' x > \"$4\"\nexit 125\n",
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let error = run_bounded_tool_as(
            "sh",
            &["-c".into(), "true".into()],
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
            error.starts_with("cannot run sh as the build user: xxx"),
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
            let prefix = format!(".buildcrab-identity-report-{}-", std::process::id());
            std::fs::read_dir(std::env::temp_dir())
                .expect("list the shared temporary directory")
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .is_some_and(|name| name.to_string_lossy().starts_with(&prefix))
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
        assert!(leaked.is_empty(), "identity report leaked: {leaked:?}");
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
    fn archive_pin_hardlinked_records_as_found() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // A hardlinked archive records skipped-as-found
        // with and without the OCI retar: retar never
        // replaces the shared name and the pin never
        // chmods or stamps the shared inode, so the
        // outside name keeps bytes, mode, and mtime.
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
            let log = run_image_operation(
                &ImageOperation::ArchivePin {
                    archive: posix("/archive.tar"),
                    epoch: 1_767_225_600,
                    oci,
                },
                &root,
                &BTreeMap::new(),
            )
            .unwrap();
            assert!(log.contains("skipped-as-found"), "oci={oci}: {log}");
            assert!(log.contains("hardlinked"), "oci={oci}: {log}");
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
    fn archive_pin_non_regular_records_as_found() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        // A non-regular archive (directory or fifo)
        // records skipped-as-found with and without the
        // OCI retar: retar never opens it and the pin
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
                let log = run_image_operation(
                    &ImageOperation::ArchivePin {
                        archive: posix("/archive.tar"),
                        epoch: 1_767_225_600,
                        oci,
                    },
                    &root,
                    &BTreeMap::new(),
                )
                .unwrap();
                assert!(log.contains("skipped-as-found"), "{shape} oci={oci}: {log}");
                assert!(
                    log.contains("not a regular file"),
                    "{shape} oci={oci}: {log}"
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

    #[cfg(unix)]
    #[test]
    fn kiwi_archive_pin_hardlinked_and_non_regular_record_as_found() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        // The kiwi archive pin makes the same record:
        // a hardlinked or non-regular archive is never
        // retarred, opened, or replaced, and the plain
        // artifact beside it still pins.
        for shape in ["hardlink", "fifo"] {
            let root = temp_root(&format!("kiwi-pin-{shape}"));
            let dir = root.join("OTHER");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("plain"), b"x").unwrap();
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
            let log = run_image_operation(
                &ImageOperation::KiwiArchivePin {
                    dir: posix("/OTHER"),
                    epoch: 1_767_225_600,
                },
                &root,
                &BTreeMap::new(),
            )
            .unwrap();
            assert!(log.contains("skipped-as-found"), "{shape}: {log}");
            if shape == "hardlink" {
                assert!(log.contains("hardlinked"), "{shape}: {log}");
                assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
                let outside_meta = std::fs::metadata(&outside).unwrap();
                assert_eq!(outside_meta.permissions().mode() & 0o777, 0o600);
                assert_eq!(outside_meta.mtime(), 42);
                assert_eq!(
                    std::fs::metadata(&archive).unwrap().ino(),
                    outside_meta.ino()
                );
            } else {
                assert!(log.contains("not a regular file"), "{shape}: {log}");
                let meta = std::fs::symlink_metadata(&archive).unwrap();
                assert!(meta.file_type().is_fifo());
                assert_eq!(meta.permissions().mode() & 0o777, 0o600);
                assert_eq!(meta.mtime(), 42);
            }
            assert_eq!(
                std::fs::metadata(dir.join("plain")).unwrap().mtime(),
                1_767_225_600
            );
            let _ = std::fs::remove_file(&outside);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[cfg(unix)]
    #[test]
    fn archive_pin_symlink_records_as_found() {
        use std::os::unix::fs::PermissionsExt;
        // A symlinked archive records skipped-as-found
        // and succeeds, resolving inside the root,
        // outside it, or nowhere, with and without the
        // OCI retar: the link stands, its target keeps
        // mode and bytes, and nothing replaces the link.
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
                let log = run_image_operation(
                    &ImageOperation::ArchivePin {
                        archive: posix("/link.tar"),
                        epoch: 1_767_225_600,
                        oci,
                    },
                    &root,
                    &BTreeMap::new(),
                )
                .unwrap();
                assert!(log.contains("skipped-as-found"), "{name} oci={oci}: {log}");
                assert!(
                    log.contains("archive is a symlink"),
                    "{name} oci={oci}: {log}"
                );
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

    #[cfg(unix)]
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
}
