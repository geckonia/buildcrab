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
            let (pinned, skipped) = pin_tree(&dir, epoch)?;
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
/// stays the pool's. As-found shapes that cannot pin
/// (top-level symlink or hardlink, special file) stay
/// standing and are named in the skip list instead of
/// failing the pin whole.
fn pin_tree(dir: &Path, epoch: u64) -> Result<(usize, Vec<String>), String> {
    fn walk(
        path: &Path,
        epoch: u64,
        top: bool,
        pinned: &mut usize,
        skipped: &mut Vec<String>,
    ) -> Result<usize, String> {
        let mut found = 0;
        for name in entries(path)? {
            let child = path.join(&name);
            found += 1;
            if is_symlink(&child) {
                if top {
                    skipped.push(format!("{name}: top-level symlink left as found"));
                } else {
                    set_mtime(&child, epoch)?;
                    *pinned += 1;
                }
            } else if child.is_dir() {
                if top {
                    set_mode(&child, 0o755)?;
                }
                walk(&child, epoch, false, pinned, skipped)?;
                set_mtime(&child, epoch)?;
                *pinned += 1;
            } else if child.is_file() {
                if hardlinked(&child) {
                    // The shared inode is the pool's; the
                    // name stays exactly as found.
                    if skipped.len() < 100 {
                        skipped.push(format!(
                            "{}: hardlinked, shared inode left as found",
                            child.display()
                        ));
                    }
                    continue;
                }
                if top {
                    set_mode(&child, 0o644)?;
                }
                set_mtime(&child, epoch)?;
                *pinned += 1;
            } else {
                skipped.push(format!("{name}: special file left as found"));
            }
        }
        Ok(found)
    }
    let mut pinned = 0;
    let mut skipped = Vec::new();
    if walk(dir, epoch, true, &mut pinned, &mut skipped)? == 0 {
        skipped.push("no productcompose output pinned".to_owned());
    }
    set_mtime(dir, epoch)?;
    Ok((pinned, skipped))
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
        std::fs::write(other.join("image.iso"), b"iso").unwrap();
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
}
