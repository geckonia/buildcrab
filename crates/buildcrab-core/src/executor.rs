//! In-root step executor: the canonical deployment executor,
//! carried by `buildcrab-core` so an embedder binary linking
//! the engine (geectl) self-executes the same executor and
//! identity-drop helper the standalone binary runs.
//!
//! Deployment is the binary running as root inside the
//! per-build container or Pod, with [`RootExecutor`] running
//! plan steps against the prepared root in it. The per-step
//! container executor in `buildcrab-core` is a library and
//! test shape only.
//!
//! The caller owns isolation: the engine already runs inside the
//! per-build container or Pod, and the prepared root is a directory
//! in it. Steps run as direct processes with the root as working
//! directory; no shell, no nested container. A step that must run
//! as root or as the build user is refused when the engine process
//! cannot assume that identity, never silently downgraded.
//!
//! Each step runs in its own process group and, where the
//! deployment delegates a writable cgroup v2 subtree to the
//! engine, in its own child cgroup of the engine's cgroup.
//! The helper places itself in the step cgroup before it
//! drops identity or execs the step program, so every
//! descendant inherits membership — including one that
//! leaves the process group with `setsid`. A timeout kills
//! the whole cgroup (`cgroup.kill`), and finishing a step
//! kills any cgroup survivor before the outcome is
//! recorded, so no descendant outlives the step to race
//! later steps in the root. Where no subtree is delegated
//! (creating the child cgroup is denied), containment is
//! the process group alone and a `setsid` descendant is
//! outside that kill: delegation is a deployment
//! requirement for the stronger bound, stated in
//! `docs/design.md`. Output readers are joined with a
//! deadline, so a grandchild holding the pipes cannot hang
//! the engine: reader failures and truncation are recorded
//! in the step output, never discarded silently.
//!
//! Identity: the engine owns the drop, never the container
//! runtime. A step whose identity differs from the engine's
//! (real and effective uid/gid) runs through this binary
//! re-executed as a helper (`--buildcrab-exec-as`), which runs
//! `setgroups([])`, `setgid`, `setuid` through the `nix`
//! library, verifies `getgroups` is empty and real/effective
//! uid/gid are the target, then execs the step program. The
//! standard library's `groups` setter is unstable and
//! `unsafe_code` is forbidden in this workspace, so the helper
//! process is the safe sequence point: step environment reaches
//! it on an inherited descriptor, applied only after the
//! drop, so no step environment (loader variables included)
//! is ever live in a
//! root helper. Any denied step of the sequence — including a
//! rootless user namespace whose gid_map setup denies
//! `setgroups` — refuses as
//! [`crate::install::ExecutorErrorKind::Unsupported`] naming the construct;
//! the step never runs with inherited supplementary groups or
//! a downgraded identity. A step already at the engine's exact
//! identity runs directly and keeps that identity's groups,
//! which are the correct groups for it. Identity switching is
//! Linux-only: on other Unix platforms a differing identity
//! refuses as Unsupported, and on non-Unix platforms every
//! step refuses as Unsupported.
//!
//! A step declaring `host` runs on the engine host,
//! outside the prepared root and never chrooted (stock
//! SBOM generation): literal argv names host paths,
//! root-relative paths resolve against the root
//! directory, the workdir is that directory, and the
//! identity drop still applies. A host step carrying a
//! root-bound declaration (install phase, login shell,
//! nested user namespace, sys-chroot, tar xattr
//! ordering) refuses instead of dropping one side.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::install::{
    BoundedStepOutput, CapturePreparation, ExecutorError, ExecutorFields, InstallPhase,
    ProgramState, Step, StepExecutor, StepOutcome, classify_program_path_in_root,
    expand_step_argv_globs, normalize_step_tar_xattrs, prepare_output_capture, resolve_dir_in_root,
    run_typed_step, step_combination_refusal, typed_step_env,
};
use crate::runner::{RunAs, SPAWN_BUSY_WAIT, spawn_retry_busy_until};

/// Default build user identity inside the root. Binary-internal:
/// embedders name the identity they seed in the root.
pub const DEFAULT_BUILD_UID: u32 = 399;
/// Default build group identity inside the root.
pub const DEFAULT_BUILD_GID: u32 = 399;

/// Payload directory entry order inside the prepared root.
///
/// `Stock` is the order dependency installation created.
/// `Reverse` is the harness reproducibility
/// perturbed-rerun dimension, modelled only under the
/// obs-harness feature (the default build refuses it):
/// before the first build step the executor
/// recreates every payload directory's entries in reverse
/// readdir order, so a recipe that observes directory
/// order builds under a different one. It is a
/// perturbation, never a canonicalization: the stock arm
/// keeps the installed order, and a root where no
/// directory actually reorders refuses the build step
/// instead of recording a perturbation that did not
/// happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PayloadDirOrder {
    #[default]
    Stock,
    Reverse,
}

/// Grace for output readers to reach EOF after the step process
/// exits before the process group is killed to release the pipes.
const READER_GRACE: Duration = Duration::from_millis(500);
/// Bound on joining output readers after a kill.
const READER_JOIN_BOUND: Duration = Duration::from_secs(2);

/// Whether an install phase mounts proc/sys/dev into the
/// root for its step: the scriptlet-capable phases
/// (bulk/scriptlet/finalize) run package scriptlets
/// chrooted into the root and need them; Prepare only
/// extracts payload, and mounting first makes tar-based
/// extraction fail on the payload's own `./proc`/`./sys`
/// entries. A phaseless step never mounts.
fn mounts_root_for_phase(phase: Option<InstallPhase>) -> bool {
    matches!(
        phase,
        Some(InstallPhase::Bulk | InstallPhase::Scriptlet | InstallPhase::Finalize)
    )
}

/// Whether the mounts a chrooted build step runs
/// under (procfs on `/proc`, sysfs on `/sys`, the
/// device-node binds) shadow a declared tar xattr
/// archive: the step would write through the mount
/// while the executor sorts the plain file below the
/// root, a different file.
#[cfg(unix)]
fn chroot_mount_shadows_archive(archive: &crate::runner::PosixPath) -> bool {
    let path = archive.as_str();
    path == "/proc"
        || path.starts_with("/proc/")
        || path == "/sys"
        || path.starts_with("/sys/")
        || DEV_NODES
            .iter()
            .any(|name| path.strip_prefix("/dev/") == Some(name))
}

/// Platforms without the chroot mount setup refuse
/// chrooted steps on identity switching; the proc/sys
/// shapes still refuse here so the declaration never
/// sorts a path a mount would shadow.
#[cfg(not(unix))]
fn chroot_mount_shadows_archive(archive: &crate::runner::PosixPath) -> bool {
    let path = archive.as_str();
    path == "/proc" || path.starts_with("/proc/") || path == "/sys" || path.starts_with("/sys/")
}

/// Hidden first argv token selecting the identity-drop helper
/// in this binary. Not a caller surface: the OBS-compat parser
/// refuses it as an unknown option in every other position.
pub const EXEC_AS_TOKEN: &str = crate::image_operation::EXEC_AS_TOKEN;

/// The stock dummy `sign` program planted under
/// `--signdummy`: detached signatures are a fixed
/// `sIGnMe!` block carrying the signed file's length and
/// byte checksum, zero-padded to 2048 bytes (8192 for
/// CMS), the public-key answer is a fixed `sIGnMeP`
/// block, and every other mode dies naming the shape.
/// It signs nothing; the caller replaces the dummy
/// signatures after return.
#[cfg(unix)]
const SIGNDUMMY_PROGRAM: &str = r#"#!/usr/bin/perl
# Dummy sign stub: writes the fixed dummy signature
# shape product builds expect; real signing is the
# caller's step after the build returns.
my $mode = '';
while (@ARGV && $ARGV[0] =~ /^-/) {
  my $opt = shift @ARGV;
  last if $opt eq '--';
  next if $opt eq '--cms-nocerts' || $opt eq '--cms-keyid';
  if ($opt =~ /^-([cdrp])$/ || $opt =~ /^--(cmssign)$/) {
    $mode = $1;
  } elsif ($opt eq '--cert' || $opt eq '-h') {
    die("argument required for option $opt\n") unless @ARGV;
    shift @ARGV;
  } else {
    die("unsupported option $opt\n");
  }
}
if ($mode eq 'p') {
  my $block = "sIGnMeP\n";
  $block .= "\0" x (8192 - length($block));
  (syswrite(STDOUT, $block) || 0) == 8192 || die("pubkey write: $!\n");
  exit 0;
}
my $suf;
$suf = '.asc' if $mode eq 'd';
$suf = '.p7s' if $mode eq 'cmssign';
die("only detached mode possible\n") unless $suf;
die("filter mode not supported\n") unless @ARGV;
my $dummylength = $mode eq 'cmssign' ? 8192 : 2048;
for my $file (@ARGV) {
  open(my $in, '<', $file) || die("$file: $!\n");
  my $buf = '';
  1 while sysread($in, $buf, 16384, length($buf));
  close($in) || die("$file: $!\n");
  my $block = "sIGnMe!\n";
  $block .= sprintf("%08x%08x\n", length($buf), unpack("%32C*", $buf));
  $block .= "\0" x ($dummylength - length($block));
  open(my $out, '>', "$file$suf") || die("$file$suf: $!\n");
  (syswrite($out, $block) || 0) == $dummylength || die("$file$suf: $!\n");
  close($out) || die("$file$suf: $!\n");
}
"#;

/// Runs plan steps as processes inside the prepared root.
///
/// Embedder contract: on Linux, a step whose identity differs
/// from the engine process runs through the buildcrab binary
/// re-executed as the identity-drop helper. The binary
/// surfaces re-execute themselves; an embedder driving the
/// engine from another process must name the buildcrab binary
/// with [`RootExecutor::with_helper_program`]. Without it the
/// default re-executes the embedder's own binary with the
/// helper token, which fails closed unless the embedder
/// implements that token itself.
#[derive(Debug)]
pub struct RootExecutor {
    root: PathBuf,
    home: PathBuf,
    build_uid: u32,
    build_gid: u32,
    /// Construction identity, restored when a request sets
    /// no build user so a reused executor never keeps a
    /// previous request's.
    default_build_uid: u32,
    default_build_gid: u32,
    /// Engine marker (root-relative path and content) to
    /// replant before the first step when absent: engine
    /// Clean deletes it with the old root content, and the
    /// lifecycle verbs need a marked root during the build.
    /// `None` on surfaces that do not mark roots.
    engine_marker: Option<(PathBuf, String)>,
    /// Build steps chroot into the prepared root (the root
    /// is a chroot directory, rpmbuild and its libraries
    /// live inside it). Install steps stay on the host with
    /// an absolute --root. The value is the trees handed to
    /// the build user before the first chrooted build step
    /// (the OBS topdir, or the JSON layout directories),
    /// beside the build user's home.
    chroot_build_steps: Option<Vec<PathBuf>>,
    /// The ownership hand-over ran; it runs once, not before
    /// every build step.
    ownership_prepared: bool,
    /// Payload directory order for the first build step.
    payload_dir_order: PayloadDirOrder,
    /// Dummy-sign stub request from the OBS surface:
    /// `None` never touches `usr/bin/sign`, `Some(true)`
    /// plants the stock dummy stub before the first build
    /// step, `Some(false)` only restores an installed
    /// `sign` a previous stub run moved aside.
    signdummy: Option<bool>,
    /// The dummy-sign preparation ran; it runs once, not
    /// before every build step.
    signdummy_prepared: bool,
    /// The reverse perturbation ran; it runs once, not
    /// before every build step (a second reversal would
    /// restore the stock order mid-build).
    payload_order_perturbed: bool,
    /// This binary, re-executed as the identity-drop helper.
    /// Linux-only, like the identity drop itself.
    #[cfg(target_os = "linux")]
    helper: Option<PathBuf>,
}

/// Device nodes a chrooted build step needs with real device
/// semantics. Plain files are only bind-mount targets: the
/// identity-drop helper bind-mounts the host nodes over them
/// in its private mount namespace, and refuses the step when
/// it cannot, so a build never sees a regular file standing
/// in for `/dev/null` & friends.
#[cfg(unix)]
const DEV_NODES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];

/// Refuse a tree whose path from the root crosses a symlink
/// or a non-directory, or that sits outside the root: the
/// chown walk must never be redirected out of the root by an
/// intermediate component a scriptlet planted.
#[cfg(unix)]
fn validate_tree_components(root: &std::path::Path, path: &std::path::Path) -> Result<(), String> {
    let rel = path.strip_prefix(root).map_err(|_| {
        format!(
            "build ownership hand-over refuses tree {} outside the root {}",
            path.display(),
            root.display()
        )
    })?;
    let mut current = root.to_owned();
    let components: Vec<_> = rel.components().collect();
    for (index, component) in components.iter().enumerate() {
        let std::path::Component::Normal(name) = component else {
            return Err(format!(
                "build ownership hand-over refuses non-relative path {}",
                path.display()
            ));
        };
        current.push(name);
        let metadata = std::fs::symlink_metadata(&current).map_err(|error| {
            format!(
                "build ownership hand-over cannot stat {}: {error}",
                current.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "build ownership hand-over refuses symlinked path {}",
                current.display()
            ));
        }
        if index + 1 < components.len() && !metadata.is_dir() {
            return Err(format!(
                "build ownership hand-over refuses non-directory {}",
                current.display()
            ));
        }
    }
    Ok(())
}

/// Prepare `<root>/dev`, `<root>/proc`, and `<root>/sys`
/// for chrooted steps: all three directories
/// component-checked and root-owned, device
/// bind targets present as plain files or real nodes (never
/// symlinks, never chmodded through a link), and the
/// `fd`/`stdin`/`stdout`/`stderr` links exactly as modelled.
/// Every failure surfaces; nothing is best-effort.
#[cfg(unix)]
fn prepare_dev_proc_sys(root: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let dev = crate::fsutil::ensure_dir_no_symlink(
        root,
        std::path::Path::new("dev"),
        crate::fsutil::EnsureDirWording::Ownership,
    )?;
    let proc = crate::fsutil::ensure_dir_no_symlink(
        root,
        std::path::Path::new("proc"),
        crate::fsutil::EnsureDirWording::Ownership,
    )?;
    let sys = crate::fsutil::ensure_dir_no_symlink(
        root,
        std::path::Path::new("sys"),
        crate::fsutil::EnsureDirWording::Ownership,
    )?;
    for dir in [&dev, &proc, &sys] {
        // ensure_dir_no_symlink already applied the mode
        // policy (created pins, existing restrictive mode
        // preserved stripped of unsafe bits); a second
        // unconditional pin would widen a reused private
        // dev and override the planned proc mode.
        // Root-owned, so the build user cannot replace entries
        // between steps; a non-root engine cannot chroot steps
        // anyway and the helper refuses there.
        if rustix::process::geteuid().as_raw() == 0 {
            rustix::fs::chownat(
                rustix::fs::CWD,
                dir,
                Some(rustix::process::Uid::from_raw(0)),
                Some(rustix::process::Gid::from_raw(0)),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|error| {
                format!(
                    "build ownership hand-over cannot chown {}: {error}",
                    dir.display()
                )
            })?;
        }
    }
    for name in DEV_NODES {
        let path = dev.join(name);
        // Mode changes happen on the opened descriptor for
        // plain placeholders, never by path after a check.
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|error| {
                        format!(
                            "build ownership hand-over cannot create {}: {error}",
                            path.display()
                        )
                    })?;
                file.set_permissions(std::fs::Permissions::from_mode(0o666))
                    .map_err(|error| {
                        format!(
                            "build ownership hand-over cannot chmod {}: {error}",
                            path.display()
                        )
                    })?;
            }
            Err(error) => {
                return Err(format!(
                    "build ownership hand-over cannot stat {}: {error}",
                    path.display()
                ));
            }
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!(
                    "build ownership hand-over refuses symlinked path {}",
                    path.display()
                ));
            }
            Ok(metadata) if metadata.file_type().is_char_device() => {
                // The path chmod below must not reach a host
                // device node through a hard link.
                use std::os::unix::fs::MetadataExt;
                if metadata.nlink() != 1 {
                    return Err(format!(
                        "build ownership hand-over refuses placeholder {} with a hard link outside the root",
                        path.display()
                    ));
                }
            }
            Ok(metadata) if metadata.is_file() => {
                // A plain bind target left by an earlier build:
                // truncate whatever a previous plain-file era or
                // a scriptlet wrote into it. Open without
                // truncation and verify the descriptor is a
                // private regular file first: a placeholder
                // hard-linked outside the root shares its
                // inode, and truncating or chmodding it would
                // modify the external file.
                use std::os::unix::fs::MetadataExt;
                let fd = rustix::fs::open(
                    &path,
                    rustix::fs::OFlags::WRONLY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::NONBLOCK
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|error| {
                    format!(
                        "build ownership hand-over cannot open {}: {error}",
                        path.display()
                    )
                })?;
                let file = std::fs::File::from(fd);
                let opened = file.metadata().map_err(|error| {
                    format!(
                        "build ownership hand-over cannot stat {}: {error}",
                        path.display()
                    )
                })?;
                if !opened.is_file() || opened.nlink() != 1 {
                    return Err(format!(
                        "build ownership hand-over refuses placeholder {} with a hard link outside the root",
                        path.display()
                    ));
                }
                file.set_len(0).map_err(|error| {
                    format!(
                        "build ownership hand-over cannot truncate {}: {error}",
                        path.display()
                    )
                })?;
                file.set_permissions(std::fs::Permissions::from_mode(0o666))
                    .map_err(|error| {
                        format!(
                            "build ownership hand-over cannot chmod {}: {error}",
                            path.display()
                        )
                    })?;
            }
            Ok(_) => {
                return Err(format!(
                    "build ownership hand-over refuses non-device {}",
                    path.display()
                ));
            }
        }
        // The bind mount carries the host node's mode; the
        // target mode only matters if the bind is refused, in
        // which case the step does not run. Plain placeholders
        // were chmodded on their descriptor above. A real
        // device node is never opened or chmodded here:
        // opening it invokes the driver even non-blocking,
        // and the bind supplies the mode.
    }
    for (name, target) in [
        ("fd", "../proc/self/fd"),
        ("stdin", "fd/0"),
        ("stdout", "fd/1"),
        ("stderr", "fd/2"),
    ] {
        let path = dev.join(name);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::os::unix::fs::symlink(target, &path).map_err(|error| {
                    format!(
                        "build ownership hand-over cannot link {}: {error}",
                        path.display()
                    )
                })?;
            }
            Err(error) => {
                return Err(format!(
                    "build ownership hand-over cannot stat {}: {error}",
                    path.display()
                ));
            }
            Ok(metadata) if metadata.file_type().is_symlink() => {
                let existing = std::fs::read_link(&path).map_err(|error| {
                    format!(
                        "build ownership hand-over cannot read link {}: {error}",
                        path.display()
                    )
                })?;
                if existing != std::path::Path::new(target) {
                    return Err(format!(
                        "build ownership hand-over refuses symlinked path {} with an unmodelled target",
                        path.display()
                    ));
                }
            }
            Ok(_) => {
                return Err(format!(
                    "build ownership hand-over refuses non-symlink {}",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

/// Mount points in this process's mount namespace. On
/// Linux the table must read and parse: an unreadable or
/// malformed mountinfo proves nothing about same-device
/// bind mounts, so it refuses instead of returning an
/// empty set the walk would read as no crossings. Other
/// Unix platforms have no mount table here; the
/// device-change check in the walk still applies.
#[cfg(unix)]
fn mount_points(context: &str) -> Result<std::collections::BTreeSet<PathBuf>, ExecutorError> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/self/mountinfo").map_err(|error| {
            ExecutorError::other(format!(
                "{context} cannot read /proc/self/mountinfo \
                 to verify no mount crossing: {error}"
            ))
        })?;
        let entries = crate::fsutil::mountinfo_entries(&text)
            .map_err(|message| ExecutorError::other(format!("{context} refuses: {message}")))?;
        Ok(entries
            .into_iter()
            .map(|(mountpoint, _)| mountpoint)
            .collect())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = context;
        Ok(std::collections::BTreeSet::new())
    }
}

// Collect one tree before any chown: a symlinked
// tree root, a mount crossing (a mounted subtree,
// same-device bind mounts included), or a device
// change refuses the whole hand-over instead of
// chowning part of the tree and extending
// ownership outside it. Links inside the tree are
// collected as links, never followed.
#[cfg(unix)]
fn collect_ownership_tree(
    path: &std::path::Path,
    mounts: &std::collections::BTreeSet<PathBuf>,
    entries: &mut Vec<PathBuf>,
) -> Result<(), ExecutorError> {
    use std::os::unix::fs::MetadataExt;
    let root_meta = std::fs::symlink_metadata(path).map_err(|error| {
        ExecutorError::other(format!(
            "build ownership hand-over cannot stat {}: {error}",
            path.display()
        ))
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(ExecutorError::other(format!(
            "build ownership hand-over refuses symlinked tree {}",
            path.display()
        )));
    }
    fn walk(
        path: &std::path::Path,
        is_root: bool,
        root_dev: u64,
        mounts: &std::collections::BTreeSet<PathBuf>,
        entries: &mut Vec<PathBuf>,
    ) -> Result<(), ExecutorError> {
        let meta = std::fs::symlink_metadata(path).map_err(|error| {
            ExecutorError::other(format!(
                "build ownership hand-over cannot stat {}: {error}",
                path.display()
            ))
        })?;
        if meta.dev() != root_dev {
            return Err(ExecutorError::other(format!(
                "build ownership hand-over refuses mount crossing at {}",
                path.display()
            )));
        }
        // A same-device bind mount keeps the device
        // number; the mount table is the only witness.
        // Every entry is checked, files included: a
        // bind-mounted file chowns its external target.
        // Only the tree root itself may be a mount point;
        // a subdir bind-mounted to the root or an ancestor
        // is a crossing, not the root.
        if !is_root && !meta.file_type().is_symlink() {
            let canonical = path.canonicalize().map_err(|error| {
                ExecutorError::other(format!(
                    "build ownership hand-over cannot resolve {}: {error}",
                    path.display()
                ))
            })?;
            if mounts.contains(&canonical) {
                return Err(ExecutorError::other(format!(
                    "build ownership hand-over refuses mount crossing at {}",
                    path.display()
                )));
            }
        }
        entries.push(path.to_owned());
        if meta.is_dir() && !meta.file_type().is_symlink() {
            let children = std::fs::read_dir(path).map_err(|error| {
                ExecutorError::other(format!(
                    "build ownership hand-over cannot read {}: {error}",
                    path.display()
                ))
            })?;
            for entry in children {
                let entry = entry.map_err(|error| {
                    ExecutorError::other(format!(
                        "build ownership hand-over cannot read {}: {error}",
                        path.display()
                    ))
                })?;
                walk(&entry.path(), false, root_dev, mounts, entries)?;
            }
        }
        Ok(())
    }
    walk(path, true, root_meta.dev(), mounts, entries)
}

/// Refuse multiply linked entries whose links are not all
/// accounted for inside the approved ownership trees:
/// chown changes ownership of every name for the inode, so
/// a hard link outside the trees would extend the hand-over
/// beyond them. Device and mount checks cannot see this.
/// Directories cannot be hard-linked and symlinks are
/// chowned as links, so both are exempt.
#[cfg(unix)]
fn refuse_unaccounted_hard_links(entries: &[PathBuf]) -> Result<(), ExecutorError> {
    use std::os::unix::fs::MetadataExt;
    let mut accounted: std::collections::BTreeMap<
        (u64, u64),
        (u64, std::collections::BTreeSet<PathBuf>),
    > = std::collections::BTreeMap::new();
    for entry in entries {
        let meta = std::fs::symlink_metadata(entry).map_err(|error| {
            ExecutorError::other(format!(
                "build ownership hand-over cannot stat {}: {error}",
                entry.display()
            ))
        })?;
        if meta.is_dir() || meta.file_type().is_symlink() || meta.nlink() <= 1 {
            continue;
        }
        accounted
            .entry((meta.dev(), meta.ino()))
            .or_insert_with(|| (meta.nlink(), std::collections::BTreeSet::new()))
            .1
            .insert(entry.clone());
    }
    for (nlink, paths) in accounted.values() {
        if *nlink > paths.len() as u64 {
            let example = paths.iter().next().expect("accounted path");
            return Err(ExecutorError::other(format!(
                "build ownership hand-over refuses {}: hard link outside the approved trees",
                example.display()
            )));
        }
    }
    Ok(())
}

/// Staging name prefix for the payload directory order
/// reversal: entries rename to `<prefix><index>` inside
/// their own directory, then back in reverse order. A
/// payload entry already carrying the prefix refuses the
/// perturbation before any entry moves.
#[cfg(all(unix, feature = "obs-harness"))]
const PAYLOAD_ORDER_STAGING_PREFIX: &str = ".buildcrab-payload-order-";

/// One directory in the payload order reversal plan: the
/// full readdir order observed, the entries that may move
/// (mount points stay), and the directory timestamps the
/// renames must not perturb beside the order.
#[cfg(all(unix, feature = "obs-harness"))]
struct PayloadDirPlan {
    dir: PathBuf,
    depth: usize,
    before: Vec<OsString>,
    movable: Vec<OsString>,
    /// A mount-point entry stays in place; the directory
    /// cannot be recreated around it.
    has_mountpoint: bool,
    /// Extended attributes (name, value) that must
    /// survive directory
    /// recreation; captured at plan time and carried
    /// onto the recreated directory.
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    mode: u32,
    uid: u32,
    gid: u32,
    atime: (i64, i64),
    mtime: (i64, i64),
}

/// Reverse payload directory entry order under `root`,
/// returning how many directories actually reordered.
/// The walk never follows symlinks, never descends into
/// a mount crossing or a device change, and never
/// descends into the root's `dev`/`proc`/`sys` (the
/// helper bind-mounts host nodes there per step; their
/// payload entries are not recipe-observed directory
/// order). Mount-point entries stay in place while the
/// entries around them reverse. A subdirectory without
/// mount-point entries is recreated (renamed aside,
/// recreated with its mode, ownership, and extended
/// attributes, entries moved back in reverse order):
/// renaming entries in place does not move them in
/// every filesystem's readdir order (tmpfs keeps the
/// dentry position), while moving into a fresh
/// directory appends in move order. The root itself
/// and a directory holding a mount point rename
/// entries in place instead. Every directory is planned and
/// judged (staging-name collisions refuse) before the
/// first rename, a failed move rolls its directory
/// back to the original names and directory, and each
/// directory's mode, ownership, and atime/mtime are
/// preserved so the order is the only perturbed
/// property. A filesystem whose readdir order is a
/// hash of the entry names reorders nothing; the
/// caller refuses that instead of recording a
/// perturbation that did not happen.
#[cfg(all(unix, feature = "obs-harness"))]
fn reverse_payload_dir_order(root: &std::path::Path) -> Result<usize, ExecutorError> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    fn refuse(message: String) -> ExecutorError {
        ExecutorError::other(format!("payload directory order perturbation {message}"))
    }

    let root_meta = std::fs::symlink_metadata(root)
        .map_err(|error| refuse(format!("cannot stat root {}: {error}", root.display())))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(refuse(format!(
            "refuses root {}: not a plain directory",
            root.display()
        )));
    }
    let root_dev = root_meta.dev();
    let mounts = mount_points("payload directory order perturbation")?;

    // Plan the whole root before moving anything.
    let mut plans: Vec<PayloadDirPlan> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_owned(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let meta = std::fs::symlink_metadata(&dir)
            .map_err(|error| refuse(format!("cannot stat {}: {error}", dir.display())))?;
        let atime = (meta.atime(), meta.atime_nsec());
        let mtime = (meta.mtime(), meta.mtime_nsec());
        let reader = std::fs::read_dir(&dir)
            .map_err(|error| refuse(format!("cannot read {}: {error}", dir.display())))?;
        let mut before = Vec::new();
        let mut movable = Vec::new();
        let mut has_mountpoint = false;
        for entry in reader {
            let entry =
                entry.map_err(|error| refuse(format!("cannot read {}: {error}", dir.display())))?;
            let name = entry.file_name();
            if name
                .as_bytes()
                .starts_with(PAYLOAD_ORDER_STAGING_PREFIX.as_bytes())
            {
                return Err(refuse(format!(
                    "refuses {}: entry {} carries the staging name prefix",
                    dir.display(),
                    name.to_string_lossy()
                )));
            }
            before.push(name.clone());
            let path = entry.path();
            let entry_meta = std::fs::symlink_metadata(&path)
                .map_err(|error| refuse(format!("cannot stat {}: {error}", path.display())))?;
            if entry_meta.file_type().is_symlink() {
                movable.push(name);
                continue;
            }
            let canonical = path
                .canonicalize()
                .map_err(|error| refuse(format!("cannot resolve {}: {error}", path.display())))?;
            if mounts.contains(&canonical) {
                // A mount point stays: renaming it would
                // fail or move the mount, and its subtree
                // is not payload on the root filesystem.
                has_mountpoint = true;
                continue;
            }
            movable.push(name.clone());
            if entry_meta.is_dir() && entry_meta.dev() == root_dev {
                let top_system =
                    depth == 0 && matches!(name.to_str(), Some("dev" | "proc" | "sys"));
                if !top_system {
                    stack.push((path, depth + 1));
                }
            }
        }
        if movable.len() >= 2 {
            // Directory recreation must carry extended
            // attributes (an SELinux label rides every
            // directory in a container); capture them at
            // plan time for recreation candidates. An
            // unreadable attribute refuses rather than
            // silently dropping it.
            let mut xattrs = Vec::new();
            if depth > 0 && !has_mountpoint {
                let list_size = match rustix::fs::listxattr_query(&dir) {
                    Ok(size) => size,
                    Err(rustix::io::Errno::NOTSUP) => 0,
                    Err(error) => {
                        return Err(refuse(format!(
                            "cannot list extended attributes on {}: {error}",
                            dir.display()
                        )));
                    }
                };
                if list_size > 0 {
                    let mut list = vec![0u8; list_size];
                    let listed = rustix::fs::listxattr(&dir, &mut list[..]).map_err(|error| {
                        refuse(format!(
                            "cannot list extended attributes on {}: {error}",
                            dir.display()
                        ))
                    })?;
                    list.truncate(listed);
                    for name in list.split(|byte| *byte == 0) {
                        if name.is_empty() {
                            continue;
                        }
                        let value_size =
                            rustix::fs::getxattr_query(&dir, name).map_err(|error| {
                                refuse(format!(
                                    "cannot read extended attribute {} on {}: {error}",
                                    String::from_utf8_lossy(name),
                                    dir.display()
                                ))
                            })?;
                        let mut value = vec![0u8; value_size];
                        let read = if value_size == 0 {
                            0
                        } else {
                            rustix::fs::getxattr(&dir, name, &mut value[..]).map_err(|error| {
                                refuse(format!(
                                    "cannot read extended attribute {} on {}: {error}",
                                    String::from_utf8_lossy(name),
                                    dir.display()
                                ))
                            })?
                        };
                        value.truncate(read);
                        xattrs.push((name.to_vec(), value));
                    }
                }
            }
            plans.push(PayloadDirPlan {
                dir,
                depth,
                before,
                movable,
                has_mountpoint,
                xattrs,
                mode: meta.mode() & 0o7777,
                uid: meta.uid(),
                gid: meta.gid(),
                atime,
                mtime,
            });
        }
    }

    // Deepest first: recreating a parent moves the
    // child directory entry whole, so child plans must
    // run while their paths still name the planned
    // directories; the root renames in place last.
    plans.sort_by_key(|plan| std::cmp::Reverse(plan.depth));
    let mut reordered = 0;
    for (plan_index, plan) in plans.iter().enumerate() {
        let recreate = plan.depth > 0 && !plan.has_mountpoint;
        let mut failure: Option<ExecutorError> = None;
        if recreate {
            // Filesystems disagree on move order versus
            // readdir order: creation-ordered directories
            // display the move order, tmpfs displays its
            // reverse. Recreate moving in reverse first;
            // if the order did not change, recreate again
            // moving forward, which reverses it there. A
            // hash-ordered directory changes under
            // neither and is counted unreordered.
            for reverse_move in [true, false] {
                failure = None;
                // Rename the directory aside, recreate it
                // with its ownership and mode, and move the
                // entries back in reverse order. Any failure
                // rolls back to the original directory and
                // names before refusing, so a half-reversed
                // directory never reaches the recipe.
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                let parent = plan.dir.parent().expect("subdirectory has a parent");
                let old = parent.join(format!("{PAYLOAD_ORDER_STAGING_PREFIX}dir-{plan_index}"));
                if let Err(error) = std::fs::rename(&plan.dir, &old) {
                    failure = Some(refuse(format!(
                        "cannot stage directory {}: {error}",
                        plan.dir.display()
                    )));
                }
                if failure.is_none() {
                    let mut builder = std::fs::DirBuilder::new();
                    builder.mode(0o700);
                    if let Err(error) = builder.create(&plan.dir) {
                        failure = Some(refuse(format!(
                            "cannot recreate directory {}: {error}",
                            plan.dir.display()
                        )));
                    }
                }
                if failure.is_none()
                    && rustix::process::geteuid().as_raw() == 0
                    && let Err(error) = rustix::fs::chown(
                        &plan.dir,
                        Some(rustix::process::Uid::from_raw(plan.uid)),
                        Some(rustix::process::Gid::from_raw(plan.gid)),
                    )
                {
                    failure = Some(refuse(format!(
                        "cannot restore ownership on {}: {error}",
                        plan.dir.display()
                    )));
                }
                if failure.is_none() {
                    // Carry the planned extended attributes
                    // onto the recreation. A value the new
                    // directory already carries (an inherited
                    // SELinux label) needs no set, which an
                    // unprivileged engine could not perform.
                    for (name, value) in &plan.xattrs {
                        let current_size = rustix::fs::getxattr_query(&plan.dir, name.as_slice())
                            .unwrap_or(usize::MAX);
                        let mut current = vec![0u8; current_size.min(65536)];
                        let already = current_size == value.len()
                            && (value.is_empty()
                                || rustix::fs::getxattr(
                                    &plan.dir,
                                    name.as_slice(),
                                    &mut current[..],
                                )
                                .map(|read| &current[..read] == value.as_slice())
                                .unwrap_or(false));
                        if !already
                            && let Err(error) = rustix::fs::setxattr(
                                &plan.dir,
                                name.as_slice(),
                                value,
                                rustix::fs::XattrFlags::empty(),
                            )
                        {
                            failure = Some(refuse(format!(
                                "cannot restore extended attribute {} on {}: {error}",
                                String::from_utf8_lossy(name),
                                plan.dir.display()
                            )));
                            break;
                        }
                    }
                }
                if failure.is_none() {
                    let move_order: Vec<&OsString> = if reverse_move {
                        plan.movable.iter().rev().collect()
                    } else {
                        plan.movable.iter().collect()
                    };
                    for name in move_order {
                        if let Err(error) = std::fs::rename(old.join(name), plan.dir.join(name)) {
                            failure = Some(refuse(format!(
                                "cannot move {} back into {}: {error}",
                                name.to_string_lossy(),
                                plan.dir.display()
                            )));
                            break;
                        }
                    }
                }
                if failure.is_none()
                    && let Err(error) = std::fs::set_permissions(
                        &plan.dir,
                        std::fs::Permissions::from_mode(plan.mode),
                    )
                {
                    failure = Some(refuse(format!(
                        "cannot restore mode on {}: {error}",
                        plan.dir.display()
                    )));
                }
                if failure.is_none()
                    && let Err(error) = std::fs::remove_dir(&old)
                {
                    failure = Some(refuse(format!(
                        "cannot remove staged directory {}: {error}",
                        old.display()
                    )));
                }
                if let Some(error) = failure {
                    // Roll back: entries back into the staged
                    // directory, the recreation removed, the
                    // original directory renamed home.
                    if std::fs::symlink_metadata(&old).is_ok() {
                        for name in &plan.movable {
                            let moved = plan.dir.join(name);
                            let original = old.join(name);
                            if std::fs::symlink_metadata(&moved).is_ok()
                                && std::fs::symlink_metadata(&original).is_err()
                            {
                                let _ = std::fs::rename(&moved, &original);
                            }
                        }
                        let _ = std::fs::remove_dir(&plan.dir);
                        if std::fs::symlink_metadata(&plan.dir).is_err() {
                            let _ = std::fs::rename(&old, &plan.dir);
                        }
                    }
                    return Err(error);
                }
                let after: Vec<OsString> = std::fs::read_dir(&plan.dir)
                    .map_err(|error| {
                        refuse(format!("cannot re-read {}: {error}", plan.dir.display()))
                    })?
                    .map(|entry| {
                        entry.map(|entry| entry.file_name()).map_err(|error| {
                            refuse(format!("cannot re-read {}: {error}", plan.dir.display()))
                        })
                    })
                    .collect::<Result<_, _>>()?;
                if after != plan.before {
                    break;
                }
            }
        } else {
            // Stage every movable entry, then recreate
            // the names in reverse order. Any failure
            // rolls the directory back to its original
            // names before refusing.
            let staging = |index: usize| {
                plan.dir
                    .join(format!("{PAYLOAD_ORDER_STAGING_PREFIX}{index}"))
            };
            for (index, name) in plan.movable.iter().enumerate() {
                if let Err(error) = std::fs::rename(plan.dir.join(name), staging(index)) {
                    failure = Some(refuse(format!(
                        "cannot stage {} in {}: {error}",
                        name.to_string_lossy(),
                        plan.dir.display()
                    )));
                    break;
                }
            }
            if failure.is_none() {
                for (index, name) in plan.movable.iter().enumerate().rev() {
                    if let Err(error) = std::fs::rename(staging(index), plan.dir.join(name)) {
                        failure = Some(refuse(format!(
                            "cannot restore {} in {}: {error}",
                            name.to_string_lossy(),
                            plan.dir.display()
                        )));
                        break;
                    }
                }
            }
            if let Some(error) = failure {
                for (index, name) in plan.movable.iter().enumerate() {
                    let staged = staging(index);
                    let original = plan.dir.join(name);
                    if std::fs::symlink_metadata(&staged).is_ok()
                        && std::fs::symlink_metadata(&original).is_err()
                    {
                        let _ = std::fs::rename(&staged, &original);
                    }
                }
                return Err(error);
            }
        }
        // Renames bump the directory timestamps to wall
        // time; restore them so only the order differs
        // from the stock arm.
        let times = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec {
                tv_sec: plan.atime.0,
                tv_nsec: plan.atime.1,
            },
            last_modification: rustix::fs::Timespec {
                tv_sec: plan.mtime.0,
                tv_nsec: plan.mtime.1,
            },
        };
        rustix::fs::utimensat(
            rustix::fs::CWD,
            &plan.dir,
            &times,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| {
            refuse(format!(
                "cannot restore timestamps on {}: {error}",
                plan.dir.display()
            ))
        })?;
        let after: Vec<OsString> = std::fs::read_dir(&plan.dir)
            .map_err(|error| refuse(format!("cannot re-read {}: {error}", plan.dir.display())))?
            .map(|entry| {
                entry.map(|entry| entry.file_name()).map_err(|error| {
                    refuse(format!("cannot re-read {}: {error}", plan.dir.display()))
                })
            })
            .collect::<Result<_, _>>()?;
        if after != plan.before {
            reordered += 1;
        }
    }
    Ok(reordered)
}

impl RootExecutor {
    /// Executor over `root`, with `home` as the build user's home
    /// directory and `build_uid`/`build_gid` as its identity.
    pub fn new(root: PathBuf, home: PathBuf, build_uid: u32, build_gid: u32) -> Self {
        RootExecutor {
            root,
            home,
            build_uid,
            build_gid,
            default_build_uid: build_uid,
            default_build_gid: build_gid,
            engine_marker: None,
            chroot_build_steps: None,
            ownership_prepared: false,
            payload_dir_order: PayloadDirOrder::Stock,
            signdummy: None,
            signdummy_prepared: false,
            payload_order_perturbed: false,
            #[cfg(target_os = "linux")]
            helper: std::env::current_exe().ok(),
        }
    }

    /// Run build steps chrooted into the prepared root,
    /// handing `trees` (and the build user's home) to the
    /// build user recursively before the first chrooted build
    /// step. A tree naming the root itself or a system-tree
    /// ancestor of it (`usr`, `etc`, `home`) refuses at
    /// hand-over instead of chowning the system tree; name
    /// dedicated build directories below it.
    pub fn with_chroot_build_steps(mut self, trees: Vec<PathBuf>) -> Self {
        self.chroot_build_steps = Some(trees);
        self
    }

    /// Reverse payload directory entry order inside the
    /// root before the first build step (see
    /// [`PayloadDirOrder`]; obs-harness feature only, the
    /// default build refuses `Reverse`). The default is
    /// [`PayloadDirOrder::Stock`].
    pub fn with_payload_dir_order(mut self, order: PayloadDirOrder) -> Self {
        self.payload_dir_order = order;
        self
    }

    /// Plant the stock dummy `sign` stub in the root
    /// before the first build step (`--signdummy` on the
    /// OBS surface), or, with `false`, only restore the
    /// installed `sign` a previous stub run moved to
    /// `usr/bin/sign_installed`. Real signing stays
    /// caller-owned; the stub produces the stock dummy
    /// signature shape and no key enters the root.
    pub fn with_signdummy(mut self, signdummy: bool) -> Self {
        self.signdummy = Some(signdummy);
        self
    }

    /// Stock dummy-sign preparation, once, before the
    /// first build step: install steps have placed the
    /// real `usr/bin/sign`, a previous stub run's
    /// `sign_installed` is restored over the dummy, and a
    /// stub request then moves the installed `sign` aside
    /// and plants the dummy program mode 0755. Entries
    /// move as entries (a symlinked `sign` is renamed,
    /// never followed); a directory in either slot, or a
    /// symlinked `usr`/`usr/bin` component, refuses
    /// naming the stub instead of writing through it.
    fn prepare_signdummy(&mut self) -> Result<(), ExecutorError> {
        let Some(signdummy) = self.signdummy else {
            return Ok(());
        };
        if self.signdummy_prepared {
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bin = crate::fsutil::ensure_dir_no_symlink(
                &self.root,
                std::path::Path::new("usr/bin"),
                crate::fsutil::EnsureDirWording::Ownership,
            )
            .map_err(|error| ExecutorError::other(format!("dummy sign stub refuses: {error}")))?;
            let sign = bin.join("sign");
            let installed = bin.join("sign_installed");
            for entry in [&sign, &installed] {
                match std::fs::symlink_metadata(entry) {
                    Ok(metadata) if metadata.is_dir() => {
                        return Err(ExecutorError::other(format!(
                            "dummy sign stub refuses directory {}",
                            entry.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(ExecutorError::other(format!(
                            "dummy sign stub cannot stat {}: {error}",
                            entry.display()
                        )));
                    }
                }
            }
            let rename = |from: &std::path::Path, to: &std::path::Path| {
                std::fs::rename(from, to).map_err(|error| {
                    ExecutorError::other(format!(
                        "dummy sign stub cannot move {} to {}: {error}",
                        from.display(),
                        to.display()
                    ))
                })
            };
            if std::fs::symlink_metadata(&installed).is_ok() {
                rename(&installed, &sign)?;
            }
            if signdummy {
                if std::fs::symlink_metadata(&sign).is_ok() {
                    rename(&sign, &installed)?;
                }
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&sign)
                    .map_err(|error| {
                        ExecutorError::other(format!(
                            "dummy sign stub cannot create {}: {error}",
                            sign.display()
                        ))
                    })?;
                use std::io::Write;
                file.write_all(SIGNDUMMY_PROGRAM.as_bytes())
                    .map_err(|error| {
                        ExecutorError::other(format!(
                            "dummy sign stub cannot write {}: {error}",
                            sign.display()
                        ))
                    })?;
                file.set_permissions(std::fs::Permissions::from_mode(0o755))
                    .map_err(|error| {
                        ExecutorError::other(format!(
                            "dummy sign stub cannot chmod {}: {error}",
                            sign.display()
                        ))
                    })?;
            }
        }
        #[cfg(not(unix))]
        {
            if signdummy {
                return Err(ExecutorError::unsupported(
                    "unsupported: dummy sign stub is not supported on this platform".to_owned(),
                ));
            }
        }
        self.signdummy_prepared = true;
        Ok(())
    }

    /// Replant the engine marker at `relative` with `content`
    /// before the first step when it is absent. Binary-internal:
    /// the marker is the OBS surface's root lifecycle claim.
    pub fn with_engine_marker(mut self, relative: PathBuf, content: String) -> Self {
        self.engine_marker = Some((relative, content));
        self
    }

    /// The build user writes the topdir and its home; both are
    /// prepared by the engine as root. Hand them over once,
    /// before the first chrooted build step. A missing or
    /// symlinked tree, and any chown or read failure, refuses
    /// naming the ownership hand-over instead of surfacing
    /// later as an opaque rpmbuild permission failure. Links
    /// inside the tree are chowned as links
    /// (`AT_SYMLINK_NOFOLLOW`), never followed, so a planted
    /// link cannot redirect the chown outside the root.
    fn prepare_build_ownership(&mut self) -> Result<(), ExecutorError> {
        if self.ownership_prepared {
            return Ok(());
        }
        let Some(trees) = self.chroot_build_steps.clone() else {
            self.ownership_prepared = true;
            return Ok(());
        };
        #[cfg(unix)]
        {
            fn chown_one(path: &std::path::Path, uid: u32, gid: u32) -> Result<(), ExecutorError> {
                // Only root can hand ownership over; a non-root
                // engine already runs as the build user (the
                // identity drop refuses otherwise), so its
                // trees need no chown. The shape checks still
                // ran.
                if rustix::process::geteuid().as_raw() != 0 {
                    return Ok(());
                }
                rustix::fs::chownat(
                    rustix::fs::CWD,
                    path,
                    Some(rustix::process::Uid::from_raw(uid)),
                    Some(rustix::process::Gid::from_raw(gid)),
                    rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                )
                .map_err(|error| {
                    ExecutorError::other(format!(
                        "build ownership hand-over cannot chown {}: {error}",
                        path.display()
                    ))
                })
            }
            // Every component from the root is checked before
            // any chown, chmod, or creation: an intermediate
            // symlink planted by an install scriptlet must not
            // redirect preparation out of the root.
            let mut all_trees = vec![self.home.clone()];
            for tree in &trees {
                if !all_trees.iter().any(|seen| tree.starts_with(seen)) {
                    all_trees.push(tree.clone());
                }
            }
            // The hand-over chowns recursively: the root
            // itself and a system-tree ancestor (`usr`,
            // `etc`, `home`) must never be handed to the
            // build user, whatever surface or embedder named
            // the tree. Layout and plan directories already
            // refuse these shapes at construction; this is
            // the executor backstop for construction-time
            // trees and the build home.
            for tree in &all_trees {
                if let Ok(relative) = tree.strip_prefix(&self.root)
                    && crate::contract::is_system_tree_ancestor(relative)
                {
                    return Err(ExecutorError::other(format!(
                        "build ownership hand-over refuses {}: the root or a \
                         system-tree ancestor is never handed recursively \
                         to the build user",
                        tree.display()
                    )));
                }
            }
            for tree in &all_trees {
                validate_tree_components(&self.root, tree).map_err(ExecutorError::other)?;
            }
            let mounts = mount_points("build ownership hand-over")?;
            let mut entries = Vec::new();
            for tree in &all_trees {
                collect_ownership_tree(tree, &mounts, &mut entries)?;
            }
            // Before any chown: every multiply linked entry
            // must have all its links inside these trees.
            refuse_unaccounted_hard_links(&entries)?;
            // Chrooted steps need /dev/null (rpmcrab,
            // find-debuginfo) and /dev/fd (brp scripts) with
            // real device semantics; the helper bind-mounts
            // the host nodes in its mount namespace. Here the
            // bind targets and links are prepared, with every
            // error surfaced.
            prepare_dev_proc_sys(&self.root).map_err(ExecutorError::other)?;
            for entry in &entries {
                chown_one(entry, self.build_uid, self.build_gid)?;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = trees;
        }
        // Marked prepared only once the hand-over succeeded:
        // a failed attempt retries on the next build step
        // instead of silently skipping the hand-over.
        self.ownership_prepared = true;
        Ok(())
    }

    /// Run the payload directory order perturbation once,
    /// before the first build step: install steps create
    /// the payload in stock order, the recipe then
    /// observes the reversed order. A root where no
    /// directory actually reorders refuses the step
    /// instead of recording a perturbation that did not
    /// happen. Harness-only: without the obs-harness
    /// feature `Reverse` refuses instead of recreating
    /// payload directories.
    // The refusal arms return inside the cfg blocks
    // below; the success tail is unreachable there by
    // construction.
    #[cfg_attr(any(not(unix), not(feature = "obs-harness")), allow(unreachable_code))]
    fn perturb_payload_dir_order(&mut self) -> Result<(), ExecutorError> {
        if self.payload_dir_order != PayloadDirOrder::Reverse || self.payload_order_perturbed {
            return Ok(());
        }
        #[cfg(not(feature = "obs-harness"))]
        {
            return Err(ExecutorError::unsupported(
                "unsupported: payload directory order perturbation is not \
                 modelled in this build"
                    .to_owned(),
            ));
        }
        #[cfg(all(unix, feature = "obs-harness"))]
        {
            let reordered = reverse_payload_dir_order(&self.root)?;
            if reordered == 0 {
                return Err(ExecutorError::other(format!(
                    "payload directory order perturbation reordered no \
                     directory in {}; refusing a perturbation that did \
                     not happen",
                    self.root.display()
                )));
            }
        }
        #[cfg(all(not(unix), feature = "obs-harness"))]
        {
            return Err(ExecutorError::unsupported(
                "unsupported: payload directory order perturbation is not \
                 supported on this platform"
                    .to_owned(),
            ));
        }
        self.payload_order_perturbed = true;
        Ok(())
    }

    /// Best-effort marker replant: a failure leaves the root
    /// unmarked for the lifecycle verbs, exactly as without
    /// the replant, and never fails the build step itself.
    fn replant_engine_marker(&mut self) {
        let Some((relative, content)) = self.engine_marker.take() else {
            return;
        };
        let marker = self.root.join(&relative);
        if std::fs::symlink_metadata(&marker).is_ok() {
            return;
        }
        // The parent chain is created component by component:
        // a symlinked intermediate must not redirect the
        // marker write out of the root.
        if let Some(parent) = relative.parent().filter(|p| !p.as_os_str().is_empty()) {
            #[cfg(unix)]
            if crate::fsutil::ensure_dir_no_symlink(
                &self.root,
                parent,
                crate::fsutil::EnsureDirWording::Ownership,
            )
            .is_err()
            {
                return;
            }
            #[cfg(not(unix))]
            if std::fs::create_dir_all(self.root.join(parent)).is_err() {
                return;
            }
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        // Pin 0o644: marker validity requires a mode no
        // other identity can write through, whatever the
        // process umask.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
        }
        let _ = options.open(&marker).and_then(|mut file| {
            use std::io::Write;
            file.write_all(content.as_bytes())
        });
    }

    /// Point the identity-drop helper at `helper` instead of
    /// the current executable. The binary surfaces always
    /// re-execute this binary; an embedder driving the engine
    /// from another process on Linux must name the buildcrab
    /// binary explicitly, as the live e2e harness does inside
    /// the per-build container: the default re-executes the
    /// embedder's own binary with the helper token and fails
    /// closed when it does not implement it. The name
    /// resolves to an absolute program here
    /// ([`crate::image_operation::resolve_helper_program`]):
    /// the helper launches with a cleared environment, so a
    /// bare name is searched on this process's `PATH` at
    /// naming time, never at launch.
    #[cfg(target_os = "linux")]
    pub fn with_helper_program(mut self, helper: PathBuf) -> Self {
        self.helper = Some(crate::image_operation::resolve_helper_program(helper));
        self
    }
}

/// One output reader's result: bounded bytes read and
/// any capture-spool failure, or the read error.
type ReaderResult = Result<(Vec<u8>, Option<String>), String>;

fn spawn_reader(
    pipe: Option<impl Read + Send + 'static>,
    spool: Option<std::sync::Arc<std::sync::Mutex<std::fs::File>>>,
) -> mpsc::Receiver<ReaderResult> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let result = match pipe {
            Some(mut pipe) => {
                // Drain in chunks into the shared bounded
                // capture: past the retained-output bound
                // bytes discard as they arrive, so a
                // spewing step neither grows engine memory
                // nor blocks on a full pipe. A declared
                // output capture spools stdout whole
                // beside the bounded retention, so its
                // published report is never truncated.
                let mut capture = match spool {
                    Some(spool) => BoundedStepOutput::new().with_spool(spool),
                    None => BoundedStepOutput::new(),
                };
                let mut chunk = [0u8; 8192];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => {
                            let spool_error = capture.take_spool_error();
                            break Ok((capture.finish(), spool_error));
                        }
                        Ok(read) => capture.push(&chunk[..read]),
                        // read_to_end retried interrupted
                        // reads; the chunked drain does too.
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(error) => break Err(error.to_string()),
                    }
                }
            }
            None => Ok((Vec::new(), None)),
        };
        // A dropped receiver means the join bound expired and the
        // truncation was already recorded; nothing else to do.
        let _ = sender.send(result);
    });
    receiver
}

/// Per-step cgroup v2 containment, where the deployment
/// delegates a writable subtree to the engine. The step
/// cgroup is a child of the engine's own cgroup; the helper
/// moves itself into it before exec, so membership is
/// inherited by every descendant and survives `setsid`.
/// Killing is by membership (`cgroup.kill`, falling back
/// to signalling every pid in `cgroup.procs`), which no
/// process-group escape evades. A step running as root
/// inside the Pod could move itself out of a root-owned
/// cgroup; it already holds every other escape there, so
/// containment binds the build-user steps it exists for.
#[cfg(target_os = "linux")]
struct StepCgroup {
    dir: PathBuf,
    finished: bool,
}

#[cfg(not(target_os = "linux"))]
struct StepCgroup;

#[cfg(target_os = "linux")]
impl StepCgroup {
    /// Create the step cgroup under the engine's own
    /// cgroup, or `None` when no subtree is delegated
    /// (creation denied) — the caller then contains by
    /// process group alone.
    fn create() -> Option<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        // Lossy: a non-UTF8 byte elsewhere in the mount
        // table must not cost containment.
        let mountinfo =
            String::from_utf8_lossy(&std::fs::read("/proc/self/mountinfo").ok()?).into_owned();
        // Ordered candidates: a read-only runtime mount
        // can shadow the writable delegated mount at the
        // same root, so creation falls through candidates
        // instead of degrading on the first refusal.
        for parent in own_cgroup_dirs(&own, &mountinfo) {
            for _ in 0..16 {
                let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
                let dir = parent.join(format!("buildcrab-step-{}-{seq}", std::process::id()));
                match std::fs::create_dir(&dir) {
                    Ok(()) => {
                        return Some(Self {
                            dir,
                            finished: false,
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => break,
                }
            }
        }
        None
    }

    fn dir(&self) -> &Path {
        &self.dir
    }

    /// Kill every member by cgroup membership.
    fn kill(&self) {
        if std::fs::write(self.dir.join("cgroup.kill"), "1").is_ok() {
            return;
        }
        // Pre-5.14 kernels have no cgroup.kill: signal
        // every listed member; repeat once for members
        // forked between the listing and the signals.
        for _ in 0..2 {
            let Ok(procs) = std::fs::read_to_string(self.dir.join("cgroup.procs")) else {
                return;
            };
            let mut any = false;
            for line in procs.lines() {
                if let Some(pid) = line
                    .trim()
                    .parse::<i32>()
                    .ok()
                    .and_then(rustix::process::Pid::from_raw)
                {
                    any = true;
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
            }
            if !any {
                return;
            }
        }
    }

    /// Kill survivors, wait bounded for the cgroup to
    /// empty, and remove it. A cgroup that will not empty
    /// or remove is left for the caller's Pod teardown;
    /// its members have still been killed.
    fn finish(mut self) {
        self.finish_inner();
    }

    /// Bounded empty-and-remove, shared by the explicit
    /// finish and `Drop` so every early return after
    /// creation (wait errors included) empties the group
    /// before removal instead of leaving a populated
    /// directory behind. Runs once: the success path
    /// finishes explicitly and the drop that follows is
    /// a no-op.
    fn finish_inner(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.kill();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let populated = std::fs::read_to_string(self.dir.join("cgroup.events"))
                .map(|events| events.lines().any(|line| line.trim() == "populated 1"))
                .unwrap_or(false);
            if !populated || Instant::now() >= deadline {
                break;
            }
            // Re-kill while populated: a descendant forked
            // after the first cgroup.kill iteration is a
            // member too and must not outlive the step.
            self.kill();
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Every early-return path after creation runs the same
/// bounded empty-and-remove as the explicit finish.
#[cfg(target_os = "linux")]
impl Drop for StepCgroup {
    fn drop(&mut self) {
        self.finish_inner();
    }
}

/// The engine's own cgroup v2 directory: the `0::/path`
/// line of `/proc/self/cgroup` names the path inside the
/// v2 hierarchy, and `/proc/self/mountinfo` names where
/// that hierarchy is mounted (the unified mount, or
/// `/sys/fs/cgroup/unified` on a hybrid host) and which
/// subtree the mount roots at. Empty on a v1-only or
/// malformed listing, no cgroup2 mount, or a mount whose
/// root does not contain the engine's cgroup. Empty
/// means no candidate: the caller then contains by
/// process group alone.
#[cfg(target_os = "linux")]
fn own_cgroup_dirs(proc_self_cgroup: &str, mountinfo: &str) -> Vec<PathBuf> {
    let Some(own) = proc_self_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::").map(str::trim))
    else {
        return Vec::new();
    };
    if !own.starts_with('/') || own.split('/').any(|part| part == "..") {
        return Vec::new();
    }
    // Longest matching mount root first: a delegated
    // subtree mount is more specific than the hierarchy
    // mount beside it. Writable before read-only at the
    // same root, so a read-only runtime mount does not
    // shadow the writable delegated mount.
    let mut candidates: Vec<(usize, bool, PathBuf)> = Vec::new();
    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        if after.split_whitespace().next() != Some("cgroup2") {
            continue;
        }
        let fields: Vec<&str> = before.split_whitespace().collect();
        let (Some(root), Some(mount_point), Some(options)) =
            (fields.get(3), fields.get(4), fields.get(5))
        else {
            continue;
        };
        let writable = options.split(',').any(|option| option == "rw");
        let root = crate::fsutil::unescape_mountinfo(root);
        let Some(relative) = own
            .strip_prefix(root.trim_end_matches('/'))
            .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        else {
            continue;
        };
        let dir = PathBuf::from(crate::fsutil::unescape_mountinfo(mount_point))
            .join(relative.trim_start_matches('/'));
        candidates.push((root.len(), writable, dir));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    candidates.into_iter().map(|(_, _, dir)| dir).collect()
}

#[cfg(not(target_os = "linux"))]
impl StepCgroup {
    fn create() -> Option<Self> {
        None
    }
    fn kill(&self) {}
    fn finish(self) {}
}

/// Kill the step: whole cgroup where contained, plus the
/// process group (Unix) and the direct child either way.
fn kill_step(child: &mut std::process::Child, cgroup: Option<&StepCgroup>) {
    if let Some(cgroup) = cgroup {
        cgroup.kill();
    }
    #[cfg(unix)]
    {
        if let Some(pid) = i32::try_from(child.id())
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
    let _ = child.kill();
}

/// Collect one reader's output by `deadline`; a read error or an
/// expired deadline is recorded in the output text. Returns
/// whether the reader confirmed completion and any read
/// error it reported: a capture publishes only on
/// confirmed completion of both streams.
fn collect_reader(
    receiver: &mpsc::Receiver<ReaderResult>,
    name: &str,
    deadline: Instant,
    output: &mut String,
    spool_error: &mut Option<String>,
) -> (bool, Option<String>) {
    let wait = deadline.saturating_duration_since(Instant::now());
    match receiver.recv_timeout(wait) {
        Ok(Ok((bytes, error))) => {
            if spool_error.is_none() {
                *spool_error = error;
            }
            output.push_str(&String::from_utf8_lossy(&bytes));
            (true, None)
        }
        Ok(Err(error)) => {
            output.push_str(&format!(
                "\n[buildcrab: reading step {name} failed: {error}]\n"
            ));
            (true, Some(error))
        }
        Err(_) => {
            output.push_str(&format!(
                "\n[buildcrab: step {name} output truncated: a process in the \
                 step's group held the pipe past the join bound]\n"
            ));
            (false, None)
        }
    }
}

/// Feed a declared stdin payload in a writer thread: a
/// program that fills its output pipes before reading
/// stdin must not deadlock the engine, and the payload
/// never travels in argv. Truncation is judged on the
/// bytes that landed in the pipe, never on whether the
/// writer thread had reported by the moment the step
/// exited: a whole payload handed to the pipe is whole
/// however the exit and the writer interleave, and a
/// program closing stdin early (broken pipe part-way)
/// is a truncation to record, never a silent drop
/// beside a success exit. Its exit is still the
/// verdict; the write ending there is not an engine
/// failure.
struct StdinWriter {
    receiver: mpsc::Receiver<Result<(), String>>,
    result: Option<Result<(), String>>,
}

fn spawn_stdin_writer(pipe: Option<std::process::ChildStdin>, payload: String) -> StdinWriter {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let result = match pipe {
            Some(mut pipe) => {
                let total = payload.len();
                let mut written = 0usize;
                loop {
                    if written == total {
                        break Ok(());
                    }
                    match pipe.write(&payload.as_bytes()[written..]) {
                        Ok(0) => {
                            break Err(format!(
                                "only {written} of {total} bytes landed before \
                                 the program closed stdin"
                            ));
                        }
                        Ok(count) => written += count,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                            break Err(format!(
                                "only {written} of {total} bytes landed before \
                                 the program closed stdin"
                            ));
                        }
                        Err(error) => {
                            break Err(format!(
                                "writing step stdin failed after {written} of \
                                 {total} bytes: {error}"
                            ));
                        }
                    }
                }
            }
            None => Err("stdin pipe was not created".to_owned()),
        };
        let _ = sender.send(result);
    });
    StdinWriter {
        receiver,
        result: None,
    }
}

impl StdinWriter {
    /// Collect with the readers' bounds: a grandchild
    /// holding stdin past the step exit gets the grace,
    /// then the group is killed so the pipe closes, and
    /// the join stays bounded either way. Returns the
    /// diagnostic to record when the payload did not
    /// land whole; an unbounded join here would let a
    /// stdin holder hang the engine past every step
    /// bound.
    fn collect(
        &mut self,
        child: &mut std::process::Child,
        cgroup: Option<&StepCgroup>,
    ) -> Option<String> {
        let note = |detail: &str| Some(format!("\n[buildcrab: step stdin truncated: {detail}]\n"));
        let held = "a process in the step's group held stdin past the join bound";
        if self.result.is_none() {
            match self.receiver.recv_timeout(READER_GRACE) {
                Ok(result) => self.result = Some(result),
                Err(_) => {
                    kill_step(child, cgroup);
                    match self.receiver.recv_timeout(READER_JOIN_BOUND) {
                        Ok(result) => self.result = Some(result),
                        Err(_) => return note(held),
                    }
                }
            }
        }
        match self.result.take() {
            Some(Ok(())) => None,
            Some(Err(detail)) => note(&detail),
            None => note(held),
        }
    }
}

impl RootExecutor {
    /// The judged state of the step program where the
    /// step would resolve it: below the root for a
    /// chrooted step, on the host otherwise, through
    /// the step PATH for a relative program. Absent
    /// means every candidate resolves to nothing; a
    /// candidate present in a shape that cannot run
    /// (dangling symlink, non-regular, non-executable)
    /// is broken explicitly, never absent — the same
    /// judgement the container executor's probes make.
    fn program_state(
        &self,
        step: &Step,
        chroot: bool,
        env: &BTreeMap<OsString, OsString>,
        workdir: &std::path::Path,
    ) -> ProgramState {
        let program = step.command.program();
        let candidates: Vec<PathBuf> = if program.starts_with('/') {
            vec![if chroot {
                self.root.join(program.trim_start_matches('/'))
            } else {
                PathBuf::from(program)
            }]
        } else {
            let path = env
                .get(&OsString::from("PATH"))
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_default();
            path.split(':')
                .map(|entry| {
                    if entry.is_empty() {
                        workdir.join(program)
                    } else if chroot && entry.starts_with('/') {
                        self.root.join(entry.trim_start_matches('/')).join(program)
                    } else if entry.starts_with('/') {
                        PathBuf::from(entry).join(program)
                    } else {
                        // A relative PATH entry resolves
                        // against the step workdir, where
                        // the child runs, never the engine
                        // process directory.
                        workdir.join(entry).join(program)
                    }
                })
                .collect()
        };
        let mut broken: Option<String> = None;
        for candidate in &candidates {
            // A chrooted step resolves symlinks inside
            // the root; a host step on the host.
            match classify_program_path_in_root(candidate, chroot.then_some(self.root.as_path())) {
                ProgramState::Present => return ProgramState::Present,
                ProgramState::Broken(reason) => {
                    broken.get_or_insert(reason);
                }
                ProgramState::Absent => {}
            }
        }
        match broken {
            Some(reason) => ProgramState::Broken(reason),
            None if candidates.is_empty() => {
                ProgramState::Broken(format!("program {program} has no PATH candidate"))
            }
            None => ProgramState::Absent,
        }
    }
}

/// Refuse the executor fields this executor cannot honour,
/// naming the field and the external owner. The engine runs
/// inside the per-build container or Pod the caller created:
/// its memory limit is that container's cgroup limit and its
/// disk is the caller's storage, neither resizable from
/// inside (step-cgroup delegation does not resize the Pod), so
/// `memory_bytes`/`disk_bytes` are the caller's isolation
/// sizing, refused here instead of silently building under
/// whatever limit the caller happened to set. An executor
/// that creates the isolation itself applies them instead.
pub fn refuse_unhonourable_executor_fields(fields: &ExecutorFields) -> Result<(), ExecutorError> {
    if fields.memory_bytes.is_some() {
        return Err(ExecutorError::unsupported(
            "request field memory_bytes is not supported by this executor: \
             the memory limit is the caller-created container or Pod cgroup \
             limit, which the engine inside it cannot resize"
                .into(),
        ));
    }
    if fields.disk_bytes.is_some() {
        return Err(ExecutorError::unsupported(
            "request field disk_bytes is not supported by this executor: \
             the disk size is the caller-created container or Pod storage, \
             which the engine inside it cannot resize"
                .into(),
        ));
    }
    Ok(())
}

impl StepExecutor for RootExecutor {
    fn apply_executor_fields(&mut self, fields: &ExecutorFields) -> Result<(), ExecutorError> {
        refuse_unhonourable_executor_fields(fields)?;
        match fields.build_user {
            Some(user) => {
                self.build_uid = user.uid();
                self.build_gid = user.gid();
            }
            None => {
                self.build_uid = self.default_build_uid;
                self.build_gid = self.default_build_gid;
            }
        }
        Ok(())
    }

    fn declare_build_directories(&mut self, directories: &[PathBuf]) {
        // Only a chroot executor hands trees over; declared
        // plan directories join the construction-time trees
        // so SPECS/BUILDROOT/cache are build-user-owned
        // before the first build step, on every surface.
        if let Some(trees) = &mut self.chroot_build_steps {
            for directory in directories {
                let tree = self.root.join(directory);
                if !trees.contains(&tree) {
                    trees.push(tree);
                }
            }
        }
    }

    /// Hand the build trees to the build user and run the
    /// payload perturbation before the first build step, as
    /// the engine's preparation phase: both touch files
    /// across the root (the recursive chown moves inode
    /// change times), so they run before the engine
    /// snapshots pre-existing artifacts for freshness, never
    /// inside the first step where a stale artifact the
    /// hand-over touched would count as produced. The
    /// `run_step` calls stay as the idempotent fallback for
    /// a caller driving steps directly; each preparation
    /// runs once either way.
    fn prepare_build_steps(&mut self) -> Result<(), ExecutorError> {
        self.replant_engine_marker();
        if self.chroot_build_steps.is_some() {
            self.prepare_build_ownership()?;
        }
        self.perturb_payload_dir_order()
    }

    // Non-unix refuses every step below; the execution body is
    // unreachable there by construction.
    #[cfg_attr(not(unix), allow(unreachable_code, unused_variables))]
    fn run_step(
        &mut self,
        step: &Step,
        timeout: Option<Duration>,
    ) -> Result<StepOutcome, ExecutorError> {
        // A refused declaration combination refuses here
        // as in plan validation: no side is dropped.
        if let Some(detail) = step_combination_refusal(step) {
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} declares {detail}, which has no \
                 execution meaning; refusing",
                step.id
            )));
        }
        // A declared tar xattr archive under a mount the
        // chrooted step runs with names a different file
        // inside the chroot than the plain file below
        // the root sorted afterwards; refuse before any
        // preparation or the step itself runs instead of
        // sorting the wrong file.
        if self.chroot_build_steps.is_some()
            && step.phase.is_none()
            && !step.host
            && step
                .normalize_tar_xattrs
                .as_ref()
                .is_some_and(chroot_mount_shadows_archive)
        {
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} declares tar xattr ordering for {}, but a \
                 chroot mount shadows the archive inside the root; refusing \
                 instead of sorting a different file below the root",
                step.id,
                step.normalize_tar_xattrs.as_ref().unwrap()
            )));
        }
        self.replant_engine_marker();
        if step.phase.is_none() {
            self.prepare_signdummy()?;
        }
        if self.chroot_build_steps.is_some() && step.phase.is_none() {
            self.prepare_build_ownership()?;
        }
        // A typed image operation runs in the engine
        // process against the root directory, host step
        // or not; external tools spawn with typed argv
        // from the engine, never a shell in the root.
        if let Some(operation) = &step.image_operation {
            #[cfg(not(unix))]
            {
                let _ = operation;
                return Err(ExecutorError::unsupported(format!(
                    "unsupported: step {:?} declares a typed image operation, \
                     which is not supported on this platform",
                    step.id
                )));
            }
            #[cfg(unix)]
            {
                // The step environment alone and the step
                // timeout judge it, as in the container
                // executor.
                let env = typed_step_env(step, &self.root);
                let identity = match step.run_as {
                    RunAs::BuildUser => Some(crate::image_operation::ToolIdentity::new(
                        self.build_uid,
                        self.build_gid,
                        {
                            #[cfg(target_os = "linux")]
                            {
                                self.helper.clone()
                            }
                            #[cfg(not(target_os = "linux"))]
                            {
                                None
                            }
                        },
                    )),
                    RunAs::Root => None,
                };
                return run_typed_step(timeout, || {
                    Ok(
                        match crate::image_operation::run_image_operation_as(
                            operation, &self.root, &env, identity,
                        ) {
                            Ok(output) => StepOutcome {
                                exit_code: Some(0),
                                signal: None,
                                streams: Some(crate::install::SeparateStreams::new(
                                    output.clone(),
                                    String::new(),
                                )),
                                output,
                                timed_out: false,
                                spool_error: None,
                                exported_env: Default::default(),
                            },
                            Err(error) => StepOutcome {
                                exit_code: Some(1),
                                signal: None,
                                streams: None,
                                output: format!("{}: {error}\n", step.id),
                                timed_out: false,
                                spool_error: None,
                                exported_env: Default::default(),
                            },
                        },
                    )
                });
            }
        }
        // The step identity is set unconditionally: assuming an
        // identity the engine cannot take fails the spawn, never
        // silently downgrades the step to the engine identity.
        // The platform refusal comes first, so every step on a
        // platform without identity switching refuses as
        // Unsupported, root-relative or literal.
        let (uid, gid) = match step.run_as {
            RunAs::Root => (0, 0),
            RunAs::BuildUser => (self.build_uid, self.build_gid),
        };
        #[cfg(not(unix))]
        {
            let _ = (uid, gid);
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} runs as {}; identity switching is not \
                 supported on this platform",
                step.id,
                match step.run_as {
                    RunAs::Root => "root",
                    RunAs::BuildUser => "the build user",
                }
            )));
        }
        // A host step runs outside the root; a root-bound
        // declaration beside it refuses here as backstop
        // to plan validation, never dropped.
        if step.host
            && (step.phase.is_some()
                || step.login_shell
                || step.nested_userns
                || step.sys_chroot
                || step.normalize_tar_xattrs.is_some()
                || step.output_capture.is_some()
                || step.run_if_program_absent.is_some()
                || step.devtmpfs)
        {
            return Err(ExecutorError::unsupported(format!(
                "unsupported: host step {:?} declares a root-bound mechanism \
                 (install phase, login shell, nested user namespace, sys-chroot, \
                 tar xattr ordering, output capture, run-if-program-absent, or \
                 devtmpfs), which has no \
                 host meaning; refusing",
                step.id
            )));
        }
        // Devtmpfs mounts into the chroot /dev; a step
        // shape that never chroots (install phase, host)
        // refuses instead of dropping the declaration.
        if step.devtmpfs && (step.phase.is_some() || step.run_as != RunAs::Root) {
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} declares devtmpfs outside a root \
                 chroot step; refusing instead of running without it",
                step.id
            )));
        }
        if step.phase.is_none() {
            self.perturb_payload_dir_order()?;
        }
        // A typed op runs in Rust against the prepared
        // root on the host side; no command spawns and no
        // identity drop applies to the op itself.
        if step.op.is_some() {
            let env = typed_step_env(step, &self.root);
            #[cfg(target_os = "linux")]
            let helper = self.helper.as_deref();
            #[cfg(not(target_os = "linux"))]
            let helper = std::env::current_exe().ok();
            #[cfg(not(target_os = "linux"))]
            let helper = helper.as_deref();
            return run_typed_step(timeout, || {
                crate::step_op::run_op(step, &self.root, &env, helper)
            });
        }
        let expanded = expand_step_argv_globs(step, &self.root);
        let step = &expanded;
        // `None` is the root itself, per the core definition
        // every executor shares. A host step never
        // chroots: it runs on the engine host with the
        // root directory as its workdir and root-relative
        // paths resolved against that directory.
        let chroot = self.chroot_build_steps.is_some() && step.phase.is_none() && !step.host;
        // A login-shell step sources the prepared root's
        // profile; without the chroot it would source the
        // host's, leaking host build policy into the build.
        // Refuse rather than run it under the wrong profile.
        if step.login_shell && !chroot {
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} declares a login shell, which only the \
                 chroot executor can source from the prepared root; refusing \
                 instead of sourcing the host profile",
                step.id
            )));
        }
        // In-root resolution: an absolute symlink
        // component resolves inside the root, never
        // onto the host; unresolvable falls back to
        // the root itself rather than the plain join.
        let workdir = resolve_dir_in_root(
            &self.root,
            std::path::Path::new(step.effective_workdir().relative()),
        )
        .unwrap_or_else(|| self.root.clone());
        // Root-relative argv and environment paths resolve
        // against the prepared root directory: the root as
        // this executor sees it, matching the container
        // executor resolving against its mount point. A root
        // directory that is not expansion-safe, or not
        // absolute, refuses before the step runs, the same
        // refusal an expansion-unsafe mount point gets in the
        // container executor.
        // A non-UTF-8 root directory cannot be rendered into
        // step text; refuse a root-relative step instead of
        // lossy-rewriting the prefix onto a different tree.
        // Literal steps carry no prefix and run unchanged.
        let root_prefix = if chroot {
            "/"
        } else {
            match self.root.to_str() {
                Some(root) => root.strip_suffix('/').unwrap_or(root),
                None => {
                    let carries_root_path = step
                        .command
                        .args()
                        .iter()
                        .chain(step.env.values())
                        .any(|text| text.has_root_path());
                    if carries_root_path {
                        return Err(ExecutorError::invocation(format!(
                            "step {:?}: root directory is not valid UTF-8 and \
                         cannot be carried in step text",
                            step.id
                        )));
                    }
                    ""
                }
            }
        };
        let effective = step.effective_command();
        // Root glob patterns expand against the prepared
        // root here, before spawning: typed argv, no shell.
        let args = effective
            .resolved_args_expanding(root_prefix, &self.root)
            .map_err(|error| ExecutorError::invocation(format!("step {:?}: {error}", step.id)))?;
        let mut resolved_env = Vec::new();
        for (key, value) in &step.env {
            let resolved = value.resolve_checked(root_prefix).map_err(|error| {
                ExecutorError::invocation(format!("step {:?}: {error}", step.id))
            })?;
            resolved_env.push((key.clone(), resolved));
        }
        // Step environment, applied to the step program only.
        // On the helper path it travels on an inherited
        // descriptor and is set after the identity drop,
        // never in argv and never in the helper process.
        let mut env: BTreeMap<OsString, OsString> = BTreeMap::new();
        // Chrooted steps see the stock in-root PATH, never
        // the host PATH: a relative or empty host entry
        // would resolve inside the chroot. Non-chroot steps
        // keep the host PATH they were invoked with.
        env.insert(
            "PATH".into(),
            if chroot {
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
            } else {
                std::env::var_os("PATH").unwrap_or_else(|| {
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
                })
            },
        );
        // HOME is the build user's home; root steps do not
        // inherit it. A step may still set HOME explicitly.
        if step.run_as == RunAs::BuildUser {
            let home = if chroot {
                match self.home.strip_prefix(&self.root) {
                    Ok(relative) => PathBuf::from("/").join(relative),
                    // A home outside the root would point HOME
                    // at a host path inside the chroot, where
                    // ~/.rpmmacros and ~/.rpmrc are never read
                    // and the build silently runs on platform
                    // macros. Refuse instead of falling back.
                    Err(_) => {
                        return Err(ExecutorError::unsupported(
                            "build user home is outside the prepared root; refusing".into(),
                        ));
                    }
                }
            } else {
                self.home.clone()
            };
            env.insert("HOME".into(), home.into_os_string());
        }
        // Stock `su - <build user>` also sets USER, LOGNAME,
        // and SHELL; a login-shell step sees the same, so
        // spec scriptlets reading them match stock. A step
        // may still set them explicitly below.
        if step.login_shell {
            let user = match step.run_as {
                RunAs::Root => "root",
                RunAs::BuildUser => "abuild",
            };
            env.insert("USER".into(), user.into());
            env.insert("LOGNAME".into(), user.into());
            env.insert("SHELL".into(), "/bin/bash".into());
        }
        for (key, value) in resolved_env {
            env.insert(key.into(), value.into());
        }
        // A run-if-program-absent step (the fallback
        // validator) skips whole when the primary
        // program stands in the root, present or broken:
        // the primary step's report and verdict stand,
        // and this step's capture files stay untouched.
        if let Some(program) = &step.run_if_program_absent {
            let mut probe_step = step.clone();
            probe_step.command = crate::backend::BuildCommand::new(program.clone(), Vec::new())
                .map_err(|error| ExecutorError::invocation(error.to_string()))?;
            match self.program_state(&probe_step, chroot, &env, &workdir) {
                ProgramState::Absent => {}
                ProgramState::Present | ProgramState::Broken(_) => {
                    return Ok(StepOutcome {
                        exit_code: Some(0),
                        output: format!(
                            "step {:?} skipped: {program} present in build root\n",
                            step.id
                        ),
                        ..Default::default()
                    });
                }
            }
        }
        // A declared output capture prepares against the
        // prepared root before the step runs, and a
        // declared missing-program policy publishes its
        // note instead of spawning when the program is
        // absent from the root (or, for a host step, from
        // the host path it names). A program present but
        // broken is never absent: it publishes the
        // explicit broken-program note and fails, the
        // same judgement the container executor makes.
        let capture = match prepare_output_capture(step, &self.root) {
            CapturePreparation::None => None,
            CapturePreparation::Refused(outcome) => return Ok(outcome),
            CapturePreparation::Ready(capture) => Some(capture),
        };
        if let Some(capture) = &capture
            && capture.missing_program().is_some()
        {
            match self.program_state(step, chroot, &env, &workdir) {
                ProgramState::Absent => {
                    if let Some(outcome) = capture.missing_program_outcome() {
                        return Ok(outcome);
                    }
                }
                ProgramState::Broken(reason) => {
                    return Ok(capture.broken_program_outcome(&reason));
                }
                ProgramState::Present => {}
            }
        }
        // A declared capture spools the step's full
        // stdout; publication never publishes the bounded
        // retention as the report.
        let (spool, mut spool_error) = match &capture {
            Some(capture) => match capture.spool_writer() {
                Ok(spool) => (Some(spool), None),
                Err(error) => (None, Some(error)),
            },
            None => (None, None),
        };
        // Every exit after spool creation that does not
        // publish aborts the capture: spool removed,
        // stale declared outputs cleared.
        let abort_capture = || {
            if let Some(capture) = &capture {
                for line in capture.abort() {
                    eprintln!("{line}");
                }
            }
        };
        // Exact identity (real and effective) runs directly;
        // anything else goes through the drop helper, which
        // clears supplementary groups before assuming it.
        #[cfg(unix)]
        let same_identity = rustix::process::getuid().as_raw() == uid
            && rustix::process::geteuid().as_raw() == uid
            && rustix::process::getgid().as_raw() == gid
            && rustix::process::getegid().as_raw() == gid;
        #[cfg(not(unix))]
        let same_identity = true;
        #[cfg(target_os = "linux")]
        let mut denial_file: Option<crate::image_operation::ExecAsHandoff> = None;
        // Scriptlet-capable install steps run rpm/dpkg
        // scriptlets chrooted into the root by the package
        // tool itself; stock init_buildsystem mounts /proc
        // and /dev into the root before installing, and
        // scriptlets such as systemd-sysusers fail without
        // them. Route those steps through the helper to mount
        // proc/sys/dev in a private namespace for the step,
        // even at the exact identity. Prepare steps extract
        // payload only (no scriptlets): mounting proc/sys
        // first makes tar-based extraction fail on the
        // payload's own ./proc and ./sys entries.
        let mount_root =
            self.chroot_build_steps.is_some() && mounts_root_for_phase(step.phase) && !step.host;
        // Per-step cgroup containment where a subtree is
        // delegated. Placement happens in the helper before
        // exec, so a contained step always routes through
        // it; a same-identity step keeps its identity and
        // groups there (`--keep-identity`), only placement
        // is added. Without a helper binary the step runs
        // direct under process-group containment alone.
        #[cfg(target_os = "linux")]
        let mut step_cgroup = StepCgroup::create();
        #[cfg(not(target_os = "linux"))]
        let mut step_cgroup: Option<StepCgroup> = StepCgroup::create();
        #[cfg(target_os = "linux")]
        if self.helper.is_none()
            && let Some(cgroup) = step_cgroup.take()
        {
            cgroup.finish();
        }
        #[cfg(not(target_os = "linux"))]
        if step.umask.is_some() {
            abort_capture();
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} declares a umask, which the \
                 in-root executor sets through its Linux helper; \
                 refusing instead of running under the ambient mask",
                step.id
            )));
        }
        let mut command;
        if same_identity && !chroot && !mount_root && step_cgroup.is_none() && step.umask.is_none()
        {
            command = Command::new(effective.program());
            command.args(&args).env_clear().envs(&env);
        } else {
            #[cfg(not(target_os = "linux"))]
            {
                abort_capture();
                return Err(ExecutorError::unsupported(format!(
                    "unsupported: step {:?} runs as {}; identity \
                     switching (setgroups/setgid/setuid) is not supported \
                     on this platform, refusing instead of inheriting \
                     supplementary groups or a downgraded identity",
                    step.id,
                    match step.run_as {
                        RunAs::Root => "root",
                        RunAs::BuildUser => "the build user",
                    }
                )));
            }
            #[cfg(target_os = "linux")]
            {
                let Some(helper) = &self.helper else {
                    abort_capture();
                    return Err(ExecutorError::unsupported(format!(
                        "unsupported: step {:?} runs as {}; the engine \
                         cannot locate its own binary for the setgroups \
                         identity drop, refusing instead of inheriting \
                         supplementary groups",
                        step.id,
                        match step.run_as {
                            RunAs::Root => "root",
                            RunAs::BuildUser => "the build user",
                        }
                    )));
                };
                // Environment and refusal report travel on
                // inherited descriptors, never in argv
                // (world-readable through /proc cmdline)
                // and never by a path another identity
                // could swap before the helper opens it.
                let env_entries: Vec<(OsString, OsString)> = env.into_iter().collect();
                let (helper_command, denial) =
                    match crate::image_operation::exec_as_command(helper, uid, gid, &env_entries) {
                        Ok(pair) => pair,
                        Err(error) => {
                            abort_capture();
                            return Err(ExecutorError::other(format!(
                                "cannot prepare identity-drop handoff for step {:?}: {error}",
                                step.id
                            )));
                        }
                    };
                command = helper_command;
                if let Some(cgroup) = &step_cgroup {
                    command.arg("--step-cgroup").arg(cgroup.dir());
                }
                if same_identity && !chroot && !mount_root {
                    // Routed through the helper solely for
                    // cgroup placement or the declared
                    // umask: keep identity and groups.
                    // Chroot/mount steps keep the drop
                    // sequence they always ran.
                    command.arg("--keep-identity");
                }
                if let Some(umask) = step.umask {
                    command.arg("--umask").arg(format!("{umask:04o}"));
                }
                if chroot {
                    command
                        .arg(if step.devtmpfs {
                            "--chroot-devtmpfs"
                        } else {
                            "--chroot"
                        })
                        .arg(&self.root)
                        .arg(step.effective_workdir().as_str());
                } else if mount_root {
                    command.arg("--mount-root").arg(&self.root);
                }
                command.arg("--").arg(effective.program());
                command.args(&args);
                // No step environment in the helper: it applies the
                // descriptor-carried environment after dropping identity.
                command.env_clear();
                denial_file = Some(denial);
            }
        }
        command
            .current_dir(&workdir)
            .stdin(if step.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        // The timeout clock starts before spawning, so time
        // spent retrying a busy executable counts against
        // it. Busy-spawn retry runs until the earlier of the
        // step deadline and the busy bound, as an absolute
        // instant, so the program never starts after its
        // deadline: the wait loop enforcing it only starts
        // once the spawn returns.
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        let busy_deadline = Instant::now().checked_add(SPAWN_BUSY_WAIT);
        let retry_deadline = match (deadline, busy_deadline) {
            (Some(step), Some(busy)) => Some(step.min(busy)),
            (Some(step), None) => Some(step),
            (None, busy) => busy,
        };
        // Which bound ends a busy retry decides the report:
        // the step deadline expiring is a timeout, the busy
        // bound expiring alone is a spawn failure. Timeout
        // reporting must not depend on when the executable
        // becomes available.
        let step_deadline_bounds_retry = match (deadline, busy_deadline) {
            (Some(step), Some(busy)) => step <= busy,
            (Some(_), None) => true,
            (None, _) => false,
        };
        let spawn_result = spawn_retry_busy_until(&mut command, retry_deadline);
        #[cfg(target_os = "linux")]
        if let Some(denial) = &mut denial_file {
            denial.close_inherited();
        }
        let mut child = match spawn_result {
            Ok(child) => child,
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && step_deadline_bounds_retry
                    && deadline.is_some_and(|deadline| Instant::now() >= deadline) =>
            {
                if let Some(cgroup) = step_cgroup.take() {
                    cgroup.finish();
                }
                abort_capture();
                return Ok(StepOutcome {
                    exit_code: None,
                    signal: None,
                    output: String::new(),
                    streams: Some(crate::install::SeparateStreams::empty()),
                    spool_error,
                    timed_out: true,
                    exported_env: BTreeMap::new(),
                });
            }
            Err(error) => {
                if let Some(cgroup) = step_cgroup.take() {
                    cgroup.finish();
                }
                // A spawn failure beside a declared
                // missing-program policy is a
                // present-but-broken program (a bad
                // interpreter, an exec format): publish
                // the explicit note instead of a bare
                // spawn error with no report artifact.
                if let Some(capture) = &capture
                    && capture.missing_program().is_some()
                {
                    return Ok(capture.broken_program_outcome(&format!(
                        "cannot run {:?} in {}: {error}",
                        effective.program(),
                        workdir.display()
                    )));
                }
                abort_capture();
                return Err(ExecutorError::spawn(format!(
                    "cannot run {:?} in {}: {error}",
                    effective.program(),
                    workdir.display()
                )));
            }
        };
        let out_reader = spawn_reader(child.stdout.take(), spool);
        let err_reader = spawn_reader(child.stderr.take(), None);
        let mut stdin_writer = step
            .stdin
            .clone()
            .map(|payload| spawn_stdin_writer(child.stdin.take(), payload));
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                        timed_out = true;
                        kill_step(&mut child, step_cgroup.as_ref());
                        match child.wait() {
                            Ok(status) => break status,
                            Err(error) => {
                                // Reap and release the pipes
                                // before reporting, as on the
                                // wait-error path below; never
                                // abandon the step's threads.
                                kill_step(&mut child, step_cgroup.as_ref());
                                let _ = child.wait();
                                let mut output = String::new();
                                let bound = Instant::now() + READER_JOIN_BOUND;
                                collect_reader(
                                    &out_reader,
                                    "stdout",
                                    bound,
                                    &mut output,
                                    &mut spool_error,
                                );
                                collect_reader(
                                    &err_reader,
                                    "stderr",
                                    bound,
                                    &mut output,
                                    &mut spool_error,
                                );
                                if let Some(writer) = &mut stdin_writer
                                    && let Some(note) =
                                        writer.collect(&mut child, step_cgroup.as_ref())
                                {
                                    output.push_str(&note);
                                }
                                abort_capture();
                                return Err(ExecutorError::other(format!(
                                    "cannot wait for step {:?}: {error}{output}",
                                    step.id
                                )));
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => {
                    // Reap and release the pipes before reporting;
                    // never abandon a running step.
                    kill_step(&mut child, step_cgroup.as_ref());
                    let _ = child.wait();
                    let mut output = String::new();
                    let bound = Instant::now() + READER_JOIN_BOUND;
                    collect_reader(&out_reader, "stdout", bound, &mut output, &mut spool_error);
                    collect_reader(&err_reader, "stderr", bound, &mut output, &mut spool_error);
                    if let Some(writer) = &mut stdin_writer
                        && let Some(note) = writer.collect(&mut child, step_cgroup.as_ref())
                    {
                        output.push_str(&note);
                    }
                    abort_capture();
                    return Err(ExecutorError::other(format!(
                        "cannot wait for step {:?}: {error}{output}",
                        step.id
                    )));
                }
            }
        };
        // The step process exited; readers normally reach EOF at
        // once. A grandchild holding a pipe gets a short grace,
        // then the group is killed and the join stays bounded.
        let mut stdout_text = String::new();
        let mut stderr_text = String::new();
        let grace = Instant::now() + READER_GRACE;
        let (mut out_done, mut out_read_error) = collect_reader(
            &out_reader,
            "stdout",
            grace,
            &mut stdout_text,
            &mut spool_error,
        );
        let (mut err_done, mut err_read_error) = if out_done {
            collect_reader(
                &err_reader,
                "stderr",
                grace,
                &mut stderr_text,
                &mut spool_error,
            )
        } else {
            (false, None)
        };
        if !out_done || !err_done {
            // The truncation note from the grace expiry is already
            // recorded; kill the group so the pipes close and any
            // late output still lands within the bound. Remove the
            // premature note if the reader then completes.
            kill_step(&mut child, step_cgroup.as_ref());
            let bound = Instant::now() + READER_JOIN_BOUND;
            if !out_done {
                let (done, error) = collect_late(
                    &out_reader,
                    "stdout",
                    bound,
                    &mut stdout_text,
                    &mut spool_error,
                );
                out_done = done;
                out_read_error = error;
            }
            if !err_done {
                let (done, error) = collect_late(
                    &err_reader,
                    "stderr",
                    bound,
                    &mut stderr_text,
                    &mut spool_error,
                );
                err_done = done;
                err_read_error = error;
            }
        }
        // A capture publishes only on confirmed
        // completion of both streams: a reader that
        // missed its join may still be writing the
        // spool, and a read failure leaves the capture
        // partial. Either records a spool error, which
        // suppresses publication instead of publishing
        // a partial file as complete. Without a declared
        // capture there is no spool to report partial:
        // the reader diagnostic stays in the step log
        // (the truncation/read-failure notes above) and
        // no spool error is invented.
        if capture.is_some() && spool_error.is_none() {
            spool_error = match (out_done, out_read_error, err_done, err_read_error) {
                (false, _, _, _) => {
                    Some("stdout reader did not confirm completion; capture is partial".to_owned())
                }
                (true, Some(error), _, _) => Some(format!("reading step stdout failed: {error}")),
                (true, None, false, _) => {
                    Some("stderr reader did not confirm completion; capture is partial".to_owned())
                }
                (true, None, true, Some(error)) => {
                    Some(format!("reading step stderr failed: {error}"))
                }
                (true, None, true, None) => None,
            };
        }
        // No descendant outlives the step: kill cgroup
        // survivors (a `setsid` grandchild that closed the
        // pipes and kept running) before recording the
        // outcome, and remove the step cgroup. The stdin
        // writer collects first with the same bounds, so
        // a survivor holding stdin is killed by the
        // collect and the truncation recorded, never an
        // unbounded join.
        if let Some(writer) = &mut stdin_writer
            && let Some(note) = writer.collect(&mut child, step_cgroup.as_ref())
        {
            stderr_text.push_str(&note);
        }
        if let Some(cgroup) = step_cgroup.take() {
            cgroup.finish();
        }
        let output = format!("{stdout_text}{stderr_text}");
        // The drop helper reports a denied identity sequence or
        // a failed exec through its report file, opened before
        // the drop so the dropped identity needs no write
        // permission on it. That is an executor refusal, never
        // a step outcome with the helper's exit code.
        #[cfg(target_os = "linux")]
        if let Some(denial) = &mut denial_file {
            // The report is one short line the helper
            // writes; read it capped through the created
            // handle, never by reopening a path a step
            // could have swapped for a forged report or a
            // blocking FIFO. Lossy, so invalid UTF-8 or a
            // multi-byte character split at the cap cannot
            // discard the whole refusal kind/message prefix.
            let report = denial.report();
            if let Some((kind, message)) = report.split_once('\t') {
                let message = message.trim_end().to_owned();
                // A failed exec beside a declared
                // missing-program policy is a
                // present-but-broken program: publish
                // the explicit note. An unsupported
                // identity sequence stays an executor
                // refusal, never a tool verdict.
                if kind != "unsupported"
                    && let Some(capture) = &capture
                    && capture.missing_program().is_some()
                {
                    return Ok(capture.broken_program_outcome(&message));
                }
                abort_capture();
                return Err(match kind {
                    "unsupported" => ExecutorError::unsupported(message),
                    _ => ExecutorError::spawn(message),
                });
            }
        }
        #[cfg(unix)]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            status.signal()
        };
        #[cfg(not(unix))]
        let signal = None;
        let outcome = StepOutcome {
            exit_code: status.code(),
            signal,
            output,
            streams: Some(crate::install::SeparateStreams::new(
                stdout_text,
                stderr_text,
            )),
            spool_error,
            timed_out,
            exported_env: BTreeMap::new(),
        };
        // A declared output capture publishes the captured
        // output below the root before any tar ordering: a
        // publication failure fails the step, and the tar
        // ordering then leaves its archive untouched.
        let outcome = match &capture {
            Some(capture) => capture.publish(outcome),
            None => outcome,
        };
        // A declared tar xattr ordering runs in the
        // executor after the step command succeeds:
        // the archive below the root is a plain file
        // here, and no tool inside the root rewrites
        // it.
        normalize_step_tar_xattrs(step, &outcome, &self.root)?;
        Ok(outcome)
    }
}

/// After a group kill, collect a reader that missed the grace
/// deadline. `output` already carries the truncation note for
/// this reader; replace it with the real bytes when they arrive.
fn collect_late(
    receiver: &mpsc::Receiver<ReaderResult>,
    name: &str,
    deadline: Instant,
    output: &mut String,
    spool_error: &mut Option<String>,
) -> (bool, Option<String>) {
    let note = format!(
        "\n[buildcrab: step {name} output truncated: a process in the \
         step's group held the pipe past the join bound]\n"
    );
    let wait = deadline.saturating_duration_since(Instant::now());
    match receiver.recv_timeout(wait) {
        Ok(Ok((bytes, error))) => {
            if spool_error.is_none() {
                *spool_error = error;
            }
            if let Some(position) = output.rfind(&note) {
                output.replace_range(
                    position..position + note.len(),
                    &String::from_utf8_lossy(&bytes),
                );
            } else {
                output.push_str(&String::from_utf8_lossy(&bytes));
            }
            (true, None)
        }
        Ok(Err(error)) => {
            output.push_str(&format!(
                "[buildcrab: reading step {name} failed: {error}]\n"
            ));
            (true, Some(error))
        }
        // The join expired again: the reader may still
        // be writing the spool, so completion is
        // unconfirmed and the caller must not publish.
        Err(_) => (false, None),
    }
}

/// Identity-drop helper entry: this binary re-executed by
/// [`RootExecutor`] as `--buildcrab-exec-as <uid> <gid>
/// <report-fd> <env-fd> [options] -- <program> [args...]`.
/// Runs the drop sequence, applies the environment carried
/// on the descriptor, and execs the program; it never
/// returns on success. A denied sequence or failed exec is
/// written to the report descriptor (opened before the
/// drop) as `<kind>\t<message>` and exits 125, so the
/// executor reports a refusal instead of a step outcome.
/// Returns `None` when `args` does not select the helper.
/// The drop is Linux-only; elsewhere the token refuses
/// with exit 125.
pub fn run_exec_helper(args: &[OsString]) -> Option<i32> {
    if args.first().map(OsString::as_os_str) != Some(std::ffi::OsStr::new(EXEC_AS_TOKEN)) {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        Some(exec_helper(&args[1..]))
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!(
            "unsupported: identity switching (setgroups/setgid/setuid) \
             is not supported on this platform"
        );
        Some(125)
    }
}

/// Open a carried descriptor through /proc without
/// blocking: a FIFO descriptor with no peer refuses
/// instead of hanging the helper, and only a regular
/// file is a carried report/environment.
#[cfg(target_os = "linux")]
fn open_carried(fd: i32, append: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(!append)
        .append(append)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(format!("/proc/self/fd/{fd}"))?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "carried descriptor is not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn exec_helper(args: &[OsString]) -> i32 {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;

    let parse_id = |arg: Option<&OsString>| {
        arg.and_then(|arg| arg.to_str())
            .and_then(|arg| arg.parse::<u32>().ok())
    };
    let parse_fd = |arg: Option<&OsString>| {
        arg.and_then(|arg| arg.to_str())
            .and_then(|arg| arg.parse::<i32>().ok())
            .filter(|fd| *fd > 2)
    };
    let (Some(uid), Some(gid), Some(report_fd), Some(env_fd)) = (
        parse_id(args.first()),
        parse_id(args.get(1)),
        parse_fd(args.get(2)),
        parse_fd(args.get(3)),
    ) else {
        eprintln!("unsupported: malformed {EXEC_AS_TOKEN} invocation");
        return 125;
    };
    if report_fd == env_fd {
        eprintln!("unsupported: malformed {EXEC_AS_TOKEN} descriptors");
        return 125;
    }
    let Some(rest) = args.get(4..) else {
        eprintln!("unsupported: malformed {EXEC_AS_TOKEN} program");
        return 125;
    };
    let mut step_cgroup: Option<OsString> = None;
    let mut keep_identity = false;
    let mut umask: Option<u32> = None;
    let mut rest = rest;
    loop {
        match rest.first().map(OsString::as_os_str) {
            Some(token) if token == std::ffi::OsStr::new("--step-cgroup") => {
                let (Some(dir), Some(tail)) = (rest.get(1), rest.get(2..)) else {
                    eprintln!("unsupported: malformed {EXEC_AS_TOKEN} step-cgroup");
                    return 125;
                };
                step_cgroup = Some(dir.clone());
                rest = tail;
            }
            Some(token) if token == std::ffi::OsStr::new("--keep-identity") => {
                keep_identity = true;
                rest = &rest[1..];
            }
            Some(token) if token == std::ffi::OsStr::new("--umask") => {
                let (Some(value), Some(tail)) = (rest.get(1), rest.get(2..)) else {
                    eprintln!("unsupported: malformed {EXEC_AS_TOKEN} umask");
                    return 125;
                };
                let Some(parsed) = value
                    .to_str()
                    .and_then(|value| u32::from_str_radix(value, 8).ok())
                    .filter(|parsed| *parsed <= 0o777)
                else {
                    eprintln!("unsupported: malformed {EXEC_AS_TOKEN} umask");
                    return 125;
                };
                umask = Some(parsed);
                rest = tail;
            }
            _ => break,
        }
    }
    let (mount_root, rest) =
        if rest.first().map(OsString::as_os_str) == Some(std::ffi::OsStr::new("--mount-root")) {
            let (Some(root), Some(rest)) = (rest.get(1), rest.get(2..)) else {
                eprintln!("unsupported: malformed {EXEC_AS_TOKEN} mount-root");
                return 125;
            };
            (Some(root.clone()), rest)
        } else {
            (None, rest)
        };
    let chroot_token = rest.first().map(OsString::as_os_str);
    let (chroot, rest) = if chroot_token == Some(std::ffi::OsStr::new("--chroot"))
        || chroot_token == Some(std::ffi::OsStr::new("--chroot-devtmpfs"))
    {
        let devtmpfs = chroot_token == Some(std::ffi::OsStr::new("--chroot-devtmpfs"));
        let (Some(root), Some(workdir), Some(rest)) = (rest.get(1), rest.get(2), rest.get(3..))
        else {
            eprintln!("unsupported: malformed {EXEC_AS_TOKEN} chroot");
            return 125;
        };
        (Some((root.clone(), workdir.clone(), devtmpfs)), rest)
    } else {
        (None, rest)
    };
    let (Some(separator), Some(program)) = (rest.first(), rest.get(1)) else {
        eprintln!("unsupported: malformed {EXEC_AS_TOKEN} program");
        return 125;
    };
    if separator != "--" || program.is_empty() {
        eprintln!("unsupported: malformed {EXEC_AS_TOKEN} program");
        return 125;
    }
    // Open the report through the inherited descriptor
    // before dropping: the new handle stays writable after
    // the drop and closes on exec (`O_CLOEXEC`), so the
    // step program cannot forge a report. The inherited
    // numbers close here, before any chroot hides /proc
    // and before exec could leak them to the step.
    let mut report = match open_carried(report_fd, true) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("cannot open identity-drop report descriptor: {error}");
            return 125;
        }
    };
    // Read the carried environment whole (bounded) before
    // the chroot/drop: NUL-separated KEY=VALUE entries on
    // the descriptor, never argv a neighbouring identity
    // could read through /proc cmdline.
    let env_entries: Vec<OsString> = {
        use std::io::Read as _;
        use std::os::unix::ffi::OsStringExt as _;
        let read = open_carried(env_fd, false).and_then(|file| {
            let mut bytes = Vec::new();
            file.take(crate::image_operation::EXEC_AS_ENV_LIMIT as u64 + 1)
                .read_to_end(&mut bytes)?;
            Ok(bytes)
        });
        let _ = nix::unistd::close(report_fd);
        let _ = nix::unistd::close(env_fd);
        match read {
            Ok(bytes) if bytes.len() <= crate::image_operation::EXEC_AS_ENV_LIMIT => bytes
                .split(|byte| *byte == 0)
                .filter(|entry| !entry.is_empty())
                .map(|entry| OsString::from_vec(entry.to_vec()))
                .collect(),
            Ok(_) => {
                let _ = writeln!(
                    report,
                    "unsupported\tunsupported: step environment exceeds the carried bound"
                );
                return 125;
            }
            Err(error) => {
                let _ = writeln!(
                    report,
                    "unsupported\tunsupported: cannot read carried step environment: {error}"
                );
                return 125;
            }
        }
    };
    // Place this process in the step cgroup before any
    // mount, chroot, or identity drop: the path is a host
    // path the chroot would hide, placement needs the
    // engine identity's write access, and every descendant
    // of the step program then inherits membership. A
    // denied placement refuses the step instead of running
    // it uncontained under a containment promise.
    if let Some(dir) = &step_cgroup {
        let procs = PathBuf::from(dir).join("cgroup.procs");
        if let Err(error) = std::fs::write(&procs, std::process::id().to_string()) {
            let _ = writeln!(
                report,
                "unsupported\tunsupported: placing the step in its cgroup \
                 {dir:?} denied: {error}; refusing instead of running \
                 uncontained"
            );
            return 125;
        }
    }
    if let Some(root) = &mount_root {
        // Install-step shape: proc/sys/dev mounted into the root
        // in this private namespace, no chroot -- the package
        // tool chroots its own scriptlets.
        if let Err(message) = mount_root_proc(&PathBuf::from(root), false) {
            let _ = writeln!(report, "unsupported\t{message}");
            return 125;
        }
    }
    if let Some((root, workdir, devtmpfs)) = &chroot {
        // A real procfs on the root's /proc, in a private mount
        // namespace that dies with this helper: brp scripts and
        // find-debuginfo use process substitution, which needs
        // /dev/fd -> /proc/self/fd to resolve to live
        // descriptors. A plain directory cannot provide that.
        if let Err(message) = mount_root_proc(&PathBuf::from(root), *devtmpfs) {
            let _ = writeln!(report, "unsupported\t{message}");
            return 125;
        }
        // Chroot before the identity drop: chroot needs root,
        // the step program and its libraries live in the root.
        if let Err(error) = nix::unistd::chroot(&PathBuf::from(root))
            .and_then(|()| nix::unistd::chdir(std::path::Path::new(workdir)))
        {
            let _ = writeln!(
                report,
                "unsupported\tunsupported: chroot into {root:?} denied: {error}; refusing"
            );
            return 125;
        }
    }
    if keep_identity {
        // Same-identity step routed here only for cgroup
        // placement: verify the named identity is this
        // process's own and keep its supplementary groups,
        // exactly as the direct path would.
        let actual = (
            nix::unistd::getuid().as_raw(),
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getgid().as_raw(),
            nix::unistd::getegid().as_raw(),
        );
        if actual != (uid, uid, gid, gid) {
            let _ = writeln!(
                report,
                "unsupported\tunsupported: keep-identity helper named \
                 {uid}:{gid} but runs as {actual:?}; refusing"
            );
            return 125;
        }
    } else if let Err(message) = drop_identity(uid, gid) {
        let _ = writeln!(report, "unsupported\t{message}");
        return 125;
    }
    if let Some(umask) = umask {
        // The declared file-creation mask, set in this
        // helper process alone before exec; the engine
        // process mask never moves.
        nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(umask));
    }
    let mut command = Command::new(program);
    command.args(&rest[2..]).env_clear();
    for entry in &env_entries {
        let bytes = entry.as_os_str().as_bytes();
        let Some(split) = bytes
            .iter()
            .position(|byte| *byte == b'=')
            .filter(|split| *split > 0)
        else {
            let _ = writeln!(
                report,
                "unsupported\tunsupported: malformed step environment entry"
            );
            return 125;
        };
        command.env(
            std::ffi::OsStr::from_bytes(&bytes[..split]),
            std::ffi::OsStr::from_bytes(&bytes[split + 1..]),
        );
    }
    let error = exec_retry_busy(&mut command, SPAWN_BUSY_WAIT);
    let _ = writeln!(report, "spawn\tcannot run {program:?}: {error}");
    125
}

/// Exec, retrying `ExecutableFileBusy` until `bound`
/// expires: the step program inside the root can still be
/// held open for writing by the step that produced it, and
/// that transient refusal must not fail the build. Other
/// exec errors return at once. Never returns on success.
/// The full bound stands even under a shorter step
/// timeout: this runs in the spawned helper, and the
/// parent's deadline kill enforces the timeout over it.
/// A failed exec leaves SIGPIPE at its default
/// disposition (`CommandExt::exec` resets it for the
/// program being execed), so this must never run in the
/// engine process: the helper reports the error and
/// exits, and a later write to a closed pipe in the
/// engine would kill it instead of returning EPIPE.
#[cfg(target_os = "linux")]
fn exec_retry_busy(command: &mut Command, bound: Duration) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    // A bound too large to represent as an instant never
    // expires; checked_add refuses the overflow panic.
    let deadline = Instant::now().checked_add(bound);
    loop {
        let error = command.exec();
        if error.kind() != std::io::ErrorKind::ExecutableFileBusy {
            return error;
        }
        match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return error;
                }
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
                // No attempt starts after the bound expires.
                if Instant::now() >= deadline {
                    return error;
                }
            }
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// Decide a fresh procfs/sysfs mount outcome: success
/// stands, a permission refusal (`EACCES`/`EPERM`, the
/// rootless container shape where the runtime refuses a
/// fresh pseudo-filesystem mount but allows binding the
/// container's own) runs `bind`, and every other refusal
/// is final. A failed bind keeps both errors so the
/// refusal names the whole chain; nothing here ever
/// reports success for an unmounted target.
#[cfg(target_os = "linux")]
fn pseudo_fs_outcome<E>(
    fresh: Result<(), nix::errno::Errno>,
    bind: impl FnOnce() -> Result<(), E>,
) -> Result<(), (nix::errno::Errno, Option<E>)> {
    match fresh {
        Ok(()) => Ok(()),
        Err(error @ (nix::errno::Errno::EACCES | nix::errno::Errno::EPERM)) => {
            bind().map_err(|bind_error| (error, Some(bind_error)))
        }
        Err(error) => Err((error, None)),
    }
}

/// Why a flag-verified bind was refused. A denied bind,
/// a denied remount, and a mount tree that still does
/// not carry the restrictive flags after remounting are
/// different failures and are reported as such, naming
/// the mount that failed; a failed verification never
/// masquerades as a syscall error.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum BindFlagsError {
    Bind(nix::errno::Errno),
    Remount {
        mountpoint: PathBuf,
        error: nix::errno::Errno,
    },
    VerificationFailed {
        mountpoint: PathBuf,
        reason: &'static str,
    },
    /// `statvfs` on the mount failed, so its flags are
    /// unreadable rather than measured and missing.
    Unreadable {
        mountpoint: PathBuf,
        error: rustix::io::Errno,
    },
    /// Enumerating the mount tree failed before any
    /// mount could be measured; the cause is kept.
    EnumerationFailed {
        mountpoint: PathBuf,
        error: String,
    },
}

/// The restrictive mount flags this helper can verify,
/// paired with their `statvfs` counterparts.
#[cfg(target_os = "linux")]
const RESTRICTIVE_FLAGS: [(nix::mount::MsFlags, rustix::fs::StatVfsMountFlags); 4] = [
    (
        nix::mount::MsFlags::MS_RDONLY,
        rustix::fs::StatVfsMountFlags::RDONLY,
    ),
    (
        nix::mount::MsFlags::MS_NOSUID,
        rustix::fs::StatVfsMountFlags::NOSUID,
    ),
    (
        nix::mount::MsFlags::MS_NODEV,
        rustix::fs::StatVfsMountFlags::NODEV,
    ),
    (
        nix::mount::MsFlags::MS_NOEXEC,
        rustix::fs::StatVfsMountFlags::NOEXEC,
    ),
];

/// Non-restrictive flags a remount must preserve when
/// the mount already carries them: clearing a locked
/// atime mode refuses the remount, and clearing sync
/// or mandlock silently changes the mount the runtime
/// handed over. Paired with their `statvfs` flags.
#[cfg(target_os = "linux")]
const PRESERVED_FLAGS: [(nix::mount::MsFlags, rustix::fs::StatVfsMountFlags); 5] = [
    (
        nix::mount::MsFlags::MS_NOATIME,
        rustix::fs::StatVfsMountFlags::NOATIME,
    ),
    (
        nix::mount::MsFlags::MS_NODIRATIME,
        rustix::fs::StatVfsMountFlags::NODIRATIME,
    ),
    (
        nix::mount::MsFlags::MS_RELATIME,
        rustix::fs::StatVfsMountFlags::RELATIME,
    ),
    (
        nix::mount::MsFlags::MS_SYNCHRONOUS,
        rustix::fs::StatVfsMountFlags::SYNCHRONOUS,
    ),
    (
        nix::mount::MsFlags::MS_MANDLOCK,
        rustix::fs::StatVfsMountFlags::MANDLOCK,
    ),
];

/// The `statvfs` flags a bind must carry for `flags`,
/// or `None` when `flags` asks for anything this
/// helper cannot verify (an unmapped bit, or nothing
/// at all): an unverifiable requirement refuses
/// instead of passing on the subset it can check.
#[cfg(target_os = "linux")]
fn required_statvfs_flags(flags: nix::mount::MsFlags) -> Option<rustix::fs::StatVfsMountFlags> {
    let mut required = rustix::fs::StatVfsMountFlags::empty();
    let mut mapped = nix::mount::MsFlags::empty();
    for (mount_flag, vfs_flag) in RESTRICTIVE_FLAGS {
        if flags.contains(mount_flag) {
            required |= vfs_flag;
            mapped |= mount_flag;
        }
    }
    if mapped.is_empty() || flags != mapped {
        return None;
    }
    Some(required)
}

/// The flags a remount of a mount already carrying
/// `actual` must request: the required `flags` plus
/// every restrictive or preserved flag already
/// present, so remounting a masked read-only
/// submount for the remaining flags never clears its
/// read-only (a recursive remount would, which is
/// why each mount is remounted on its own).
#[cfg(target_os = "linux")]
fn remount_flags(
    flags: nix::mount::MsFlags,
    actual: rustix::fs::StatVfsMountFlags,
) -> nix::mount::MsFlags {
    let mut remount = flags;
    for (mount_flag, vfs_flag) in RESTRICTIVE_FLAGS.iter().chain(PRESERVED_FLAGS.iter()) {
        if actual.contains(*vfs_flag) {
            remount |= *mount_flag;
        }
    }
    remount
}

/// One mount in a bind tree, identified by mount id
/// and mount point, with its measured flags or the
/// `statvfs` error that made them unreadable. `top`
/// marks the mount on the bind target itself, as
/// opposed to a submount below it.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
struct MeasuredMount {
    id: u32,
    mountpoint: PathBuf,
    top: bool,
    actual: Result<rustix::fs::StatVfsMountFlags, rustix::io::Errno>,
}

/// The mount tree rooted at `target` in mountinfo
/// `text` as `(mount id, mount point, is top)` triples,
/// deepest
/// first: the mount on `target` itself and, for a
/// recursive bind, every descendant mount by parent
/// id. Parent ids name the tree the bind imported, so
/// a covered mount that merely shares the path prefix
/// (planted under the target before the bind, now
/// unreachable) is not measured through the covering
/// mount. A malformed table keeps its parse cause;
/// repeated mount ids, no mount or stacked mounts
/// on `target`, a descendant's mount point outside
/// `target`, or one mount point stacked over another
/// in the tree refuse as a failed verification: a
/// hidden lower mount cannot be measured through its
/// path, so the tree cannot be verified whole.
#[cfg(target_os = "linux")]
fn mount_tree(
    text: &str,
    target: &Path,
    recursive: bool,
) -> Result<Vec<(u32, PathBuf, bool)>, BindFlagsError> {
    let cannot_enumerate = || BindFlagsError::VerificationFailed {
        mountpoint: target.to_path_buf(),
        reason: "the mount tree cannot be enumerated",
    };
    let entries = crate::fsutil::mountinfo_mounts(text).map_err(|error| {
        BindFlagsError::EnumerationFailed {
            mountpoint: target.to_path_buf(),
            error,
        }
    })?;
    let mut ids = std::collections::BTreeSet::new();
    if entries.iter().any(|entry| !ids.insert(entry.id)) {
        return Err(cannot_enumerate());
    }
    let mut tops = entries.iter().filter(|entry| entry.mountpoint == target);
    let Some(top) = tops.next() else {
        return Err(cannot_enumerate());
    };
    if tops.next().is_some() {
        return Err(cannot_enumerate());
    }
    let top_id = top.id;
    let mut tree = vec![top];
    if recursive {
        let mut seen: std::collections::BTreeSet<u32> = [top.id].into_iter().collect();
        let mut frontier = vec![top.id];
        while let Some(parent) = frontier.pop() {
            for entry in entries.iter().filter(|entry| entry.parent_id == parent) {
                if !seen.insert(entry.id) {
                    return Err(cannot_enumerate());
                }
                if !entry.mountpoint.starts_with(target) {
                    return Err(cannot_enumerate());
                }
                frontier.push(entry.id);
                tree.push(entry);
            }
        }
    }
    let mut points: Vec<(u32, PathBuf, bool)> = tree
        .into_iter()
        .map(|entry| (entry.id, entry.mountpoint.clone(), entry.id == top_id))
        .collect();
    points.sort_by_key(|(_, mountpoint, _)| std::cmp::Reverse(mountpoint.components().count()));
    let mut seen = std::collections::BTreeSet::new();
    if points
        .iter()
        .any(|(_, mountpoint, _)| !seen.insert(mountpoint))
    {
        return Err(cannot_enumerate());
    }
    Ok(points)
}

/// The mounts a bind on `target` must verify: the
/// whole imported tree for a recursive bind (every
/// submount the bind carried in, masked submounts
/// included), the target mount alone otherwise. The
/// target must be a mount point in both shapes, so a
/// plain file or directory standing where the bind
/// should be never passes on its parent mount's
/// flags. Enumeration failures keep their cause.
#[cfg(target_os = "linux")]
fn bind_mount_tree(
    target: &Path,
    recursive: bool,
) -> Result<Vec<(u32, PathBuf, bool)>, BindFlagsError> {
    let enumeration_failed = |error: std::io::Error| BindFlagsError::EnumerationFailed {
        mountpoint: target.to_path_buf(),
        error: error.to_string(),
    };
    let canonical = target.canonicalize().map_err(enumeration_failed)?;
    let text = std::fs::read_to_string("/proc/self/mountinfo").map_err(enumeration_failed)?;
    mount_tree(&text, &canonical, recursive)
}

/// Whether a mount carrying `actual` satisfies
/// `required`: every required flag present, or, for
/// a submount below the bind target, the runtime's
/// masked-mount shape. A masked submount (a
/// read-only, nosuid bind hiding a path such as
/// `/proc/kcore`) carries no `nodev`/`noexec` and
/// refuses remounting in the rootless shape; it
/// hides its content, cannot be written, and cannot
/// carry a setuid binary, so it stands as the
/// runtime made it. The top mount itself is never
/// masked: it is the procfs, sysfs, or device node
/// the step runs against, so a read-only, nosuid
/// top mount missing `nodev` or `noexec` must be
/// remounted or refused like any other mount
/// missing flags, as must a read-write or
/// suid-allowed submount.
#[cfg(target_os = "linux")]
fn mount_acceptable(
    actual: rustix::fs::StatVfsMountFlags,
    required: rustix::fs::StatVfsMountFlags,
    top: bool,
) -> bool {
    use rustix::fs::StatVfsMountFlags;
    if actual.contains(required) {
        return true;
    }
    if top {
        return false;
    }
    let masked = StatVfsMountFlags::RDONLY | StatVfsMountFlags::NOSUID;
    let waivable = StatVfsMountFlags::NODEV | StatVfsMountFlags::NOEXEC;
    actual.contains(masked) && (required - actual).difference(waivable).is_empty()
}

/// Mount points in `mounts` whose measured flags do
/// not satisfy `required`. Extra restrictive flags
/// pass: a masked read-only submount under a
/// read-write procfs requirement is stricter than
/// required, not a failure. An unreadable mount is
/// not measured-but-missing; it is reported through
/// [`unreadable_mount`] with its `statvfs` error.
#[cfg(target_os = "linux")]
fn unacceptable_mounts(
    mounts: &[MeasuredMount],
    required: rustix::fs::StatVfsMountFlags,
) -> Vec<PathBuf> {
    mounts
        .iter()
        .filter(|mount| {
            mount
                .actual
                .is_ok_and(|actual| !mount_acceptable(actual, required, mount.top))
        })
        .map(|mount| mount.mountpoint.clone())
        .collect()
}

/// The first unreadable mount in `mounts`, as the
/// refusal naming it and preserving the `statvfs`
/// error that made its flags unreadable.
#[cfg(target_os = "linux")]
fn unreadable_mount(mounts: &[MeasuredMount]) -> Option<BindFlagsError> {
    mounts.iter().find_map(|mount| match mount.actual {
        Ok(_) => None,
        Err(error) => Some(BindFlagsError::Unreadable {
            mountpoint: mount.mountpoint.clone(),
            error,
        }),
    })
}

/// Whether two measurements name the same mounts:
/// the tree shape is pinned across the remount, so a
/// mount that appeared, vanished, or moved between
/// measuring and re-measuring refuses instead of
/// passing on whichever tree the second look found.
/// The order mounts are listed in is not part of the
/// shape; mount ids are unique within a measurement,
/// so matching every mount by id, point, and top
/// mark at equal length names the same tree.
#[cfg(target_os = "linux")]
fn mount_tree_unchanged(first: &[MeasuredMount], second: &[MeasuredMount]) -> bool {
    if first.len() != second.len() {
        return false;
    }
    // Mount ids are unique within a measurement, so
    // index the second by id and compare each mount
    // point and top mark once instead of rescanning.
    let mut by_id = std::collections::BTreeMap::new();
    for mount in second {
        if by_id.insert(mount.id, mount).is_some() {
            return false;
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    first.iter().all(|a| {
        seen.insert(a.id)
            && by_id
                .get(&a.id)
                .is_some_and(|b| a.mountpoint == b.mountpoint && a.top == b.top)
    })
}

/// Measure every mount in the bind tree on `target`
/// with `statvfs`.
#[cfg(target_os = "linux")]
fn measure_mount_tree(
    target: &Path,
    recursive: bool,
) -> Result<Vec<MeasuredMount>, BindFlagsError> {
    Ok(bind_mount_tree(target, recursive)?
        .into_iter()
        .map(|(id, mountpoint, top)| {
            let actual = rustix::fs::statvfs(&mountpoint).map(|vfs| vfs.f_flag);
            MeasuredMount {
                id,
                mountpoint,
                top,
                actual,
            }
        })
        .collect())
}

/// Accept the bind on `target` only once every mount
/// in its tree is verified to carry every restrictive
/// flag in `flags`. Mounts already carrying them
/// stand without a remount (a locked-flag mount can
/// refuse the remount while already carrying them,
/// the rootless container shape); each mount missing
/// flags is remounted on its own, preserving the
/// flags it already has; a masked read-only nosuid
/// submount stands as the runtime made it, while
/// the top mount carries every flag or refuses. The
/// same
/// tree is measured again. An unreadable mount, an
/// unenumerable or changed tree, or flags still
/// missing after remounting refuse as a failed
/// verification naming the mount.
#[cfg(target_os = "linux")]
fn ensure_bind_flags(
    target: &Path,
    flags: nix::mount::MsFlags,
    recursive: bool,
) -> Result<(), BindFlagsError> {
    use nix::mount::{MsFlags, mount};
    ensure_bind_flags_with(
        target,
        flags,
        || measure_mount_tree(target, recursive),
        |measured_mount, actual| {
            mount(
                None::<&str>,
                &measured_mount.mountpoint,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REMOUNT | remount_flags(flags, actual),
                None::<&str>,
            )
            .map_err(|error| BindFlagsError::Remount {
                mountpoint: measured_mount.mountpoint.clone(),
                error,
            })
        },
    )
}

/// The verification sequence over injected
/// measurement and remount steps, so a measurement
/// failure on either pass is exercised directly: an
/// unreadable mount refuses with its `statvfs`
/// error on the first pass and the re-measurement
/// alike, never as flags measured and missing.
#[cfg(target_os = "linux")]
fn ensure_bind_flags_with(
    target: &Path,
    flags: nix::mount::MsFlags,
    mut measure: impl FnMut() -> Result<Vec<MeasuredMount>, BindFlagsError>,
    mut remount: impl FnMut(&MeasuredMount, rustix::fs::StatVfsMountFlags) -> Result<(), BindFlagsError>,
) -> Result<(), BindFlagsError> {
    let verification_failed =
        |mountpoint: &Path, reason: &'static str| BindFlagsError::VerificationFailed {
            mountpoint: mountpoint.to_path_buf(),
            reason,
        };
    let Some(required) = required_statvfs_flags(flags) else {
        return Err(verification_failed(
            target,
            "the required flags cannot be verified",
        ));
    };
    let measured = measure()?;
    if let Some(unreadable) = unreadable_mount(&measured) {
        return Err(unreadable);
    }
    for (measured_mount, actual) in measured
        .iter()
        .filter_map(|mount| mount.actual.ok().map(|actual| (mount, actual)))
        .filter(|(mount, actual)| !mount_acceptable(*actual, required, mount.top))
    {
        remount(measured_mount, actual)?;
    }
    let remeasured = measure()?;
    if !mount_tree_unchanged(&measured, &remeasured) {
        return Err(verification_failed(
            target,
            "the mount tree changed during verification",
        ));
    }
    if let Some(unreadable) = unreadable_mount(&remeasured) {
        return Err(unreadable);
    }
    match unacceptable_mounts(&remeasured, required).first() {
        None => Ok(()),
        Some(mountpoint) => Err(verification_failed(
            mountpoint,
            "the restrictive flags are still missing after remounting",
        )),
    }
}

/// Bind `source` on `target` (recursively when
/// `recursive`) and accept it only once the whole
/// imported tree is verified to carry every
/// restrictive flag in `flags`, remounting the mounts
/// that do not. A denied bind or remount, or
/// unverifiable flags, refuse.
#[cfg(target_os = "linux")]
fn bind_with_flags(
    source: &Path,
    target: &Path,
    flags: nix::mount::MsFlags,
    recursive: bool,
) -> Result<(), BindFlagsError> {
    use nix::mount::{MsFlags, mount};
    let mut bind_flags = MsFlags::MS_BIND;
    if recursive {
        bind_flags |= MsFlags::MS_REC;
    }
    mount(Some(source), target, None::<&str>, bind_flags, None::<&str>)
        .map_err(BindFlagsError::Bind)?;
    ensure_bind_flags(target, flags, recursive)
}

/// One pseudo-filesystem mount in the build root:
/// the fresh mount and, when it is refused on
/// permission grounds, the recursive bind of the
/// container's own tree that replaces it.
#[cfg(target_os = "linux")]
struct PseudoFsMount {
    label: &'static str,
    name: &'static str,
    source: PathBuf,
    target: PathBuf,
    flags: nix::mount::MsFlags,
    recursive: bool,
}

/// The procfs and sysfs mounts for `root`: procfs
/// nosuid/nodev/noexec, sysfs read-only on top of
/// those, both falling back to a recursive bind of
/// the container's own `/proc` or `/sys`.
#[cfg(target_os = "linux")]
fn pseudo_fs_mounts(root: &Path) -> [PseudoFsMount; 2] {
    use nix::mount::MsFlags;
    [
        PseudoFsMount {
            label: "procfs",
            name: "proc",
            source: PathBuf::from("/proc"),
            target: root.join("proc"),
            flags: MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            recursive: true,
        },
        PseudoFsMount {
            label: "sysfs",
            name: "sysfs",
            source: PathBuf::from("/sys"),
            target: root.join("sys"),
            flags: MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            recursive: true,
        },
    ]
}

/// Mount one pseudo-filesystem, falling back to a
/// recursive bind of the container's own tree when
/// the fresh mount is refused on permission grounds.
/// The bind carries the runtime's masked submounts
/// with it, so the step sees no more of `/proc` or
/// `/sys` than the container itself does, and it is
/// accepted only once the top mount is verified to
/// carry the same restrictive flags and every
/// submount either carries them or stands as a
/// masked read-only, nosuid mount. Any other
/// refusal, a denied bind or
/// remount, or unverifiable flags refuse instead of
/// running without the mount.
#[cfg(target_os = "linux")]
fn mount_pseudo_fs(spec: &PseudoFsMount) -> Result<(), String> {
    use nix::mount::mount;
    let fresh = mount(
        Some(spec.name),
        &spec.target,
        Some(spec.name),
        spec.flags,
        None::<&str>,
    );
    pseudo_fs_outcome(fresh, || {
        bind_with_flags(&spec.source, &spec.target, spec.flags, spec.recursive)
    })
    .map_err(|(error, bind_error)| match bind_error {
        Some(BindFlagsError::Bind(bind_error)) => format!(
            "unsupported: mounting {} on {} denied: {error}; \
             bind-mounting {} there also denied: {bind_error}; \
             refusing instead of running without {}",
            spec.label,
            spec.target.display(),
            spec.source.display(),
            spec.source.display()
        ),
        Some(BindFlagsError::Remount {
            mountpoint,
            error: remount_error,
        }) => format!(
            "unsupported: mounting {} on {} denied: {error}; \
             bind-mounting {} there succeeded but remounting {} to carry \
             the restrictive flags was denied: {remount_error}; \
             refusing instead of running without {}",
            spec.label,
            spec.target.display(),
            spec.source.display(),
            mountpoint.display(),
            spec.source.display()
        ),
        Some(BindFlagsError::VerificationFailed { mountpoint, reason }) => format!(
            "unsupported: mounting {} on {} denied: {error}; \
             bind-mounting {} there succeeded but {} could not be \
             verified to carry the restrictive flags: {reason}; \
             refusing instead of running without {}",
            spec.label,
            spec.target.display(),
            spec.source.display(),
            mountpoint.display(),
            spec.source.display()
        ),
        Some(BindFlagsError::Unreadable {
            mountpoint,
            error: read_error,
        }) => format!(
            "unsupported: mounting {} on {} denied: {error}; \
             bind-mounting {} there succeeded but the flags on {} \
             cannot be read: {read_error}; \
             refusing instead of running without {}",
            spec.label,
            spec.target.display(),
            spec.source.display(),
            mountpoint.display(),
            spec.source.display()
        ),
        Some(BindFlagsError::EnumerationFailed {
            mountpoint,
            error: enum_error,
        }) => format!(
            "unsupported: mounting {} on {} denied: {error}; \
             bind-mounting {} there succeeded but the mount tree \
             on {} cannot be enumerated: {enum_error}; \
             refusing instead of running without {}",
            spec.label,
            spec.target.display(),
            spec.source.display(),
            mountpoint.display(),
            spec.source.display()
        ),
        None => format!(
            "unsupported: mounting {} on {} denied: {error}; \
             refusing instead of running without {}",
            spec.label,
            spec.target.display(),
            spec.source.display()
        ),
    })
}

/// Mount procfs on `<root>/proc`, sysfs read-only on
/// `<root>/sys` (flatpak's bubblewrap binds `/sys/block`
/// and friends from the root), and bind-mount the real
/// device nodes over `<root>/dev/*` in a private mount
/// namespace. The namespace is this helper's alone: the
/// mounts never reach the engine or worker mount table and
/// die when the step process exits, so root cleanup never
/// walks a live procfs. A denied bind refuses the step
/// instead of running it against plain files with wrong
/// device semantics. Where a fresh procfs/sysfs mount is
/// refused on permission grounds, the container's own
/// `/proc` or `/sys` is bound in instead; any other
/// refusal, or a denied bind, refuses the step rather
/// than running it without `/proc` or `/sys`. The
/// device-node binds are likewise accepted only once
/// verified nosuid/noexec, remounting first when the
/// bind does not already carry them.
#[cfg(target_os = "linux")]
fn mount_root_proc(root: &Path, devtmpfs: bool) -> Result<(), String> {
    use std::os::unix::fs::FileTypeExt;

    use nix::mount::{MsFlags, mount};
    use nix::sched::{CloneFlags, unshare};
    // Component-checked before any mount: a symlinked dev,
    // proc, or sys planted since preparation must not
    // redirect a mount out of the root.
    prepare_dev_proc_sys(root)?;
    unshare(CloneFlags::CLONE_NEWNS).map_err(|error| {
        format!(
            "unsupported: unshare(CLONE_NEWNS) denied in mount setup for build root {root:?}: \
             {error}; refusing instead of running without /proc"
        )
    })?;
    // Private: mounts made here must not propagate back
    // to the worker. The root bind below is what lets a
    // nested sandbox make / slave in its own namespace.
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|error| {
        format!(
            "unsupported: making mounts private denied in mount setup for build root {root:?}: \
             {error}; refusing instead of leaking the proc mount"
        )
    })?;
    // The root itself must be a mountpoint before the step:
    // a nested sandbox (flatpak-builder's bwrap) makes /
    // slave in its own namespace, which is EINVAL when /
    // is a plain directory of the worker rootfs. Bind the
    // root onto itself, private, like the stock worker.
    mount(
        Some(root),
        root,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .and_then(|()| {
        mount(
            None::<&str>,
            root,
            None::<&str>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&str>,
        )
    })
    .map_err(|error| {
        format!(
            "unsupported: bind-mounting build root {root:?} onto itself denied: \
             {error}; refusing instead of a root a nested sandbox cannot use"
        )
    })?;
    for spec in pseudo_fs_mounts(root) {
        mount_pseudo_fs(&spec)?;
    }
    if devtmpfs {
        // Kernel-created nodes with real major/minor:
        // pre-creating partition nodes would guess the
        // dynamically allocated blkext minors and can
        // alias unrelated host devices. The mount is
        // private to this step namespace.
        let dev = root.join("dev");
        mount(
            Some("devtmpfs"),
            &dev,
            Some("devtmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            Some("mode=755"),
        )
        .map_err(|error| {
            format!(
                "unsupported: mounting devtmpfs on {} denied: {error}; \
                 refusing instead of guessed device nodes",
                dev.display()
            )
        })?;
        for (name, target) in [
            ("fd", "/proc/self/fd"),
            ("stdin", "fd/0"),
            ("stdout", "fd/1"),
            ("stderr", "fd/2"),
        ] {
            let link = dev.join(name);
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(target, &link).map_err(|error| {
                format!(
                    "unsupported: linking {} denied: {error}; refusing",
                    link.display()
                )
            })?;
        }
    }
    for name in DEV_NODES {
        let source = PathBuf::from("/dev").join(name);
        let target = root.join("dev").join(name);
        let source_meta = std::fs::metadata(&source).map_err(|error| {
            format!(
                "unsupported: host device {} is unavailable: {error}; \
                 refusing instead of a plain file",
                source.display()
            )
        })?;
        if !source_meta.file_type().is_char_device() {
            return Err(format!(
                "unsupported: host {} is not a character device; \
                 refusing instead of a plain file",
                source.display()
            ));
        }
        bind_with_flags(
            &source,
            &target,
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            false,
        )
        .map_err(|error| match error {
            BindFlagsError::Bind(error) => format!(
                "unsupported: bind-mounting {} on {} denied: {error}; \
                 refusing instead of a plain file",
                source.display(),
                target.display()
            ),
            BindFlagsError::Remount { mountpoint, error } => format!(
                "unsupported: bind-mounting {} on {} succeeded but \
                 remounting {} to carry the restrictive flags was \
                 denied: {error}; refusing instead of a plain file",
                source.display(),
                target.display(),
                mountpoint.display()
            ),
            BindFlagsError::VerificationFailed { mountpoint, reason } => format!(
                "unsupported: bind-mounting {} on {} succeeded but {} \
                 could not be verified to carry the restrictive \
                 flags: {reason}; refusing instead of a plain file",
                source.display(),
                target.display(),
                mountpoint.display()
            ),
            BindFlagsError::Unreadable { mountpoint, error } => format!(
                "unsupported: bind-mounting {} on {} succeeded but \
                 the flags on {} cannot be read: {error}; \
                 refusing instead of a plain file",
                source.display(),
                target.display(),
                mountpoint.display()
            ),
            BindFlagsError::EnumerationFailed { mountpoint, error } => format!(
                "unsupported: bind-mounting {} on {} succeeded but \
                 the mount tree on {} cannot be enumerated: {error}; \
                 refusing instead of a plain file",
                source.display(),
                target.display(),
                mountpoint.display()
            ),
        })?;
    }
    Ok(())
}

/// The engine-owned identity drop: `setgroups([])`, then
/// `setgid`, then `setuid`, then verify supplementary groups
/// are empty and real/effective uid/gid are the target. Every
/// denial names its construct; nothing is inherited silently.
#[cfg(target_os = "linux")]
fn drop_identity(uid: u32, gid: u32) -> Result<(), String> {
    use nix::unistd::{Gid, Uid};
    nix::unistd::setgroups(&[]).map_err(|error| {
        format!(
            "unsupported: setgroups([]) denied before dropping to {uid}:{gid}: \
             {error}; refusing instead of inheriting supplementary groups \
             (a rootless user namespace gid_map setup or a missing \
             CAP_SETGID denies this)"
        )
    })?;
    nix::unistd::setgid(Gid::from_raw(gid)).map_err(|error| {
        format!(
            "unsupported: setgid({gid}) denied dropping to {uid}:{gid}: {error}; \
             refusing instead of running with the engine group"
        )
    })?;
    nix::unistd::setuid(Uid::from_raw(uid)).map_err(|error| {
        format!(
            "unsupported: setuid({uid}) denied dropping to {uid}:{gid}: {error}; \
             refusing instead of running with the engine user"
        )
    })?;
    let groups = nix::unistd::getgroups().map_err(|error| {
        format!(
            "unsupported: getgroups() verification failed after dropping to \
             {uid}:{gid}: {error}; refusing unverified identity"
        )
    })?;
    let actual = (
        nix::unistd::getuid().as_raw(),
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getgid().as_raw(),
        nix::unistd::getegid().as_raw(),
    );
    if !groups.is_empty() || actual != (uid, uid, gid, gid) {
        return Err(format!(
            "unsupported: identity verification after setgroups/setgid/setuid \
             to {uid}:{gid} found uid/euid/gid/egid {actual:?} and \
             supplementary groups {:?}; refusing",
            groups
                .iter()
                .map(|group| group.as_raw())
                .collect::<Vec<_>>()
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::backend::BuildCommand;
    use crate::install::ExecutorErrorKind;

    fn current_id(flag: &str) -> u32 {
        let output = std::process::Command::new("id").arg(flag).output().unwrap();
        String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn executor(root: &std::path::Path) -> RootExecutor {
        RootExecutor::new(
            root.to_owned(),
            root.join("home/abuild"),
            current_id("-u"),
            current_id("-g"),
        )
    }

    fn step(program: &str, args: &[&str]) -> Step {
        // Build steps run as the build user; the test executor maps
        // that identity to the test process uid.
        Step::build(
            "probe",
            BuildCommand::new(program, args.iter().map(|arg| (*arg).to_owned()).collect()).unwrap(),
        )
    }

    #[test]
    fn typed_combination_refuses_in_executor_backstop() {
        // Handed the step directly, bypassing plan
        // validation, the executor refuses the same
        // combination instead of dropping one side.
        use crate::install::{OutputCapture, StepOp};
        use crate::runner::PosixPath;

        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let step = Step::op(
            "epoch",
            StepOp::DebEpoch {
                changelog: PosixPath::new("/src/debian/changelog").unwrap(),
            },
        )
        .with_output_capture(OutputCapture::new(
            PosixPath::new("/OTHER/report.txt").unwrap(),
        ));
        let error = executor.run_step(&step, None).unwrap_err();
        assert!(error.message.contains("output capture"), "{error}");
        assert!(!dir.path().join("OTHER/report.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn output_capture_notes_absent_program_and_publishes_report() {
        use std::os::unix::fs::PermissionsExt;

        use crate::install::OutputCapture;
        use crate::runner::{PosixPath, StepText};

        let dir = tempfile::tempdir().unwrap();
        let capture = || {
            OutputCapture::new(PosixPath::new("/OTHER/rpmlint.log").unwrap())
                .with_frame("\nRPMLINT report:\n===============\n", "\n")
                .with_missing_program_note(
                    "rpmcrab not installed in build root; skipping rpmcrab\n",
                )
        };
        // Absent rpmcrab: the note publishes as the log and
        // the step succeeds; the fallback step then
        // overwrites it where rpmlint stands.
        let mut exec = executor(dir.path());
        let absent = Step::build(
            "rpmlint",
            BuildCommand::new_typed("/usr/bin/rpmcrab", vec![StepText::literal("--info")]).unwrap(),
        )
        .with_output_capture(capture());
        // The host may carry a real rpmcrab; only judge the
        // absent shape where it does not.
        if !std::path::Path::new("/usr/bin/rpmcrab").exists() {
            let outcome = exec.run_step(&absent, None).unwrap();
            assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
            assert_eq!(
                std::fs::read_to_string(dir.path().join("OTHER/rpmlint.log")).unwrap(),
                "rpmcrab not installed in build root; skipping rpmcrab\n"
            );
        }
        // Present program: glob argv expands in-root, the
        // report publishes to the log, and the outcome
        // carries the framed replay.
        let other = dir.path().join("OTHER");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("demo-0.9-202612280506.x86_64.rpm"), "rpm").unwrap();
        let stub = dir.path().join("rpmcrab-stub");
        std::fs::write(&stub, "#!/bin/sh\necho \"stub rpmcrab: $@\"\nexit 64\n").unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let present = Step::build(
            "rpmlint",
            BuildCommand::new_typed(
                stub.to_str().unwrap(),
                vec![
                    StepText::literal("--info"),
                    StepText::root_glob(PosixPath::new("/OTHER/demo-0.9-*.x86_64.rpm").unwrap())
                        .unwrap(),
                ],
            )
            .unwrap(),
        )
        .with_output_capture(capture());
        let outcome = exec.run_step(&present, None).unwrap();
        assert_eq!(outcome.exit_code, Some(64), "{}", outcome.output);
        assert!(
            outcome.output.starts_with("\nRPMLINT report:\n"),
            "{}",
            outcome.output
        );
        let log = std::fs::read_to_string(other.join("rpmlint.log")).unwrap();
        assert!(log.contains("demo-0.9-202612280506.x86_64.rpm"), "{log}");
        assert!(!log.contains('*'), "{log}");
        assert!(!log.contains("RPMLINT report"), "{log}");
    }

    #[cfg(unix)]
    #[test]
    fn run_if_program_absent_skips_whole_when_primary_present() {
        use std::os::unix::fs::PermissionsExt;

        use crate::install::OutputCapture;
        use crate::runner::PosixPath;

        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join("OTHER");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("rpmlint.log"), "primary report\n").unwrap();
        std::fs::write(
            other.join("rpmcrab.json"),
            "{\"program\":\"rpmcrab\",\"validator\":\"rpmcrab\"}\n",
        )
        .unwrap();
        let primary = dir.path().join("rpmcrab-stub");
        std::fs::write(&primary, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&primary, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fallback = |condition: &std::path::Path| {
            Step::build(
                "rpmlint-fallback",
                BuildCommand::new("/bin/echo", vec!["fallback ran".to_owned()]).unwrap(),
            )
            .with_output_capture(
                OutputCapture::new(PosixPath::new("/OTHER/rpmlint.log").unwrap())
                    .with_rpmlint_record(PosixPath::new("/OTHER/rpmcrab.json").unwrap()),
            )
            .with_run_if_program_absent(condition.to_str().unwrap())
        };
        let mut exec = executor(dir.path());
        // Primary present: skipped whole, capture file
        // untouched.
        let outcome = exec.run_step(&fallback(&primary), None).unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert!(outcome.output.contains("skipped"), "{}", outcome.output);
        assert_eq!(
            std::fs::read_to_string(other.join("rpmlint.log")).unwrap(),
            "primary report\n"
        );
        assert_eq!(
            std::fs::read_to_string(other.join("rpmcrab.json")).unwrap(),
            "{\"program\":\"rpmcrab\",\"validator\":\"rpmcrab\"}\n"
        );
        // Primary present but broken (a dangling
        // symlink): still present, so the fallback skips
        // whole and the original capture — report and
        // machine record alike — survives untouched,
        // never masked by a fallback verdict.
        let broken = dir.path().join("rpmcrab-broken");
        std::os::unix::fs::symlink(dir.path().join("no-such-rpmcrab"), &broken).unwrap();
        let outcome = exec.run_step(&fallback(&broken), None).unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert!(outcome.output.contains("skipped"), "{}", outcome.output);
        assert_eq!(
            std::fs::read_to_string(other.join("rpmlint.log")).unwrap(),
            "primary report\n"
        );
        assert_eq!(
            std::fs::read_to_string(other.join("rpmcrab.json")).unwrap(),
            "{\"program\":\"rpmcrab\",\"validator\":\"rpmcrab\"}\n"
        );
        // Primary absent: the fallback runs and publishes.
        let outcome = exec
            .run_step(&fallback(&dir.path().join("no-rpmcrab")), None)
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            std::fs::read_to_string(other.join("rpmlint.log")).unwrap(),
            "fallback ran\n"
        );
        let record = std::fs::read_to_string(other.join("rpmcrab.json")).unwrap();
        assert!(record.contains("\"validator\":\"rpmlint\""), "{record}");
        assert!(record.contains("\"status\":\"pass\""), "{record}");
        assert!(record.contains("\"log\":\"rpmlint.log\""), "{record}");
        assert!(!record.contains("findings"), "{record}");
        assert!(!record.contains("summary"), "{record}");
    }

    #[cfg(unix)]
    #[test]
    fn relative_path_entry_and_spawn_failure_cleanup() {
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;

        use crate::install::OutputCapture;
        use crate::runner::{PosixPath, StepText};

        let dir = tempfile::tempdir().unwrap();
        // Relative PATH entry resolves against the step
        // workdir: bin/prog under the workdir is present,
        // so the missing-program note must not publish.
        let bin = dir.path().join("work/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("prog"), "#!/bin/sh\necho ran-from-workdir\n").unwrap();
        std::fs::set_permissions(bin.join("prog"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let step = Step::build("probe", BuildCommand::new("prog", Vec::new()).unwrap())
            .with_workdir(PosixPath::new("/work").unwrap())
            .with_env(BTreeMap::from([(
                "PATH".to_owned(),
                StepText::literal("bin"),
            )]))
            .with_output_capture(
                OutputCapture::new(PosixPath::new("/OTHER/report.log").unwrap())
                    .with_missing_program_note("absent\n"),
            );
        let mut exec = executor(dir.path());
        let outcome = exec.run_step(&step, None).unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("OTHER/report.log")).unwrap(),
            "ran-from-workdir\n"
        );
        // Spawn failure without a missing-program policy
        // aborts the capture: stale declared output
        // cleared, no spool left behind.
        std::fs::write(dir.path().join("OTHER/report.log"), "stale\n").unwrap();
        let step = Step::build(
            "probe",
            BuildCommand::new(dir.path().join("work").to_str().unwrap(), Vec::new()).unwrap(),
        )
        .with_output_capture(OutputCapture::new(
            PosixPath::new("/OTHER/report.log").unwrap(),
        ));
        assert!(exec.run_step(&step, None).is_err());
        assert!(!dir.path().join("OTHER/report.log").exists());
        let leftovers: Vec<String> = std::fs::read_dir(dir.path().join("OTHER"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn signdummy_plants_stock_stub_and_restores_installed_sign() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("usr/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("sign"), "real sign\n").unwrap();
        // An install step never plants the stub: the
        // installed sign arrives with the payload.
        let mut exec = executor(dir.path()).with_signdummy(true);
        let install = Step::install(
            "install",
            InstallPhase::Bulk,
            BuildCommand::new("true", Vec::new()).unwrap(),
        )
        .with_run_as(RunAs::BuildUser);
        exec.run_step(&install, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(bin.join("sign")).unwrap(),
            "real sign\n"
        );
        // The first build step moves the installed sign
        // aside and plants the dummy program mode 0755.
        exec.run_step(&step("true", &[]), None).unwrap();
        assert_eq!(
            std::fs::read_to_string(bin.join("sign_installed")).unwrap(),
            "real sign\n"
        );
        let stub = std::fs::read_to_string(bin.join("sign")).unwrap();
        assert!(stub.starts_with("#!/usr/bin/perl\n"), "{stub}");
        assert_eq!(
            std::fs::metadata(bin.join("sign"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        // The stub writes the stock dummy shape: a
        // detached .asc is the sIGnMe! block with the
        // file length and byte checksum, zero-padded to
        // 2048 bytes; CMS pads to 8192 with .p7s; the
        // public-key answer is the sIGnMeP block; other
        // modes die naming the shape.
        let payload = dir.path().join("payload");
        std::fs::write(&payload, b"hello").unwrap();
        let run_stub = |args: &[&str]| {
            std::process::Command::new("perl")
                .arg(bin.join("sign"))
                .args(args)
                .output()
                .unwrap()
        };
        let out = run_stub(&["-d", payload.to_str().unwrap()]);
        assert!(out.status.success(), "{out:?}");
        let asc = std::fs::read(dir.path().join("payload.asc")).unwrap();
        assert_eq!(asc.len(), 2048);
        assert_eq!(&asc[..25], b"sIGnMe!\n0000000500000214\n");
        assert!(asc[25..].iter().all(|byte| *byte == 0));
        let out = run_stub(&["--cmssign", "--cms-nocerts", payload.to_str().unwrap()]);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            std::fs::metadata(dir.path().join("payload.p7s"))
                .unwrap()
                .len(),
            8192
        );
        let out = run_stub(&["-p"]);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(out.stdout.len(), 8192);
        assert_eq!(&out.stdout[..8], b"sIGnMeP\n");
        for args in [
            vec!["-c", payload.to_str().unwrap()],
            vec!["-d"],
            vec!["--bogus", payload.to_str().unwrap()],
            vec!["--cert"],
        ] {
            let out = run_stub(&args);
            assert!(!out.status.success(), "{args:?} unexpectedly signed");
        }
        // A later run without the flag restores the
        // installed sign over the dummy.
        let mut again = executor(dir.path()).with_signdummy(false);
        again.run_step(&step("true", &[]), None).unwrap();
        assert_eq!(
            std::fs::read_to_string(bin.join("sign")).unwrap(),
            "real sign\n"
        );
        assert!(!bin.join("sign_installed").exists());
        // No OBS surface request: usr/bin/sign is never
        // touched, even with a sign_installed beside it.
        std::fs::write(bin.join("sign_installed"), "stale\n").unwrap();
        let mut plain = executor(dir.path());
        plain.run_step(&step("true", &[]), None).unwrap();
        assert_eq!(
            std::fs::read_to_string(bin.join("sign")).unwrap(),
            "real sign\n"
        );
        assert_eq!(
            std::fs::read_to_string(bin.join("sign_installed")).unwrap(),
            "stale\n"
        );
    }

    #[test]
    fn signdummy_refuses_directory_and_symlinked_bin() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("usr/bin");
        std::fs::create_dir_all(bin.join("sign")).unwrap();
        let mut exec = executor(dir.path()).with_signdummy(true);
        let error = exec.run_step(&step("true", &[]), None).unwrap_err();
        assert!(error.message.contains("dummy sign stub"), "{error}");
        // A symlinked usr/bin component refuses instead of
        // planting the stub outside the root.
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("usr")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("usr/bin")).unwrap();
        let mut linked = executor(dir.path()).with_signdummy(true);
        let error = linked.run_step(&step("true", &[]), None).unwrap_err();
        assert!(error.message.contains("dummy sign stub"), "{error}");
        assert!(!outside.path().join("sign").exists());
    }

    #[test]
    fn proc_sys_mounts_only_for_scriptlet_install_phases() {
        // Prepare extracts preinstall payload only: no
        // mount, or tar extraction fails on the payload
        // ./proc and ./sys entries. The scriptlet-capable
        // phases mount; a phaseless step never does.
        assert!(!mounts_root_for_phase(Some(InstallPhase::Prepare)));
        assert!(mounts_root_for_phase(Some(InstallPhase::Bulk)));
        assert!(mounts_root_for_phase(Some(InstallPhase::Scriptlet)));
        assert!(mounts_root_for_phase(Some(InstallPhase::Finalize)));
        assert!(!mounts_root_for_phase(None));
    }

    fn readdir_names(dir: &std::path::Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }

    fn payload_root(dir: &std::path::Path) {
        for (sub, names) in [
            ("usr/lib", ["alpha", "beta", "gamma", "delta"]),
            ("etc", ["one", "two", "three", "four"]),
        ] {
            let sub = dir.join(sub);
            std::fs::create_dir_all(&sub).unwrap();
            for name in names {
                std::fs::write(sub.join(name), name).unwrap();
            }
        }
    }

    #[cfg(all(target_os = "linux", feature = "obs-harness"))]
    #[test]
    fn payload_dir_order_reverse_reorders_before_first_build_step() {
        // The perturbed arm reverses payload directory
        // entry order inside the root once, after install
        // steps and before the first build step, so the
        // recipe observes a different readdir order.
        // Contents and directory timestamps are preserved:
        // only the order is perturbed.
        let dir = tempfile::tempdir().unwrap();
        payload_root(dir.path());
        let lib = dir.path().join("usr/lib");
        let etc = dir.path().join("etc");
        let lib_before = readdir_names(&lib);
        let etc_before = readdir_names(&etc);
        let lib_mtime = std::fs::metadata(&lib).unwrap().modified().unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o750)).unwrap();
        }
        let mut executor = executor(dir.path()).with_payload_dir_order(PayloadDirOrder::Reverse);
        let install = Step::install(
            "install",
            InstallPhase::Bulk,
            BuildCommand::new("true", Vec::new()).unwrap(),
        );
        executor.run_step(&install, None).unwrap();
        assert_eq!(readdir_names(&lib), lib_before, "install step reordered");
        // A hash-ordered filesystem reorders under no
        // move order; probe this filesystem with a
        // manual recreation first, so the expectation
        // is reversal where reordering is possible and
        // the named refusal where it is not.
        let probe = tempfile::tempdir().unwrap();
        let probe_dir = probe.path().join("dir");
        std::fs::create_dir(&probe_dir).unwrap();
        for name in ["one", "two", "three", "four"] {
            std::fs::write(probe_dir.join(name), name).unwrap();
        }
        let probe_before = readdir_names(&probe_dir);
        let mut can_reorder = false;
        for reverse_move in [true, false] {
            let staged = probe.path().join("staged");
            std::fs::rename(&probe_dir, &staged).unwrap();
            std::fs::create_dir(&probe_dir).unwrap();
            let order: Vec<_> = if reverse_move {
                probe_before.iter().rev().collect()
            } else {
                probe_before.iter().collect()
            };
            for name in order {
                std::fs::rename(staged.join(name), probe_dir.join(name)).unwrap();
            }
            std::fs::remove_dir(&staged).unwrap();
            if readdir_names(&probe_dir) != probe_before {
                can_reorder = true;
                break;
            }
        }
        if !can_reorder {
            let error = executor.run_step(&step("true", &[]), None).unwrap_err();
            assert!(error.message.contains("reordered no directory"), "{error}");
            return;
        }
        executor.run_step(&step("true", &[]), None).unwrap();
        let lib_after = readdir_names(&lib);
        let etc_after = readdir_names(&etc);
        assert_ne!(lib_after, lib_before, "payload order not perturbed");
        assert_ne!(etc_after, etc_before, "payload order not perturbed");
        let mut lib_sorted = lib_after.clone();
        lib_sorted.sort();
        let mut lib_before_sorted = lib_before.clone();
        lib_before_sorted.sort();
        assert_eq!(lib_sorted, lib_before_sorted);
        assert_eq!(std::fs::read_to_string(lib.join("beta")).unwrap(), "beta");
        assert_eq!(
            std::fs::metadata(&lib).unwrap().modified().unwrap(),
            lib_mtime,
            "directory mtime perturbed beside order"
        );
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&etc).unwrap().permissions().mode() & 0o7777,
                0o750,
                "directory mode perturbed beside order"
            );
        }
        // Once only: a second build step must not reverse
        // the order back to stock.
        executor.run_step(&step("true", &[]), None).unwrap();
        assert_eq!(readdir_names(&lib), lib_after);
    }

    #[cfg(not(feature = "obs-harness"))]
    #[test]
    fn payload_dir_order_reverse_refused_in_default_build() {
        // The perturbation is harness-only: without the
        // obs-harness feature a Reverse executor refuses
        // the build step instead of recreating payload
        // directories, and the step never runs.
        let dir = tempfile::tempdir().unwrap();
        payload_root(dir.path());
        let mut executor = executor(dir.path()).with_payload_dir_order(PayloadDirOrder::Reverse);
        let error = executor
            .run_step(&step("sh", &["-c", "touch ran-marker"]), None)
            .unwrap_err();
        assert!(error.message.contains("payload directory order"), "{error}");
        assert!(!dir.path().join("ran-marker").exists());
    }

    #[test]
    fn prepare_build_steps_hands_over_and_perturbs_before_first_step() {
        // The engine prepares the executor before it
        // snapshots pre-existing artifacts: the ownership
        // hand-over and the payload perturbation run in
        // prepare_build_steps, not inside the first build
        // step, where their touches would resurrect stale
        // artifacts as produced. A system-tree hand-over
        // refuses from preparation itself.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("usr")).unwrap();
        std::fs::create_dir_all(dir.path().join("home/abuild")).unwrap();
        let mut handing_over =
            executor(dir.path()).with_chroot_build_steps(vec![dir.path().join("usr")]);
        let error = handing_over.prepare_build_steps().unwrap_err();
        assert!(
            error.message.contains("build ownership hand-over refuses"),
            "{error}"
        );
        // The perturbation likewise: a root that cannot
        // reorder refuses from preparation, before any step.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("usr/lib")).unwrap();
        std::fs::write(dir.path().join("usr/lib/only"), "x").unwrap();
        let mut perturbing = executor(dir.path()).with_payload_dir_order(PayloadDirOrder::Reverse);
        let error = perturbing.prepare_build_steps().unwrap_err();
        assert!(error.message.contains("payload directory order"), "{error}");
        assert!(!perturbing.payload_order_perturbed);
    }

    #[test]
    fn payload_dir_order_stock_leaves_order() {
        let dir = tempfile::tempdir().unwrap();
        payload_root(dir.path());
        let lib = dir.path().join("usr/lib");
        let before = readdir_names(&lib);
        let mut executor = executor(dir.path()).with_payload_dir_order(PayloadDirOrder::Stock);
        executor.run_step(&step("true", &[]), None).unwrap();
        assert_eq!(readdir_names(&lib), before);
    }

    #[cfg(feature = "obs-harness")]
    #[test]
    fn payload_dir_order_reverse_refuses_when_nothing_reorders() {
        // A root whose directories hold at most one entry
        // cannot be perturbed; the build step refuses
        // instead of recording a perturbation that did
        // not happen, and never runs.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("usr/lib")).unwrap();
        std::fs::write(dir.path().join("usr/lib/only"), "x").unwrap();
        let mut executor = executor(dir.path()).with_payload_dir_order(PayloadDirOrder::Reverse);
        let error = executor
            .run_step(&step("sh", &["-c", "touch ran-marker"]), None)
            .unwrap_err();
        assert!(error.message.contains("payload directory order"), "{error}");
        assert!(!dir.path().join("ran-marker").exists());
    }

    #[cfg(feature = "obs-harness")]
    #[test]
    fn payload_dir_order_reverse_refuses_temp_name_collision() {
        // A payload entry already carrying the rename
        // staging name refuses before any entry moves.
        let dir = tempfile::tempdir().unwrap();
        payload_root(dir.path());
        let lib = dir.path().join("usr/lib");
        std::fs::write(lib.join(".buildcrab-payload-order-0"), "planted").unwrap();
        let before = readdir_names(&lib);
        let mut executor = executor(dir.path()).with_payload_dir_order(PayloadDirOrder::Reverse);
        let error = executor.run_step(&step("true", &[]), None).unwrap_err();
        assert!(error.message.contains("payload directory order"), "{error}");
        assert_eq!(readdir_names(&lib), before);
    }

    #[test]
    fn runs_step_in_root_and_captures_output() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(&step("sh", &["-c", "pwd; echo out; echo err >&2"]), None)
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.output.contains("out"));
        assert!(outcome.output.contains("err"));
        assert!(
            outcome
                .output
                .contains(&dir.path().canonicalize().unwrap().display().to_string())
        );
    }

    #[cfg(unix)]
    #[test]
    fn step_stdin_reaches_the_program_and_streams_stay_separate() {
        // Declared stdin is fed on the program's stdin,
        // never argv, and stdout/stderr are captured
        // apart beside the combined output.
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "cat; echo err-line >&2"]).with_stdin("hello-stdin\n"),
                None,
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            outcome.streams.as_ref().map(|s| s.stdout.as_str()),
            Some("hello-stdin\n")
        );
        assert_eq!(
            outcome.streams.as_ref().map(|s| s.stderr.as_str()),
            Some("err-line\n")
        );
        assert!(outcome.output.contains("hello-stdin"), "{}", outcome.output);
        assert!(outcome.output.contains("err-line"), "{}", outcome.output);
    }

    #[cfg(unix)]
    #[test]
    fn stdin_holder_grandchild_cannot_hang_the_step() {
        // The program exits leaving a grandchild holding
        // stdin (explicitly redirected: a background job
        // otherwise gets /dev/null) and the output pipes
        // without reading: a payload past any pipe
        // buffer blocks the writer, and the bounded
        // collect kills the group and records the
        // truncation instead of joining the writer
        // forever.
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let started = Instant::now();
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "sleep 30 <&0 & echo done"]).with_stdin("x".repeat(2_000_000)),
                Some(Duration::from_secs(20)),
            )
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "stdin holder hung the step: {:?}",
            started.elapsed()
        );
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert!(
            outcome
                .streams
                .as_ref()
                .is_some_and(|s| s.stdout.contains("done")),
            "{:?}",
            outcome.streams
        );
        assert!(
            outcome.output.contains("truncated"),
            "truncation recorded: {}",
            outcome.output
        );
    }

    #[cfg(unix)]
    #[test]
    fn stdin_whole_payload_is_never_a_timing_truncation() {
        // The program consumes the whole payload and
        // exits: however the writer thread and the exit
        // interleave, a payload that landed whole in
        // the pipe records no truncation.
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "cat >/dev/null; echo done"]).with_stdin("x".repeat(2_000_000)),
                Some(Duration::from_secs(20)),
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            outcome.streams.as_ref().map(|s| s.stdout.as_str()),
            Some("done\n")
        );
        assert!(
            !outcome.output.contains("stdin truncated"),
            "whole payload recorded truncated: {}",
            outcome.output
        );
    }

    #[cfg(unix)]
    #[test]
    fn stdin_closed_early_records_partial_delivery() {
        // The program exits without reading a payload
        // past any pipe buffer: only part of it can
        // land, and the truncation names the delivery
        // beside the success exit.
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "exit 0"]).with_stdin("x".repeat(2_000_000)),
                Some(Duration::from_secs(20)),
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert!(
            outcome.output.contains("step stdin truncated")
                && outcome.output.contains("of 2000000 bytes"),
            "partial delivery recorded: {}",
            outcome.output
        );
    }

    #[test]
    fn spew_output_is_bounded_head_and_tail() {
        // A step spewing past the retained-output cap keeps
        // draining, retains head and tail with a truncation
        // marker naming the dropped bytes, and still
        // reports its exit code.
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(
                &step(
                    "sh",
                    &[
                        "-c",
                        "printf HEAD-MARKER; head -c 3000000 /dev/zero | tr '\\0' x; \
                         printf TAIL-MARKER; exit 3",
                    ],
                ),
                None,
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(3));
        assert!(
            outcome.output.len() < 1_100_000,
            "retained output unbounded: {} bytes",
            outcome.output.len()
        );
        assert!(outcome.output.contains("HEAD-MARKER"), "head retained");
        assert!(outcome.output.contains("TAIL-MARKER"), "tail retained");
        assert!(
            outcome.output.contains("truncated") && outcome.output.contains("dropped"),
            "truncation marker names dropped bytes"
        );
    }

    #[test]
    fn host_step_runs_outside_the_chroot() {
        // A host step runs on the engine host even when
        // build steps chroot: literal paths name host
        // files, root-relative paths resolve against the
        // root directory, and the workdir is that
        // directory.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let home = root.join("home/abuild");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(root.join("OTHER")).unwrap();
        std::fs::write(root.join("OTHER/archive.tar"), "archive").unwrap();
        let host_config = dir.path().join("host.config");
        std::fs::write(&host_config, "host-config").unwrap();
        let mut executor =
            RootExecutor::new(root.clone(), home, current_id("-u"), current_id("-g"))
                .with_chroot_build_steps(vec![root.join("OTHER")]);
        let host_step = Step::build(
            "host-probe",
            BuildCommand::new_typed(
                "/bin/sh",
                vec![
                    "-c".into(),
                    "pwd; cat \"$1\"; cat \"$2\"".into(),
                    "host-probe".into(),
                    crate::runner::StepText::literal(host_config.display().to_string()),
                    crate::runner::StepText::root_path(
                        crate::runner::PosixPath::new("/OTHER/archive.tar").unwrap(),
                    ),
                ],
            )
            .unwrap(),
        )
        .with_host(true);
        let outcome = executor.run_step(&host_step, None).unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert!(outcome.output.contains("host-config"), "{}", outcome.output);
        assert!(outcome.output.contains("archive"), "{}", outcome.output);
        assert!(
            outcome
                .output
                .contains(&root.canonicalize().unwrap().display().to_string()),
            "{}",
            outcome.output
        );
        // Root-bound declarations on a host step refuse
        // in the executor too, never silently dropped.
        let error = executor
            .run_step(&host_step.with_login_shell(true), None)
            .unwrap_err();
        assert_eq!(error.kind, ExecutorErrorKind::Unsupported);
        assert!(error.message.contains("host"), "{error}");
    }

    #[test]
    fn declared_tar_xattr_ordering_runs_after_a_successful_step() {
        // The executor orders the declared archive
        // below the root after the command succeeds: a
        // malformed archive is an executor error naming
        // the ordering, never a successful outcome, and
        // a failed command leaves the archive untouched.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("OTHER")).unwrap();
        let archive = dir.path().join("OTHER/preinstallimage.tar");
        std::fs::write(&archive, vec![b'x'; 10240]).unwrap();
        let mut executor = executor(dir.path());
        let declare = |program: &str, args: &[&str]| {
            step(program, args).with_normalize_tar_xattrs(
                crate::runner::PosixPath::new("/OTHER/preinstallimage.tar").unwrap(),
            )
        };
        let outcome = executor
            .run_step(&declare("/bin/sh", &["-c", "exit 1"]), None)
            .unwrap();
        assert_eq!(outcome.exit_code, Some(1));
        assert_eq!(std::fs::read(&archive).unwrap(), vec![b'x'; 10240]);
        let error = executor
            .run_step(&declare("/bin/sh", &["-c", "exit 0"]), None)
            .unwrap_err();
        assert!(error.message.contains("tar xattr ordering"), "{error}");
        // The declaration is root-bound: a host step
        // carrying it refuses in the executor backstop,
        // never honoured below the root.
        let error = executor
            .run_step(&declare("/bin/sh", &["-c", "exit 0"]).with_host(true), None)
            .unwrap_err();
        assert_eq!(error.kind, ExecutorErrorKind::Unsupported);
        assert!(error.message.contains("host"), "{error}");
        // A chrooted build step mounts proc/sys and the
        // device nodes into the root, so a declared
        // archive under one of those mounts names a
        // different file than the plain file below the
        // root the executor would sort; it refuses
        // before the step runs.
        let mut chrooted = executor.with_chroot_build_steps(vec![dir.path().join("OTHER")]);
        for archive in [
            "/proc/preinstallimage.tar",
            "/sys/preinstallimage.tar",
            "/dev/null",
        ] {
            let step = step("/bin/sh", &["-c", "exit 0"])
                .with_normalize_tar_xattrs(crate::runner::PosixPath::new(archive).unwrap());
            let error = chrooted.run_step(&step, None).unwrap_err();
            assert_eq!(error.kind, ExecutorErrorKind::Unsupported);
            assert!(error.message.contains("shadow"), "{archive}: {error}");
        }
    }

    #[test]
    fn login_shell_step_refuses_without_chroot() {
        // Without the chroot a login shell would source the
        // host profile; the step refuses instead of running
        // under host build policy.
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let error = executor
            .run_step(&step("true", &[]).with_login_shell(true), None)
            .unwrap_err();
        assert_eq!(error.kind, ExecutorErrorKind::Unsupported);
        assert!(error.message.contains("login shell"), "{error}");
    }

    #[test]
    fn ownership_walk_refuses_mount_crossings() {
        // A mounted subtree under the tree (same-device bind
        // mount included: the device number does not change)
        // refuses before any chown; the tree root itself may
        // be a mount point.
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("top");
        std::fs::create_dir_all(tree.join("mounted/inner")).unwrap();
        std::fs::write(tree.join("file"), "x").unwrap();
        let mounts: std::collections::BTreeSet<PathBuf> =
            [tree.join("mounted").canonicalize().unwrap()].into();
        let mut entries = Vec::new();
        let error = collect_ownership_tree(&tree, &mounts, &mut entries).unwrap_err();
        assert!(error.message.contains("mount crossing"), "{error}");
        // A bind-mounted regular file crosses too.
        let mounts: std::collections::BTreeSet<PathBuf> =
            [tree.join("file").canonicalize().unwrap()].into();
        let mut entries = Vec::new();
        let error = collect_ownership_tree(&tree, &mounts, &mut entries).unwrap_err();
        assert!(error.message.contains("mount crossing"), "{error}");
        // A subdir bind-mounted to the tree root is a
        // crossing, not the root itself.
        let mounts: std::collections::BTreeSet<PathBuf> = [
            tree.join("mounted").canonicalize().unwrap(),
            tree.canonicalize().unwrap(),
        ]
        .into();
        let mut entries = Vec::new();
        assert!(collect_ownership_tree(&tree, &mounts, &mut entries).is_err());
        // Root-as-mount is the intended tree, not a crossing.
        let mounts: std::collections::BTreeSet<PathBuf> = [tree.canonicalize().unwrap()].into();
        let mut entries = Vec::new();
        collect_ownership_tree(&tree, &mounts, &mut entries).unwrap();
        assert!(entries.contains(&tree.join("file")));
    }

    #[test]
    fn dev_placeholder_hard_link_outside_root_refuses() {
        // A reused root's plain /dev placeholder can share
        // an inode with a file outside the root; truncating
        // or chmodding it would modify the external file.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("dev")).unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "keep").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::hard_link(&outside, root.join("dev/null")).unwrap();
        let error = prepare_dev_proc_sys(&root).unwrap_err();
        assert!(error.contains("hard link"), "{error}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // A private placeholder still truncates and chmods.
        std::fs::remove_file(root.join("dev/null")).unwrap();
        std::fs::write(root.join("dev/null"), "stale").unwrap();
        prepare_dev_proc_sys(&root).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("dev/null")).unwrap(), "");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pseudo_fs_bind_fallback_only_on_permission_refusal() {
        // Rootless container shape: fresh procfs/sysfs is
        // refused EACCES while binding the container's own
        // /proc or /sys is allowed. Only that permission
        // refusal may fall back; any other fresh-mount
        // failure, or a denied bind, refuses the step
        // instead of running it without /proc or /sys.
        use nix::errno::Errno;
        use std::cell::Cell;
        for refused in [Errno::EACCES, Errno::EPERM] {
            let bound = Cell::new(false);
            pseudo_fs_outcome(Err(refused), || {
                bound.set(true);
                Ok::<(), Errno>(())
            })
            .unwrap();
            assert!(bound.get());
            let error = pseudo_fs_outcome(Err(refused), || Err(Errno::EINVAL)).unwrap_err();
            assert_eq!(error, (refused, Some(Errno::EINVAL)));
        }
        for refused in [Errno::EINVAL, Errno::ENOENT, Errno::ENOMEM] {
            let bound = Cell::new(false);
            let error = pseudo_fs_outcome(Err(refused), || {
                bound.set(true);
                Ok::<(), Errno>(())
            })
            .unwrap_err();
            assert_eq!(error, (refused, None));
            assert!(!bound.get());
        }
        let bound = Cell::new(false);
        pseudo_fs_outcome(Ok(()), || {
            bound.set(true);
            Ok::<(), Errno>(())
        })
        .unwrap();
        assert!(!bound.get());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bind_flag_mapping_and_verification_fail_closed() {
        // Each restrictive mount flag maps to its own
        // statvfs counterpart, missing one of several
        // fails, and a requirement this helper cannot
        // verify (unmapped bit, or nothing) refuses
        // instead of passing on the checked subset. A
        // target that cannot be measured at all refuses
        // as a failed verification naming the target.
        use nix::mount::MsFlags;
        use rustix::fs::StatVfsMountFlags;
        for (mount_flag, vfs_flag) in [
            (MsFlags::MS_RDONLY, StatVfsMountFlags::RDONLY),
            (MsFlags::MS_NOSUID, StatVfsMountFlags::NOSUID),
            (MsFlags::MS_NODEV, StatVfsMountFlags::NODEV),
            (MsFlags::MS_NOEXEC, StatVfsMountFlags::NOEXEC),
        ] {
            assert_eq!(required_statvfs_flags(mount_flag), Some(vfs_flag));
        }
        let required = required_statvfs_flags(
            MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        )
        .unwrap();
        let top = PathBuf::from("/root/sys");
        let measured = |actual| MeasuredMount {
            id: 1,
            mountpoint: top.clone(),
            top: true,
            actual,
        };
        let all = StatVfsMountFlags::RDONLY
            | StatVfsMountFlags::NOSUID
            | StatVfsMountFlags::NODEV
            | StatVfsMountFlags::NOEXEC;
        assert!(unacceptable_mounts(&[measured(Ok(all))], required).is_empty());
        // The top mount is never masked: losing any
        // one flag, nodev and noexec included, is
        // unacceptable even in the read-only, nosuid
        // shape a masked submount stands in.
        for dropped in [
            StatVfsMountFlags::RDONLY,
            StatVfsMountFlags::NOSUID,
            StatVfsMountFlags::NODEV,
            StatVfsMountFlags::NOEXEC,
        ] {
            assert_eq!(
                unacceptable_mounts(&[measured(Ok(all - dropped))], required),
                vec![top.clone()]
            );
        }
        assert_eq!(
            unacceptable_mounts(
                &[measured(Ok(
                    StatVfsMountFlags::RDONLY | StatVfsMountFlags::NOSUID
                ))],
                required
            ),
            vec![top.clone()]
        );
        // The same shape below the top is the masked
        // submount and stands; losing read-only or
        // nosuid below the top is never masked.
        let submount = |actual| MeasuredMount {
            id: 2,
            mountpoint: PathBuf::from("/root/sys/firmware"),
            top: false,
            actual,
        };
        assert!(
            unacceptable_mounts(
                &[submount(Ok(
                    StatVfsMountFlags::RDONLY | StatVfsMountFlags::NOSUID
                ))],
                required
            )
            .is_empty()
        );
        for dropped in [StatVfsMountFlags::RDONLY, StatVfsMountFlags::NOSUID] {
            assert_eq!(
                unacceptable_mounts(&[submount(Ok(all - dropped))], required),
                vec![PathBuf::from("/root/sys/firmware")]
            );
        }
        // Every preserved flag remounts as itself, so
        // no atime mode, sync, or mandlock is cleared
        // or swapped for another flag.
        for (mount_flag, vfs_flag) in [
            (MsFlags::MS_NOATIME, StatVfsMountFlags::NOATIME),
            (MsFlags::MS_NODIRATIME, StatVfsMountFlags::NODIRATIME),
            (MsFlags::MS_RELATIME, StatVfsMountFlags::RELATIME),
            (MsFlags::MS_SYNCHRONOUS, StatVfsMountFlags::SYNCHRONOUS),
            (MsFlags::MS_MANDLOCK, StatVfsMountFlags::MANDLOCK),
        ] {
            assert_eq!(remount_flags(MsFlags::empty(), vfs_flag), mount_flag);
        }
        // An unreadable mount is not measured-but-
        // missing: it keeps its statvfs error and is
        // reported as unreadable, on either pass.
        let unreadable = measured(Err(rustix::io::Errno::ACCESS));
        assert!(
            unacceptable_mounts(&[measured(Err(rustix::io::Errno::ACCESS))], required).is_empty()
        );
        assert_eq!(
            unreadable_mount(&[unreadable]),
            Some(BindFlagsError::Unreadable {
                mountpoint: top.clone(),
                error: rustix::io::Errno::ACCESS,
            })
        );
        assert_eq!(unreadable_mount(&[measured(Ok(all))]), None);
        assert_eq!(required_statvfs_flags(MsFlags::empty()), None);
        assert_eq!(
            required_statvfs_flags(MsFlags::MS_NOSUID | MsFlags::MS_BIND),
            None
        );
        // The enumeration failure itself: a verifiable
        // requirement on a missing child of a real
        // directory cannot be enumerated, and the
        // underlying cause is kept, not flattened.
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        match ensure_bind_flags(&missing, MsFlags::MS_NOSUID, false) {
            Err(BindFlagsError::EnumerationFailed { mountpoint, error }) => {
                assert_eq!(mountpoint, missing);
                assert!(!error.is_empty(), "enumeration cause kept");
            }
            other => panic!("expected enumeration failure, got {other:?}"),
        }
        // An injected measurement error on either
        // pass refuses as unreadable with its error,
        // distinct from flags measured and missing
        // after remounting.
        let measured_ok = |actual| {
            vec![MeasuredMount {
                id: 1,
                mountpoint: top.clone(),
                top: true,
                actual,
            }]
        };
        for pass in [0, 1] {
            let mut calls = 0;
            let result = ensure_bind_flags_with(
                &top,
                MsFlags::MS_NOSUID,
                || {
                    calls += 1;
                    if calls - 1 == pass {
                        Ok(measured_ok(Err(rustix::io::Errno::IO)))
                    } else {
                        Ok(measured_ok(Ok(StatVfsMountFlags::NOSUID)))
                    }
                },
                |_, _| Ok(()),
            );
            assert_eq!(
                result,
                Err(BindFlagsError::Unreadable {
                    mountpoint: top.clone(),
                    error: rustix::io::Errno::IO,
                }),
                "pass {pass}"
            );
        }
        // Measured but still missing after the
        // remount is its own refusal.
        let result = ensure_bind_flags_with(
            &top,
            MsFlags::MS_NOSUID,
            || Ok(measured_ok(Ok(StatVfsMountFlags::empty()))),
            |_, _| Ok(()),
        );
        assert_eq!(
            result,
            Err(BindFlagsError::VerificationFailed {
                mountpoint: top.clone(),
                reason: "the restrictive flags are still missing after remounting",
            })
        );
        assert_eq!(
            ensure_bind_flags(
                Path::new("/nonexistent-buildcrab-target"),
                MsFlags::MS_NOSUID | MsFlags::MS_BIND,
                false,
            ),
            Err(BindFlagsError::VerificationFailed {
                mountpoint: PathBuf::from("/nonexistent-buildcrab-target"),
                reason: "the required flags cannot be verified",
            })
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recursive_bind_tree_verifies_every_submount() {
        // The bind is recursive, so acceptance covers
        // the whole imported tree: a read-only top
        // mount over a read-write cgroup submount is
        // not verified, while a masked read-only
        // submount under a read-write procfs
        // requirement is stricter than required and
        // passes. The tree is the descendant mounts by
        // parent id, so a covered mount sharing the
        // path prefix is not measured through the
        // covering mount. Stacked mount points, a
        // missing top mount, and a tree that changed
        // shape during verification cannot be verified.
        use nix::mount::MsFlags;
        use rustix::fs::StatVfsMountFlags;
        let text = "\
1 0 0:1 / /root/sys rw,nosuid,nodev,noexec - sysfs sysfs ro\n\
2 1 0:2 / /root/sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup rw\n\
3 0 0:3 / /root/proc rw,nosuid,nodev,noexec - proc proc rw\n\
4 3 0:4 /null /root/proc/kcore ro,nosuid,nodev,noexec - devtmpfs devtmpfs rw\n\
5 0 0:5 / /elsewhere rw - tmpfs tmpfs rw\n\
6 5 0:6 / /root/sys/planted rw - tmpfs tmpfs rw\n";
        let sys_points = mount_tree(text, Path::new("/root/sys"), true).unwrap();
        assert_eq!(
            sys_points,
            [
                (2, PathBuf::from("/root/sys/fs/cgroup"), false),
                (1, PathBuf::from("/root/sys"), true)
            ]
        );
        // A non-recursive bind verifies its target
        // mount alone, never a descendant or a covered
        // mount beside it.
        assert_eq!(
            mount_tree(text, Path::new("/root/sys"), false).unwrap(),
            [(1, PathBuf::from("/root/sys"), true)]
        );
        let sys_required = required_statvfs_flags(
            MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        )
        .unwrap();
        let restrictive =
            StatVfsMountFlags::NOSUID | StatVfsMountFlags::NODEV | StatVfsMountFlags::NOEXEC;
        let measured = |id, mountpoint: &str, top, actual| MeasuredMount {
            id,
            mountpoint: PathBuf::from(mountpoint),
            top,
            actual: Ok(actual),
        };
        let sys_measured = [
            measured(
                1,
                "/root/sys",
                true,
                restrictive | StatVfsMountFlags::RDONLY,
            ),
            measured(2, "/root/sys/fs/cgroup", false, restrictive),
        ];
        assert_eq!(
            unacceptable_mounts(&sys_measured, sys_required),
            [PathBuf::from("/root/sys/fs/cgroup")]
        );
        let proc_required =
            required_statvfs_flags(MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC)
                .unwrap();
        assert!(
            unacceptable_mounts(
                &[
                    measured(3, "/root/proc", true, restrictive),
                    // The masked shape the runtime makes:
                    // read-only and nosuid, no nodev or
                    // noexec, and locked against remount.
                    measured(
                        4,
                        "/root/proc/kcore",
                        false,
                        StatVfsMountFlags::RDONLY | StatVfsMountFlags::NOSUID
                    ),
                ],
                proc_required,
            )
            .is_empty()
        );
        // Remounting the masked submount preserves its
        // read-only and atime mode instead of clearing
        // either.
        assert_eq!(
            remount_flags(
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
                restrictive | StatVfsMountFlags::RDONLY | StatVfsMountFlags::NOATIME,
            ),
            MsFlags::MS_RDONLY
                | MsFlags::MS_NOSUID
                | MsFlags::MS_NODEV
                | MsFlags::MS_NOEXEC
                | MsFlags::MS_NOATIME
        );
        // The tree shape is pinned across the remount:
        // a swapped mount id or a vanished mount is a
        // different tree, not a verified one.
        assert!(mount_tree_unchanged(&sys_measured, &sys_measured));
        // Listing order is not tree shape.
        let reordered = [
            measured(2, "/root/sys/fs/cgroup", false, restrictive),
            measured(
                1,
                "/root/sys",
                true,
                restrictive | StatVfsMountFlags::RDONLY,
            ),
        ];
        assert!(mount_tree_unchanged(&sys_measured, &reordered));
        let swapped = [
            measured(
                1,
                "/root/sys",
                true,
                restrictive | StatVfsMountFlags::RDONLY,
            ),
            measured(9, "/root/sys/fs/cgroup", false, restrictive),
        ];
        assert!(!mount_tree_unchanged(&sys_measured, &swapped));
        assert!(!mount_tree_unchanged(&sys_measured, &sys_measured[..1]));
        let stacked = "\
1 0 0:1 / /root/sys ro - sysfs sysfs ro\n\
2 1 0:2 / /root/sys rw - tmpfs tmpfs rw\n";
        let cannot_enumerate = |target: &str| {
            Err(BindFlagsError::VerificationFailed {
                mountpoint: PathBuf::from(target),
                reason: "the mount tree cannot be enumerated",
            })
        };
        assert_eq!(
            mount_tree(stacked, Path::new("/root/sys"), true),
            cannot_enumerate("/root/sys")
        );
        assert_eq!(
            mount_tree(text, Path::new("/root/missing"), true),
            cannot_enumerate("/root/missing")
        );
        // A malformed table keeps its parse cause.
        match mount_tree("garbage\n", Path::new("/root/sys"), true) {
            Err(BindFlagsError::EnumerationFailed { mountpoint, error }) => {
                assert_eq!(mountpoint, PathBuf::from("/root/sys"));
                assert!(error.contains("garbage"), "{error}");
            }
            other => panic!("expected enumeration failure, got {other:?}"),
        }
        // A descendant mount point outside the target
        // cannot be measured through its path as part
        // of this tree.
        let escaped = "\
1 0 0:1 / /root/sys ro - sysfs sysfs ro\n\
2 1 0:2 / /elsewhere rw - tmpfs tmpfs rw\n";
        assert_eq!(
            mount_tree(escaped, Path::new("/root/sys"), true),
            cannot_enumerate("/root/sys")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pseudo_fs_wiring_binds_recursively_with_restrictive_flags() {
        // The fallback wiring itself: procfs and sysfs
        // bind the container's own tree recursively,
        // sysfs read-only, both nosuid/nodev/noexec.
        use nix::mount::MsFlags;
        let [proc_mount, sys_mount] = pseudo_fs_mounts(Path::new("/root"));
        assert_eq!(proc_mount.source, Path::new("/proc"));
        assert_eq!(proc_mount.target, Path::new("/root/proc"));
        assert_eq!(
            proc_mount.flags,
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC
        );
        assert!(proc_mount.recursive);
        assert_eq!(sys_mount.source, Path::new("/sys"));
        assert_eq!(sys_mount.target, Path::new("/root/sys"));
        assert_eq!(
            sys_mount.flags,
            MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC
        );
        assert!(sys_mount.recursive);
        // A failed verification is its own outcome,
        // never a synthesized syscall error.
        let verification_failed = BindFlagsError::VerificationFailed {
            mountpoint: PathBuf::from("/root/sys/fs/cgroup"),
            reason: "the restrictive flags are still missing after remounting",
        };
        assert_ne!(
            verification_failed,
            BindFlagsError::Bind(nix::errno::Errno::EPERM)
        );
        assert_ne!(
            verification_failed,
            BindFlagsError::Remount {
                mountpoint: PathBuf::from("/root/sys/fs/cgroup"),
                error: nix::errno::Errno::EPERM,
            }
        );
    }

    #[test]
    fn ownership_handover_refuses_unaccounted_hard_links() {
        // chown changes every name for the inode: a file in
        // the ownership tree hard-linked outside it refuses
        // before any chown; links all inside the tree pass.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let home = root.join("home/abuild");
        let topdir = root.join("top");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&topdir).unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "keep").unwrap();
        std::fs::hard_link(&outside, topdir.join("file")).unwrap();
        let mut executor = RootExecutor::new(
            root.clone(),
            home.clone(),
            current_id("-u"),
            current_id("-g"),
        )
        .with_chroot_build_steps(vec![topdir.clone()]);
        let error = executor.run_step(&step("true", &[]), None).unwrap_err();
        assert!(error.message.contains("hard link"), "{error}");
        // Both links inside the approved tree: accounted.
        std::fs::remove_file(topdir.join("file")).unwrap();
        std::fs::write(topdir.join("file"), "x").unwrap();
        std::fs::hard_link(topdir.join("file"), topdir.join("alias")).unwrap();
        let mut executor = RootExecutor::new(
            root.clone(),
            home.clone(),
            current_id("-u"),
            current_id("-g"),
        )
        .with_chroot_build_steps(vec![topdir.clone()]);
        let outcome = executor.run_step(&step("true", &[]), None);
        if let Err(error) = &outcome {
            assert!(!error.message.contains("ownership"), "{error}");
        }
    }

    #[test]
    fn build_ownership_handover_refuses_symlink_and_missing_topdir() {
        // The hand-over names its topdir, refuses a symlinked
        // or missing tree instead of silently skipping it, and
        // runs once: a symlink planted by the first build step
        // does not re-trigger the walk.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let home = root.join("home/abuild");
        let topdir = root.join("top");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&topdir).unwrap();
        std::fs::write(topdir.join("file"), "x").unwrap();
        let mut executor = RootExecutor::new(
            root.clone(),
            home.clone(),
            current_id("-u"),
            current_id("-g"),
        )
        .with_chroot_build_steps(vec![topdir.clone()]);
        // Chroot steps cannot run in the test root; the
        // hand-over runs first, so a shape refusal surfaces
        // before any chroot attempt. A sound tree passes the
        // hand-over and fails only at the chroot/identity
        // stage, never with an ownership error.
        let outcome = executor.run_step(&step("true", &[]), None);
        if let Err(error) = &outcome {
            assert!(!error.message.contains("ownership"), "{error}");
        }
        // The hand-over runs once: removing the topdir after a
        // successful hand-over does not re-trigger it.
        std::fs::remove_dir_all(&topdir).unwrap();
        let outcome = executor.run_step(&step("true", &[]), None);
        if let Err(error) = &outcome {
            assert!(!error.message.contains("ownership"), "{error}");
        }
        std::fs::create_dir_all(&topdir).unwrap();
        // Missing topdir refuses naming ownership. The failure
        // does not mark the hand-over prepared: the next step
        // retries it, refuses the symlinked topdir planted
        // meanwhile, and passes once a sound tree is in place.
        let missing = root.join("missing-top");
        let mut executor = RootExecutor::new(
            root.clone(),
            home.clone(),
            current_id("-u"),
            current_id("-g"),
        )
        .with_chroot_build_steps(vec![missing.clone()]);
        let error = executor.run_step(&step("true", &[]), None).unwrap_err();
        assert!(error.message.contains("ownership"), "{error}");
        let elsewhere_top = dir.path().join("elsewhere-top");
        std::fs::create_dir_all(&elsewhere_top).unwrap();
        std::os::unix::fs::symlink(&elsewhere_top, &missing).unwrap();
        let error = executor.run_step(&step("true", &[]), None).unwrap_err();
        assert!(error.message.contains("ownership"), "{error}");
        std::fs::remove_file(&missing).unwrap();
        std::fs::create_dir_all(&missing).unwrap();
        let outcome = executor.run_step(&step("true", &[]), None);
        if let Err(error) = &outcome {
            assert!(!error.message.contains("ownership"), "{error}");
        }
        // Symlinked home refuses naming ownership; the target
        // is never chowned through the link.
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::remove_dir_all(&home).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &home).unwrap();
        let mut executor =
            RootExecutor::new(root.clone(), home, current_id("-u"), current_id("-g"))
                .with_chroot_build_steps(vec![topdir]);
        let error = executor.run_step(&step("true", &[]), None).unwrap_err();
        assert!(error.message.contains("ownership"), "{error}");
    }

    #[test]
    fn build_ownership_handover_refuses_intermediate_symlinks() {
        // Install scriptlets run before the first build step
        // and can plant intermediate symlinks: usr -> elsewhere
        // must not redirect the topdir chown, a dev/null link
        // must not redirect the chmod, and a proc link must
        // not redirect proc preparation, all out of the root.
        use std::os::unix::fs::PermissionsExt;
        let sound = |dir: &std::path::Path| {
            let root = dir.join("root");
            std::fs::create_dir_all(root.join("home/abuild")).unwrap();
            std::fs::create_dir_all(root.join("usr/src/packages")).unwrap();
            root
        };
        let executor_for = |root: &std::path::Path| {
            RootExecutor::new(
                root.to_owned(),
                root.join("home/abuild"),
                current_id("-u"),
                current_id("-g"),
            )
            .with_chroot_build_steps(vec![root.join("usr/src/packages")])
        };

        let dir = tempfile::tempdir().unwrap();
        let root = sound(dir.path());
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("src/packages")).unwrap();
        std::fs::remove_dir_all(root.join("usr")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("usr")).unwrap();
        let error = executor_for(&root)
            .run_step(&step("true", &[]), None)
            .unwrap_err();
        assert!(error.message.contains("symlink"), "{error}");

        let dir = tempfile::tempdir().unwrap();
        let root = sound(dir.path());
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "keep").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::create_dir_all(root.join("dev")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("dev/null")).unwrap();
        let error = executor_for(&root)
            .run_step(&step("true", &[]), None)
            .unwrap_err();
        assert!(error.message.contains("symlink"), "{error}");
        assert_eq!(
            std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let dir = tempfile::tempdir().unwrap();
        let root = sound(dir.path());
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("proc")).unwrap();
        let error = executor_for(&root)
            .run_step(&step("true", &[]), None)
            .unwrap_err();
        assert!(error.message.contains("symlink"), "{error}");
        assert!(!elsewhere.join("self").exists());
    }

    #[test]
    fn runs_step_in_explicit_workdir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("home/abuild/src")).unwrap();
        let mut executor = executor(dir.path());
        let step = step("sh", &["-c", "pwd"])
            .with_workdir(crate::runner::PosixPath::new("/home/abuild/src").unwrap());
        let outcome = executor.run_step(&step, None).unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(
            outcome.output.contains(
                &dir.path()
                    .join("home/abuild/src")
                    .canonicalize()
                    .unwrap()
                    .display()
                    .to_string()
            ),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn nonzero_exit_is_an_outcome_not_an_executor_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(&step("sh", &["-c", "exit 7"]), None)
            .unwrap();
        assert_eq!(outcome.exit_code, Some(7));
        assert!(!outcome.timed_out);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn own_cgroup_dir_parses_unified_line_only() {
        let unified = "36 25 0:32 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup rw\n";
        assert_eq!(
            own_cgroup_dirs("0::/kubepods.slice/pod123\n", unified),
            vec![PathBuf::from("/sys/fs/cgroup/kubepods.slice/pod123")]
        );
        assert_eq!(
            own_cgroup_dirs("0::/\n", unified),
            vec![PathBuf::from("/sys/fs/cgroup")]
        );
        // Hybrid host: v2 mounted at unified beside v1
        // hierarchies; the 0:: path resolves under it.
        let hybrid = "30 25 0:27 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n\
                      31 25 0:28 / /sys/fs/cgroup/unified rw - cgroup2 cgroup rw\n";
        assert_eq!(
            own_cgroup_dirs("0::/pod123\n", hybrid),
            vec![PathBuf::from("/sys/fs/cgroup/unified/pod123")]
        );
        // A mount rooted at a subtree: the engine path
        // resolves relative to that root, and the longest
        // matching root wins over the hierarchy mount.
        let subtree = "36 25 0:32 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n\
                       37 36 0:32 /kubepods.slice /run/delegated rw - cgroup2 cgroup rw\n";
        assert_eq!(
            own_cgroup_dirs("0::/kubepods.slice/pod123\n", subtree),
            vec![
                PathBuf::from("/run/delegated/pod123"),
                PathBuf::from("/sys/fs/cgroup/kubepods.slice/pod123")
            ]
        );
        // A mount whose root does not contain the engine
        // cgroup never names it; sibling prefixes do not
        // match on a partial component.
        let only_subtree = "37 36 0:32 /kubepods.slice /run/delegated rw - cgroup2 cgroup rw\n";
        assert_eq!(
            own_cgroup_dirs("0::/other/pod\n", only_subtree),
            Vec::<PathBuf>::new()
        );
        assert_eq!(
            own_cgroup_dirs("0::/kubepods.slice2/pod\n", subtree),
            vec![PathBuf::from("/sys/fs/cgroup/kubepods.slice2/pod")]
        );
        // A read-only runtime mount listed first does not
        // shadow the writable delegated mount at the same
        // root (private cgroupns Pod shape), and a
        // read-only subtree mount does not outrank the
        // writable hierarchy mount for creation order
        // beyond its root length: candidates carry both,
        // writable first at equal root.
        let ro_first = "36 25 0:32 / /sys/fs/cgroup ro,nosuid - cgroup2 cgroup ro\n\
                        37 25 0:32 / /run/delegated rw - cgroup2 cgroup rw\n";
        assert_eq!(
            own_cgroup_dirs("0::/\n", ro_first),
            vec![
                PathBuf::from("/run/delegated"),
                PathBuf::from("/sys/fs/cgroup")
            ]
        );
        let ro_subtree = "36 25 0:32 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n\
                          37 36 0:32 /kubepods.slice /run/ro-subtree ro - cgroup2 cgroup ro\n";
        assert_eq!(
            own_cgroup_dirs("0::/kubepods.slice/pod123\n", ro_subtree),
            vec![
                PathBuf::from("/run/ro-subtree/pod123"),
                PathBuf::from("/sys/fs/cgroup/kubepods.slice/pod123")
            ]
        );
        // Octal escapes in root and mount point resolve.
        let escaped = "36 25 0:32 /my\\040slice /run/my\\040mount rw - cgroup2 cgroup rw\n";
        assert_eq!(
            own_cgroup_dirs("0::/my slice/pod\n", escaped),
            vec![PathBuf::from("/run/my mount/pod")]
        );
        // v1 hierarchies, traversal and a missing cgroup2
        // mount never name a subtree.
        assert_eq!(
            own_cgroup_dirs("12:memory:/pod\n", unified),
            Vec::<PathBuf>::new()
        );
        assert_eq!(
            own_cgroup_dirs("0::/../etc\n", unified),
            Vec::<PathBuf>::new()
        );
        assert_eq!(own_cgroup_dirs("", unified), Vec::<PathBuf>::new());
        assert_eq!(own_cgroup_dirs("0::/pod\n", ""), Vec::<PathBuf>::new());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn step_cgroup_kill_writes_cgroup_kill() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cgroup.kill"), "").unwrap();
        std::fs::write(dir.path().join("cgroup.events"), "populated 0\n").unwrap();
        let cgroup = StepCgroup {
            dir: dir.path().to_owned(),
            finished: false,
        };
        cgroup.kill();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cgroup.kill")).unwrap(),
            "1"
        );
        // finish kills again and tries removal; a fake
        // directory with files cannot be removed the way
        // a real cgroup directory can.
        cgroup.finish();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn step_cgroup_drop_waits_for_empty() {
        // Early returns drop the cgroup without an explicit
        // finish: the drop runs the same bounded
        // empty-and-remove, waiting while populated instead
        // of removing (and failing) immediately.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cgroup.kill"), "").unwrap();
        std::fs::write(
            dir.path().join("cgroup.events"),
            "populated 1
",
        )
        .unwrap();
        let events = dir.path().join("cgroup.events");
        let flip = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            std::fs::write(
                events,
                "populated 0
",
            )
            .unwrap();
        });
        let cgroup = StepCgroup {
            dir: dir.path().to_owned(),
            finished: false,
        };
        let started = Instant::now();
        drop(cgroup);
        assert!(started.elapsed() >= Duration::from_millis(150));
        flip.join().unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cgroup.kill")).unwrap(),
            "1"
        );
    }

    #[test]
    fn timeout_kills_the_step() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "sleep 30"]),
                Some(Duration::from_millis(100)),
            )
            .unwrap();
        assert!(outcome.timed_out);
    }

    #[test]
    fn timeout_kills_grandchildren_holding_pipes() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let started = Instant::now();
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "sleep 30 & echo started; wait"]),
                Some(Duration::from_secs(2)),
            )
            .unwrap();
        assert!(outcome.timed_out);
        assert!(outcome.output.contains("started"), "{}", outcome.output);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "grandchild held the pipes for {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn background_grandchild_does_not_hang_the_step() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let started = Instant::now();
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "sleep 30 & echo done"]),
                Some(Duration::from_secs(20)),
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.output.contains("done"), "{}", outcome.output);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "background grandchild hung the join for {:?}",
            started.elapsed()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plain_step_overdue_reader_reports_no_spool_error() {
        // A setsid grandchild holds stdout past the
        // reader bounds: the truncation diagnostic lands
        // in the step log, and with no declared capture
        // there is no spool to report partial.
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "setsid sleep 8 & echo done"]),
                Some(Duration::from_secs(20)),
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(
            outcome.output.contains("held the pipe"),
            "{}",
            outcome.output
        );
        assert_eq!(outcome.spool_error, None, "{outcome:?}");
    }

    #[cfg(unix)]
    #[test]
    fn mount_root_preparation_refuses_symlinked_dev_proc_or_sys() {
        // The --mount-root helper mounts proc/sys/dev into
        // the root; a symlinked dev, proc, or sys planted in
        // the root must refuse before any mount redirects out
        // of it.
        for name in ["dev", "proc", "sys"] {
            let dir = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), dir.path().join(name)).unwrap();
            let error = prepare_dev_proc_sys(dir.path()).unwrap_err();
            assert!(error.contains(name), "{name}: {error}");
        }
        let dir = tempfile::tempdir().unwrap();
        prepare_dev_proc_sys(dir.path()).unwrap();
        assert!(dir.path().join("dev/null").exists());
        assert!(dir.path().join("proc").is_dir());
        assert!(dir.path().join("sys").is_dir());
    }

    #[test]
    fn ownership_handover_refuses_root_and_system_trees() {
        // The recursive hand-over must never chown the root
        // itself or a system-tree ancestor, whatever tree or
        // home the caller named: `usr` would make the whole
        // system tree build-user-owned. Dedicated directories
        // below the system tree (the OBS topdir) pass the
        // shape check.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let home = root.join("home/abuild");
        std::fs::create_dir_all(&home).unwrap();
        for tree in [
            root.clone(),
            root.join("usr"),
            root.join("etc"),
            root.join("home"),
            root.join("usr/src"),
        ] {
            std::fs::create_dir_all(&tree).unwrap();
            let mut executor = RootExecutor::new(
                root.clone(),
                home.clone(),
                current_id("-u"),
                current_id("-g"),
            )
            .with_chroot_build_steps(vec![tree.clone()]);
            let error = executor.run_step(&step("true", &[]), None).unwrap_err();
            assert!(
                error.message.contains("system-tree ancestor"),
                "{}: {error}",
                tree.display()
            );
        }
        // A system-ancestor home refuses the same way.
        let topdir = root.join("usr/src/packages");
        std::fs::create_dir_all(&topdir).unwrap();
        let mut executor = RootExecutor::new(
            root.clone(),
            root.join("home"),
            current_id("-u"),
            current_id("-g"),
        )
        .with_chroot_build_steps(vec![topdir.clone()]);
        let error = executor.run_step(&step("true", &[]), None).unwrap_err();
        assert!(error.message.contains("system-tree ancestor"), "{error}");
        // The dedicated topdir passes the hand-over shape
        // check; it fails only later, never on ownership.
        let mut executor = RootExecutor::new(root, home, current_id("-u"), current_id("-g"))
            .with_chroot_build_steps(vec![topdir]);
        let outcome = executor.run_step(&step("true", &[]), None);
        if let Err(error) = &outcome {
            assert!(!error.message.contains("ownership"), "{error}");
        }
    }

    #[test]
    fn apply_executor_fields_sets_build_user_and_refuses_limits() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = RootExecutor::new(
            dir.path().to_owned(),
            dir.path().join("home/abuild"),
            1234,
            1235,
        );
        executor
            .apply_executor_fields(&ExecutorFields {
                build_user: Some(crate::contract::BuildUserRef::new(1000, 1001).unwrap()),
                ..ExecutorFields::default()
            })
            .unwrap();
        assert_eq!((executor.build_uid, executor.build_gid), (1000, 1001));
        // A reused executor resets to its construction
        // identity when the next request sets no build
        // user, never keeping the previous request's.
        executor
            .apply_executor_fields(&ExecutorFields::default())
            .unwrap();
        assert_eq!((executor.build_uid, executor.build_gid), (1234, 1235));
        for (fields, name) in [
            (
                ExecutorFields {
                    memory_bytes: std::num::NonZeroU64::new(1 << 30),
                    ..ExecutorFields::default()
                },
                "memory_bytes",
            ),
            (
                ExecutorFields {
                    disk_bytes: std::num::NonZeroU64::new(1 << 31),
                    ..ExecutorFields::default()
                },
                "disk_bytes",
            ),
        ] {
            let error = executor.apply_executor_fields(&fields).unwrap_err();
            assert_eq!(error.kind, ExecutorErrorKind::Unsupported);
            assert!(error.message.contains(name), "{}", error.message);
            assert!(error.message.contains("cannot resize"), "{}", error.message);
        }
    }

    #[test]
    fn home_is_set_for_build_user_steps() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(&step("sh", &["-c", "echo HOME=$HOME"]), None)
            .unwrap();
        assert!(
            outcome.output.contains(&format!(
                "HOME={}",
                dir.path().join("home/abuild").display()
            )),
            "{}",
            outcome.output
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn busy_step_program_retries_until_writer_releases() {
        // A step program another process still holds open for
        // writing (a just-written script whose write fd a
        // forked sibling inherited, an engine binary being
        // replaced) refuses exec with ExecutableFileBusy
        // transiently. The deployment executor retries the
        // spawn bounded, like the core system executor,
        // instead of failing the build on the race.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("busy-step.sh");
        std::fs::write(&script, "#!/bin/sh\necho busy-step-ran\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(&step(script.to_str().unwrap(), &[]), None)
            .unwrap();
        releaser.join().unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert!(
            outcome.output.contains("busy-step-ran"),
            "{}",
            outcome.output
        );
    }

    /// `exec_retry_busy` resets SIGPIPE to its default
    /// disposition even when the exec fails, which is
    /// process-global: calling it in the test process
    /// leaves every later test writing to a closed pipe
    /// killed by SIGPIPE instead of seeing EPIPE. The
    /// shapes therefore run in a child test process, as
    /// the closed-standard-descriptor shape does.
    /// Returns true in the child, where the assertions
    /// run; the parent spawns the child and checks it.
    #[cfg(target_os = "linux")]
    fn exec_retry_busy_child(test_name: &str) -> bool {
        if std::env::var_os("BUILDCRAB_EXEC_RETRY_CHILD").is_some() {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(test_name)
            .arg("--exact")
            .arg("--test-threads=1")
            .env("BUILDCRAB_EXEC_RETRY_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // libtest exits 0 when `--exact` selects zero
        // tests, so the exit status alone would let a
        // rename silently skip the child assertions: the
        // summary must report the one selected test ran.
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
            "child selected no test: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exec_retry_busy_surfaces_busy_after_bound_and_other_errors_at_once() {
        if !exec_retry_busy_child(
            "executor::tests::\
             exec_retry_busy_surfaces_busy_after_bound_and_other_errors_at_once",
        ) {
            return;
        }
        // The helper's exec cannot succeed in-process, so
        // this pins the two returning shapes: busy held past
        // the bound surfaces as ExecutableFileBusy after it,
        // and a missing program returns at once.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("busy-exec.sh");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .unwrap();
        let started = Instant::now();
        let mut command = Command::new(&script);
        let error = exec_retry_busy(&mut command, Duration::from_millis(600));
        assert_eq!(error.kind(), std::io::ErrorKind::ExecutableFileBusy);
        assert!(
            started.elapsed() >= Duration::from_millis(500),
            "busy exec returned before its bound: {:?}",
            started.elapsed()
        );
        drop(held);
        let started = Instant::now();
        let mut command = Command::new(dir.path().join("missing"));
        let error = exec_retry_busy(&mut command, Duration::from_secs(30));
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "non-busy exec error was retried: {:?}",
            started.elapsed()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn busy_step_spawn_retry_is_clamped_to_step_timeout() {
        // As in the core executor, the deployment spawn
        // retry runs before the wait loop that enforces the
        // deadline, so its bound clamps to the remaining
        // step timeout instead of overrunning it.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("busy-step.sh");
        let marker = dir.path().join("ran");
        std::fs::write(&script, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .unwrap();
        let mut executor = executor(dir.path());
        let started = Instant::now();
        // The step deadline ends the busy retry, so the
        // report is a timeout, not a spawn failure.
        let outcome = executor
            .run_step(
                &step(script.to_str().unwrap(), &[]),
                Some(Duration::from_millis(200)),
            )
            .unwrap();
        assert!(outcome.timed_out, "{outcome:?}");
        assert_eq!(outcome.exit_code, None);
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "busy spawn was not retried up to the step timeout: {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "busy spawn retry overran the step timeout toward the spawn bound: {:?}",
            started.elapsed()
        );
        assert!(!marker.exists(), "busy program started after its deadline");
        // The busy bound expiring alone, well inside the
        // step timeout, stays a spawn failure.
        let started = Instant::now();
        let error = executor
            .run_step(
                &step(script.to_str().unwrap(), &[]),
                Some(Duration::from_secs(30)),
            )
            .unwrap_err();
        assert_eq!(error.kind, crate::install::ExecutorErrorKind::Spawn);
        assert!(
            started.elapsed() >= SPAWN_BUSY_WAIT,
            "busy spawn returned before its bound: {:?}",
            started.elapsed()
        );
        assert!(!marker.exists(), "busy program started after its bound");
        drop(held);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exec_retry_busy_huge_bound_does_not_overflow() {
        if !exec_retry_busy_child("executor::tests::exec_retry_busy_huge_bound_does_not_overflow") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut command = Command::new(dir.path().join("missing"));
        let error = exec_retry_busy(&mut command, Duration::MAX);
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn missing_program_is_a_spawn_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let error = executor
            .run_step(&step("buildcrab-no-such-program", &[]), None)
            .unwrap_err();
        assert_eq!(error.kind, crate::install::ExecutorErrorKind::Spawn);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identity_change_refusal_is_unsupported_and_step_env_stays_off_argv() {
        // The executor side of the identity drop: a differing
        // identity runs through the helper with step env on
        // an inherited descriptor (never in argv, never live
        // in the helper process), and a helper refusal report
        // maps to Unsupported naming the construct, even with
        // an invalid UTF-8 byte in the report (read lossily,
        // never discarded whole).
        // tests/executor_helper.rs covers the
        // real binary's drop, where Cargo builds the
        // matching binary for the test. The fake helper
        // is the feature-gated Rust binary installed
        // under its refuse mode name: it records argv,
        // its own environment, and the carried
        // environment beside itself, then refuses.
        let dir = tempfile::tempdir().unwrap();
        let helper = crate::test_helper::install_fake_helper(
            "buildcrab-core-fake-exec-helper",
            dir.path(),
            "refuse-helper",
        );
        // An identity differing from the test process, so the
        // helper path is taken on every runner.
        let (uid, gid) = (current_id("-u") + 1, current_id("-g") + 1);
        let mut executor = RootExecutor::new(
            dir.path().to_owned(),
            dir.path().join("home/abuild"),
            uid,
            gid,
        )
        .with_helper_program(helper);
        let build_step = step("true", &[]).with_env(std::collections::BTreeMap::from([(
            "LD_PRELOAD".to_owned(),
            "/nonexistent/buildcrab-probe.so".into(),
        )]));
        let error = executor.run_step(&build_step, None).unwrap_err();
        assert_eq!(error.kind, ExecutorErrorKind::Unsupported, "{error}");
        assert!(error.message.contains("setgroups"), "{}", error.message);
        let argv = std::fs::read_to_string(dir.path().join("helper-argv.txt")).unwrap();
        let lines: Vec<&str> = argv.lines().collect();
        assert_eq!(lines[0], EXEC_AS_TOKEN);
        assert_eq!(lines[1], uid.to_string());
        assert_eq!(lines[2], gid.to_string());
        // lines[3] and lines[4] are the report and env
        // descriptor numbers; the env entry itself must
        // not appear in argv.
        let report_fd: i32 = lines[3].parse().expect("report descriptor number");
        let env_fd: i32 = lines[4].parse().expect("env descriptor number");
        assert!(
            report_fd > 2 && env_fd > 2 && report_fd != env_fd,
            "descriptors above the standard three and distinct: {argv}"
        );
        assert!(
            !argv.contains("LD_PRELOAD"),
            "step env leaked into helper argv: {argv}"
        );
        let carried = std::fs::read_to_string(dir.path().join("helper-carried-env.txt")).unwrap();
        assert!(
            carried.contains("LD_PRELOAD=/nonexistent/buildcrab-probe.so"),
            "env entry carried on the descriptor: {carried}"
        );
        assert_eq!(&lines[5..], ["--", "true"]);
        let helper_env = std::fs::read_to_string(dir.path().join("helper-env.txt")).unwrap();
        assert!(
            !helper_env.contains("LD_PRELOAD"),
            "step env was live in the helper: {helper_env}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identity_handoff_descriptors_stay_above_closed_standard() {
        // With all three standard descriptors closed, a
        // plain duplicate of the handoff files would land
        // on 0..=2, which the helper refuses as malformed;
        // the handoff retry must land both inherited
        // descriptors above 2 and distinct. Closing the
        // standard descriptors is process-global, so the
        // shape runs in a child test process reporting
        // through a file opened before the close.
        if let Some(result) = std::env::var_os("BUILDCRAB_CLOSED_STD_CHILD") {
            use std::io::Write as _;
            let mut out = std::fs::OpenOptions::new()
                .append(true)
                .open(&result)
                .unwrap();
            for fd in [0, 1, 2] {
                nix::unistd::close(fd).unwrap();
            }
            let env = vec![(OsString::from("MARKER"), OsString::from("yes"))];
            let (command, mut handoff) =
                crate::image_operation::exec_as_command(Path::new("/bin/true"), 0, 0, &env)
                    .unwrap();
            let args: Vec<String> = command
                .get_args()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            writeln!(out, "{} {}", args[3], args[4]).unwrap();
            handoff.close_inherited();
            drop(handoff);
            // Restore the standard descriptors before
            // returning: the test harness prints its
            // verdict on stdout, and a closed stdout
            // fails the child after the assertion has
            // already passed. Each /dev/null open takes
            // the lowest free descriptor, refilling
            // 0, 1 and 2 in order.
            let _restored: Vec<std::fs::File> = (0..3)
                .map(|_| {
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open("/dev/null")
                        .unwrap()
                })
                .collect();
            // Leaked on purpose: dropping the restored
            // descriptors at return would close the
            // standard three again before the harness
            // prints. The child process exits next.
            std::mem::forget(_restored);
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let result = dir.path().join("fds.txt");
        std::fs::write(&result, "").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(
                "executor::tests::\
                 identity_handoff_descriptors_stay_above_closed_standard",
            )
            .arg("--exact")
            .arg("--test-threads=1")
            .env("BUILDCRAB_CLOSED_STD_CHILD", &result)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let recorded = std::fs::read_to_string(&result).unwrap();
        let fds: Vec<i32> = recorded
            .split_whitespace()
            .map(|fd| fd.parse().expect("descriptor number"))
            .collect();
        assert_eq!(fds.len(), 2, "{recorded}");
        assert!(
            fds[0] > 2 && fds[1] > 2 && fds[0] != fds[1],
            "descriptors above the closed standard three and distinct: {recorded}"
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn identity_change_refuses_unsupported_off_linux() {
        let dir = tempfile::tempdir().unwrap();
        let (uid, gid) = (current_id("-u") + 1, current_id("-g") + 1);
        let mut executor = RootExecutor::new(
            dir.path().to_owned(),
            dir.path().join("home/abuild"),
            uid,
            gid,
        );
        let error = executor
            .run_step(&step("sh", &["-c", "echo step-ran"]), None)
            .unwrap_err();
        assert_eq!(error.kind, ExecutorErrorKind::Unsupported, "{error}");
        assert!(
            error.message.contains("identity switching")
                && error.message.contains("not supported on this platform"),
            "{}",
            error.message
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn exec_helper_token_refuses_off_linux() {
        assert_eq!(run_exec_helper(&[OsString::from(EXEC_AS_TOKEN)]), Some(125));
        assert_eq!(run_exec_helper(&[OsString::from("run")]), None);
    }

    #[test]
    fn root_relative_env_and_argv_resolve_against_root() {
        use std::collections::BTreeMap;

        use crate::runner::{PosixPath, StepText};

        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let step = Step::build(
            "probe",
            BuildCommand::new_typed(
                "sh",
                vec![
                    "-c".into(),
                    StepText::literal_then_root_path(
                        "echo DEST=$DEST; echo ",
                        PosixPath::new("/OTHER").unwrap(),
                    ),
                ],
            )
            .unwrap(),
        )
        .with_env(BTreeMap::from([(
            "DEST".to_owned(),
            StepText::root_path(PosixPath::new("/OTHER").unwrap()),
        )]));
        let outcome = executor.run_step(&step, None).unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        let expected = format!("DEST={}/OTHER", dir.path().display());
        assert!(outcome.output.contains(&expected), "{}", outcome.output);
        assert!(
            outcome
                .output
                .contains(&format!("{}/OTHER", dir.path().display())),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn expansion_unsafe_root_refuses_root_relative_step_before_spawn() {
        use std::collections::BTreeMap;

        use crate::runner::{PosixPath, StepText};

        // The in-root counterpart of an expansion-unsafe
        // mount point: the prepared root directory is the
        // substituted prefix, so a root-relative step refuses
        // before spawn instead of shell-splitting or
        // macro-expanding the resolved path.
        let dir = tempfile::tempdir().unwrap();
        for segment in ["my root", "root%nil", "root:~root"] {
            let root = dir.path().join(segment);
            std::fs::create_dir_all(&root).unwrap();
            let mut executor = executor(&root);
            let root_step = Step::build(
                "probe",
                BuildCommand::new("sh", vec!["-c".into(), "echo ran".into()]).unwrap(),
            )
            .with_env(BTreeMap::from([(
                "DEST".to_owned(),
                StepText::root_path(PosixPath::new("/OTHER").unwrap()),
            )]));
            let error = executor.run_step(&root_step, None).unwrap_err();
            assert_eq!(
                error.kind,
                crate::install::ExecutorErrorKind::Invocation,
                "{segment}"
            );
            assert!(
                error.message.contains("expansion-safe"),
                "{segment}: {}",
                error.message
            );
            // A step carrying no root-relative path is typed
            // argv and runs under the same root.
            let outcome = executor
                .run_step(&step("sh", &["-c", "echo ran"]), None)
                .unwrap();
            assert_eq!(outcome.exit_code, Some(0), "{segment}: {}", outcome.output);
        }
    }

    #[test]
    fn non_utf8_root_refuses_root_relative_step_before_spawn() {
        use std::collections::BTreeMap;
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        use crate::runner::{PosixPath, StepText};

        // The refusal is on the root path value, before spawn;
        // the directory is not created (APFS rejects non-UTF-8
        // names outright).
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(OsStr::from_bytes(b"root-\xff"));
        let mut executor = executor(&root);
        let step = Step::build(
            "probe",
            BuildCommand::new("sh", vec!["-c".into(), "echo ran".into()]).unwrap(),
        )
        .with_env(BTreeMap::from([(
            "DEST".to_owned(),
            StepText::root_path(PosixPath::new("/OTHER").unwrap()),
        )]));
        let error = executor.run_step(&step, None).unwrap_err();
        assert_eq!(error.kind, crate::install::ExecutorErrorKind::Invocation);
        assert!(error.message.contains("UTF-8"), "{}", error.message);
    }

    #[test]
    fn relative_or_empty_root_refuses_root_relative_step_before_spawn() {
        use std::collections::BTreeMap;

        use crate::runner::{PosixPath, StepText};

        // A relative root prefix resolves against the step
        // workdir (`root/SOURCES/root/OTHER`) and an empty one
        // at the filesystem root (`/OTHER`); neither names the
        // prepared root, so the step refuses before spawn.
        for root in ["root", ""] {
            let mut executor = RootExecutor::new(
                PathBuf::from(root),
                PathBuf::from("home/abuild"),
                current_id("-u"),
                current_id("-g"),
            );
            let step = Step::build(
                "probe",
                BuildCommand::new("sh", vec!["-c".into(), "echo ran".into()]).unwrap(),
            )
            .with_workdir(PosixPath::new("/SOURCES").unwrap())
            .with_env(BTreeMap::from([(
                "DEST".to_owned(),
                StepText::root_path(PosixPath::new("/OTHER").unwrap()),
            )]));
            let error = executor.run_step(&step, None).unwrap_err();
            assert_eq!(
                error.kind,
                crate::install::ExecutorErrorKind::Invocation,
                "{root:?}"
            );
            assert!(
                error.message.contains("not absolute"),
                "{root:?}: {}",
                error.message
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn hand_over_preserves_existing_dev_proc_and_sys_modes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (name, mode) in [("dev", 0o700), ("proc", 0o555), ("sys", 0o555)] {
            std::fs::create_dir(root.join(name)).unwrap();
            std::fs::set_permissions(root.join(name), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        prepare_dev_proc_sys(root).unwrap();
        for (name, mode) in [("dev", 0o700), ("proc", 0o555), ("sys", 0o555)] {
            assert_eq!(
                std::fs::metadata(root.join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                mode,
                "{name} must not be widened by hand-over"
            );
        }
    }
}
