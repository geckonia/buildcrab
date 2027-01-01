//! Physical path resolution for overlap and containment decisions.
//!
//! Lexical normalization is not physical: `link/../root` names the
//! parent of the link target, not the lexical parent. Resolution
//! therefore walks components in order, resolving every symlink it
//! meets before applying a later `..`, and only the nonexistent
//! tail is carried lexically (it contains no symlinks by
//! construction, because every existing component was resolved).

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

const MAX_SYMLINK_DEPTH: usize = 40;

/// Resolve `path` to the physical location it names: absolute,
/// with symlinks in the existing prefix resolved and `..` applied
/// to the physical parent. A nonexistent tail is appended to the
/// resolved existing ancestor.
pub fn physical_path(path: &Path) -> io::Result<PathBuf> {
    physical_path_at_depth(path, 0)
}

fn physical_path_at_depth(path: &Path, depth: usize) -> io::Result<PathBuf> {
    if depth > MAX_SYMLINK_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many symlinks resolving path".to_owned(),
        ));
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                current.pop();
            }
            Component::Normal(part) => {
                current.push(part);
                current = resolve_existing_component(current, depth)?;
            }
        }
    }
    if current.as_os_str().is_empty() {
        current.push("/");
    }
    Ok(current)
}

/// Resolve one just-appended component: a symlink is replaced by
/// its physical target (even when dangling), an existing path is
/// canonicalized, and a nonexistent component is carried as-is.
fn resolve_existing_component(current: PathBuf, depth: usize) -> io::Result<PathBuf> {
    // A nonexistent or inaccessible component is carried as-is;
    // only an existing symlink is replaced by its target.
    let metadata = match fs::symlink_metadata(&current) {
        Ok(metadata) => metadata,
        Err(_) => return Ok(current),
    };
    if metadata.file_type().is_symlink() {
        let target = fs::read_link(&current)?;
        let joined = if target.is_absolute() {
            target
        } else {
            current
                .parent()
                .map(|parent| parent.join(&target))
                .unwrap_or(target)
        };
        return physical_path_at_depth(&joined, depth + 1);
    }
    match current.canonicalize() {
        Ok(canonical) => Ok(canonical),
        Err(_) => Ok(current),
    }
}

/// Metadata of `path` as named: the final component is never
/// followed, even when the spelling ends in separators or dot
/// components (`link/`, `link/.`), which make
/// `fs::symlink_metadata` follow a final directory link on
/// Unix. Rebuilding from components drops exactly that
/// trailing spelling; intermediate components keep their
/// physical meaning, so `link/../root` still names the
/// directory beside the link target. Guards that refuse a
/// symlinked named root check through this, never through
/// `fs::symlink_metadata` on the caller's spelling.
pub fn named_symlink_metadata(path: &Path) -> io::Result<fs::Metadata> {
    fs::symlink_metadata(named_path(path))
}

/// `path` rebuilt from its components, dropping a
/// trailing separator or dot spelling (`link/`,
/// `link/.`). Every no-follow open of a named target
/// goes through this spelling: the raw one makes
/// `O_NOFOLLOW | O_DIRECTORY` open a final link's
/// referent on Linux instead of refusing the link, so
/// a metadata check on the named path and an open on
/// the raw path would name different inodes.
fn named_path(path: &Path) -> PathBuf {
    let mut named = PathBuf::new();
    for component in path.components() {
        named.push(component.as_os_str());
    }
    named
}

/// Whether the symlink at `path` resolves to a
/// directory. A dangling link resolves to nothing and
/// reads false; any other resolution failure
/// propagates, so an inaccessible target never reads
/// as a plain not-a-directory verdict.
pub(crate) fn symlink_target_is_dir(path: &Path) -> io::Result<bool> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_dir()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether two physical paths name the same location or one
/// contains the other.
pub(crate) fn overlaps(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

/// Whether `path` is strictly inside `ancestor` (both physical).
pub(crate) fn is_within(path: &Path, ancestor: &Path) -> bool {
    path != ancestor && path.starts_with(ancestor)
}

/// Refuse `path` when an existing ancestor below `root`
/// is a symlink resolving outside `root`: host-side
/// operations against a prepared root must not follow a
/// planted ancestor link out of the root. The final
/// component is not judged here; rename-publish replaces
/// a final link instead of writing through it, and
/// plain-file checks judge a final link on reads.
pub(crate) fn contained_ancestors(root: &Path, path: &Path) -> io::Result<()> {
    if path == root {
        return Ok(());
    }
    let root_physical = physical_path(root)?;
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    let parent_physical = physical_path(parent)?;
    if parent_physical == root_physical || is_within(&parent_physical, &root_physical) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} resolves outside {}; refusing",
                path.display(),
                root.display()
            ),
        ))
    }
}

/// Refuse `path` when it resolves outside `root`,
/// final component included: a directory- or
/// read-intended path whose final component is a
/// symlink out of the root escapes exactly as a
/// symlinked ancestor does, and judging only the
/// parent (as [`contained_ancestors`] does for
/// rename-publish destinations, where a final link is
/// replaced rather than followed) would follow it.
/// A final link resolving inside the root, a
/// nonexistent tail below contained ancestors, and
/// the root itself pass.
pub(crate) fn contained_path(root: &Path, path: &Path) -> io::Result<()> {
    contained_ancestors(root, path)?;
    if path == root {
        return Ok(());
    }
    let root_physical = physical_path(root)?;
    let path_physical = physical_path(path)?;
    if path_physical == root_physical || is_within(&path_physical, &root_physical) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} resolves outside {}; refusing",
                path.display(),
                root.display()
            ),
        ))
    }
}

/// [`contained_path`] for a path the caller traverses
/// as a directory: containment is the whole judgement,
/// so a final link resolving inside the root passes
/// and one resolving outside refuses, whether or not
/// the directory exists yet.
pub(crate) fn contained_dir(root: &Path, path: &Path) -> io::Result<()> {
    contained_path(root, path)
}

/// Join a caller- or archive-supplied relative name below
/// `base`, refusing absolute spellings, `..`/empty/dot
/// components, and symlinked ancestors resolving outside
/// `base`. Multi-component relative names are allowed;
/// a name that must be one component goes through
/// [`sanitised_bare_join`].
pub(crate) fn sanitised_join(base: &Path, relative: &str) -> io::Result<PathBuf> {
    if relative.is_empty() || relative.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{relative:?} is not a relative name below {}",
                base.display()
            ),
        ));
    }
    let mut joined = base.to_path_buf();
    for component in relative.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{relative:?} is not a relative name below {}",
                    base.display()
                ),
            ));
        }
        joined.push(component);
    }
    contained_ancestors(base, &joined)?;
    Ok(joined)
}

/// [`sanitised_join`] for a name that must be a single
/// component (an output file name, a format-derived
/// sidecar stem): a separator refuses instead of nesting.
pub(crate) fn sanitised_bare_join(base: &Path, name: &str) -> io::Result<PathBuf> {
    if name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name:?} is not a bare name below {}", base.display()),
        ));
    }
    sanitised_join(base, name)
}

fn temp_tag(tag: &str) -> String {
    tag.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Create a private temporary file in `dir` exclusively:
/// `create_new` at mode 0600 under an unpredictable-enough
/// candidate name, retrying on collision, so a planted
/// symlink at a guessed name is never followed or
/// truncated. The caller owns removal, normally by
/// wrapping the path in a [`TempFile`] guard.
pub fn exclusive_temp_file(dir: &Path, tag: &str) -> io::Result<(PathBuf, fs::File)> {
    exclusive_temp_file_mode(dir, tag, false)
}

/// `exclusive_temp_file` opened read-write: for a
/// handoff file whose contents the creator reads back
/// or a child reads through an inherited descriptor.
/// Unix-only, like its identity-handoff caller.
#[cfg(unix)]
pub(crate) fn exclusive_temp_file_read_write(
    dir: &Path,
    tag: &str,
) -> io::Result<(PathBuf, fs::File)> {
    exclusive_temp_file_mode(dir, tag, true)
}

fn exclusive_temp_file_mode(
    dir: &Path,
    tag: &str,
    read_write: bool,
) -> io::Result<(PathBuf, fs::File)> {
    exclusive_temp_with(dir, tag, "file", |candidate| {
        let mut options = fs::OpenOptions::new();
        options.write(true).read(read_write).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(candidate)
    })
}

/// The exclusive-creation retry both temp shapes share:
/// candidate names under `dir` until `create` succeeds,
/// retrying only a name collision, so a planted name is
/// skipped and an unwritable directory refuses at once.
/// This layer owns the creation context (`kind` is `file`
/// or `directory`): every failure it returns — a refused
/// create, a post-create step inside `create` such as the
/// mode pin, and collision exhaustion — names the
/// temporary creation and the candidate or parent, so
/// callers never wrap it again with the same phrase.
fn exclusive_temp_with<T>(
    dir: &Path,
    tag: &str,
    kind: &str,
    mut create: impl FnMut(&Path) -> io::Result<T>,
) -> io::Result<(PathBuf, T)> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let tag = temp_tag(tag);
    for _ in 0..64 {
        let candidate = dir.join(format!(
            ".buildcrab-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        match create(&candidate) {
            Ok(created) => return Ok((candidate, created)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "cannot create temporary {kind} {}: {error}",
                        candidate.display()
                    ),
                ));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "cannot create temporary {kind} in {}: temporary name collision",
            dir.display()
        ),
    ))
}

/// Removal guard for an [`exclusive_temp_file`]
/// path: dropping removes the file, so every early
/// return between creation and publish cleans up
/// instead of each caller hand-removing on the
/// error paths it remembers. The caller disarms
/// the guard after a successful publish rename
/// (never before it, or a failed rename leaks),
/// so the drop never removes a name recreated
/// after the rename.
pub(crate) struct TempFile {
    path: Option<PathBuf>,
}

impl TempFile {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(crate) fn path(&self) -> &Path {
        self.path.as_deref().expect("temp file guard armed")
    }

    pub(crate) fn disarm(&mut self) {
        self.path = None;
    }

    /// Hand the path to the caller, disarmed: the
    /// caller owns removal from here.
    pub(crate) fn into_path(mut self) -> PathBuf {
        self.path.take().expect("temp file guard armed")
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            let _ = fs::remove_file(path);
        }
    }
}

/// Create a private temporary directory in `parent`
/// exclusively (single create, never `create_dir_all` over
/// an existing name or link) at mode 0700 requested at
/// creation, so it never stands traversable under the
/// umask before the pin. The caller owns removal.
pub fn exclusive_temp_dir(parent: &Path, tag: &str) -> io::Result<PathBuf> {
    let (candidate, ()) = exclusive_temp_with(parent, tag, "directory", |candidate| {
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(candidate)
        };
        #[cfg(not(unix))]
        let created = fs::create_dir(candidate);
        created?;
        if let Err(error) = make_dir_private(candidate) {
            let _ = fs::remove_dir(candidate);
            return Err(error);
        }
        Ok(())
    })?;
    Ok(candidate)
}

/// Whether the inode named by `path` carries
/// setuid/setgid/sticky bits. The final component is
/// never followed: a symlink names the link inode, not
/// its target, so a source swapped to a link after a
/// caller type check cannot borrow a plain target mode.
/// A stat failure reads as special, so callers
/// copy-and-strip rather than hardlink an unverified
/// inode.
pub fn has_special_bits(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        named_symlink_metadata(path)
            .map(|metadata| metadata.permissions().mode() & 0o7000 != 0)
            .unwrap_or(true)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Pin a directory we created (or a staged entry inside a
/// private container) to 0o755: creation inherits setgid
/// from a setgid parent and rwx from the umask. Never apply
/// this to a pre-existing directory: that widens restrictive
/// modes the owner chose. Existing directories go through
/// [`sanitize_dir_mode`] or the staged-mode helper.
pub fn pin_dir_mode(target: &Path) -> io::Result<()> {
    set_dir_mode(target, 0o755)
}

/// Pin an enclosing temporary container to 0o700, whatever
/// the umask: normalized or copied entries inside it (0o644
/// files, 0o755 directories) must not become readable by
/// other local users through a shared temp parent when the
/// source tree was private.
pub fn make_dir_private(target: &Path) -> io::Result<()> {
    // The error names the directory and the mode
    // operation: callers creating a private tempdir
    // report only which staging step failed, so a bare
    // OS error here would not say which directory could
    // not be pinned.
    set_dir_mode(target, 0o700).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot set mode on {}: {error}", target.display()),
        )
    })
}

/// Open a directory handle without following a final
/// symlink, so a name swapped to a link after the caller's
/// created/plain-directory check cannot redirect a chmod
/// to an unrelated target. Mode changes apply to the
/// handle, never to the pathname again.
#[cfg(unix)]
fn open_plain_dir(target: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(named_path(target))
}

/// Set `mode` on the plain directory at `target` through
/// its handle. An already-correct mode is a no-op, so a
/// non-owner traverser is not failed for a chmod it cannot
/// perform; a directory too restrictive to open is likewise
/// a no-op only when its named mode already matches.
pub(crate) fn set_dir_mode(target: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = match open_plain_dir(target) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                // An owner directory with no read bit
                // (created under umask 777, or 0o100) cannot
                // be opened, but its mode still applies
                // through a path handle bound to the inode.
                let metadata = named_symlink_metadata(target)?;
                if !metadata.is_dir() || metadata.file_type().is_symlink() {
                    return Err(error);
                }
                if metadata.permissions().mode() & 0o7777 == mode {
                    return Ok(());
                }
                return chmod_via_path_handle(target, mode, false, true, &metadata);
            }
            Err(error) => return Err(error),
        };
        let metadata = dir.metadata()?;
        if !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a plain directory", target.display()),
            ));
        }
        if metadata.permissions().mode() & 0o7777 != mode {
            dir.set_permissions(fs::Permissions::from_mode(mode))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (target, mode);
    }
    Ok(())
}

/// Apply `mode` to the inode named by `target` without
/// following a final symlink (unless `follow` names the
/// deliberate root-container link) and without needing
/// read permission on it. The opened handle must be
/// the inode the caller sampled as `expected` (the
/// sample that justified the mode): a different
/// directory or file occupying the name by the time
/// the handle opens is refused before any chmod, as
/// the readable-handle branches compare identity.
/// An `O_PATH` handle pins the
/// inode and chmod through its `/proc/self/fd` name
/// applies to exactly that inode on Linux. Other Unix
/// systems have no supported metadata-only handle for
/// an unreadable child (macOS `O_EVTONLY` still
/// requires read permission): the child itself is
/// opened (search-only for a directory where available)
/// and chmodded through that handle after the same
/// identity check, and a child that cannot be opened
/// fails closed as unsupported instead of resolving
/// the name again, so a swapped name can never receive
/// the chmod and an unreadable file is never silently
/// left at a mode the caller believes it normalized.
#[cfg(unix)]
fn chmod_via_path_handle(
    target: &Path,
    mode: u32,
    follow: bool,
    directory: bool,
    expected: &fs::Metadata,
) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;
        let mut flags = libc::O_PATH | libc::O_CLOEXEC;
        if !follow {
            flags |= libc::O_NOFOLLOW;
        }
        if directory {
            flags |= libc::O_DIRECTORY;
        }
        let handle = fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(named_path(target))?;
        let opened = handle.metadata()?;
        if !same_identity(identity_pair(&opened), identity_pair(expected)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} changed identity during chmod", target.display()),
            ));
        }
        // The O_PATH handle pins the inode; chmod through
        // its /proc/self/fd name applies to exactly that
        // inode, never to a name swapped in afterwards.
        let proc_path = format!("/proc/self/fd/{}", handle.as_raw_fd());
        fs::set_permissions(&proc_path, fs::Permissions::from_mode(mode))
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::unix::fs::PermissionsExt;
        // No O_PATH here: pin the child itself. A
        // directory opens search-only where available,
        // so an exec-only directory still chmods through
        // its handle; anything that cannot be opened
        // (an unreadable file, a directory without
        // search permission) fails closed rather than
        // resolving the name again after the identity
        // check.
        let mut flags = libc::O_CLOEXEC;
        if directory {
            #[cfg(target_os = "macos")]
            {
                flags |= libc::O_SEARCH;
            }
            flags |= libc::O_DIRECTORY;
        } else {
            flags |= libc::O_NONBLOCK;
        }
        if !follow {
            flags |= libc::O_NOFOLLOW;
        }
        let handle = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(named_path(target))
        {
            Ok(handle) => handle,
            // The unreadable-child contract on this
            // platform is explicit: no metadata-only
            // handle exists, pathname chmod would
            // re-resolve a possibly swapped name, so
            // the mode change refuses as unsupported
            // with the inode untouched.
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "cannot chmod unreadable {} without a path handle on this platform",
                        target.display()
                    ),
                ));
            }
            Err(error) => return Err(error),
        };
        let opened = handle.metadata()?;
        if !same_identity(identity_pair(&opened), identity_pair(expected)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} changed identity during chmod", target.display()),
            ));
        }
        handle.set_permissions(fs::Permissions::from_mode(mode))
    }
}

/// The identity of a metadata sample as a
/// `(device, inode)` pair: both halves name the inode,
/// since inode numbers repeat across filesystems.
#[cfg(unix)]
fn identity_pair(metadata: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

/// Whether two identity pairs name the same inode.
/// Both halves must match: a same-filesystem swap
/// changes only the inode number, and equal inode
/// numbers on different devices are different files.
#[cfg(unix)]
fn same_identity(opened: (u64, u64), expected: (u64, u64)) -> bool {
    opened == expected
}

/// Set `mode` on a plain file (or device node) through a
/// handle opened without following links, never by
/// pathname after a check: a name swapped to a symlink
/// refuses instead of chmodding its target. An unreadable
/// owner file chmods through its path handle on Linux;
/// on other Unix systems it refuses as unsupported with
/// the mode untouched. An already-correct mode is a
/// no-op.
pub fn set_file_mode_no_follow(target: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Already-correct mode is a no-op before any open:
        // a real device node (dev/tty with no controlling
        // terminal) or socket at the right mode must not
        // fail on an open it never needed.
        let named = named_symlink_metadata(target)?;
        if named.is_dir() || named.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a plain file", target.display()),
            ));
        }
        if named.permissions().mode() & 0o7777 == mode {
            return Ok(());
        }
        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(named_path(target))
        {
            Ok(file) => file,
            // Unreadable owner file, device node that
            // refuses open (ENXIO), socket: the verified
            // plain inode chmods through its path handle.
            Err(_) => return chmod_via_path_handle(target, mode, false, false, &named),
        };
        let metadata = file.metadata()?;
        if !same_identity(identity_pair(&metadata), identity_pair(&named)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} changed identity during chmod", target.display()),
            ));
        }
        if metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is a directory", target.display()),
            ));
        }
        if metadata.permissions().mode() & 0o7777 != mode {
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (target, mode);
    }
    Ok(())
}

/// Mode policy for one ensured component: a directory the
/// caller just created pins 0o755 against setgid-parent
/// inheritance and umask variance; a pre-existing directory
/// is never widened, only stripped of special bits and
/// group/other write, preserving a restrictive mode.
pub(crate) fn ensure_staged_dir_mode(target: &Path, created: bool) -> io::Result<()> {
    if created {
        pin_dir_mode(target)
    } else {
        sanitize_plain_dir_mode(target)
    }
}

/// Mode policy for one root-relative ensured component,
/// following the runner's planned policy
/// (`RootLayoutPlan::new`): `tmp` is the one
/// unconditionally planned shared directory and takes
/// 0o1777 whether created here or pre-existing in a
/// reused root. `planned_shared` is the actual
/// configured shared directory (the runner's shm_dir,
/// root-relative) when the caller knows it: traversal
/// preserves its existing exact 0o1777, never sanitizes
/// it to 0o755 and never forces it shared at any other
/// mode. A caller without that configuration passes
/// `None`, and every other component — an unconfigured
/// `run/myshm`, `etc`, `home`, `var/tmp`, the `dev`/`run`
/// parents, reserved `dev/pts` — sanitizes an exact
/// 0o1777 like drift such as 0o2777 or 0o7777 instead of
/// staying world-writable. Every component otherwise
/// takes the staged policy: created pins 0o755,
/// existing keeps a restrictive mode stripped of unsafe
/// bits.
pub fn ensure_root_component_mode(
    relative: &Path,
    target: &Path,
    created: bool,
    planned_shared: Option<&Path>,
) -> io::Result<()> {
    if relative == Path::new("tmp") {
        return set_dir_mode(target, 0o1777);
    }
    // Only the actual configured shared directory keeps
    // an existing exact 0o1777; a path that merely could
    // be configured as one does not.
    let planned_shared = planned_shared.is_some_and(|shared| shared == relative);
    #[cfg(not(unix))]
    let _ = planned_shared;
    if !created {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            match open_plain_dir(target) {
                Ok(dir) => {
                    let mode = dir.metadata()?.permissions().mode() & 0o7777;
                    if planned_shared && mode == 0o1777 {
                        return Ok(());
                    }
                    return sanitize_open_dir(&dir, target, mode);
                }
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    let metadata = named_symlink_metadata(target)?;
                    if !metadata.is_dir() || metadata.file_type().is_symlink() {
                        return Err(error);
                    }
                    let mode = metadata.permissions().mode() & 0o7777;
                    if (planned_shared && mode == 0o1777) || mode & 0o755 == mode {
                        return Ok(());
                    }
                    return chmod_via_path_handle(target, mode & 0o755, false, true, &metadata);
                }
                Err(error) => return Err(error),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = target;
            return Ok(());
        }
    }
    ensure_staged_dir_mode(target, created)
}

/// Pin a directory this call just created to 0o755.
/// The first identity sample happens after `create`
/// returns: a name swapped under a shared writable
/// parent in that create-to-stat window is
/// indistinguishable from the created directory, and
/// this check does not claim otherwise. From the first
/// sample on, the handle identity check refuses any
/// further swap instead of pinning the swapped-in
/// directory.
fn pin_created_dir(target: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let created = named_symlink_metadata(target)?;
        if !created.is_dir() || created.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a plain directory", target.display()),
            ));
        }
        match open_plain_dir(target) {
            Ok(dir) => {
                let metadata = dir.metadata()?;
                if !same_identity(identity_pair(&metadata), identity_pair(&created)) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} changed identity during creation", target.display()),
                    ));
                }
                if metadata.permissions().mode() & 0o7777 != 0o755 {
                    dir.set_permissions(fs::Permissions::from_mode(0o755))?;
                }
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                // Created unreadable under a restrictive
                // umask: chmod the created inode through
                // its path handle, then re-verify identity.
                chmod_via_path_handle(target, 0o755, false, true, &created)?;
                let after = named_symlink_metadata(target)?;
                if !same_identity(identity_pair(&after), identity_pair(&created))
                    || after.permissions().mode() & 0o7777 != 0o755
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} changed identity during creation", target.display()),
                    ));
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = target;
        Ok(())
    }
}

/// `create_dir_all` with the created-component policy:
/// every component this call creates pins 0o755 (creation
/// under a setgid parent would otherwise inherit setgid +
/// group write on intermediates above a sanitized leaf);
/// pre-existing components are left exactly intact, so a
/// restrictive or shared caller ancestor is never widened
/// or stripped. Callers keep their own leaf policy.
/// Created components pin 0o755 even under a restrictive
/// umask: staged/build directories must stay traversable
/// by the build user, a different uid than the stager;
/// privacy lives on the enclosing temp container (0o700),
/// not on created staging components.
pub fn create_dir_all_pinned_created(target: &Path) -> io::Result<()> {
    create_dir_all_impl(target, false, true, &create_dir_capped)
}

/// Caller-owned variant: created components take the
/// caller's umask exactly as a plain `create_dir_all`
/// would (a private umask stays private), with the same
/// symlink-component traversal checks; pre-existing and
/// race-created components stay intact. Staging modes are
/// reserved for the managed layout, so a caller log
/// directory outside it is never pinned 0o755.
pub fn create_dir_all_caller(target: &Path) -> io::Result<()> {
    create_dir_all_impl(target, false, false, &|path: &Path| fs::create_dir(path))
}

/// Managed-leaf variant for a root or artifact directory
/// whose ancestors are caller-owned: missing ancestors
/// take the caller's umask exactly as
/// [`create_dir_all_caller`] leaves them (a private
/// ancestor above the managed leaf is never widened to
/// staging 0o755), and only the leaf itself, when this
/// call creates it, pins 0o755. An existing or
/// race-created leaf and every existing ancestor stay
/// exactly intact. The two phases make that exact: after
/// the caller phase every ancestor exists, so the pinned
/// phase can only create (and pin) the leaf.
pub fn create_dir_all_leaf_pinned(target: &Path) -> io::Result<()> {
    if let Some(parent) = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        create_dir_all_caller(parent)?;
    }
    create_dir_all_pinned_created(target)
}

/// Create one directory requesting at most 0o755, so a
/// permissive umask (0o000/0o002) never leaves the new
/// component group/other-writable in the window before a
/// final mode pin or sanitize; the pin still runs for
/// restrictive umasks and inherited setgid/group-write.
pub fn create_dir_capped(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o755).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

/// Staged-directory variant: a component missing at the
/// stat but race-created before `create_dir` is sanitized
/// when plain, intermediates included, so staged inputs
/// never land under a group/other-writable setgid
/// ancestor. Pre-existing components (present at the
/// stat) stay intact, as does every race-created
/// component on the caller-artifact path above.
fn create_dir_all_staged(target: &Path) -> io::Result<()> {
    create_dir_all_impl(target, true, true, &create_dir_capped)
}

fn create_dir_all_impl<F: Fn(&Path) -> io::Result<()>>(
    target: &Path,
    sanitize_race_created: bool,
    pin_created: bool,
    create: &F,
) -> io::Result<()> {
    // Component-wise, pinning each created directory
    // immediately: a later failure (overlong component,
    // permission) must not leave an already-created
    // intermediate at inherited setgid/group-write, and a
    // `..`/`.` spelling must never collect a pre-existing
    // ancestor as "missing" and pin it.
    let mut current = PathBuf::new();
    for component in target.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            // Push, never pop: `link/..` is the link
            // target's parent physically, and `../../x`
            // must keep both levels. The `..` itself is
            // never created or pinned.
            Component::ParentDir => current.push(".."),
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(metadata) if metadata.is_dir() => {}
                    // A symlink component is traversal only
                    // when it resolves to a directory; a
                    // dangling link or link to a file is not
                    // a directory, final component included.
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        if !symlink_target_is_dir(&current)? {
                            return Err(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                format!("{} is not a directory", current.display()),
                            ));
                        }
                    }
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!("{} is not a directory", current.display()),
                        ));
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        match create(&current) {
                            Ok(()) if pin_created => pin_created_dir(&current)?,
                            Ok(()) => {}
                            // Race-created by someone else: not
                            // ours to pin on the artifact path.
                            // On the staged path a plain
                            // race-created component is
                            // sanitized, intermediates
                            // included; a link is traversal
                            // only and its target is untouched.
                            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                                // The race verdict comes from
                                // the stat, and its errors are
                                // the verdict: a disappeared
                                // entry or an I/O failure
                                // propagates instead of reading
                                // as the mkdir name collision.
                                match fs::symlink_metadata(&current) {
                                    Ok(metadata) if metadata.is_dir() => {
                                        if sanitize_race_created {
                                            sanitize_plain_dir_mode(&current)?;
                                        }
                                    }
                                    Ok(metadata) if metadata.file_type().is_symlink() => {
                                        if !symlink_target_is_dir(&current)? {
                                            return Err(error);
                                        }
                                    }
                                    Ok(_) => return Err(error),
                                    Err(stat_error) => return Err(stat_error),
                                }
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(())
}

/// Ensure a staging directory with created-vs-existing
/// classification that cannot misread a stat failure as
/// creation: a missing directory (and intermediates) is
/// created and pinned 0o755; an existing plain directory
/// is sanitized, never widened; a symlink or non-directory
/// at the staged name refuses instead of chmodding through
/// the link; any other stat error propagates.
pub fn ensure_staged_dir(target: &Path) -> io::Result<()> {
    match named_symlink_metadata(target) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            sanitize_plain_dir_mode(target)
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a plain directory", target.display()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            create_dir_all_staged(target)?;
            // A race-created final symlink is traversal
            // for create_dir_all, but a staged directory
            // must be plain: refuse it here.
            match named_symlink_metadata(target) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                    // A race-created plain directory is not
                    // pinned by create_dir_all: sanitize it
                    // (a no-op for our pinned 0o755) so
                    // staged inputs never land in a
                    // group/other-writable setgid directory.
                    sanitize_plain_dir_mode(target)
                }
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is not a plain directory", target.display()),
                )),
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

/// Open the directory `target` names, following a final
/// link, and refuse unless the opened handle is the
/// inode sampled as `expected`: `O_DIRECTORY` alone
/// verifies only the type, so a target swapped between
/// the caller's check and this open would otherwise
/// receive the caller's mode change.
#[cfg(unix)]
fn open_expected_dir(target: &Path, expected: &fs::Metadata) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(named_path(target))?;
    let opened = dir.metadata()?;
    if !same_identity(identity_pair(&opened), identity_pair(expected)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} changed identity during open", target.display()),
        ));
    }
    Ok(dir)
}

/// Strip special bits and group/other write from an
/// existing directory (build root, ensured ancestor),
/// preserving a more restrictive mode: 0o7777 becomes
/// 0o755, 0o700 stays 0o700. An already-clean directory is
/// left untouched, so a writer who may traverse but not
/// chmod it (non-owner) is not failed for a no-op. The
/// mode applies through a directory handle: a plain
/// directory is opened without following links, so a name
/// swapped to a symlink after the caller's check cannot
/// redirect the chmod. The build-root container itself
/// may deliberately be a symlink to a directory; that one
/// link is followed to its handle. Staged and root
/// components, which must be plain directories, go
/// through the no-follow variant instead.
pub fn sanitize_dir_mode(target: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        sanitize_dir_mode_with(target, open_plain_dir, open_expected_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = target;
        Ok(())
    }
}

#[cfg(unix)]
fn sanitize_dir_mode_with(
    target: &Path,
    open_plain: impl Fn(&Path) -> io::Result<fs::File>,
    open_expected: impl Fn(&Path, &fs::Metadata) -> io::Result<fs::File>,
) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = match open_plain(target) {
        Ok(dir) => dir,
        // O_NOFOLLOW|O_DIRECTORY on a final link is
        // ELOOP on some systems, ENOTDIR on Linux.
        Err(error)
            if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR))
                && named_symlink_metadata(target)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink()) =>
        {
            // Deliberate container link: follow it to
            // the directory handle, refusing a link to
            // anything else. The checked target
            // identity is retained: the opened handle
            // must be that directory, never a different
            // one swapped under the link between the
            // check and the open.
            let expected = match fs::metadata(named_path(target)) {
                Ok(metadata) if metadata.is_dir() => metadata,
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} is not a directory", target.display()),
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} is not a directory", target.display()),
                    ));
                }
                Err(error) => return Err(error),
            };
            match open_expected(target, &expected) {
                Ok(dir) => dir,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    let mode = expected.permissions().mode() & 0o7777;
                    if mode & 0o755 == mode {
                        return Ok(());
                    }
                    return chmod_via_path_handle(target, mode & 0o755, true, true, &expected);
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let metadata = named_symlink_metadata(target)?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(error);
            }
            let mode = metadata.permissions().mode() & 0o7777;
            if mode & 0o755 == mode {
                return Ok(());
            }
            return chmod_via_path_handle(target, mode & 0o755, false, true, &metadata);
        }
        Err(error) => return Err(error),
    };
    let mode = dir.metadata()?.permissions().mode() & 0o7777;
    sanitize_open_dir(&dir, target, mode)
}

/// [`sanitize_dir_mode`] for a directory that must be
/// plain: a final symlink refuses instead of being
/// followed, so a swapped name never chmods its target.
fn sanitize_plain_dir_mode(target: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = match open_plain_dir(target) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                let metadata = named_symlink_metadata(target)?;
                if !metadata.is_dir() || metadata.file_type().is_symlink() {
                    return Err(error);
                }
                let mode = metadata.permissions().mode() & 0o7777;
                if mode & 0o755 == mode {
                    return Ok(());
                }
                return chmod_via_path_handle(target, mode & 0o755, false, true, &metadata);
            }
            Err(error) => return Err(error),
        };
        let mode = dir.metadata()?.permissions().mode() & 0o7777;
        sanitize_open_dir(&dir, target, mode)
    }
    #[cfg(not(unix))]
    {
        let _ = target;
        Ok(())
    }
}

/// Mask `mode` down to the staged policy on an open
/// directory handle, leaving an already-clean mode (and
/// its non-owner traverser) untouched.
#[cfg(unix)]
fn sanitize_open_dir(dir: &fs::File, target: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !dir.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a plain directory", target.display()),
        ));
    }
    if mode & 0o755 != mode {
        dir.set_permissions(fs::Permissions::from_mode(mode & 0o755))?;
    }
    Ok(())
}

/// The plain rwx bits of `path`, special bits masked out.
pub fn masked_file_mode(path: &Path) -> io::Result<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(fs::metadata(path)?.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(0o644)
    }
}

/// Remove a pre-existing special-bit regular file at
/// `target`, so a failed staging copy never leaves one at
/// the staged name. Absence and plain files stand.
pub(crate) fn remove_special_bit_file(target: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        if let Ok(metadata) = fs::symlink_metadata(target)
            && metadata.is_file()
            && !metadata.file_type().is_symlink()
            && has_special_bits(target)
        {
            fs::remove_file(target)?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = target;
    }
    Ok(())
}

/// Copy `source` to `target` publishing only a file already
/// carrying `mode` (special bits masked out): the copy lands
/// in a private temp file beside the target, takes the masked
/// mode on its descriptor, then renames into place. A failure
/// removes the temp and leaves no special-bit file at the
/// staged name; `fs::copy` would publish the source mode
/// first and strip afterwards.
pub fn copy_file_masked(source: &Path, target: &Path, mode: u32) -> io::Result<u64> {
    remove_special_bit_file(target)?;
    // Reject a non-regular referent before opening: a
    // FIFO would block the open indefinitely and a device
    // open invokes its driver. A symlink to a regular
    // file still copies its referent. The opened
    // descriptor is re-checked so a source swapped after
    // the stat cannot publish a non-regular stream; the
    // non-blocking open keeps even that swap from waiting
    // on a FIFO writer.
    if !fs::metadata(source)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", source.display()),
        ));
    }
    let mut input = open_source_file(source)?;
    publish_masked(target, mode, |output| io::copy(&mut input, output))
}

#[cfg(unix)]
const SOURCE_OPEN_FLAGS: i32 = libc::O_NONBLOCK | libc::O_CLOEXEC;

/// Open `source` and judge the opened descriptor itself
/// regular. The non-blocking open keeps a FIFO swapped
/// in for the checked file from waiting on a writer;
/// the descriptor is then judged before any read.
fn open_source_file(source: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    let input = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(SOURCE_OPEN_FLAGS)
            .open(source)?
    };
    #[cfg(not(unix))]
    let input = fs::File::open(source)?;
    if !input.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", source.display()),
        ));
    }
    Ok(input)
}

/// Open `source` and verify the opened file itself is a
/// regular file resolving inside `root_physical`: the
/// descriptor is taken first, containment resolves after,
/// and the resolved path must name the opened inode. A
/// link swapped to an escaping target before the open
/// resolves outside and refuses; a swap after the open
/// leaves the descriptor naming the verified inside file,
/// and a swap between the open and the resolution makes
/// the resolved identity differ from the opened one and
/// refuses. The copy therefore never stages bytes from
/// outside the tree, however the caller tree mutates
/// concurrently. On non-Unix targets no inode identity is
/// available, so the bound is the post-open containment
/// resolution alone.
pub(crate) fn open_contained_file(source: &Path, root_physical: &Path) -> io::Result<fs::File> {
    let input = open_source_file(source)?;
    let resolved = physical_path(source)?;
    if !is_within(&resolved, root_physical) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} resolves outside the source tree; refusing to stage it",
                source.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        let opened = input.metadata()?;
        let named = fs::metadata(&resolved)?;
        if !same_identity(identity_pair(&opened), identity_pair(&named)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} changed while it was being staged; refusing to stage it",
                    source.display()
                ),
            ));
        }
    }
    Ok(input)
}

/// Copy a source-tree entry to `target` like
/// [`copy_file_masked`], with the source verified through
/// [`open_contained_file`] against `root_physical` and
/// the published mode derived by `mode_of` from the
/// opened file's mode, never from a path stat a swap
/// could redirect.
pub fn copy_contained_file_masked(
    source: &Path,
    root_physical: &Path,
    target: &Path,
    mode_of: impl FnOnce(u32) -> u32,
) -> io::Result<u64> {
    remove_special_bit_file(target)?;
    let mut input = open_contained_file(source, root_physical)?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        mode_of(input.metadata()?.permissions().mode() & 0o7777)
    };
    #[cfg(not(unix))]
    let mode = mode_of(0o644);
    publish_masked(target, mode, |output| io::copy(&mut input, output))
}

/// Write `contents` to `target` publishing only a file
/// already carrying `mode` (special bits masked out), via
/// the same private-temp rename as [`copy_file_masked`].
pub(crate) fn write_file_masked(target: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    remove_special_bit_file(target)?;
    publish_masked(target, mode, |output| {
        use std::io::Write;
        output.write_all(contents)?;
        Ok(contents.len() as u64)
    })?;
    Ok(())
}

/// Publish a hard link to `source` at `target` without
/// deleting the destination first: the link lands under a
/// private temp name beside the target and renames over it,
/// so the ordinary destination is replaced only by a
/// successful publish and another hardlink name for the old
/// destination keeps its bytes. `Ok(false)` means the link
/// itself failed (cross-device, protected hardlinks) and
/// the caller falls back to a masked copy, with the
/// destination still standing; a rename failure after a
/// successful link is an error, also with the destination
/// standing.
pub(crate) fn hard_link_publish(source: &Path, target: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        hard_link_publish_with(source, target, |from, to| fs::hard_link(from, to))
    }
    #[cfg(not(unix))]
    {
        hard_link_publish_direct(source, target, |from, to| fs::hard_link(from, to))
    }
}

/// The non-Unix publish shape, compiled on every
/// platform so its judgements are unit-tested where
/// the suite runs: an existing destination takes the
/// copy fallback (the masked copy temp-publishes and
/// rename-replaces it, so a destination already
/// linking to the source is never truncated through
/// the shared inode), a direct link publishes only
/// when the name landed plain, and any link failure
/// is the fallback signal.
#[cfg_attr(unix, allow(dead_code))]
fn hard_link_publish_direct(
    source: &Path,
    target: &Path,
    mut link: impl FnMut(&Path, &Path) -> io::Result<()>,
) -> io::Result<bool> {
    if fs::symlink_metadata(target).is_ok() {
        return Ok(false);
    }
    match link(source, target) {
        Ok(()) if linked_candidate_is_plain(target) => Ok(true),
        Ok(()) => {
            let _ = fs::remove_file(target);
            Ok(false)
        }
        Err(_) => Ok(false),
    }
}

#[cfg(unix)]
fn hard_link_publish_with(
    source: &Path,
    target: &Path,
    mut link: impl FnMut(&Path, &Path) -> io::Result<()>,
) -> io::Result<bool> {
    let parent = target.parent().unwrap_or_else(|| Path::new(""));
    for _ in 0..64 {
        let candidate = temp_candidate(parent);
        match link(source, &candidate) {
            Ok(()) => {
                // The source can change between the
                // caller's type check and the link: only
                // a plain regular candidate without
                // special bits publishes. A symlink,
                // special-bit or non-regular candidate
                // is dropped and the caller falls back
                // to a masked copy, destination standing.
                if !linked_candidate_is_plain(&candidate) {
                    let _ = fs::remove_file(&candidate);
                    return Ok(false);
                }
                // Target already another name for the source
                // inode (re-staging into a reused directory):
                // renaming the candidate over it is a no-op
                // that leaves the candidate name behind, so
                // drop the candidate instead.
                let same_inode = match (
                    fs::symlink_metadata(&candidate),
                    fs::symlink_metadata(target),
                ) {
                    (Ok(candidate_meta), Ok(target_meta)) => {
                        same_identity(identity_pair(&candidate_meta), identity_pair(&target_meta))
                    }
                    _ => false,
                };
                if same_inode {
                    return fs::remove_file(&candidate).map(|()| true);
                }
                return match fs::rename(&candidate, target) {
                    Ok(()) => Ok(true),
                    Err(error) => {
                        let _ = fs::remove_file(&candidate);
                        Err(error)
                    }
                };
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Ok(false),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "copy temp name collision",
    ))
}

/// Whether the actually linked `candidate` is a plain
/// regular file without special bits, judged no-follow
/// on the candidate itself: a hard link to a symlink
/// names the link inode, and publishing it would stage
/// the link instead of a file.
fn linked_candidate_is_plain(candidate: &Path) -> bool {
    match fs::symlink_metadata(candidate) {
        Ok(metadata) => {
            metadata.is_file() && !metadata.file_type().is_symlink() && !has_special_bits(candidate)
        }
        Err(_) => false,
    }
}

/// Hard-link `source` to `target` without replacing an
/// existing destination: the link lands under a private
/// temp name, the candidate is validated plain-regular
/// without special bits, and only then links to the
/// target name, which fails if a destination appeared
/// meanwhile. `Ok(false)` means linking is not usable
/// (cross-device, protected hardlinks, source changed
/// to a link or special-bit file) and the caller falls
/// back to a masked copy.
pub fn hard_link_no_replace(source: &Path, target: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        hard_link_no_replace_with(source, target, |from, to| fs::hard_link(from, to))
    }
    #[cfg(not(unix))]
    {
        hard_link_no_replace_direct(source, target, |from, to| fs::hard_link(from, to))
    }
}

/// The non-Unix no-replace shape, compiled on every
/// platform so its judgements are unit-tested where
/// the suite runs: an existing destination refuses,
/// a direct link publishes only when the name landed
/// plain, and a destination appearing after the
/// pre-check is never rename-replaced by the copy
/// fallback — `AlreadyExists` propagates exactly as
/// on Unix, any other link failure is the fallback
/// signal.
#[cfg_attr(unix, allow(dead_code))]
fn hard_link_no_replace_direct(
    source: &Path,
    target: &Path,
    mut link: impl FnMut(&Path, &Path) -> io::Result<()>,
) -> io::Result<bool> {
    if fs::symlink_metadata(target).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists", target.display()),
        ));
    }
    match link(source, target) {
        Ok(()) if linked_candidate_is_plain(target) => Ok(true),
        Ok(()) => {
            let _ = fs::remove_file(target);
            Ok(false)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(error),
        Err(_) => Ok(false),
    }
}

#[cfg(unix)]
fn hard_link_no_replace_with(
    source: &Path,
    target: &Path,
    mut link: impl FnMut(&Path, &Path) -> io::Result<()>,
) -> io::Result<bool> {
    let parent = target.parent().unwrap_or_else(|| Path::new(""));
    for _ in 0..64 {
        let candidate = temp_candidate(parent);
        match link(source, &candidate) {
            Ok(()) => {
                if !linked_candidate_is_plain(&candidate) {
                    let _ = fs::remove_file(&candidate);
                    return Ok(false);
                }
                let linked = link(&candidate, target);
                let _ = fs::remove_file(&candidate);
                return match linked {
                    Ok(()) if linked_candidate_is_plain(target) => Ok(true),
                    Ok(()) => {
                        let _ = fs::remove_file(target);
                        Ok(false)
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(error),
                    Err(_) => Ok(false),
                };
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Ok(false),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "copy temp name collision",
    ))
}

/// A private temp name beside `parent` for rename publish.
/// The name is only a candidate: creation is `create_new`
/// (or a hard link) and a collision retries the next name.
fn temp_candidate(parent: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    parent.join(format!(
        ".buildcrab-copy-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Create the private temp file beside `parent`:
/// candidate-name collisions retry the next name, any
/// other creation failure propagates at once, and 64
/// collisions exhaust as a collision error.
fn create_publish_temp(parent: &Path) -> io::Result<(PathBuf, fs::File)> {
    create_publish_temp_with(parent, temp_candidate)
}

fn create_publish_temp_with(
    parent: &Path,
    mut candidate: impl FnMut(&Path) -> PathBuf,
) -> io::Result<(PathBuf, fs::File)> {
    for _ in 0..64 {
        let path = candidate(parent);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "copy temp name collision",
    ))
}

fn publish_masked(
    target: &Path,
    mode: u32,
    write: impl FnOnce(&mut fs::File) -> io::Result<u64>,
) -> io::Result<u64> {
    publish_masked_with(target, mode, write, |from, to| fs::rename(from, to))
}

fn publish_masked_with(
    target: &Path,
    mode: u32,
    write: impl FnOnce(&mut fs::File) -> io::Result<u64>,
    rename: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<u64> {
    use std::io::Write;
    // Rename publish replaces the destination name, so
    // a non-regular destination (symlink, FIFO, device)
    // refuses instead of being silently destroyed;
    // only absence or a plain file may be replaced, and
    // any other stat failure propagates.
    match fs::symlink_metadata(target) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a plain file", target.display()),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = target.parent().unwrap_or_else(|| Path::new(""));
    let (temp_path, mut output) = create_publish_temp(parent)?;
    let result = (|| -> io::Result<u64> {
        let copied = write(&mut output)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            output.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        output.flush()?;
        drop(output);
        // `fs::rename` replaces an existing regular file
        // on Windows as on Unix, so the destination is
        // never removed first: a failed publish leaves
        // the old file standing instead of absent.
        rename(&temp_path, target)?;
        Ok(copied)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // Create a FIFO through the mkfifo syscall itself:
    // no external binary, so no PATH dependency in the
    // unit suite. rustix is the safe wrapper (unsafe is
    // forbidden workspace-wide) and named_path gives the
    // same spelling the no-follow opens use.
    #[cfg(unix)]
    fn make_fifo(path: &Path) -> io::Result<()> {
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            named_path(path),
            rustix::fs::Mode::RUSR
                | rustix::fs::Mode::WUSR
                | rustix::fs::Mode::RGRP
                | rustix::fs::Mode::WGRP
                | rustix::fs::Mode::ROTH
                | rustix::fs::Mode::WOTH,
        )
        .map_err(io::Error::from)
    }

    // Run an operation that must not block on a FIFO in a
    // thread with a bound, so a blocking open fails this
    // test instead of hanging the whole suite.
    #[cfg(unix)]
    fn bounded<T: Send + 'static>(operation: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(operation());
        });
        match receiver.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(value) => value,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("operation blocked instead of refusing the FIFO")
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                panic!("operation panicked instead of refusing the FIFO")
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn hard_link_publish_replaces_only_on_success() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::write(&source, "new").unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "old").unwrap();
        let alias = dir.path().join("alias");
        fs::hard_link(&target, &alias).unwrap();
        // A failing link leaves the ordinary destination
        // standing and no temp name behind; the caller then
        // falls back to a masked copy.
        let linked = hard_link_publish_with(&source, &target, |_, _| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "link refused",
            ))
        })
        .unwrap();
        assert!(!linked);
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
        // A successful link renames over the destination;
        // the other hardlink name keeps the old bytes.
        assert!(hard_link_publish(&source, &target).unwrap());
        assert_eq!(
            fs::metadata(&target).unwrap().ino(),
            fs::metadata(&source).unwrap().ino()
        );
        assert_eq!(fs::read_to_string(&alias).unwrap(), "old");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
        // A rename failure after a successful link errors,
        // cleans the temp name, and leaves the destination
        // standing.
        let occupied = dir.path().join("occupied");
        fs::create_dir(&occupied).unwrap();
        fs::write(occupied.join("keep"), "keep").unwrap();
        assert!(hard_link_publish(&source, &occupied).is_err());
        assert_eq!(fs::read_to_string(occupied.join("keep")).unwrap(), "keep");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
        // Re-staging into a reused directory where the
        // target already links to the source: rename of
        // another name for the same inode is a no-op, so
        // the candidate name must not leak, twice over.
        for _ in 0..2 {
            assert!(hard_link_publish(&source, &target).unwrap());
            assert_eq!(
                fs::metadata(&target).unwrap().ino(),
                fs::metadata(&source).unwrap().ino()
            );
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
        }
        // Rename publish never destroys a non-regular
        // destination: a symlink or FIFO at the staged
        // name refuses and survives.
        let link_dest = dir.path().join("link-dest");
        std::os::unix::fs::symlink(&source, &link_dest).unwrap();
        assert!(write_file_masked(&link_dest, b"x", 0o644).is_err());
        assert!(
            fs::symlink_metadata(&link_dest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let fifo_dest = dir.path().join("fifo-dest");
        make_fifo(&fifo_dest).unwrap();
        assert!(copy_file_masked(&source, &fifo_dest, 0o644).is_err());
        assert!(!fs::symlink_metadata(&fifo_dest).unwrap().is_file());
    }

    #[test]
    fn masked_publish_replaces_and_failed_publish_preserves_old() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "old").unwrap();
        // Replacement rename over an existing regular
        // file, Windows included: no remove first.
        write_file_masked(&target, b"new", 0o644).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "new");
        // A failed publish rename leaves the old bytes
        // standing and no temp name behind.
        let failed = publish_masked_with(
            &target,
            0o644,
            |output| {
                use std::io::Write;
                output.write_all(b"newer")?;
                Ok(5)
            },
            |_, _| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "rename refused",
                ))
            },
        );
        assert!(failed.is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "new");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(not(unix))]
    #[test]
    fn masked_copy_over_source_alias_preserves_contents() {
        // Re-staging where the target already links to the
        // source: the temp publish rename-replaces the
        // destination name, so the shared file is never
        // truncated to zero.
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::write(&source, "payload").unwrap();
        let target = dir.path().join("target");
        fs::hard_link(&source, &target).unwrap();
        copy_file_masked(&source, &target, 0o644).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "payload");
        assert_eq!(fs::read_to_string(&source).unwrap(), "payload");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_all_pins_only_created_components() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        // Shared setgid parent: created intermediates must
        // not inherit setgid/group-write; the parent itself
        // stays exactly intact.
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o2775)).unwrap();
        let nested = shared.join("a/b/c");
        create_dir_all_pinned_created(&nested).unwrap();
        assert_eq!(mode_of(&shared), 0o2775);
        for part in ["a", "a/b", "a/b/c"] {
            assert_eq!(mode_of(&shared.join(part)), 0o755, "{part}");
        }
        // Existing restrictive component untouched, created
        // child below it pinned.
        let private = dir.path().join("private");
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        create_dir_all_pinned_created(&private.join("x/y")).unwrap();
        assert_eq!(mode_of(&private), 0o700);
        assert_eq!(mode_of(&private.join("x")), 0o755);
        assert_eq!(mode_of(&private.join("x/y")), 0o755);
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_all_dotdot_spelling_and_partial_failure() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o2775)).unwrap();
        // `new/..` must not collect the pre-existing shared
        // parent as missing and pin it.
        create_dir_all_pinned_created(&shared.join("new/../artifacts")).unwrap();
        assert_eq!(mode_of(&shared), 0o2775);
        assert_eq!(mode_of(&shared.join("new")), 0o755);
        assert_eq!(mode_of(&shared.join("artifacts")), 0o755);
        // Partial failure: created intermediate is pinned
        // before the overlong leaf fails.
        let overlong = "x".repeat(300);
        assert!(create_dir_all_pinned_created(&shared.join("a").join(overlong)).is_err());
        assert_eq!(mode_of(&shared.join("a")), 0o755);
        assert_eq!(mode_of(&shared), 0o2775);
        // `link/../x` names beside the link target, and
        // `../../x` keeps both levels (relative spelling
        // resolved by the OS, never lexically popped).
        let elsewhere = dir.path().join("elsewhere/inner");
        fs::create_dir_all(&elsewhere).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        create_dir_all_pinned_created(&link.join("../beside")).unwrap();
        assert_eq!(mode_of(&dir.path().join("elsewhere/beside")), 0o755);
        assert!(!dir.path().join("beside").exists());
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_all_symlink_must_resolve_to_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "x").unwrap();
        let file_link = dir.path().join("file-link");
        std::os::unix::fs::symlink(&file, &file_link).unwrap();
        assert!(create_dir_all_pinned_created(&file_link).is_err());
        assert!(create_dir_all_pinned_created(&file_link.join("child")).is_err());
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("gone"), &dangling).unwrap();
        assert!(create_dir_all_pinned_created(&dangling).is_err());
        // A directory link stays traversable, final and
        // intermediate alike.
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let dir_link = dir.path().join("dir-link");
        std::os::unix::fs::symlink(&real, &dir_link).unwrap();
        create_dir_all_pinned_created(&dir_link).unwrap();
        create_dir_all_pinned_created(&dir_link.join("child")).unwrap();
        assert!(real.join("child").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn root_component_mode_keeps_only_actual_planned_shared() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        // `tmp` is the one unconditionally planned shared
        // directory: created or existing, it takes 0o1777.
        let tmp = dir.path().join("tmp");
        fs::create_dir(&tmp).unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_root_component_mode(Path::new("tmp"), &tmp, true, None).unwrap();
        assert_eq!(mode_of(&tmp), 0o1777, "tmp created");
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
        ensure_root_component_mode(Path::new("tmp"), &tmp, false, None).unwrap();
        assert_eq!(mode_of(&tmp), 0o1777, "tmp existing");
        // `var/tmp` is an ordinary parent in the runner plan
        // (home `var/tmp/abuild`): a private existing
        // directory is never forced shared, a created one
        // pins the ordinary 0o755.
        let var_tmp = dir.path().join("var-tmp");
        fs::create_dir(&var_tmp).unwrap();
        fs::set_permissions(&var_tmp, fs::Permissions::from_mode(0o700)).unwrap();
        ensure_root_component_mode(Path::new("var/tmp"), &var_tmp, false, None).unwrap();
        assert_eq!(mode_of(&var_tmp), 0o700, "var/tmp private existing");
        fs::set_permissions(&var_tmp, fs::Permissions::from_mode(0o2775)).unwrap();
        ensure_root_component_mode(Path::new("var/tmp"), &var_tmp, true, None).unwrap();
        assert_eq!(mode_of(&var_tmp), 0o755, "var/tmp created");
        // The actual configured shared directory (the
        // runner's shm_dir) already carries the planned
        // 0o1777 when traversed: preserving it is not
        // widening, and sanitizing it would take write
        // access away from the build user. The same path
        // without that configuration — or configured as a
        // different directory — is an ordinary component
        // and sanitizes instead of staying world-writable.
        // At an ordinary mode it is never forced shared.
        for relative in ["dev/shm", "run/shm", "run/myshm"] {
            let target = dir.path().join(relative.replace('/', "-"));
            fs::create_dir(&target).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o1777)).unwrap();
            ensure_root_component_mode(
                Path::new(relative),
                &target,
                false,
                Some(Path::new(relative)),
            )
            .unwrap();
            assert_eq!(
                mode_of(&target),
                0o1777,
                "{relative} configured shared existing"
            );
            fs::set_permissions(&target, fs::Permissions::from_mode(0o1777)).unwrap();
            ensure_root_component_mode(Path::new(relative), &target, false, None).unwrap();
            assert_eq!(mode_of(&target), 0o755, "{relative} unconfigured existing");
            let other = if relative == "dev/shm" {
                "run/shm"
            } else {
                "dev/shm"
            };
            fs::set_permissions(&target, fs::Permissions::from_mode(0o1777)).unwrap();
            ensure_root_component_mode(Path::new(relative), &target, false, Some(Path::new(other)))
                .unwrap();
            assert_eq!(
                mode_of(&target),
                0o755,
                "{relative} configured elsewhere existing"
            );
            fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
            ensure_root_component_mode(
                Path::new(relative),
                &target,
                false,
                Some(Path::new(relative)),
            )
            .unwrap();
            assert_eq!(mode_of(&target), 0o700, "{relative} private existing");
            fs::set_permissions(&target, fs::Permissions::from_mode(0o2775)).unwrap();
            ensure_root_component_mode(
                Path::new(relative),
                &target,
                true,
                Some(Path::new(relative)),
            )
            .unwrap();
            assert_eq!(mode_of(&target), 0o755, "{relative} created");
        }
        // Non-planned components keep the staged policy.
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o2775)).unwrap();
        ensure_root_component_mode(Path::new("home"), &home, false, None).unwrap();
        assert_eq!(mode_of(&home), 0o755);
        // An ordinary sticky ancestor is not the configured
        // shm directory: the exact 0o1777 exemption must
        // not leave etc/home/var/tmp, the dev/run parents
        // themselves, or the reserved dev/pts
        // world-writable.
        for relative in ["etc", "home", "var/tmp", "dev", "run", "dev/pts"] {
            let target = dir
                .path()
                .join(format!("sticky-{}", relative.replace('/', "-")));
            fs::create_dir(&target).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o1777)).unwrap();
            ensure_root_component_mode(Path::new(relative), &target, false, None).unwrap();
            assert_eq!(mode_of(&target), 0o755, "{relative} ordinary sticky");
        }
    }

    #[cfg(unix)]
    #[test]
    fn dir_mode_helpers_refuse_final_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o2777)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        // Pin/private/staged/root-component mode changes go
        // through a handle opened without following links:
        // a name swapped to a symlink after the created /
        // plain-directory check must not chmod the target.
        assert!(pin_dir_mode(&link).is_err());
        assert!(make_dir_private(&link).is_err());
        assert!(ensure_staged_dir_mode(&link, true).is_err());
        assert!(ensure_staged_dir_mode(&link, false).is_err());
        assert!(ensure_root_component_mode(Path::new("tmp"), &link, false, None).is_err());
        assert!(ensure_root_component_mode(Path::new("home"), &link, false, None).is_err());
        // A trailing separator or dot spelling must not
        // turn the no-follow open into a follow: on Linux
        // O_NOFOLLOW|O_DIRECTORY rejects `link` but opens
        // its referent for `link/` and `link/.`.
        for suffix in ["/", "/.", "/./"] {
            let spelled = PathBuf::from(format!("{}{suffix}", link.display()));
            assert!(pin_dir_mode(&spelled).is_err(), "pin {spelled:?}");
            assert!(make_dir_private(&spelled).is_err(), "private {spelled:?}");
            assert!(
                ensure_staged_dir_mode(&spelled, false).is_err(),
                "staged {spelled:?}"
            );
            assert!(
                ensure_root_component_mode(Path::new("home"), &spelled, false, None).is_err(),
                "root {spelled:?}"
            );
            assert!(
                chmod_via_path_handle(&spelled, 0o755, false, true, &fs::metadata(&real).unwrap())
                    .is_err(),
                "path handle {spelled:?}"
            );
        }
        assert_eq!(mode_of(&real), 0o2777, "no chmod through the link");
        // The root container itself may be a symlink to a
        // directory: sanitize follows that one deliberate
        // link and strips the container mode on its handle.
        sanitize_dir_mode(&link).unwrap();
        assert_eq!(mode_of(&real), 0o755);
        // The container open refuses a directory other
        // than the checked target identity.
        let other = dir.path().join("other");
        fs::create_dir(&other).unwrap();
        assert!(open_expected_dir(&link, &fs::metadata(&other).unwrap()).is_err());
        assert!(open_expected_dir(&link, &fs::metadata(&real).unwrap()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn dir_mode_helpers_handle_unreadable_owner_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        // Linux pins the inode with O_PATH, so every
        // unreadable owner directory chmods. Other Unix
        // systems pin the child handle itself: an
        // exec-only directory opens search-only and
        // chmods, anything unopenable fails closed with
        // its mode untouched instead of resolving the
        // name again. A privileged process opens
        // everything, so success at the target mode is
        // accepted there.
        let check = |result: io::Result<()>, target: &Path, before: u32, after: u32, what: &str| {
            #[cfg(target_os = "linux")]
            {
                let _ = before;
                result.unwrap();
                assert_eq!(mode_of(target), after, "{what}");
            }
            #[cfg(not(target_os = "linux"))]
            match result {
                Ok(()) => assert_eq!(mode_of(target), after, "{what}"),
                Err(error) => {
                    // The unreadable-child contract is
                    // explicit unsupported, never a
                    // repeated permission error or a
                    // pathname chmod.
                    assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{what}: {error}");
                    assert_eq!(mode_of(target), before, "{what} fails closed");
                }
            }
        };
        // Created under umask 777 or otherwise without a
        // read bit.
        for (name, before, after) in [
            ("pin", 0o000, 0o755),
            ("pin-exec", 0o100, 0o755),
            ("private", 0o000, 0o700),
        ] {
            let target = dir.path().join(name);
            fs::create_dir(&target).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(before)).unwrap();
            let result = if name == "private" {
                make_dir_private(&target)
            } else {
                pin_dir_mode(&target)
            };
            if before & 0o100 != 0 {
                // Exec-only pins through the child handle
                // on every Unix.
                result.unwrap();
                assert_eq!(mode_of(&target), after, "{name}");
            } else {
                check(result, &target, before, after, name);
            }
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        }
        // Exercise the permission-denied fallback directly:
        // a privileged process opens these unreadable
        // directories normally, so the mode assertions
        // alone would pass without the fallback running.
        let direct = dir.path().join("direct-noread");
        fs::create_dir(&direct).unwrap();
        fs::set_permissions(&direct, fs::Permissions::from_mode(0o000)).unwrap();
        check(
            chmod_via_path_handle(&direct, 0o755, false, true, &fs::metadata(&direct).unwrap()),
            &direct,
            0o000,
            0o755,
            "direct",
        );
        fs::set_permissions(&direct, fs::Permissions::from_mode(0o755)).unwrap();
        // A different directory occupying the name than
        // the caller sampled refuses before any chmod:
        // the fallback compares the opened handle
        // against the expected identity first.
        let swapped = dir.path().join("swapped-noread");
        fs::create_dir(&swapped).unwrap();
        fs::set_permissions(&swapped, fs::Permissions::from_mode(0o2777)).unwrap();
        assert!(
            chmod_via_path_handle(
                &swapped,
                0o755,
                false,
                true,
                &fs::metadata(&direct).unwrap()
            )
            .is_err()
        );
        assert_eq!(mode_of(&swapped), 0o2777, "no chmod on identity mismatch");
        // Sanitize of an unclean no-read directory masks it.
        let staged = dir.path().join("staged-noread");
        fs::create_dir(&staged).unwrap();
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o020)).unwrap();
        check(
            ensure_staged_dir_mode(&staged, false),
            &staged,
            0o020,
            0o000,
            "staged",
        );
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).unwrap();
        // Root tmp forcing likewise.
        let tmp = dir.path().join("tmp-noread");
        fs::create_dir(&tmp).unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o000)).unwrap();
        check(
            ensure_root_component_mode(Path::new("tmp"), &tmp, false, None),
            &tmp,
            0o000,
            0o1777,
            "tmp",
        );
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).unwrap();
        // An existing exact shared mode is preserved only
        // on the actual configured shared directory; the
        // same path unconfigured, and ordinary components,
        // sanitize the sticky shape.
        for relative in ["dev/shm", "run/myshm"] {
            let target = dir
                .path()
                .join(format!("shared-{}", relative.replace('/', "-")));
            fs::create_dir(&target).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o1777)).unwrap();
            ensure_root_component_mode(
                Path::new(relative),
                &target,
                false,
                Some(Path::new(relative)),
            )
            .unwrap();
            assert_eq!(mode_of(&target), 0o1777, "{relative} configured shared");
            fs::set_permissions(&target, fs::Permissions::from_mode(0o1777)).unwrap();
            ensure_root_component_mode(Path::new(relative), &target, false, None).unwrap();
            assert_eq!(mode_of(&target), 0o755, "{relative} unconfigured shared");
        }
        for relative in ["home", "var/tmp", "etc"] {
            let target = dir
                .path()
                .join(format!("shared-{}", relative.replace('/', "-")));
            fs::create_dir(&target).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o1777)).unwrap();
            ensure_root_component_mode(Path::new(relative), &target, false, None).unwrap();
            assert_eq!(mode_of(&target), 0o755, "{relative} existing shared");
        }
        // The permission-denied branch exempts nothing
        // either: a non-exact sticky mode on the
        // configured path sanitizes (or fails closed
        // where the child cannot be pinned).
        let denied = dir.path().join("shared-denied");
        fs::create_dir(&denied).unwrap();
        fs::set_permissions(&denied, fs::Permissions::from_mode(0o1020)).unwrap();
        check(
            ensure_root_component_mode(
                Path::new("run/myshm"),
                &denied,
                false,
                Some(Path::new("run/myshm")),
            ),
            &denied,
            0o1020,
            0o000,
            "configured non-exact",
        );
        fs::set_permissions(&denied, fs::Permissions::from_mode(0o755)).unwrap();
        // File mode through a no-follow handle: an
        // unreadable owner file chmods where it can be
        // pinned, a symlink refuses untouched.
        let file = dir.path().join("file");
        fs::write(&file, "x").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        check(
            set_file_mode_no_follow(&file, 0o644),
            &file,
            0o000,
            0o644,
            "file",
        );
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join("file-link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(set_file_mode_no_follow(&link, 0o777).is_err());
        assert_eq!(mode_of(&file), 0o644, "no chmod through the link");
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_all_caller_honors_umask_and_capped_never_writable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        // Caller-owned creation is not pinned: under a
        // setgid shared parent the created component keeps
        // the inherited setgid a plain create_dir_all would
        // leave (and a restrictive umask stays restrictive),
        // where the pinned helper strips to 0o755.
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o2775)).unwrap();
        let caller = shared.join("logs/nested");
        create_dir_all_caller(&caller).unwrap();
        // Linux mkdir inherits the setgid bit from a setgid
        // parent; macOS mkdir inherits only the group. The
        // caller policy leaves either exactly as a plain
        // create_dir_all would, never pinning it away.
        #[cfg(target_os = "linux")]
        {
            assert_ne!(
                mode_of(&shared.join("logs")) & 0o2000,
                0,
                "caller keeps setgid"
            );
            assert_ne!(mode_of(&caller) & 0o2000, 0, "caller keeps setgid");
        }
        #[cfg(not(target_os = "linux"))]
        {
            use std::os::unix::fs::MetadataExt;
            let shared_gid = fs::metadata(&shared).unwrap().gid();
            assert_eq!(fs::metadata(&caller).unwrap().gid(), shared_gid);
            assert_eq!(mode_of(&caller) & 0o2000, 0, "no setgid bit on macOS");
        }
        // Pre-existing caller components stay exactly intact.
        let before = mode_of(&caller);
        create_dir_all_caller(&caller).unwrap();
        assert_eq!(mode_of(&caller), before);
        // Capped creation never requests group/other write,
        // whatever the umask; the final pin still applies.
        let capped = dir.path().join("capped");
        create_dir_capped(&capped).unwrap();
        assert_eq!(mode_of(&capped) & 0o022, 0);
        // Caller traversal checks match the pinned helper:
        // a dangling final link is not a directory.
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("gone"), &dangling).unwrap();
        assert!(create_dir_all_caller(&dangling).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_all_leaf_pinned_keeps_caller_ancestors() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        // Missing caller-owned ancestors above a managed
        // leaf take the caller's creation policy, never
        // staging 0o755: under a setgid shared parent the
        // ancestor keeps what plain creation leaves (the
        // setgid bit on Linux, the inherited group on
        // macOS), while the leaf pins 0o755.
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o2775)).unwrap();
        let leaf = shared.join("private/root");
        create_dir_all_leaf_pinned(&leaf).unwrap();
        #[cfg(target_os = "linux")]
        assert_ne!(
            mode_of(&shared.join("private")) & 0o2000,
            0,
            "caller ancestor keeps setgid"
        );
        #[cfg(not(target_os = "linux"))]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                fs::metadata(shared.join("private")).unwrap().gid(),
                fs::metadata(&shared).unwrap().gid()
            );
        }
        assert_eq!(mode_of(&leaf), 0o755, "managed leaf pins");
        assert_eq!(mode_of(&shared), 0o2775, "existing ancestor intact");
        // An existing restrictive leaf stays exactly intact.
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o700)).unwrap();
        create_dir_all_leaf_pinned(&leaf).unwrap();
        assert_eq!(mode_of(&leaf), 0o700);
        // A leaf with no parent component still pins.
        let bare = dir.path().join("bare");
        create_dir_all_leaf_pinned(&bare).unwrap();
        assert_eq!(mode_of(&bare), 0o755);
    }

    #[cfg(unix)]
    #[test]
    fn staged_race_created_intermediate_is_sanitized() {
        use std::os::unix::fs::PermissionsExt;
        // Deterministic race: the creator seam creates the
        // intermediate setgid group/other-writable and
        // reports AlreadyExists, exactly the race branch.
        for (sanitize, expected) in [(true, 0o755), (false, 0o2777)] {
            let root = tempfile::tempdir().unwrap();
            let intermediate = root.path().join("a");
            let create = |path: &Path| -> io::Result<()> {
                if path == intermediate {
                    fs::create_dir(path)?;
                    fs::set_permissions(path, fs::Permissions::from_mode(0o2777))?;
                    return Err(io::Error::new(io::ErrorKind::AlreadyExists, "raced"));
                }
                fs::create_dir(path)
            };
            create_dir_all_impl(&intermediate.join("b"), sanitize, true, &create).unwrap();
            assert_eq!(
                fs::metadata(&intermediate).unwrap().permissions().mode() & 0o7777,
                expected,
                "sanitize={sanitize}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn ensure_staged_dir_refuses_symlink_and_keeps_restrictive() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(ensure_staged_dir(&link).is_err());
        assert!(ensure_staged_dir(&link.join(".")).is_err());
        assert!(ensure_staged_dir(Path::new(&format!("{}/", link.display()))).is_err());
        assert_eq!(mode_of(&real), 0o700, "no chmod through the link");
        ensure_staged_dir(&real).unwrap();
        assert_eq!(mode_of(&real), 0o700);
        let fresh = dir.path().join("fresh/nested");
        ensure_staged_dir(&fresh).unwrap();
        assert_eq!(mode_of(&fresh), 0o755);
    }

    #[cfg(unix)]
    #[test]
    fn contained_copy_verifies_the_opened_file_against_the_tree() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("tree");
        fs::create_dir(&tree).unwrap();
        let tree_physical = physical_path(&tree).unwrap();
        fs::write(tree.join("real.txt"), "real\n").unwrap();
        let inside = tree.join("inside.txt");
        std::os::unix::fs::symlink("real.txt", &inside).unwrap();
        let target = dir.path().join("staged.txt");
        copy_contained_file_masked(&inside, &tree_physical, &target, |mode| mode & 0o777).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "real\n");
        // A plain inside file copies the same way.
        copy_contained_file_masked(&tree.join("real.txt"), &tree_physical, &target, |mode| {
            mode & 0o777
        })
        .unwrap();
        // An escaping link refuses at copy time and
        // publishes nothing: the containment judgement
        // rests on the opened file, not an earlier check.
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, "outside\n").unwrap();
        let escaping = tree.join("escaping.txt");
        std::os::unix::fs::symlink(&outside, &escaping).unwrap();
        let refused = dir.path().join("refused.txt");
        let error =
            copy_contained_file_masked(&escaping, &tree_physical, &refused, |mode| mode & 0o777)
                .unwrap_err();
        assert!(error.to_string().contains("outside"), "{error}");
        assert!(!refused.exists());
        // A link to a directory is not a regular file.
        let dir_link = tree.join("dir-link");
        std::os::unix::fs::symlink(&tree, &dir_link).unwrap();
        assert!(
            copy_contained_file_masked(&dir_link, &tree_physical, &refused, |mode| mode & 0o777)
                .is_err()
        );
        assert!(!refused.exists());
        // A FIFO inside the tree refuses at the opened
        // descriptor instead of blocking the open on a
        // writer that never comes.
        let fifo = tree.join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let fifo_copy = fifo.clone();
        let tree_copy = tree_physical.clone();
        let refused_copy = refused.clone();
        let error = bounded(move || {
            copy_contained_file_masked(&fifo_copy, &tree_copy, &refused_copy, |mode| mode & 0o777)
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert!(!refused.exists());
        // The mode handed to `mode_of` is the opened
        // file's mode with special bits intact and
        // nothing added: the caller masks, this layer
        // derives exactly.
        let special = tree.join("special.txt");
        fs::write(&special, "special\n").unwrap();
        fs::set_permissions(&special, fs::Permissions::from_mode(0o4755)).unwrap();
        let mut seen = 0;
        copy_contained_file_masked(&special, &tree_physical, &target, |mode| {
            seen = mode;
            mode & 0o777
        })
        .unwrap();
        assert_eq!(seen, 0o4755);
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "special\n");
    }

    #[cfg(unix)]
    #[test]
    fn masked_copy_publishes_no_special_bits_and_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let source = dir.path().join("source");
        fs::write(&source, "payload").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o7777)).unwrap();
        let target = dir.path().join("target");
        copy_file_masked(&source, &target, masked_file_mode(&source).unwrap()).unwrap();
        assert_eq!(mode_of(&target), 0o777);
        assert_eq!(fs::read_to_string(&target).unwrap(), "payload");
        assert_eq!(mode_of(&source), 0o7777);
        // A mode argument carrying special bits is masked too.
        copy_file_masked(&source, &target, 0o4755).unwrap();
        assert_eq!(mode_of(&target), 0o755);
        // Failure leaves neither the staged name nor temp residue.
        let missing = dir.path().join("missing");
        assert!(copy_file_masked(&missing, &dir.path().join("nope"), 0o644).is_err());
        assert!(!dir.path().join("nope").exists());
        // Non-regular sources (direct or through a link)
        // refuse before open instead of blocking on a FIFO.
        let fifo = dir.path().join("fifo-source");
        make_fifo(&fifo).unwrap();
        assert!(copy_file_masked(&fifo, &dir.path().join("fifo-copy"), 0o644).is_err());
        let fifo_link = dir.path().join("fifo-link");
        std::os::unix::fs::symlink(&fifo, &fifo_link).unwrap();
        assert!(copy_file_masked(&fifo_link, &dir.path().join("fifo-copy"), 0o644).is_err());
        assert!(!dir.path().join("fifo-copy").exists());
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert!(
            names
                .iter()
                .all(|name| !name.to_string_lossy().starts_with(".buildcrab-copy-")),
            "{names:?}"
        );
        // A failed copy over a pre-existing special-bit
        // target leaves no special-bit file at the name.
        let stale = dir.path().join("stale");
        fs::write(&stale, "old").unwrap();
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o4755)).unwrap();
        assert!(copy_file_masked(&missing, &stale, 0o644).is_err());
        assert!(!stale.exists());
        // Masked write publishes contents and mode together.
        write_file_masked(&stale, b"cfg", 0o4755).unwrap();
        assert_eq!(mode_of(&stale), 0o755);
        assert_eq!(fs::read_to_string(&stale).unwrap(), "cfg");
        // Container sanitize strips special/group/other write,
        // preserving a restrictive mode.
        for (before, after) in [
            (0o7777, 0o755),
            (0o2777, 0o755),
            (0o700, 0o700),
            (0o750, 0o750),
        ] {
            let container = dir.path().join(format!("container-{before:o}"));
            fs::create_dir(&container).unwrap();
            fs::set_permissions(&container, fs::Permissions::from_mode(before)).unwrap();
            sanitize_dir_mode(&container).unwrap();
            assert_eq!(mode_of(&container), after, "{before:o}");
        }
        // A temp container pins private; ensured components
        // pin only when created, existing ones sanitize.
        let container = dir.path().join("private-temp");
        fs::create_dir(&container).unwrap();
        fs::set_permissions(&container, fs::Permissions::from_mode(0o755)).unwrap();
        make_dir_private(&container).unwrap();
        assert_eq!(mode_of(&container), 0o700);
        for (created, before, after) in [
            (true, 0o2775, 0o755),
            (true, 0o700, 0o755),
            (false, 0o700, 0o700),
            (false, 0o750, 0o750),
            (false, 0o2775, 0o755),
            (false, 0o7777, 0o755),
        ] {
            let staged = dir.path().join(format!("staged-{created}-{before:o}"));
            fs::create_dir(&staged).unwrap();
            fs::set_permissions(&staged, fs::Permissions::from_mode(before)).unwrap();
            ensure_staged_dir_mode(&staged, created).unwrap();
            assert_eq!(mode_of(&staged), after, "created={created} {before:o}");
        }
    }

    #[test]
    fn nonexistent_tail_resolves_against_existing_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let resolved = physical_path(&dir.path().join("no/such/dir")).unwrap();
        assert_eq!(
            resolved,
            dir.path().canonicalize().unwrap().join("no/such/dir")
        );
    }

    #[cfg(unix)]
    #[test]
    fn named_metadata_never_follows_final_link_spelling() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        for suffix in ["", "/", "//", "/.", "/./", "/./."] {
            let named = PathBuf::from(format!("{}{suffix}", link.display()));
            let metadata = named_symlink_metadata(&named).unwrap();
            assert!(
                metadata.file_type().is_symlink(),
                "spelling {named:?} followed the link"
            );
        }
        // A real directory keeps its identity in every spelling,
        // and a final `..` still names the physical parent.
        for suffix in ["", "/", "/."] {
            let named = PathBuf::from(format!("{}{suffix}", target.display()));
            let metadata = named_symlink_metadata(&named).unwrap();
            assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        }
        let parent = named_symlink_metadata(&link.join("..")).unwrap();
        assert!(parent.is_dir() && !parent.file_type().is_symlink());
        // Absence stays absence in every spelling.
        let absent = PathBuf::from(format!("{}/", dir.path().join("gone").display()));
        assert_eq!(
            named_symlink_metadata(&absent).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[cfg(unix)]
    #[test]
    fn parent_dir_applies_to_symlink_target_not_lexical_parent() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let inner = real.join("inner");
        fs::create_dir_all(&inner).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&inner, &link).unwrap();
        // link/../sibling is real/sibling, not dir/sibling.
        let resolved = physical_path(&link.join("../sibling")).unwrap();
        assert_eq!(resolved, real.canonicalize().unwrap().join("sibling"));
        // A dangling symlink still resolves to its target location.
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("gone/deep"), &dangling).unwrap();
        let resolved = physical_path(&dangling.join("../other")).unwrap();
        assert_eq!(
            resolved,
            dir.path().canonicalize().unwrap().join("gone/other")
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_depth_boundary_and_loop() {
        let dir = tempfile::tempdir().unwrap();
        // Canonicalize once: a symlinked temp prefix (macOS
        // /var) would otherwise spend one depth hop itself.
        let root = dir.path().canonicalize().unwrap();
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        // A chain of exactly MAX_SYMLINK_DEPTH links resolves;
        // one more link crosses the limit. This pins the
        // boundary itself, not just that some limit exists.
        let mut next = target.clone();
        for index in (0..MAX_SYMLINK_DEPTH).rev() {
            let link = root.join(format!("link{index}"));
            std::os::unix::fs::symlink(&next, &link).unwrap();
            next = link;
        }
        assert_eq!(
            physical_path(&next).unwrap(),
            target.canonicalize().unwrap()
        );
        let extra = root.join("extra");
        std::os::unix::fs::symlink(&next, &extra).unwrap();
        assert_eq!(
            physical_path(&extra).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // A loop hits the same limit instead of recursing
        // forever: depth must advance on every hop.
        let a = root.join("a");
        let b = root.join("b");
        std::os::unix::fs::symlink(&b, &a).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();
        assert_eq!(
            physical_path(&a).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(unix)]
    #[test]
    fn hard_link_publish_rejects_unplain_candidate() {
        use std::os::unix::fs::PermissionsExt;
        // The source can change between the caller type
        // check and the link: the candidate actually
        // linked is validated no-follow before publish,
        // and a symlink, special-bit or non-regular
        // candidate falls back instead of publishing.
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::write(&source, "new").unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "old").unwrap();
        let normal = dir.path().join("normal");
        fs::write(&normal, "normal").unwrap();
        let linked = hard_link_publish_with(&source, &target, |_, candidate| {
            std::os::unix::fs::symlink(&normal, candidate)
        })
        .unwrap();
        assert!(!linked, "symlink candidate must not publish");
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
        let special = dir.path().join("special");
        fs::write(&special, "special").unwrap();
        fs::set_permissions(&special, fs::Permissions::from_mode(0o4755)).unwrap();
        let linked = hard_link_publish_with(&source, &target, |_, candidate| {
            fs::hard_link(&special, candidate)
        })
        .unwrap();
        assert!(!linked, "special-bit candidate must not publish");
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
        let linked =
            hard_link_publish_with(&source, &target, |_, candidate| make_fifo(candidate)).unwrap();
        assert!(!linked, "non-regular candidate must not publish");
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
        // No temp candidate name leaks on any rejection.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
        // The named inode decides special bits, never a
        // followed link target.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&special, &link).unwrap();
        assert!(!has_special_bits(&link));
        assert!(has_special_bits(&special));
        assert!(!has_special_bits(&normal));
        assert!(has_special_bits(&dir.path().join("gone")));
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_all_race_preserves_stat_errors() {
        // mkdir AlreadyExists, then the entry is gone by
        // the stat: the stat error surfaces, not the
        // earlier name collision.
        let root = tempfile::tempdir().unwrap();
        let gone = root.path().join("gone");
        let create = |path: &Path| -> io::Result<()> {
            if path == gone {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "raced"));
            }
            fs::create_dir(path)
        };
        let error = create_dir_all_impl(&gone.join("b"), true, true, &create).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
        // A race-created symlink whose target cannot be
        // resolved for a reason other than absence
        // propagates that error instead of reading as a
        // name collision.
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("private");
        fs::create_dir(&private).unwrap();
        fs::write(private.join("file"), "x").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
        let raced = root.path().join("raced");
        let create = |path: &Path| -> io::Result<()> {
            if path == raced {
                std::os::unix::fs::symlink(private.join("file"), path)?;
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "raced"));
            }
            fs::create_dir(path)
        };
        let result = create_dir_all_impl(&raced.join("b"), true, true, &create);
        // A privileged process searches mode-000 anyway
        // and sees the regular file (AlreadyExists); only
        // assert PermissionDenied when search really is
        // denied for this process.
        let search_denied = fs::metadata(private.join("file"))
            .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        if search_denied {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn hard_link_no_replace_publishes_only_a_plain_new_name() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let source = dir.path().join("source");
        fs::write(&source, "payload").unwrap();
        // Success publishes another name for the source inode.
        let target = dir.path().join("target");
        assert!(hard_link_no_replace(&source, &target).unwrap());
        assert_eq!(
            fs::metadata(&target).unwrap().ino(),
            fs::metadata(&source).unwrap().ino()
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "payload");
        // An existing destination refuses with AlreadyExists
        // and stands byte-identical; the caller must not
        // fall back to a copy over it.
        let other = dir.path().join("other");
        fs::write(&other, "other").unwrap();
        let error = hard_link_no_replace(&other, &target).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "payload");
        // A missing source or parent is the copy-fallback
        // signal, not an error, and creates nothing.
        let missing_target = dir.path().join("missing-target");
        assert!(!hard_link_no_replace(&dir.path().join("gone"), &missing_target).unwrap());
        assert!(!missing_target.exists());
        assert!(!hard_link_no_replace(&source, &dir.path().join("gone/target")).unwrap());
        // Special-bit, symlink, FIFO and directory sources
        // never publish at the target name.
        let special = dir.path().join("special");
        fs::write(&special, "special").unwrap();
        fs::set_permissions(&special, fs::Permissions::from_mode(0o4755)).unwrap();
        let special_target = dir.path().join("special-target");
        assert!(!hard_link_no_replace(&special, &special_target).unwrap());
        assert!(!special_target.exists());
        assert_eq!(mode_of(&special), 0o4755);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        let link_target = dir.path().join("link-target");
        assert!(!hard_link_no_replace(&link, &link_target).unwrap());
        assert!(!link_target.exists());
        let fifo = dir.path().join("fifo");
        make_fifo(&fifo).unwrap();
        let fifo_target = dir.path().join("fifo-target");
        assert!(!hard_link_no_replace(&fifo, &fifo_target).unwrap());
        assert!(!fifo_target.exists());
        let subdir = dir.path().join("subdir");
        fs::create_dir(&subdir).unwrap();
        let subdir_target = dir.path().join("subdir-target");
        assert!(!hard_link_no_replace(&subdir, &subdir_target).unwrap());
        assert!(!subdir_target.exists());
        // A target name the filesystem refuses for a reason
        // other than existence is likewise the fallback
        // signal, not an error.
        let overlong = dir.path().join("x".repeat(300));
        assert!(!hard_link_no_replace(&source, &overlong).unwrap());
        // No temp candidate name leaks on any path.
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 7, "{names:?}");
        assert!(
            names
                .iter()
                .all(|name| !name.to_string_lossy().starts_with(".buildcrab-copy-")),
            "{names:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn hard_link_no_replace_retries_collisions_and_rechecks_target() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::write(&source, "payload").unwrap();
        let target = dir.path().join("target");
        // A candidate-name collision retries the next name
        // and still publishes.
        let mut collisions = 0;
        let linked = hard_link_no_replace_with(&source, &target, |from, to| {
            if to != target.as_path() && collisions == 0 {
                collisions = 1;
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "raced"));
            }
            fs::hard_link(from, to)
        })
        .unwrap();
        assert!(linked);
        assert_eq!(fs::read_to_string(&target).unwrap(), "payload");
        fs::remove_file(&target).unwrap();
        // A candidate link failure other than a collision
        // is the fallback signal immediately.
        let linked = hard_link_no_replace_with(&source, &target, |from, to| {
            if to == target.as_path() {
                fs::hard_link(from, to)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "link refused",
                ))
            }
        })
        .unwrap();
        assert!(!linked);
        assert!(!target.exists());
        // A second-link failure other than AlreadyExists is
        // the fallback signal; AlreadyExists propagates.
        let linked = hard_link_no_replace_with(&source, &target, |from, to| {
            if to == target.as_path() {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "link refused",
                ))
            } else {
                fs::hard_link(from, to)
            }
        })
        .unwrap();
        assert!(!linked);
        assert!(!target.exists());
        let error = hard_link_no_replace_with(&source, &target, |from, to| {
            if to == target.as_path() {
                Err(io::Error::new(io::ErrorKind::AlreadyExists, "raced"))
            } else {
                fs::hard_link(from, to)
            }
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert!(!target.exists());
        // A non-plain name landing at the target between
        // the candidate check and the second link (a race
        // swap) is removed and reads as fallback, never as
        // a published link.
        let linked = hard_link_no_replace_with(&source, &target, |from, to| {
            if to == target.as_path() {
                std::os::unix::fs::symlink(&source, to)
            } else {
                fs::hard_link(from, to)
            }
        })
        .unwrap();
        assert!(!linked, "symlink at target must not publish");
        assert!(fs::symlink_metadata(&target).is_err());
        let special = dir.path().join("special");
        fs::write(&special, "special").unwrap();
        fs::set_permissions(&special, fs::Permissions::from_mode(0o4755)).unwrap();
        let linked = hard_link_no_replace_with(&source, &target, |from, to| {
            if to == target.as_path() {
                fs::hard_link(&special, to)
            } else {
                fs::hard_link(from, to)
            }
        })
        .unwrap();
        assert!(!linked, "special-bit target must not publish");
        assert!(!target.exists());
        // No temp candidate name leaks on any path.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn hard_link_publish_retries_collisions_and_exhausts() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::write(&source, "new").unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "old").unwrap();
        // A candidate-name collision retries the next
        // name and still publishes over the destination.
        let mut collisions = 0;
        let linked = hard_link_publish_with(&source, &target, |from, to| {
            if collisions == 0 {
                collisions = 1;
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "raced"));
            }
            fs::hard_link(from, to)
        })
        .unwrap();
        assert!(linked);
        assert_eq!(
            fs::metadata(&target).unwrap().ino(),
            fs::metadata(&source).unwrap().ino()
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        // Collisions without end exhaust as a collision
        // error after 64 candidates, destination standing.
        let mut attempts = 0;
        let error = hard_link_publish_with(&source, &target, |_, _| {
            attempts += 1;
            Err(io::Error::new(io::ErrorKind::AlreadyExists, "raced"))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert_eq!(attempts, 64);
        assert_eq!(fs::read_to_string(&target).unwrap(), "new");
    }

    #[cfg(unix)]
    #[test]
    fn hard_link_direct_shapes_judge_the_landed_name() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::write(&source, "payload").unwrap();
        // Publish shape: an existing destination takes
        // the fallback without any link attempt.
        let target = dir.path().join("target");
        fs::write(&target, "old").unwrap();
        let mut calls = 0;
        let linked = hard_link_publish_direct(&source, &target, |from, to| {
            calls += 1;
            fs::hard_link(from, to)
        })
        .unwrap();
        assert!(!linked);
        assert_eq!(calls, 0);
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
        fs::remove_file(&target).unwrap();
        // A plain landed link publishes as another name
        // for the source inode.
        assert!(
            hard_link_publish_direct(&source, &target, |from, to| { fs::hard_link(from, to) })
                .unwrap()
        );
        assert_eq!(
            fs::metadata(&target).unwrap().ino(),
            fs::metadata(&source).unwrap().ino()
        );
        fs::remove_file(&target).unwrap();
        // A non-plain landed name is removed and reads
        // as fallback, never as a published link.
        let linked = hard_link_publish_direct(&source, &target, |from, to| {
            std::os::unix::fs::symlink(from, to)
        })
        .unwrap();
        assert!(!linked, "symlink at target must not publish");
        assert!(fs::symlink_metadata(&target).is_err());
        // A link failure is the fallback signal.
        let linked = hard_link_publish_direct(&source, &target, |_, _| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "link refused",
            ))
        })
        .unwrap();
        assert!(!linked);
        assert!(!target.exists());
        // A destination appearing at link time is also
        // the fallback signal in the publish shape —
        // AlreadyExists propagates only in the
        // no-replace shape — and the raced destination
        // stands for the masked-copy fallback.
        let linked = hard_link_publish_direct(&source, &target, |_, to| {
            fs::write(to, "raced").unwrap();
            Err(io::Error::new(io::ErrorKind::AlreadyExists, "raced"))
        })
        .unwrap();
        assert!(!linked);
        assert_eq!(fs::read_to_string(&target).unwrap(), "raced");
        fs::remove_file(&target).unwrap();
        // No-replace shape: an existing destination
        // refuses before any link attempt and stands.
        fs::write(&target, "old").unwrap();
        let mut calls = 0;
        let error = hard_link_no_replace_direct(&source, &target, |from, to| {
            calls += 1;
            fs::hard_link(from, to)
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert_eq!(calls, 0);
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
        fs::remove_file(&target).unwrap();
        assert!(
            hard_link_no_replace_direct(&source, &target, |from, to| { fs::hard_link(from, to) })
                .unwrap()
        );
        assert_eq!(
            fs::metadata(&target).unwrap().ino(),
            fs::metadata(&source).unwrap().ino()
        );
        fs::remove_file(&target).unwrap();
        let linked = hard_link_no_replace_direct(&source, &target, |from, to| {
            std::os::unix::fs::symlink(from, to)
        })
        .unwrap();
        assert!(!linked, "symlink at target must not publish");
        assert!(fs::symlink_metadata(&target).is_err());
        // A destination appearing at link time
        // propagates AlreadyExists; any other failure
        // is the fallback signal.
        let error = hard_link_no_replace_direct(&source, &target, |_, _| {
            Err(io::Error::new(io::ErrorKind::AlreadyExists, "raced"))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        let linked = hard_link_no_replace_direct(&source, &target, |_, _| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "link refused",
            ))
        })
        .unwrap();
        assert!(!linked);
        assert!(!target.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn masked_publish_temp_collisions_and_stat_errors() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // A candidate-name collision retries the next
        // name; the created temp is the fresh name.
        let taken = dir.path().join("taken");
        fs::write(&taken, "taken").unwrap();
        let fresh = dir.path().join("fresh");
        let mut names = 0;
        let (path, file) = create_publish_temp_with(dir.path(), |_| {
            names += 1;
            if names == 1 {
                taken.clone()
            } else {
                fresh.clone()
            }
        })
        .unwrap();
        assert_eq!(path, fresh);
        // The publish temp is private from creation:
        // mode 0600 before any masked mode is applied.
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(file);
        assert_eq!(fs::read_to_string(&taken).unwrap(), "taken");
        // Collisions without end exhaust after 64
        // candidates as a collision error.
        let mut attempts = 0;
        let error = create_publish_temp_with(dir.path(), |_| {
            attempts += 1;
            taken.clone()
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert!(error.to_string().contains("collision"), "{error}");
        assert_eq!(attempts, 64);
        // A creation failure other than a collision
        // propagates as itself at once.
        let mut attempts = 0;
        let error = create_publish_temp_with(dir.path(), |_| {
            attempts += 1;
            dir.path().join("gone/temp")
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
        assert_eq!(attempts, 1);
        // A destination stat failure other than absence
        // propagates before anything is written: only
        // absence or a plain file may be replaced.
        let overlong = dir.path().join("x".repeat(300));
        let mut wrote = false;
        let result = publish_masked_with(
            &overlong,
            0o644,
            |output| {
                use std::io::Write;
                wrote = true;
                output.write_all(b"x")?;
                Ok(1)
            },
            |from, to| fs::rename(from, to),
        );
        assert!(result.is_err());
        assert!(!wrote, "stat failure must precede the write");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn sanitize_dir_mode_refuses_non_directories_and_unreadable_clean() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        // A regular file or FIFO is not a container link:
        // the open error surfaces as NotADirectory and the
        // entry is untouched.
        let file = dir.path().join("file");
        fs::write(&file, "x").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            sanitize_dir_mode(&file).unwrap_err().kind(),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(mode_of(&file), 0o777);
        let fifo = dir.path().join("fifo");
        make_fifo(&fifo).unwrap();
        let fifo_copy = fifo.clone();
        assert_eq!(
            bounded(move || sanitize_dir_mode(&fifo_copy))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(
            sanitize_dir_mode(&dir.path().join("gone"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        // A container link to a file, or dangling, refuses
        // as InvalidInput instead of following it.
        let file_link = dir.path().join("file-link");
        std::os::unix::fs::symlink(&file, &file_link).unwrap();
        assert_eq!(
            sanitize_dir_mode(&file_link).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(mode_of(&file), 0o777);
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("gone"), &dangling).unwrap();
        assert_eq!(
            sanitize_dir_mode(&dangling).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // A link loop surfaces the resolution error itself,
        // not the dangling-link InvalidInput conversion.
        let loop_link = dir.path().join("loop");
        std::os::unix::fs::symlink(&loop_link, &loop_link).unwrap();
        assert_eq!(
            sanitize_dir_mode(&loop_link).unwrap_err().raw_os_error(),
            Some(libc::ELOOP)
        );
        // An unreadable already-clean directory is a no-op
        // success through the permission-denied branch, for
        // the plain staged variant as well.
        let clean = dir.path().join("clean-noread");
        fs::create_dir(&clean).unwrap();
        fs::set_permissions(&clean, fs::Permissions::from_mode(0o100)).unwrap();
        sanitize_dir_mode(&clean).unwrap();
        assert_eq!(mode_of(&clean), 0o100);
        ensure_staged_dir_mode(&clean, false).unwrap();
        assert_eq!(mode_of(&clean), 0o100);
        // An unreadable unclean directory masks where the
        // inode can be pinned, and fails closed as
        // explicit unsupported where it cannot.
        let unclean = dir.path().join("unclean-noread");
        fs::create_dir(&unclean).unwrap();
        fs::set_permissions(&unclean, fs::Permissions::from_mode(0o020)).unwrap();
        let result = sanitize_dir_mode(&unclean);
        #[cfg(target_os = "linux")]
        {
            result.unwrap();
            assert_eq!(mode_of(&unclean), 0o000);
        }
        #[cfg(not(target_os = "linux"))]
        match result {
            Ok(()) => assert_eq!(mode_of(&unclean), 0o000),
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
                assert_eq!(mode_of(&unclean), 0o020);
            }
        }
        fs::set_permissions(&unclean, fs::Permissions::from_mode(0o755)).unwrap();
        // The same through a deliberate container link.
        let linked_clean = dir.path().join("linked-clean");
        fs::create_dir(&linked_clean).unwrap();
        fs::set_permissions(&linked_clean, fs::Permissions::from_mode(0o100)).unwrap();
        let clean_link = dir.path().join("clean-link");
        std::os::unix::fs::symlink(&linked_clean, &clean_link).unwrap();
        sanitize_dir_mode(&clean_link).unwrap();
        assert_eq!(mode_of(&linked_clean), 0o100);
        let linked_unclean = dir.path().join("linked-unclean");
        fs::create_dir(&linked_unclean).unwrap();
        fs::set_permissions(&linked_unclean, fs::Permissions::from_mode(0o020)).unwrap();
        let unclean_link = dir.path().join("unclean-link");
        std::os::unix::fs::symlink(&linked_unclean, &unclean_link).unwrap();
        let result = sanitize_dir_mode(&unclean_link);
        #[cfg(target_os = "linux")]
        {
            result.unwrap();
            assert_eq!(mode_of(&linked_unclean), 0o000);
        }
        #[cfg(not(target_os = "linux"))]
        match result {
            Ok(()) => assert_eq!(mode_of(&linked_unclean), 0o000),
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
                assert_eq!(mode_of(&linked_unclean), 0o020);
            }
        }
        fs::set_permissions(&linked_unclean, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&linked_clean, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&clean, fs::Permissions::from_mode(0o755)).unwrap();
        // Only a permission-denied open takes the no-op
        // branch: a resource error on a plain clean
        // directory propagates instead of reading as a
        // clean no-op, while permission-denied on the same
        // directory is the no-op.
        let plain = dir.path().join("plain");
        fs::create_dir(&plain).unwrap();
        fs::set_permissions(&plain, fs::Permissions::from_mode(0o755)).unwrap();
        let error = sanitize_dir_mode_with(
            &plain,
            |_| Err(io::Error::from_raw_os_error(libc::EMFILE)),
            open_expected_dir,
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
        sanitize_dir_mode_with(
            &plain,
            |_| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "open refused",
                ))
            },
            open_expected_dir,
        )
        .unwrap();
        // Through a container link, only a permission-denied
        // expected open takes the masked-mode branch: a
        // resource error propagates instead of reading as a
        // clean no-op, and a permission-denied open of an
        // unclean superset mode still masks it.
        let linked = dir.path().join("linked-unclean-seam");
        fs::create_dir(&linked).unwrap();
        fs::set_permissions(&linked, fs::Permissions::from_mode(0o2777)).unwrap();
        let seam_link = dir.path().join("seam-link");
        std::os::unix::fs::symlink(&linked, &seam_link).unwrap();
        let error = sanitize_dir_mode_with(
            &seam_link,
            |_| Err(io::Error::from_raw_os_error(libc::ELOOP)),
            |_, _| Err(io::Error::from_raw_os_error(libc::EMFILE)),
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
        assert_eq!(mode_of(&linked), 0o2777);
        let result = sanitize_dir_mode_with(
            &seam_link,
            |_| Err(io::Error::from_raw_os_error(libc::ELOOP)),
            |_, _| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "open refused",
                ))
            },
        );
        result.unwrap();
        assert_eq!(mode_of(&linked), 0o755);
        fs::set_permissions(&linked, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(mode_of(&plain), 0o755);
        // Pinning a created directory: an unreadable
        // exec-only directory pins 0o755 through the
        // permission-denied path, a restrictive readable
        // one pins too, and a file or final link refuses.
        let created = dir.path().join("created-noread");
        fs::create_dir(&created).unwrap();
        fs::set_permissions(&created, fs::Permissions::from_mode(0o100)).unwrap();
        pin_created_dir(&created).unwrap();
        assert_eq!(mode_of(&created), 0o755);
        let restrictive = dir.path().join("created-restrictive");
        fs::create_dir(&restrictive).unwrap();
        fs::set_permissions(&restrictive, fs::Permissions::from_mode(0o700)).unwrap();
        pin_created_dir(&restrictive).unwrap();
        assert_eq!(mode_of(&restrictive), 0o755);
        assert_eq!(
            pin_created_dir(&file).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let dir_link = dir.path().join("dir-link");
        std::os::unix::fs::symlink(&plain, &dir_link).unwrap();
        assert_eq!(
            pin_created_dir(&dir_link).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(mode_of(&plain), 0o755);
        // Setting an unreadable owner directory to the
        // mode it already carries is a no-op success.
        let exact = dir.path().join("exact-noread");
        fs::create_dir(&exact).unwrap();
        fs::set_permissions(&exact, fs::Permissions::from_mode(0o100)).unwrap();
        set_dir_mode(&exact, 0o100).unwrap();
        assert_eq!(mode_of(&exact), 0o100);
        fs::set_permissions(&exact, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn mode_noops_do_not_chmod_non_owner_entries() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // An already-correct or already-clean mode is a
        // no-op, so a traverser who cannot chmod the entry
        // is not failed for it. System entries owned by
        // another user pin that; a privileged process, or
        // one owning the entry, cannot distinguish a no-op
        // from a same-mode chmod and skips.
        // A freshly created directory carries this
        // process's effective uid as its owner.
        let probe = tempfile::tempdir().unwrap();
        let euid = fs::metadata(probe.path()).unwrap().uid();
        if euid == 0 {
            return;
        }
        if let Ok(metadata) = fs::symlink_metadata("/usr") {
            let mode = metadata.permissions().mode() & 0o7777;
            if metadata.is_dir() && !metadata.file_type().is_symlink() && metadata.uid() != euid {
                set_dir_mode(Path::new("/usr"), mode).unwrap();
                if mode & 0o755 == mode {
                    sanitize_dir_mode(Path::new("/usr")).unwrap();
                    ensure_staged_dir_mode(Path::new("/usr"), false).unwrap();
                    ensure_root_component_mode(Path::new("home"), Path::new("/usr"), false, None)
                        .unwrap();
                }
                if mode == 0o755 {
                    pin_dir_mode(Path::new("/usr")).unwrap();
                    pin_created_dir(Path::new("/usr")).unwrap();
                }
            }
        }
        if let Ok(metadata) = fs::symlink_metadata("/root") {
            let mode = metadata.permissions().mode() & 0o7777;
            // Unreadable to this process: the
            // permission-denied branch must read the
            // already-correct / already-clean mode as a
            // no-op instead of attempting the chmod.
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() != euid
                && mode & 0o044 == 0
            {
                set_dir_mode(Path::new("/root"), mode).unwrap();
                if mode & 0o755 == mode {
                    sanitize_dir_mode(Path::new("/root")).unwrap();
                    ensure_staged_dir_mode(Path::new("/root"), false).unwrap();
                }
            }
        }
        if let Ok(metadata) = fs::symlink_metadata("/etc/shadow") {
            let mode = metadata.permissions().mode() & 0o7777;
            if metadata.is_file() && !metadata.file_type().is_symlink() && metadata.uid() != euid {
                set_file_mode_no_follow(Path::new("/etc/shadow"), mode).unwrap();
            }
        }
    }

    #[test]
    fn overlaps_and_is_within_are_strictness_exact() {
        let root = Path::new("/root");
        let child = Path::new("/root/child");
        let sibling = Path::new("/rootish");
        assert!(overlaps(root, root));
        assert!(overlaps(root, child));
        assert!(overlaps(child, root));
        assert!(!overlaps(root, sibling));
        assert!(!overlaps(sibling, root));
        assert!(is_within(child, root));
        assert!(!is_within(root, root));
        assert!(!is_within(root, child));
        assert!(!is_within(sibling, root));
    }
    #[cfg(unix)]
    #[test]
    fn contained_ancestors_and_sanitised_joins_refuse_escapes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        fs::create_dir_all(root.join("plain")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
        std::os::unix::fs::symlink(root.join("plain"), root.join("inside")).unwrap();
        // A symlinked ancestor resolving outside refuses;
        // one resolving inside the root stands.
        assert!(contained_ancestors(&root, &root.join("escape/file")).is_err());
        assert!(contained_ancestors(&root, &root.join("inside/file")).is_ok());
        assert!(contained_ancestors(&root, &root).is_ok());
        assert!(sanitised_join(&root, "plain/file").is_ok());
        assert!(sanitised_join(&root, "../outside/file").is_err());
        assert!(sanitised_join(&root, "/etc/passwd").is_err());
        assert!(sanitised_join(&root, "escape/file").is_err());
        assert!(sanitised_join(&root, "").is_err());
        assert!(sanitised_bare_join(&root, "file").is_ok());
        assert!(sanitised_bare_join(&root, "plain/file").is_err());
        // A NUL, a dot component, an empty component and an
        // internal `..` refuse as spellings, even where the
        // joined path would stay inside the root.
        for refused in [
            "plain\0file",
            "./file",
            "plain/./file",
            "plain//file",
            "plain/",
            "plain/../file",
        ] {
            assert!(
                sanitised_join(&root, refused).is_err(),
                "{refused:?} must refuse"
            );
        }
        assert_eq!(
            sanitised_join(&root, "plain/file").unwrap(),
            root.join("plain/file")
        );
        // The final component is judged by contained_path
        // and contained_dir: a final link out of the root
        // refuses, one resolving inside, the root itself and
        // a nonexistent tail below contained ancestors pass.
        assert!(contained_path(&root, &root.join("escape")).is_err());
        assert!(contained_dir(&root, &root.join("escape")).is_err());
        assert!(contained_path(&root, &root.join("inside")).is_ok());
        assert!(contained_dir(&root, &root.join("inside")).is_ok());
        assert!(contained_path(&root, &root).is_ok());
        assert!(contained_dir(&root, &root).is_ok());
        assert!(contained_path(&root, &root.join("plain/gone/deep")).is_ok());
        assert!(contained_path(&root, &outside).is_err());
        // A dangling link resolves to nothing, not to an
        // error; links to a directory and a file read as
        // their targets.
        let dangling = root.join("dangling");
        std::os::unix::fs::symlink(root.join("gone"), &dangling).unwrap();
        assert!(!symlink_target_is_dir(&dangling).unwrap());
        assert!(symlink_target_is_dir(&root.join("inside")).unwrap());
        let file = root.join("plain/file");
        fs::write(&file, "x").unwrap();
        let file_link = root.join("file-link");
        std::os::unix::fs::symlink(&file, &file_link).unwrap();
        assert!(!symlink_target_is_dir(&file_link).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn exclusive_temp_is_private_and_unique() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (first, _file) = exclusive_temp_file(dir.path(), "probe").unwrap();
        let (second, _file) = exclusive_temp_file(dir.path(), "probe").unwrap();
        assert_ne!(first, second);
        assert_eq!(
            fs::metadata(&first).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // The guard removes on drop and stands down
        // once disarmed for a publish rename.
        let (guarded, _file) = exclusive_temp_file(dir.path(), "guarded").unwrap();
        drop(TempFile::new(guarded.clone()));
        assert!(!guarded.exists(), "guard drop removes");
        let (kept, _file) = exclusive_temp_file(dir.path(), "kept").unwrap();
        let mut guard = TempFile::new(kept.clone());
        guard.disarm();
        drop(guard);
        assert!(kept.exists(), "disarmed guard keeps");
        let temp_dir = exclusive_temp_dir(dir.path(), "probe").unwrap();
        assert_eq!(
            fs::metadata(&temp_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // The tag is carried into the candidate name with
        // every character outside ASCII alphanumerics, `-`
        // and `_` flattened to `-` — non-ASCII letters
        // flatten too — for files and dirs alike.
        let (tagged, _file) = exclusive_temp_file(dir.path(), "aB3-_./ x\u{e9}\u{df}").unwrap();
        let tagged_dir = exclusive_temp_dir(dir.path(), "aB3-_./ x\u{e9}\u{df}").unwrap();
        for candidate in [&tagged, &tagged_dir] {
            let name = candidate.file_name().unwrap().to_str().unwrap();
            assert!(
                name.starts_with(&format!(".buildcrab-aB3-_---x---{}-", std::process::id())),
                "unexpected temp name {name}"
            );
        }
        // into_path hands the armed path back and disarms:
        // the file stands after the guard is consumed.
        let (handed, _file) = exclusive_temp_file(dir.path(), "handed").unwrap();
        assert_eq!(TempFile::new(handed.clone()).into_path(), handed);
        assert!(handed.exists(), "into_path keeps the file");
        // A creation failure that is not a name collision
        // propagates as itself, never as a collision after
        // retries.
        let absent = dir.path().join("absent");
        assert_eq!(
            exclusive_temp_file(&absent, "probe").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            exclusive_temp_dir(&absent, "probe").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        // The shared retry skips collision names, each
        // attempt under a fresh candidate, and succeeds
        // on the first free one.
        let mut attempts: Vec<PathBuf> = Vec::new();
        let (candidate, ()) = exclusive_temp_with(dir.path(), "retry", "directory", |candidate| {
            attempts.push(candidate.to_path_buf());
            if attempts.len() < 3 {
                Err(io::Error::new(io::ErrorKind::AlreadyExists, "planted"))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(attempts.len(), 3);
        assert_eq!(candidate, attempts[2]);
        assert_ne!(attempts[0], attempts[1]);
        assert_ne!(attempts[1], attempts[2]);
        // A non-collision failure stops at once; a run of
        // collisions exhausts the bound as a collision.
        let mut attempts = 0;
        assert_eq!(
            exclusive_temp_with(dir.path(), "retry", "directory", |_| {
                attempts += 1;
                Err::<(), _>(io::Error::new(io::ErrorKind::PermissionDenied, "refused"))
            })
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(attempts, 1);
        let mut attempts = 0;
        let exhausted = exclusive_temp_with(dir.path(), "retry", "directory", |_| {
            attempts += 1;
            Err::<(), _>(io::Error::new(io::ErrorKind::AlreadyExists, "planted"))
        })
        .unwrap_err();
        assert_eq!(exhausted.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            exhausted.to_string(),
            format!(
                "cannot create temporary directory in {}: temporary name collision",
                dir.path().display()
            )
        );
        assert_eq!(attempts, 64);
    }

    #[cfg(unix)]
    #[test]
    fn temp_dir_errors_name_the_path_and_operation() {
        let dir = tempfile::tempdir().unwrap();
        // A mode-pin failure names the directory it failed
        // on, not just the bare OS error.
        let missing = dir.path().join("missing");
        let error = make_dir_private(&missing).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("cannot set mode on {}", missing.display())),
            "{error}"
        );
        // A creation failure names the candidate under the
        // parent that is not a directory.
        let file = dir.path().join("plain-file");
        fs::write(&file, b"x").unwrap();
        let error = exclusive_temp_dir(&file, "probe").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot create temporary directory")
                && error.to_string().contains(&file.display().to_string()),
            "{error}"
        );
        let error = exclusive_temp_file(&file, "probe").unwrap_err();
        assert!(
            error.to_string().contains("cannot create temporary file")
                && error.to_string().contains(&file.display().to_string()),
            "{error}"
        );
        // A post-create failure inside the shared retry —
        // the mode pin exclusive_temp_dir runs after the
        // create — keeps its own operation and gains the
        // creation context, never surfacing bare.
        let error = exclusive_temp_with(dir.path(), "probe", "directory", |candidate| {
            Err::<(), _>(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("cannot set mode on {}: refused", candidate.display()),
            ))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            error
                .to_string()
                .starts_with("cannot create temporary directory ")
                && error.to_string().contains("cannot set mode on ")
                && error
                    .to_string()
                    .contains(&dir.path().display().to_string()),
            "{error}"
        );
        // Collision exhaustion names the creation and the
        // parent for the file shape too, not a bare
        // collision.
        let error = exclusive_temp_with(dir.path(), "probe", "file", |_| {
            Err::<(), _>(io::Error::new(io::ErrorKind::AlreadyExists, "planted"))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            error.to_string(),
            format!(
                "cannot create temporary file in {}: temporary name collision",
                dir.path().display()
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn mode_setting_pins_exact_modes_and_refusals() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of =
            |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777;
        // A readable plain file takes exactly the asked
        // mode, in both directions.
        let file = dir.path().join("file");
        fs::write(&file, "x").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        set_file_mode_no_follow(&file, 0o600).unwrap();
        assert_eq!(mode_of(&file), 0o600);
        set_file_mode_no_follow(&file, 0o644).unwrap();
        assert_eq!(mode_of(&file), 0o644);
        // Identity needs both halves: another file on the
        // same filesystem differs only by inode number,
        // and equal inode numbers on different devices
        // are different files.
        let other = dir.path().join("other");
        fs::write(&other, "y").unwrap();
        assert!(same_identity(
            identity_pair(&fs::metadata(&file).unwrap()),
            identity_pair(&fs::metadata(&file).unwrap())
        ));
        assert!(!same_identity(
            identity_pair(&fs::metadata(&file).unwrap()),
            identity_pair(&fs::metadata(&other).unwrap())
        ));
        assert!(same_identity((7, 42), (7, 42)));
        assert!(!same_identity((7, 42), (8, 42)));
        assert!(!same_identity((7, 42), (7, 43)));
        // The pair is (device, inode), in that order.
        let sample = fs::metadata(&file).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(identity_pair(&sample), (sample.dev(), sample.ino()));
        // A directory is refused even at its own mode:
        // the already-correct no-op never applies to a
        // non-file.
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            set_file_mode_no_follow(&sub, 0o755).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // An unreadable file already at the asked mode is
        // a no-op success: no open is attempted, so no
        // platform without a path handle can refuse it.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        set_file_mode_no_follow(&file, 0o000).unwrap();
        assert_eq!(mode_of(&file), 0o000);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        // A FIFO chmods through the non-blocking handle
        // instead of blocking the open waiting for a
        // writer.
        let fifo = dir.path().join("fifo");
        make_fifo(&fifo).unwrap();
        fs::set_permissions(&fifo, fs::Permissions::from_mode(0o644)).unwrap();
        let fifo_copy = fifo.clone();
        bounded(move || set_file_mode_no_follow(&fifo_copy, 0o600)).unwrap();
        assert_eq!(mode_of(&fifo), 0o600);
        // A socket cannot be opened or pinned: the open
        // failure propagates as itself, never rewritten
        // as the unreadable-child unsupported refusal.
        let socket = dir.path().join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o755)).unwrap();
        #[cfg(target_os = "linux")]
        {
            set_file_mode_no_follow(&socket, 0o700).unwrap();
            assert_eq!(mode_of(&socket), 0o700, "socket pinned by path handle");
        }
        #[cfg(not(target_os = "linux"))]
        {
            let error = set_file_mode_no_follow(&socket, 0o700).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EOPNOTSUPP), "{error}");
            assert_eq!(mode_of(&socket), 0o755, "socket mode untouched");
        }
        // The path-handle fallback refuses a final symlink
        // with the loop error itself, not the unsupported
        // unreadable-child refusal.
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o2777)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let error = chmod_via_path_handle(&link, 0o755, false, true, &fs::metadata(&real).unwrap())
            .unwrap_err();
        assert_ne!(error.kind(), io::ErrorKind::Unsupported, "{error}");
        assert_eq!(mode_of(&real), 0o2777, "no chmod through the link");
        // An exec-only directory pins through the fallback
        // handle on every Unix: search permission is
        // enough to hold the inode.
        let exec_only = dir.path().join("exec-only");
        fs::create_dir(&exec_only).unwrap();
        fs::set_permissions(&exec_only, fs::Permissions::from_mode(0o100)).unwrap();
        chmod_via_path_handle(
            &exec_only,
            0o755,
            false,
            true,
            &fs::metadata(&exec_only).unwrap(),
        )
        .unwrap();
        assert_eq!(mode_of(&exec_only), 0o755);
        // The fallback directory shape refuses a plain
        // file instead of chmodding it as a directory.
        assert!(
            chmod_via_path_handle(&file, 0o600, false, true, &fs::metadata(&file).unwrap())
                .is_err()
        );
        assert_eq!(mode_of(&file), 0o644, "file not chmodded as directory");
        // An existing root component without a read bit
        // still sanitizes exactly: group/other write and
        // special bits strip, the restrictive owner bits
        // stay.
        let component = dir.path().join("component");
        fs::create_dir(&component).unwrap();
        fs::set_permissions(&component, fs::Permissions::from_mode(0o120)).unwrap();
        ensure_root_component_mode(Path::new("etc"), &component, false, None).unwrap();
        assert_eq!(mode_of(&component), 0o100);
        fs::set_permissions(&component, fs::Permissions::from_mode(0o755)).unwrap();
    }
}
