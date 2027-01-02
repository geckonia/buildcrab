//! Filesystem helpers shared by the engine surfaces (the OBS
//! adapter in the binary crate, the executor, and the JSON
//! dispatch in `buildcrab-backends`), so the symlink,
//! atomic-publish, capped-read, and temporary-name discipline
//! exists once instead of per surface.

use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

/// Which surface's error wording [`ensure_dir_no_symlink`]
/// reports. The judgement is identical; the surfaces name
/// the refusal differently and callers match on it.
#[derive(Clone, Copy)]
pub enum EnsureDirWording {
    /// Executor build-ownership hand-over. Unix-only: the
    /// executor hand-over surface does not exist elsewhere.
    #[cfg(unix)]
    Ownership,
    /// OBS layout creation.
    Layout,
}

/// Ensure `root/rel` exists as a directory, refusing any
/// symlinked or non-directory component instead of writing
/// through it. Every component is checked, not just the
/// final one: install scriptlets run before the first build
/// step and can plant intermediate symlinks (`usr -> /etc`).
/// The root itself is the caller's: an existing root is not
/// created or judged here.
pub fn ensure_dir_no_symlink(
    root: &Path,
    rel: &Path,
    wording: EnsureDirWording,
) -> Result<PathBuf, String> {
    let mut current = root.to_owned();
    let mut prefix = PathBuf::new();
    for component in rel.components() {
        let Component::Normal(name) = component else {
            return Err(match wording {
                #[cfg(unix)]
                EnsureDirWording::Ownership => format!(
                    "build ownership hand-over refuses non-relative path {}",
                    rel.display()
                ),
                EnsureDirWording::Layout => {
                    format!("layout path {} is not a plain relative path", rel.display())
                }
            });
        };
        current.push(name);
        prefix.push(name);
        let created = match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(match wording {
                    #[cfg(unix)]
                    EnsureDirWording::Ownership => format!(
                        "build ownership hand-over refuses symlinked path {}",
                        current.display()
                    ),
                    EnsureDirWording::Layout => format!(
                        "refusing to write through symlinked path {}",
                        current.display()
                    ),
                });
            }
            Ok(metadata) if metadata.is_dir() => false,
            Ok(_) => {
                return Err(match wording {
                    #[cfg(unix)]
                    EnsureDirWording::Ownership => format!(
                        "build ownership hand-over refuses non-directory {}",
                        current.display()
                    ),
                    EnsureDirWording::Layout => {
                        format!("{} exists and is not a directory", current.display())
                    }
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::create_dir_capped(&current).map_err(|error| match wording {
                    #[cfg(unix)]
                    EnsureDirWording::Ownership => format!(
                        "build ownership hand-over cannot create {}: {error}",
                        current.display()
                    ),
                    EnsureDirWording::Layout => {
                        format!("cannot create {}: {error}", current.display())
                    }
                })?;
                true
            }
            Err(error) => {
                return Err(match wording {
                    #[cfg(unix)]
                    EnsureDirWording::Ownership => format!(
                        "build ownership hand-over cannot stat {}: {error}",
                        current.display()
                    ),
                    EnsureDirWording::Layout => {
                        format!("cannot stat {}: {error}", current.display())
                    }
                });
            }
        };
        crate::ensure_root_component_mode(&prefix, &current, created, None).map_err(|error| {
            match wording {
                #[cfg(unix)]
                EnsureDirWording::Ownership => format!(
                    "build ownership hand-over cannot set mode on {}: {error}",
                    current.display()
                ),
                EnsureDirWording::Layout => {
                    format!("cannot set mode on {}: {error}", current.display())
                }
            }
        })?;
    }
    Ok(current)
}

/// How [`atomic_write_with`] judges a pre-existing target.
pub enum AtomicTarget {
    /// A symlinked, directory, or other non-regular target
    /// refuses; the rename publish never destroys it.
    RefuseNonRegular,
    /// No target judgement: the rename replaces the target
    /// name itself and never writes through a symlink at
    /// the target.
    ReplaceName,
}

/// How [`atomic_write_with`] judges a symlinked parent
/// directory.
pub enum AtomicParent {
    /// A symlinked parent refuses instead of being
    /// written through (the OBS layout discipline).
    RefuseSymlink,
    /// The parent resolves through the symlink and the
    /// rename replaces the target name itself: a verdict
    /// must land even under a symlinked worker
    /// directory, or a stale verdict survives the
    /// refusal it was meant to replace.
    Resolve,
}

/// Failure from the writer closure of [`atomic_write_with`].
pub enum AtomicWriteError {
    /// An I/O failure, reported under the caller's error
    /// prefix.
    Io(std::io::Error),
    /// A complete message, reported verbatim.
    Message(String),
}

impl From<std::io::Error> for AtomicWriteError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Write `bytes` to `path` atomically: a temporary file in
/// the same directory, synced and renamed over the target,
/// so a reader never sees a truncated file and a failed
/// write leaves the previous file intact. Errors report as
/// `cannot write <path>: <error>`.
pub fn atomic_write(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
    target: AtomicTarget,
    parent: AtomicParent,
) -> Result<(), String> {
    atomic_write_with(
        path,
        mode,
        target,
        parent,
        &format!("cannot write {}", path.display()),
        |file| file.write_all(bytes).map_err(AtomicWriteError::from),
    )
}

/// [`atomic_write`] with a streamed writer and a caller
/// error prefix: `write` fills the temporary file, which
/// is then mode-pinned (Unix, when `mode` is given),
/// synced, and renamed over `path`. I/O failures report
/// as `<error_prefix>: <error>`.
pub fn atomic_write_with(
    path: &Path,
    mode: Option<u32>,
    target: AtomicTarget,
    parent_policy: AtomicParent,
    error_prefix: &str,
    write: impl FnOnce(&mut fs::File) -> Result<(), AtomicWriteError>,
) -> Result<(), String> {
    match &target {
        AtomicTarget::RefuseNonRegular => match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to write through symlinked path {}",
                    path.display()
                ));
            }
            Ok(metadata) if metadata.is_dir() => {
                return Err(format!("{} is a directory", path.display()));
            }
            // Rename publish must not destroy a FIFO or
            // other non-regular destination, and a stat
            // failure is not absence.
            Ok(metadata) if !metadata.is_file() => {
                return Err(format!("{} is not a plain file", path.display()));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("cannot stat {}: {error}", path.display()));
            }
        },
        AtomicTarget::ReplaceName => {}
    }
    let parent = parent_dir(path);
    let resolved;
    let (parent, path) = match fs::symlink_metadata(parent) {
        Ok(metadata) if metadata.file_type().is_symlink() => match parent_policy {
            AtomicParent::RefuseSymlink => {
                return Err(format!(
                    "refusing to write through symlinked path {}",
                    parent.display()
                ));
            }
            AtomicParent::Resolve => {
                let real =
                    fs::canonicalize(parent).map_err(|error| format!("{error_prefix}: {error}"))?;
                let Some(name) = path.file_name() else {
                    return Err(format!("{error_prefix}: no file name"));
                };
                resolved = real.join(name);
                (
                    resolved.parent().expect("joined name has a parent"),
                    resolved.as_path(),
                )
            }
        },
        Ok(_) => (parent, path),
        Err(error) => {
            return Err(format!("{error_prefix}: {error}"));
        }
    };
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| format!("{error_prefix}: {error}"))?;
    write(temp.as_file_mut()).map_err(|error| match error {
        AtomicWriteError::Io(error) => format!("{error_prefix}: {error}"),
        AtomicWriteError::Message(message) => message,
    })?;
    // Mode before sync: the sync covers the final
    // metadata as well as the bytes.
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|error| format!("{error_prefix}: {error}"))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    temp.as_file()
        .sync_all()
        .map_err(|error| format!("{error_prefix}: {error}"))?;
    temp.persist(path)
        .map_err(|error| format!("{error_prefix}: {}", error.error))?;
    // The rename already published: sync the parent so a
    // crash cannot resurrect the previous file. A parent
    // sync the filesystem refuses (EINVAL shapes) warns
    // instead of reporting a landed write as failed.
    #[cfg(unix)]
    if let Err(error) = rustix::fs::open(
        parent,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(fs::File::from)
    .map_err(std::io::Error::from)
    .and_then(|dir| dir.sync_all())
    {
        eprintln!(
            "buildcrab: warning: cannot sync directory {} after writing {}: {error}",
            escape_log_path(parent),
            escape_log_path(path)
        );
    }
    Ok(())
}

/// A path rendered for a single log line: line breaks
/// and other control characters are escaped, so a path
/// carrying them cannot forge extra log lines. This
/// warning is printed directly, bypassing the OBS
/// surface's log-field sanitisation, so it escapes
/// here at the shared layer.
#[cfg(unix)]
fn escape_log_path(path: &Path) -> String {
    let mut escaped = String::new();
    for c in path.display().to_string().chars() {
        match c {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => {
                escaped.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => escaped.push(c),
        }
    }
    escaped
}

/// Directory the temporary file is created in: the
/// target's parent, so the rename stays on one
/// filesystem, or `.` for a bare file name with no parent
/// component.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Attempts at an exclusive temporary name before giving
/// up: a planted name refuses that attempt, never the
/// write, until the bound is exhausted.
const TEMP_CREATE_ATTEMPTS: usize = 64;

/// Process-unique temporary name: pid, a process-wide
/// counter, and the current time in nanoseconds.
fn temp_name() -> String {
    static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    format!(
        ".buildcrab-tmp-{}-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default()
    )
}

/// Run `create` until it succeeds, retrying only an
/// already-exists failure (a planted temporary name) up
/// to [`TEMP_CREATE_ATTEMPTS`] attempts.
fn create_with_retry<T, E>(
    mut create: impl FnMut() -> Result<T, E>,
    exists: impl Fn(&E) -> bool,
) -> Result<T, E> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        match create() {
            Ok(value) => return Ok(value),
            Err(error) if exists(&error) && attempt < TEMP_CREATE_ATTEMPTS => {}
            Err(error) => return Err(error),
        }
    }
}

/// Create a new temporary file in the pinned directory
/// `dir`, exclusively and without following a symlink,
/// mode 0o600. Returns the name created (for the caller's
/// rename/unlink in the same directory) and the open file.
/// A planted name retries with a fresh name.
#[cfg(unix)]
pub fn create_exclusive_temp(
    dir: &std::os::fd::OwnedFd,
) -> Result<(String, fs::File), rustix::io::Errno> {
    create_exclusive_temp_with_name(dir, temp_name)
}

#[cfg(unix)]
fn create_exclusive_temp_with_name(
    dir: &std::os::fd::OwnedFd,
    mut name: impl FnMut() -> String,
) -> Result<(String, fs::File), rustix::io::Errno> {
    use rustix::fs::{Mode, OFlags};
    create_with_retry(
        || {
            let temp_name = name();
            rustix::fs::openat(
                dir,
                temp_name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map(|fd| (temp_name, fs::File::from(fd)))
        },
        |error| std::io::Error::from(*error).kind() == std::io::ErrorKind::AlreadyExists,
    )
}

/// Create a new temporary file in `parent` by path,
/// exclusively. Returns the path created and the open
/// file. A planted name retries with a fresh name. The
/// pinned-directory form is [`create_exclusive_temp`];
/// this form serves surfaces without a directory
/// descriptor.
#[cfg(any(not(unix), test))]
pub fn create_exclusive_temp_path(parent: &Path) -> Result<(PathBuf, fs::File), std::io::Error> {
    create_exclusive_temp_path_with_name(parent, temp_name)
}

#[cfg(any(not(unix), test))]
fn create_exclusive_temp_path_with_name(
    parent: &Path,
    mut name: impl FnMut() -> String,
) -> Result<(PathBuf, fs::File), std::io::Error> {
    create_with_retry(
        || {
            let temp = parent.join(name());
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)
                .map(|file| (temp, file))
        },
        |error| error.kind() == std::io::ErrorKind::AlreadyExists,
    )
}

/// Mountinfo escapes space, tab, newline and backslash
/// as octal (`\040` and friends) in root and mount
/// point fields. Decoding is byte-preserving: an escaped
/// UTF-8 sequence decodes to the character it encodes,
/// never to one character per byte.
#[cfg(any(target_os = "linux", test))]
pub fn unescape_mountinfo(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && let Some(octal) = field.get(index + 1..index + 4)
            && octal.bytes().all(|byte| (b'0'..=b'7').contains(&byte))
            && let Ok(value) = u8::from_str_radix(octal, 8)
        {
            out.push(value);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Read a caller file whole, capped: the opened descriptor
/// is judged (regular file, length), and the read itself is
/// bounded one byte past the cap so a file growing under the
/// read still refuses naming the bound. Regular files only,
/// deliberately: a FIFO or device (such as `/dev/stdin`)
/// refuses naming the file instead of blocking on open or
/// streaming unbounded input; callers pass placed regular
/// files. The path is judged before opening so a FIFO
/// refuses without blocking, and the opened descriptor is
/// judged again so a swap under the open still refuses.
pub fn read_bytes_capped(path: &Path, cap: u64, what: &str) -> Result<Vec<u8>, String> {
    let path_metadata = fs::metadata(path)
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
    if !path_metadata.is_file() {
        return Err(format!(
            "cannot read {what} {}: not a regular file; refusing",
            path.display()
        ));
    }
    // Non-blocking open: a FIFO swapped in after the
    // path judgement above refuses on the descriptor
    // judgement below instead of blocking the open
    // until a writer appears.
    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{Mode, OFlags};
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
        fs::File::from(fd)
    };
    #[cfg(not(unix))]
    let mut file = fs::File::open(path)
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "cannot read {what} {}: not a regular file; refusing",
            path.display()
        ));
    }
    if metadata.len() > cap {
        return Err(format!(
            "cannot read {what} {}: {} bytes exceeds the {cap} byte cap; refusing",
            path.display(),
            metadata.len()
        ));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
    if bytes.len() as u64 > cap {
        return Err(format!(
            "cannot read {what} {}: exceeds the {cap} byte cap; refusing",
            path.display()
        ));
    }
    Ok(bytes)
}

/// [`read_bytes_capped`] as UTF-8 text; invalid UTF-8
/// refuses naming the file, never transcoded by guess.
pub fn read_text_capped(path: &Path, cap: u64, what: &str) -> Result<String, String> {
    let bytes = read_bytes_capped(path, cap, what)?;
    String::from_utf8(bytes).map_err(|error| {
        format!(
            "cannot read {what} {} as UTF-8 text: {error}; refusing",
            path.display()
        )
    })
}

/// One mount from `/proc/self/mountinfo`: its mount and
/// parent mount ids, mount point, and super options. The
/// ids name the mount tree itself, so a caller can tell
/// the submounts a recursive bind imported from a covered
/// mount that merely shares their path prefix.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
pub struct MountInfoEntry {
    pub id: u32,
    pub parent_id: u32,
    pub mountpoint: PathBuf,
    pub super_options: String,
}

/// Mount points and super options from `/proc/self/mountinfo`
/// text: `(mountpoint, super_options)` per line. A malformed
/// line is an error, not a dropped mount: the callers prove
/// a negative (no mount inside the root, no hidepid) from
/// this list.
#[cfg(target_os = "linux")]
pub fn mountinfo_entries(text: &str) -> Result<Vec<(PathBuf, String)>, String> {
    Ok(mountinfo_mounts(text)?
        .into_iter()
        .map(|entry| (entry.mountpoint, entry.super_options))
        .collect())
}

/// Mounts from `/proc/self/mountinfo` text with their mount
/// and parent ids, octal escapes in the mountpoint decoded.
/// A malformed line is an error, not a dropped mount.
#[cfg(target_os = "linux")]
pub fn mountinfo_mounts(text: &str) -> Result<Vec<MountInfoEntry>, String> {
    let mut entries = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let malformed = || {
            format!(
                "cannot parse /proc/self/mountinfo line {line:?}; \
                 enumeration cannot be verified"
            )
        };
        let (left, right) = line.split_once(" - ").ok_or_else(malformed)?;
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 6 || right_fields.len() < 3 {
            return Err(malformed());
        }
        entries.push(MountInfoEntry {
            id: left_fields[0].parse().map_err(|_| malformed())?,
            parent_id: left_fields[1].parse().map_err(|_| malformed())?,
            mountpoint: PathBuf::from(unescape_mountinfo(left_fields[4])),
            super_options: right_fields[2].to_owned(),
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn escape_log_path_keeps_one_line() {
        assert_eq!(
            escape_log_path(Path::new("/tmp/a\nb\rc\td\u{7}e")),
            "/tmp/a\\nb\\rc\\td\\u{7}e"
        );
        assert_eq!(escape_log_path(Path::new("/plain/path")), "/plain/path");
    }

    #[test]
    fn unescape_mountinfo_decodes_escaped_bytes_not_chars() {
        assert_eq!(unescape_mountinfo("/mnt/my\\040dir"), "/mnt/my dir");
        assert_eq!(unescape_mountinfo("/a\\011b\\012c\\134d"), "/a\tb\nc\\d");
        // An escaped UTF-8 sequence is the character it
        // encodes; decoding byte-as-char would mojibake it.
        assert_eq!(unescape_mountinfo("/a\\342\\202\\254b"), "/a€b");
        // Not an octal escape: the text stands.
        assert_eq!(unescape_mountinfo("/a\\999b"), "/a\\999b");
        assert_eq!(unescape_mountinfo("/a\\40xb"), "/a\\40xb");
        assert_eq!(unescape_mountinfo("/a\\"), "/a\\");
        assert_eq!(unescape_mountinfo("/plain"), "/plain");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mountinfo_mounts_parses_ids_and_refuses_malformed_ids() {
        let text = "\
1 0 0:1 / /root/sys ro,nosuid - sysfs sysfs ro\n\
2 1 0:2 / /root/sys/fs/cgroup rw - cgroup2 cgroup rw\n";
        assert_eq!(
            mountinfo_mounts(text).unwrap(),
            [
                MountInfoEntry {
                    id: 1,
                    parent_id: 0,
                    mountpoint: PathBuf::from("/root/sys"),
                    super_options: "ro".to_owned(),
                },
                MountInfoEntry {
                    id: 2,
                    parent_id: 1,
                    mountpoint: PathBuf::from("/root/sys/fs/cgroup"),
                    super_options: "rw".to_owned(),
                },
            ]
        );
        // A non-numeric mount or parent id is a
        // malformed table, not a mount with a guessed
        // identity.
        for bad in [
            "x 0 0:1 / /root/sys ro - sysfs sysfs ro\n",
            "1 x 0:1 / /root/sys ro - sysfs sysfs ro\n",
        ] {
            assert!(mountinfo_mounts(bad).is_err());
        }
    }

    #[test]
    fn parent_dir_is_the_targets_directory() {
        assert_eq!(parent_dir(Path::new("sub/info.json")), Path::new("sub"));
        assert_eq!(parent_dir(Path::new("/info.json")), Path::new("/"));
        assert_eq!(parent_dir(Path::new("info.json")), Path::new("."));
    }

    #[cfg(unix)]
    #[test]
    fn exclusive_temp_retries_a_planted_name() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("planted"), "planted").unwrap();
        let fd = rustix::fs::open(
            dir.path(),
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let mut names = ["planted", "planted", "fresh"].into_iter();
        let (name, _file) =
            create_exclusive_temp_with_name(&fd, || names.next().unwrap().to_owned()).unwrap();
        assert_eq!(name, "fresh");
        assert_eq!(
            fs::read_to_string(dir.path().join("planted")).unwrap(),
            "planted"
        );
        // Exhausting the bound reports the collision and
        // still never truncates the planted file.
        let error = create_exclusive_temp_with_name(&fd, || "planted".to_owned()).unwrap_err();
        assert_eq!(
            std::io::Error::from(error).kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("planted")).unwrap(),
            "planted"
        );
    }

    #[test]
    fn exclusive_temp_path_retries_a_planted_name() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("planted"), "planted").unwrap();
        let mut names = ["planted", "fresh"].into_iter();
        let (path, _file) =
            create_exclusive_temp_path_with_name(dir.path(), || names.next().unwrap().to_owned())
                .unwrap();
        assert_eq!(path, dir.path().join("fresh"));
        assert_eq!(
            fs::read_to_string(dir.path().join("planted")).unwrap(),
            "planted"
        );
        let error =
            create_exclusive_temp_path_with_name(dir.path(), || "planted".to_owned()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        let (generated, _file) = create_exclusive_temp_path(dir.path()).unwrap();
        assert!(generated.exists());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_target_policies() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "previous").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // RefuseNonRegular leaves the
        // link and its target standing.
        assert!(
            atomic_write(
                &link,
                b"new",
                None,
                AtomicTarget::RefuseNonRegular,
                AtomicParent::Resolve
            )
            .is_err()
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "previous");
        // ReplaceName replaces the link itself.
        atomic_write(
            &link,
            b"new",
            None,
            AtomicTarget::ReplaceName,
            AtomicParent::Resolve,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&link).unwrap(), "new");
        assert_eq!(fs::read_to_string(&target).unwrap(), "previous");
        assert!(
            !fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
