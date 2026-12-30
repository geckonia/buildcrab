//! Preinstall-image extraction into the fresh root.
//!
//! The caller-side archive is the stock preinstall image: a
//! tar of an installed root, zstd- or gzip-compressed (or
//! plain), carrying the `.preinstall_image/` records the
//! dependency closure judges. The engine extracts it during
//! root preparation, before sources, staging, and config
//! files land, so staged content wins over image content
//! and dependency installation then runs over the extracted
//! root like stock.
//!
//! Members are judged before any extraction (the archive
//! validates whole at init, so a refused image deletes and
//! writes nothing) and again while extracting, so a file
//! replaced between validation and extraction cannot smuggle
//! an escaping member in: paths are component-clean relative
//! names, hard-link targets resolve inside the root, parent
//! components in the root are plain directories (never a
//! symlink an earlier member planted), and sparse or
//! unmodelled member types refuse instead of extracting as
//! something else. Symlink targets are root content and may
//! be absolute or escaping in spelling: inside the root they
//! resolve against the root, and extraction never follows
//! them. Modes, mtimes, and extended attributes are
//! preserved; ownership is preserved when the engine runs
//! as root and otherwise extracted as the engine user, the
//! stock tar rule for a non-root extraction.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::backend::BackendError;

/// Bounds over a root image: far beyond a modelled closure
/// (a full installed root runs to hundreds of thousands of
/// members and single-digit gibibytes), so only a shaped
/// archive that is not a root image reaches them.
const MAX_ENTRIES: usize = 4_000_000;
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024 * 1024;

fn unsupported(message: String) -> BackendError {
    BackendError::Unsupported(message)
}

/// Open the image and return its tar stream, decompressing
/// on the magic bytes rather than the file name: the
/// scheduler places the file under names the engine does
/// not control.
fn open_image(path: &Path) -> Result<Box<dyn Read>, BackendError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        unsupported(format!("preinstall_image {path:?} cannot be read: {error}"))
    })?;
    if !metadata.is_file() {
        return Err(unsupported(format!(
            "preinstall_image {path:?} is not a plain file"
        )));
    }
    let mut file = std::fs::File::open(path).map_err(|error| {
        unsupported(format!(
            "preinstall_image {path:?} cannot be opened: {error}"
        ))
    })?;
    let mut magic = [0u8; 4];
    let read = {
        let mut filled = 0;
        while filled < magic.len() {
            match file.read(&mut magic[filled..]) {
                Ok(0) => break,
                Ok(count) => filled += count,
                Err(error) => {
                    return Err(unsupported(format!(
                        "preinstall_image {path:?} cannot be read: {error}"
                    )));
                }
            }
        }
        filled
    };
    if read == 0 {
        return Err(unsupported(format!(
            "preinstall_image {path:?} is empty; not a tar archive"
        )));
    }
    use std::io::Seek;
    file.seek(std::io::SeekFrom::Start(0)).map_err(|error| {
        unsupported(format!("preinstall_image {path:?} cannot be read: {error}"))
    })?;
    if magic == [0x28, 0xb5, 0x2f, 0xfd] {
        let decoder = ruzstd::decoding::StreamingDecoder::new(file).map_err(|error| {
            unsupported(format!(
                "preinstall_image {path:?} is not a readable zstd stream: {error}"
            ))
        })?;
        Ok(Box::new(decoder))
    } else if magic[..2] == [0x1f, 0x8b] {
        Ok(Box::new(flate2::read::GzDecoder::new(file)))
    } else {
        Ok(Box::new(file))
    }
}

/// One judged member: normalized root-relative path (empty
/// for the root directory entry itself) and its type.
struct Member {
    path: PathBuf,
    kind: tar::EntryType,
}

fn judge_member<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    image: &Path,
) -> Result<Member, BackendError> {
    let header = entry.header().clone();
    let entry_path = entry
        .path()
        .map(|path| path.into_owned())
        .map_err(|error| {
            unsupported(format!(
                "preinstall_image {image:?} entry name cannot be read: {error}"
            ))
        })?;
    let kind = header.entry_type();
    let modelled = kind.is_file()
        || kind.is_dir()
        || kind.is_symlink()
        || kind.is_hard_link()
        || kind == tar::EntryType::Char
        || kind == tar::EntryType::Block
        || kind == tar::EntryType::Fifo;
    if !modelled {
        return Err(unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} has type {kind:?}; \
             only regular files, directories, links, device nodes, and fifos \
             are root content"
        )));
    }
    // Sparse encoding amplifies apparent size beyond the
    // archive bytes; stock root tars carry plain members.
    // Pax records extraction would silently drop (ACLs, and
    // extended attributes on non-regular members, which the
    // tar extractor only applies to regular files) refuse
    // instead of extracting a root missing them.
    if let Ok(Some(extensions)) = entry.pax_extensions() {
        for extension in extensions.filter_map(Result::ok) {
            let Ok(key) = extension.key() else { continue };
            if key.starts_with("GNU.sparse") {
                return Err(unsupported(format!(
                    "preinstall_image {image:?} entry {entry_path:?} is \
                     sparse-encoded; only plain entries are supported"
                )));
            }
            if key.starts_with("SCHILY.acl") {
                return Err(unsupported(format!(
                    "preinstall_image {image:?} entry {entry_path:?} carries \
                     POSIX ACLs, which extraction cannot preserve; refusing \
                     a root missing them"
                )));
            }
            if key.starts_with("SCHILY.xattr.") && !kind.is_file() {
                return Err(unsupported(format!(
                    "preinstall_image {image:?} entry {entry_path:?} carries \
                     extended attributes on a non-regular member, which \
                     extraction cannot preserve; refusing a root missing them"
                )));
            }
        }
    }
    let mut normalized = PathBuf::new();
    for component in entry_path.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            _ => {
                return Err(unsupported(format!(
                    "preinstall_image {image:?} entry {entry_path:?} is not a \
                     component-clean relative name"
                )));
            }
        }
    }
    if normalized.as_os_str().is_empty() && !kind.is_dir() {
        return Err(unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} names the root \
             itself with a non-directory type"
        )));
    }
    if kind.is_hard_link() || kind.is_symlink() {
        let target = entry.link_name().map_err(|error| {
            unsupported(format!(
                "preinstall_image {image:?} entry {entry_path:?} link target \
                 cannot be read: {error}"
            ))
        })?;
        let Some(target) = target else {
            return Err(unsupported(format!(
                "preinstall_image {image:?} entry {entry_path:?} carries no \
                 link target"
            )));
        };
        if target.as_os_str().is_empty() {
            return Err(unsupported(format!(
                "preinstall_image {image:?} entry {entry_path:?} carries an \
                 empty link target"
            )));
        }
        if kind.is_hard_link()
            && !target
                .components()
                .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
        {
            return Err(unsupported(format!(
                "preinstall_image {image:?} entry {entry_path:?} hard-link \
                 target {target:?} does not resolve inside the root"
            )));
        }
    }
    if kind == tar::EntryType::Char || kind == tar::EntryType::Block {
        match (header.device_major(), header.device_minor()) {
            (Ok(Some(_)), Ok(Some(_))) => {}
            _ => {
                return Err(unsupported(format!(
                    "preinstall_image {image:?} entry {entry_path:?} is a device \
                     node without a device number"
                )));
            }
        }
    }
    Ok(Member {
        path: normalized,
        kind,
    })
}

fn judge_archive(
    image: &Path,
    mut visit: impl FnMut(&mut tar::Entry<'_, Box<dyn Read>>, &Member) -> Result<(), BackendError>,
) -> Result<(), BackendError> {
    let stream = open_image(image)?;
    let mut archive = tar::Archive::new(stream);
    archive.set_preserve_permissions(true);
    archive.set_preserve_mtime(true);
    archive.set_unpack_xattrs(true);
    #[cfg(unix)]
    archive.set_preserve_ownerships(rustix::process::geteuid().is_root());
    let entries = archive.entries().map_err(|error| {
        unsupported(format!(
            "preinstall_image {image:?} is not a readable tar archive: {error}"
        ))
    })?;
    let mut count = 0usize;
    let mut total = 0u64;
    for entry in entries {
        let mut entry = entry.map_err(|error| {
            unsupported(format!(
                "preinstall_image {image:?} entry cannot be read: {error}"
            ))
        })?;
        count += 1;
        if count > MAX_ENTRIES {
            return Err(unsupported(format!(
                "preinstall_image {image:?} carries over {MAX_ENTRIES} entries; \
                 not a root image"
            )));
        }
        total = total.saturating_add(entry.size());
        if total > MAX_TOTAL_BYTES {
            return Err(unsupported(format!(
                "preinstall_image {image:?} entries total over {MAX_TOTAL_BYTES} \
                 bytes; not a root image"
            )));
        }
        let member = judge_member(&mut entry, image)?;
        visit(&mut entry, &member)?;
    }
    if count == 0 {
        return Err(unsupported(format!(
            "preinstall_image {image:?} carries no entries; not a root image"
        )));
    }
    Ok(())
}

/// Judge the whole image at init: every member modelled and
/// contained, the decompression stream readable to its end.
pub(crate) fn validate_image(image: &Path) -> Result<(), BackendError> {
    judge_archive(image, |_, _| Ok(()))
}

/// Refuse a member whose parent chain in the root crosses a
/// symlink or a non-directory: extraction must never write
/// through a link an earlier member (or the reused root)
/// planted. Missing parents are created by the unpack.
fn judge_parents(root: &Path, member: &Member, image: &Path) -> Result<(), BackendError> {
    let mut current = root.to_owned();
    let mut components = member.path.components().peekable();
    while let Some(component) = components.next() {
        if components.peek().is_none() {
            break;
        }
        let Component::Normal(part) = component else {
            unreachable!("judged member paths are component-clean");
        };
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(unsupported(format!(
                    "preinstall_image {image:?} entry {:?} crosses {} in the \
                     root, which is not a plain directory; refusing to extract \
                     through it",
                    member.path,
                    current.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(unsupported(format!(
                    "preinstall_image {image:?} entry {:?}: cannot stat {}: {error}",
                    member.path,
                    current.display()
                )));
            }
        }
    }
    Ok(())
}

/// Extract the image into `root`, judging every member again
/// as it lands.
pub(crate) fn extract_image(image: &Path, root: &Path) -> Result<(), BackendError> {
    judge_archive(image, |entry, member| {
        if member.path.as_os_str().is_empty() {
            return Ok(());
        }
        judge_parents(root, member, image)?;
        let destination = root.join(&member.path);
        match member.kind {
            tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
                extract_special(entry, member, &destination, image)
            }
            _ => {
                // A link member over an existing non-directory
                // replaces it, as stock tar extraction does;
                // over a directory it refuses instead of
                // deleting a tree.
                if member.kind.is_symlink() || member.kind.is_hard_link() {
                    match std::fs::symlink_metadata(&destination) {
                        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                            return Err(unsupported(format!(
                                "preinstall_image {image:?} entry {:?} would \
                                 replace the directory {} in the root; refusing",
                                member.path,
                                destination.display()
                            )));
                        }
                        Ok(_) => {
                            std::fs::remove_file(&destination).map_err(|error| {
                                unsupported(format!(
                                    "preinstall_image {image:?} entry {:?}: cannot \
                                     replace {}: {error}",
                                    member.path,
                                    destination.display()
                                ))
                            })?;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => {
                            return Err(unsupported(format!(
                                "preinstall_image {image:?} entry {:?}: cannot \
                                 stat {}: {error}",
                                member.path,
                                destination.display()
                            )));
                        }
                    }
                }
                let unpacked = entry.unpack_in(root).map_err(|error| {
                    unsupported(format!(
                        "preinstall_image {image:?} entry {:?} cannot be \
                         extracted: {error}",
                        member.path
                    ))
                })?;
                if !unpacked {
                    return Err(unsupported(format!(
                        "preinstall_image {image:?} entry {:?} was skipped by \
                         extraction; refusing a partial root",
                        member.path
                    )));
                }
                Ok(())
            }
        }
    })
}

#[cfg(unix)]
fn extract_special<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    member: &Member,
    destination: &Path,
    image: &Path,
) -> Result<(), BackendError> {
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            unsupported(format!(
                "preinstall_image {image:?} entry {:?}: cannot create {}: {error}",
                member.path,
                parent.display()
            ))
        })?;
    }
    match std::fs::symlink_metadata(destination) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            return Err(unsupported(format!(
                "preinstall_image {image:?} entry {:?} would replace the \
                 directory {} in the root; refusing",
                member.path,
                destination.display()
            )));
        }
        Ok(_) => {
            std::fs::remove_file(destination).map_err(|error| {
                unsupported(format!(
                    "preinstall_image {image:?} entry {:?}: cannot replace {}: {error}",
                    member.path,
                    destination.display()
                ))
            })?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(unsupported(format!(
                "preinstall_image {image:?} entry {:?}: cannot stat {}: {error}",
                member.path,
                destination.display()
            )));
        }
    }
    let header = entry.header();
    let mode = header.mode().unwrap_or(0o644) & 0o7777;
    let (file_type, device) = match member.kind {
        tar::EntryType::Char => (
            rustix::fs::FileType::CharacterDevice,
            rustix::fs::makedev(
                header.device_major().ok().flatten().unwrap_or(0),
                header.device_minor().ok().flatten().unwrap_or(0),
            ),
        ),
        tar::EntryType::Block => (
            rustix::fs::FileType::BlockDevice,
            rustix::fs::makedev(
                header.device_major().ok().flatten().unwrap_or(0),
                header.device_minor().ok().flatten().unwrap_or(0),
            ),
        ),
        _ => (rustix::fs::FileType::Fifo, 0),
    };
    // RawMode is platform-sized (u16 on macOS, u32 on
    // Linux); build the mode from its bit constants.
    let mut raw_mode = rustix::fs::Mode::empty();
    for (bit, flag) in [
        (0o4000, rustix::fs::Mode::SUID),
        (0o2000, rustix::fs::Mode::SGID),
        (0o1000, rustix::fs::Mode::SVTX),
        (0o400, rustix::fs::Mode::RUSR),
        (0o200, rustix::fs::Mode::WUSR),
        (0o100, rustix::fs::Mode::XUSR),
        (0o040, rustix::fs::Mode::RGRP),
        (0o020, rustix::fs::Mode::WGRP),
        (0o010, rustix::fs::Mode::XGRP),
        (0o004, rustix::fs::Mode::ROTH),
        (0o002, rustix::fs::Mode::WOTH),
        (0o001, rustix::fs::Mode::XOTH),
    ] {
        if mode & bit != 0 {
            raw_mode |= flag;
        }
    }
    rustix::fs::mknodat(rustix::fs::CWD, destination, file_type, raw_mode, device).map_err(
        |error| {
            unsupported(format!(
                "preinstall_image {image:?} entry {:?} cannot be extracted: {error}",
                member.path
            ))
        },
    )?;
    if rustix::process::geteuid().is_root() {
        let uid = header.uid().unwrap_or(0);
        let gid = header.gid().unwrap_or(0);
        if let (Ok(uid), Ok(gid)) = (u32::try_from(uid), u32::try_from(gid)) {
            rustix::fs::chownat(
                rustix::fs::CWD,
                destination,
                Some(rustix::process::Uid::from_raw(uid)),
                Some(rustix::process::Gid::from_raw(gid)),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|error| {
                unsupported(format!(
                    "preinstall_image {image:?} entry {:?} ownership cannot be \
                     set: {error}",
                    member.path
                ))
            })?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn extract_special<R: Read>(
    _entry: &mut tar::Entry<'_, R>,
    member: &Member,
    _destination: &Path,
    image: &Path,
) -> Result<(), BackendError> {
    Err(unsupported(format!(
        "preinstall_image {image:?} entry {:?} is a device node or fifo, \
         which this platform cannot extract",
        member.path
    )))
}
