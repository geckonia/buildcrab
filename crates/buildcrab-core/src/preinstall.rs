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
//! names, hard-link targets resolve inside the root to a
//! member the archive already planted, parent components in
//! the member sequence are plain directories (never a
//! symlink or file an earlier member planted), a directory
//! never lands over a non-directory nor the reverse, and
//! sparse or unmodelled member types refuse instead of
//! extracting as something else. Symlink targets are root
//! content and may be absolute or escaping in spelling:
//! inside the root they resolve against the root, and
//! extraction never follows them. Multi-member gzip and
//! concatenated zstd frames decompress whole, as stock
//! decompressors read them, and a zstd frame carrying a
//! content checksum verifies against it; trailing bytes after the tar
//! end or the compression stream refuse instead of
//! extracting a partial root as success. Modes, mtimes, and
//! extended attributes are preserved (directory mode,
//! ownership, and mtime land in a fixup pass after the
//! members, so a read-only directory still receives its
//! children and child creation does not move its mtime);
//! ownership is preserved when the engine runs as root and
//! otherwise extracted as the engine user, the stock tar
//! rule for a non-root extraction. Blank numeric header
//! fields judge as zero and extraction applies the judged
//! values, never the tar extractor's defaults (blank
//! ownership on a file or symlink refuses for a root
//! engine, whose extractor would error on it
//! mid-extraction); pax uid/gid/mtime overrides refuse
//! instead of extracting header values in their place.

use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};

use crate::archive_names::{
    ArchivePathTrie, MAX_ARCHIVE_COMPONENT_BYTES, MAX_ARCHIVE_MEMBER_NAME_BYTES, PaxRefusal,
    pax_keys_plain,
};
use crate::backend::BackendError;

/// Bounds over a root image: far beyond a modelled closure
/// (a full installed root runs to hundreds of thousands of
/// members and single-digit gibibytes), so only a shaped
/// archive that is not a root image reaches them.
const MAX_ENTRIES: usize = 4_000_000;
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024 * 1024;
/// Distinct component paths the sequence judge records:
/// a full root runs to hundreds of thousands of members
/// and their implied directories, so the bound sits well
/// past twice that while keeping trie state bounded
/// however deep or numerous names run. The overlay/cache
/// listings use the smaller shared bound on the same
/// trie.
const MAX_NAME_COMPONENTS: usize = 2_097_152;

fn unsupported(message: String) -> BackendError {
    BackendError::Unsupported(message)
}

/// Zstd frame reader over every frame in the stream: the
/// ruzstd streaming decoder reads one frame, so recreate it
/// per frame (skipping skippable frames, as stock zstd
/// does) until the source is exhausted. Trailing bytes that
/// start no frame are a read error, never a silent end.
struct ZstdFrames {
    source: Option<BufReader<std::fs::File>>,
    decoder: Option<
        ruzstd::decoding::StreamingDecoder<
            BufReader<std::fs::File>,
            ruzstd::decoding::FrameDecoder,
        >,
    >,
    done: bool,
}

impl ZstdFrames {
    fn new(file: std::fs::File) -> Self {
        ZstdFrames {
            source: Some(BufReader::new(file)),
            decoder: None,
            done: false,
        }
    }
}

impl Read for ZstdFrames {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(decoder) = &mut self.decoder {
                let read = decoder.read(buf)?;
                if read > 0 {
                    return Ok(read);
                }
                let decoder = self.decoder.take().expect("decoder present");
                // A frame carrying a content checksum
                // verifies against it, as stock zstd
                // refuses a mismatch: ruzstd reads the
                // stored checksum but leaves the comparison
                // to the caller.
                if let Some(stored) = decoder.decoder.get_checksum_from_data()
                    && decoder.decoder.get_calculated_checksum() != Some(stored)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "zstd frame content checksum does not match its content",
                    ));
                }
                self.source = Some(decoder.into_inner());
                continue;
            }
            if self.done {
                return Ok(0);
            }
            let mut source = self.source.take().expect("source present");
            loop {
                let available = source.fill_buf()?;
                if available.is_empty() {
                    self.done = true;
                    self.source = Some(source);
                    return Ok(0);
                }
                if available.len() < 4 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "trailing bytes after the zstd stream start no frame",
                    ));
                }
                let magic = u32::from_le_bytes(available[..4].try_into().expect("four bytes"));
                if !(0x184d_2a50..=0x184d_2a5f).contains(&magic) {
                    break;
                }
                // Skippable frame: magic, payload length,
                // payload; stock zstd skips it whole.
                let mut header = [0u8; 8];
                source.read_exact(&mut header)?;
                let length = u64::from(u32::from_le_bytes(
                    header[4..].try_into().expect("four bytes"),
                ));
                let skipped =
                    std::io::copy(&mut source.by_ref().take(length), &mut std::io::sink())?;
                if skipped != length {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "skippable zstd frame is truncated",
                    ));
                }
            }
            self.decoder = Some(
                ruzstd::decoding::StreamingDecoder::new(source)
                    .map_err(|error| std::io::Error::other(error.to_string()))?,
            );
        }
    }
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
    let magic_word = u32::from_le_bytes(magic);
    if magic == [0x28, 0xb5, 0x2f, 0xfd] || (0x184d_2a50..=0x184d_2a5f).contains(&magic_word) {
        Ok(Box::new(ZstdFrames::new(file)))
    } else if magic[..2] == [0x1f, 0x8b] {
        // Every gzip member, not only the first: a
        // concatenated-member stream is one stock stream.
        Ok(Box::new(flate2::read::MultiGzDecoder::new(file)))
    } else {
        Ok(Box::new(file))
    }
}

/// One judged member: normalized root-relative path (empty
/// for the root directory entry itself), its type, the
/// normalized hard-link target when it carries one, and the
/// header mode, mtime, and ownership extraction applies.
#[cfg_attr(not(unix), allow(dead_code))]
struct Member {
    path: PathBuf,
    kind: tar::EntryType,
    hard_link_target: Option<PathBuf>,
    mode: u32,
    mtime: u64,
    uid: u32,
    gid: u32,
    /// A blank numeric field (judged zero) or a zero mtime:
    /// the tar extractor defaults, errors on, or rewrites
    /// those, so extraction applies the judged values
    /// itself after unpacking.
    apply_judged: bool,
}

fn normalize_relative(path: &Path) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(normalized)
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
    // The shared plain-records judge refuses malformed,
    // sparse, repeated-key, and unreadable-numeric pax
    // records: a record that cannot be judged whole is
    // never skipped. Pax records extraction would
    // silently drop (ACLs, and extended attributes on
    // non-regular members, which the tar extractor only
    // applies to regular files) refuse instead of
    // extracting a root missing them.
    let pax_keys = pax_keys_plain(entry).map_err(|refusal| match refusal {
        PaxRefusal::Sparse => unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} is \
             sparse-encoded; only plain entries are supported"
        )),
        refusal => unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} carries \
             {}, which cannot be judged; refusing",
            refusal.reason()
        )),
    })?;
    for key in &pax_keys {
        if key.starts_with("SCHILY.acl") {
            return Err(unsupported(format!(
                "preinstall_image {image:?} entry {entry_path:?} carries \
                 POSIX ACLs, which extraction cannot preserve; refusing \
                 a root missing them"
            )));
        }
        if matches!(key.as_str(), "uid" | "gid" | "mtime") {
            return Err(unsupported(format!(
                "preinstall_image {image:?} entry {entry_path:?} carries \
                 a pax {key} override, which extraction cannot apply; \
                 refusing a root judged on header values instead"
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
    let Some(normalized) = normalize_relative(&entry_path) else {
        return Err(unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} is not a \
             component-clean relative name"
        )));
    };
    // Member-name bounds, shared with every archive
    // judge: past the path bound a member cannot land
    // whole, and an unbounded deep name is the sequence
    // judge amplification vector, so it refuses here
    // before any ancestor is recorded.
    if normalized.as_os_str().len() > MAX_ARCHIVE_MEMBER_NAME_BYTES {
        return Err(unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} name over the \
             {MAX_ARCHIVE_MEMBER_NAME_BYTES} byte member-name bound; \
             not a root image"
        )));
    }
    if normalized
        .components()
        .any(|component| component.as_os_str().len() > MAX_ARCHIVE_COMPONENT_BYTES)
    {
        return Err(unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} has a name \
             component over the {MAX_ARCHIVE_COMPONENT_BYTES} byte \
             component bound; it cannot land in the root"
        )));
    }
    if normalized.as_os_str().is_empty() && !kind.is_dir() {
        return Err(unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} names the root \
             itself with a non-directory type"
        )));
    }
    // Header fields extraction applies judge here, so an
    // unreadable mode, mtime, or ownership refuses at init
    // instead of mid-extraction.
    let field = |what: &str, error: std::io::Error| {
        unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} {what} cannot be \
             read: {error}"
        ))
    };
    // A blank numeric field reads as zero, as stock tar
    // reads it; a non-blank unreadable one refuses. The
    // tar extractor defaults or errors on blank fields
    // (and rewrites a zero mtime to one), so a member
    // carrying either takes the judged values from the
    // fixup in extraction instead.
    let blank = |range: std::ops::Range<usize>| {
        header.as_bytes()[range]
            .iter()
            .all(|byte| *byte == 0 || *byte == b' ')
    };
    let blank_mode = blank(100..108);
    let blank_uid = blank(108..116);
    let blank_gid = blank(116..124);
    let blank_mtime = blank(136..148);
    let mode = if blank_mode {
        0
    } else {
        header.mode().map_err(|error| field("mode", error))?
    } & 0o7777;
    let mtime = if blank_mtime {
        0
    } else {
        header.mtime().map_err(|error| field("mtime", error))?
    };
    if i64::try_from(mtime).is_err() {
        return Err(unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} mtime {mtime} is \
             outside the representable range"
        )));
    }
    let uid = u32::try_from(if blank_uid {
        0
    } else {
        header.uid().map_err(|error| field("uid", error))?
    })
    .map_err(|_| {
        unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} uid is outside the \
             representable range"
        ))
    })?;
    let gid = u32::try_from(if blank_gid {
        0
    } else {
        header.gid().map_err(|error| field("gid", error))?
    })
    .map_err(|_| {
        unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} gid is outside the \
             representable range"
        ))
    })?;
    // Blank ownership on a file or symlink refuses for a
    // root engine: extraction preserves ownership there
    // through the tar extractor, which errors on the blank
    // field mid-extraction, after the root is cleaned.
    // Non-root extraction takes the engine user, the stock
    // rule, and directories and special nodes take the
    // judged zero in their fixups.
    #[cfg(unix)]
    if (blank_uid || blank_gid)
        && (kind.is_file() || kind.is_symlink())
        && rustix::process::geteuid().is_root()
    {
        return Err(unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} carries a blank \
             ownership field, which a root engine cannot extract \
             consistently; refusing"
        )));
    }
    let mut hard_link_target = None;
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
        if kind.is_hard_link() {
            let Some(target) = normalize_relative(&target) else {
                return Err(unsupported(format!(
                    "preinstall_image {image:?} entry {entry_path:?} hard-link \
                     target {target:?} does not resolve inside the root"
                )));
            };
            if target.as_os_str().is_empty() {
                return Err(unsupported(format!(
                    "preinstall_image {image:?} entry {entry_path:?} hard-link \
                     target names the root itself"
                )));
            }
            if target.as_os_str().len() > MAX_ARCHIVE_MEMBER_NAME_BYTES {
                return Err(unsupported(format!(
                    "preinstall_image {image:?} entry {entry_path:?} hard-link \
                     target name over the {MAX_ARCHIVE_MEMBER_NAME_BYTES} byte \
                     member-name bound; refusing"
                )));
            }
            hard_link_target = Some(target);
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
        // Creating a device node needs root; judged here so
        // a non-root engine refuses before the root is
        // touched instead of mid-extraction.
        #[cfg(unix)]
        if !rustix::process::geteuid().is_root() {
            return Err(unsupported(format!(
                "preinstall_image {image:?} entry {entry_path:?} is a device \
                 node, which only a root engine can extract; refusing"
            )));
        }
    }
    #[cfg(not(unix))]
    if kind == tar::EntryType::Char || kind == tar::EntryType::Block || kind == tar::EntryType::Fifo
    {
        return Err(unsupported(format!(
            "preinstall_image {image:?} entry {entry_path:?} is a device node \
             or fifo, which this platform cannot extract"
        )));
    }
    Ok(Member {
        path: normalized,
        kind,
        hard_link_target,
        mode,
        mtime,
        uid,
        gid,
        apply_judged: blank_mode || blank_uid || blank_gid || blank_mtime || mtime == 0,
    })
}

/// What the member sequence has planted at one path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Planted {
    Dir,
    File,
    Symlink,
    Special,
}

/// Static judgement over the member sequence: extraction
/// into a fresh root must be able to land every member, so
/// a sequence that cannot (a member under a planted
/// symlink or file, a directory over a non-directory or
/// the reverse, a hard link to a member the archive never
/// planted) refuses at init, before any root is cleaned or
/// written, instead of mid-extraction. Planted paths live
/// in the shared component trie at this judge's declared
/// bound: recording every ancestor as a full path string
/// made judging quadratic in name depth, so a small
/// compressed image of deep names could force gigabytes
/// of state against its stated size bound.
struct Sequence {
    planted: ArchivePathTrie<Planted>,
}

impl Default for Sequence {
    fn default() -> Self {
        Self {
            planted: ArchivePathTrie::new(MAX_NAME_COMPONENTS),
        }
    }
}

impl Sequence {
    fn judge(&mut self, member: &Member, image: &Path) -> Result<(), BackendError> {
        if member.path.as_os_str().is_empty() {
            return Ok(());
        }
        let refuse = |detail: String| {
            unsupported(format!(
                "preinstall_image {image:?} entry {:?} {detail}",
                member.path
            ))
        };
        let max_components = self.planted.max_components();
        let bound = |image: &Path| {
            unsupported(format!(
                "preinstall_image {image:?} entry {:?} names carry over \
                 {max_components} distinct name components; \
                 not a root image",
                member.path
            ))
        };
        let components: Vec<&[u8]> = member
            .path
            .components()
            .map(|component| component.as_os_str().as_encoded_bytes())
            .collect();
        // Parent components: absent parents are implicit
        // directories extraction creates; a planted
        // non-directory parent is crossed never.
        let mut parent_node = 0;
        for (index, component) in components[..components.len() - 1].iter().enumerate() {
            parent_node = self
                .planted
                .descend(parent_node, component)
                .map_err(|_| bound(image))?
                .0;
            match self.planted.state(parent_node) {
                Some(Planted::Dir) => {}
                Some(_) => {
                    let parent: PathBuf = member.path.components().take(index + 1).collect();
                    return Err(refuse(format!(
                        "crosses {parent:?}, which an earlier member planted \
                         as a non-directory; refusing to extract through it"
                    )));
                }
                None => self.planted.set_state(parent_node, Planted::Dir),
            }
        }
        if let Some(target) = &member.hard_link_target {
            if target == &member.path {
                return Err(refuse(
                    "hard-links to itself, which extraction cannot land".into(),
                ));
            }
            let target_components: Vec<&[u8]> = target
                .components()
                .map(|component| component.as_os_str().as_encoded_bytes())
                .collect();
            let planted_target = self
                .planted
                .lookup(&target_components)
                .and_then(|node| self.planted.state(node));
            match planted_target {
                Some(Planted::File | Planted::Special) => {}
                Some(Planted::Dir) => {
                    return Err(refuse(format!(
                        "hard-links to {target:?}, a directory; refusing"
                    )));
                }
                Some(Planted::Symlink) => {
                    return Err(refuse(format!(
                        "hard-links to {target:?}, a symlink an earlier member \
                         planted; its resolution cannot be judged inside the \
                         root, so refusing"
                    )));
                }
                None => {
                    return Err(refuse(format!(
                        "hard-links to {target:?}, which no earlier member \
                         planted; refusing a root missing it"
                    )));
                }
            }
        }
        let planted = if member.kind.is_dir() {
            Planted::Dir
        } else if member.kind.is_symlink() {
            Planted::Symlink
        } else if member.kind.is_file() || member.kind.is_hard_link() {
            Planted::File
        } else {
            Planted::Special
        };
        let node = self
            .planted
            .descend(parent_node, components[components.len() - 1])
            .map_err(|_| bound(image))?
            .0;
        match (planted, self.planted.state(node)) {
            (Planted::Dir, Some(Planted::Dir)) | (_, None) => {}
            (Planted::Dir, Some(_)) => {
                return Err(refuse(
                    "is a directory over a non-directory an earlier member \
                     planted; refusing to replace it"
                        .into(),
                ));
            }
            (_, Some(Planted::Dir)) => {
                return Err(refuse(
                    "would replace a directory an earlier member planted; \
                     refusing"
                        .into(),
                ));
            }
            _ => {}
        }
        self.planted.set_state(node, planted);
        Ok(())
    }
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
    let mut sequence = Sequence::default();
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
        sequence.judge(&member, image)?;
        visit(&mut entry, &member)?;
    }
    if count == 0 {
        return Err(unsupported(format!(
            "preinstall_image {image:?} carries no entries; not a root image"
        )));
    }
    // The tar end blocks end the member sequence, not the
    // stream: drain the rest so a further gzip member,
    // zstd frame, or trailing garbage is judged instead of
    // silently dropped. Only zero padding may follow.
    let mut rest = archive.into_inner();
    let mut buffer = [0u8; 8192];
    let mut drained = 0u64;
    loop {
        let read = rest.read(&mut buffer).map_err(|error| {
            unsupported(format!(
                "preinstall_image {image:?} stream cannot be read to its end: \
                 {error}; refusing a partial root"
            ))
        })?;
        if read == 0 {
            break;
        }
        drained = drained.saturating_add(read as u64);
        if drained > MAX_TOTAL_BYTES {
            return Err(unsupported(format!(
                "preinstall_image {image:?} carries over {MAX_TOTAL_BYTES} \
                 bytes after the tar end; not a root image"
            )));
        }
        if buffer[..read].iter().any(|byte| *byte != 0) {
            return Err(unsupported(format!(
                "preinstall_image {image:?} carries data after the tar end; \
                 refusing a partial root"
            )));
        }
    }
    Ok(())
}

/// Judge the whole image at init: every member modelled,
/// contained, and landable in sequence, the decompression
/// stream readable to its end.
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

/// Directory mode, ownership, and mtime deferred until
/// every member has landed.
#[cfg_attr(not(unix), allow(dead_code))]
struct DirFixup {
    destination: PathBuf,
    member_path: PathBuf,
    mode: u32,
    mtime: u64,
    uid: u32,
    gid: u32,
}

/// Extract the image into `root`, judging every member again
/// as it lands.
pub(crate) fn extract_image(image: &Path, root: &Path) -> Result<(), BackendError> {
    let mut fixups: Vec<DirFixup> = Vec::new();
    judge_archive(image, |entry, member| {
        let destination = root.join(&member.path);
        if member.kind.is_dir() {
            // The root directory entry itself applies to
            // the root in the fixup pass; other directory
            // members are created plain here and take
            // their mode, ownership, and mtime there too,
            // so children land regardless of the mode and
            // do not move the mtime.
            if !member.path.as_os_str().is_empty() {
                judge_parents(root, member, image)?;
                extract_dir(member, &destination, image)?;
            }
            fixups.push(DirFixup {
                destination,
                member_path: member.path.clone(),
                mode: member.mode,
                mtime: member.mtime,
                uid: member.uid,
                gid: member.gid,
            });
            return Ok(());
        }
        judge_parents(root, member, image)?;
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
                // Blank numeric fields and a zero mtime
                // take the judged values here: unpacking
                // defaults or errors on the blanks and
                // rewrites zero mtime. A hard link shares
                // its target's inode, so the target's
                // values stand and none apply.
                #[cfg(unix)]
                if member.apply_judged && (member.kind.is_file() || member.kind.is_symlink()) {
                    chown_as_root(&destination, member.uid, member.gid, &member.path, image)?;
                    if member.kind.is_file() {
                        set_mode_and_mtime(
                            &destination,
                            member.mode,
                            member.mtime,
                            &member.path,
                            image,
                        )?;
                    } else {
                        set_mtime(&destination, member.mtime, &member.path, image)?;
                    }
                }
                Ok(())
            }
        }
    })?;
    // Deepest first, so a restrictive parent mode lands
    // after its children's fixups; the root entry (depth
    // zero) lands last. Duplicate directory members keep
    // archive order within a depth, so the later wins.
    fixups.sort_by_key(|fixup| std::cmp::Reverse(fixup.member_path.components().count()));
    for fixup in &fixups {
        apply_dir_fixup(fixup, image)?;
    }
    Ok(())
}

fn extract_dir(member: &Member, destination: &Path, image: &Path) -> Result<(), BackendError> {
    match std::fs::symlink_metadata(destination) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(unsupported(format!(
            "preinstall_image {image:?} entry {:?} would replace {} in the \
             root, which is not a plain directory; refusing",
            member.path,
            destination.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = destination.parent() {
                std::fs::create_dir_all(parent).map_err(|error| {
                    unsupported(format!(
                        "preinstall_image {image:?} entry {:?}: cannot create \
                         {}: {error}",
                        member.path,
                        parent.display()
                    ))
                })?;
            }
            std::fs::create_dir(destination).map_err(|error| {
                unsupported(format!(
                    "preinstall_image {image:?} entry {:?} cannot be extracted: \
                     {error}",
                    member.path
                ))
            })
        }
        Err(error) => Err(unsupported(format!(
            "preinstall_image {image:?} entry {:?}: cannot stat {}: {error}",
            member.path,
            destination.display()
        ))),
    }
}

#[cfg(unix)]
fn chown_as_root(
    destination: &Path,
    uid: u32,
    gid: u32,
    member_path: &Path,
    image: &Path,
) -> Result<(), BackendError> {
    if rustix::process::geteuid().is_root() {
        rustix::fs::chownat(
            rustix::fs::CWD,
            destination,
            Some(rustix::process::Uid::from_raw(uid)),
            Some(rustix::process::Gid::from_raw(gid)),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| {
            unsupported(format!(
                "preinstall_image {image:?} entry {member_path:?} ownership \
                 cannot be set: {error}"
            ))
        })?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode_and_mtime(
    destination: &Path,
    mode: u32,
    mtime: u64,
    member_path: &Path,
    image: &Path,
) -> Result<(), BackendError> {
    use std::os::unix::fs::PermissionsExt;
    // Chmod after any chown, which can clear suid/sgid
    // bits, and past the process umask mknod applied.
    std::fs::set_permissions(destination, std::fs::Permissions::from_mode(mode)).map_err(
        |error| {
            unsupported(format!(
                "preinstall_image {image:?} entry {member_path:?} mode cannot \
                 be set: {error}"
            ))
        },
    )?;
    set_mtime(destination, mtime, member_path, image)
}

#[cfg(unix)]
fn set_mtime(
    destination: &Path,
    mtime: u64,
    member_path: &Path,
    image: &Path,
) -> Result<(), BackendError> {
    let times = rustix::fs::Timestamps {
        last_access: rustix::fs::Timespec {
            tv_sec: 0,
            tv_nsec: rustix::fs::UTIME_OMIT,
        },
        last_modification: rustix::fs::Timespec {
            tv_sec: i64::try_from(mtime).expect("mtime judged representable"),
            tv_nsec: 0,
        },
    };
    rustix::fs::utimensat(
        rustix::fs::CWD,
        destination,
        &times,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|error| {
        unsupported(format!(
            "preinstall_image {image:?} entry {member_path:?} mtime cannot be \
             set: {error}"
        ))
    })
}

#[cfg(unix)]
fn apply_dir_fixup(fixup: &DirFixup, image: &Path) -> Result<(), BackendError> {
    chown_as_root(
        &fixup.destination,
        fixup.uid,
        fixup.gid,
        &fixup.member_path,
        image,
    )?;
    set_mode_and_mtime(
        &fixup.destination,
        fixup.mode,
        fixup.mtime,
        &fixup.member_path,
        image,
    )
}

#[cfg(not(unix))]
fn apply_dir_fixup(_fixup: &DirFixup, _image: &Path) -> Result<(), BackendError> {
    // Directory mode, ownership, and mtime are unix root
    // content; the tar extractor's own handling stands on
    // other platforms.
    Ok(())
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
        if member.mode & bit != 0 {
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
    chown_as_root(destination, member.uid, member.gid, &member.path, image)?;
    set_mode_and_mtime(destination, member.mode, member.mtime, &member.path, image)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn write_image(path: &Path, name: &str) {
        let file = std::fs::File::create(path).unwrap();
        let mut builder = tar::Builder::new(file);
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(1);
        header.set_mode(0o644);
        builder.append_data(&mut header, name, &b"x"[..]).unwrap();
        builder.finish().unwrap();
    }

    #[test]
    fn deep_and_overlong_member_names_refuse() {
        // A deep pax/GNU-longname path must refuse on the
        // shared member-name bound before sequence judging
        // stores every ancestor; a component past the
        // filesystem name bound cannot land either.
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("deep.tar");
        write_image(&deep, &("a/".repeat(3000) + "f"));
        let error = validate_image(&deep).unwrap_err();
        assert!(
            error.to_string().contains("member-name bound") && error.to_string().contains("/f\""),
            "{error}"
        );
        let wide = dir.path().join("wide.tar");
        write_image(&wide, &"a".repeat(256));
        let error = validate_image(&wide).unwrap_err();
        assert!(error.to_string().contains("component"), "{error}");
        let plain = dir.path().join("plain.tar");
        write_image(&plain, "usr/bin/tool");
        validate_image(&plain).unwrap();
    }

    #[test]
    fn sequence_hardlink_targets_and_replacements_judge() {
        // Hard-link targets judge on what earlier members
        // planted: file and special targets stand, dir,
        // symlink, implicit-dir, and absent targets refuse.
        // Replacements stand except directory over
        // non-directory and the reverse.
        fn member(path: &str, kind: tar::EntryType, target: Option<&str>) -> Member {
            Member {
                path: PathBuf::from(path),
                kind,
                hard_link_target: target.map(PathBuf::from),
                mode: 0o644,
                mtime: 0,
                uid: 0,
                gid: 0,
                apply_judged: false,
            }
        }
        let image = Path::new("image.tar");
        let mut sequence = Sequence::default();
        sequence
            .judge(
                &member("usr/bin/tool", tar::EntryType::Regular, None),
                image,
            )
            .unwrap();
        sequence
            .judge(
                &member("usr/bin/link", tar::EntryType::Link, Some("usr/bin/tool")),
                image,
            )
            .unwrap();
        sequence
            .judge(&member("dev/null", tar::EntryType::Char, None), image)
            .unwrap();
        sequence
            .judge(
                &member("dev/null2", tar::EntryType::Link, Some("dev/null")),
                image,
            )
            .unwrap();
        for target in ["usr", "usr/bin", "absent"] {
            assert!(
                sequence
                    .judge(
                        &member("usr/bin/bad", tar::EntryType::Link, Some(target)),
                        image,
                    )
                    .is_err(),
                "target {target}"
            );
        }
        sequence
            .judge(&member("etc/link", tar::EntryType::Symlink, None), image)
            .unwrap();
        assert!(
            sequence
                .judge(
                    &member("etc/hard", tar::EntryType::Link, Some("etc/link")),
                    image,
                )
                .is_err()
        );
        // Explicit directory over implied stands; file
        // over directory and directory over file refuse;
        // non-directory replacement stands.
        sequence
            .judge(&member("usr", tar::EntryType::Directory, None), image)
            .unwrap();
        assert!(
            sequence
                .judge(&member("usr", tar::EntryType::Regular, None), image)
                .is_err()
        );
        assert!(
            sequence
                .judge(
                    &member("usr/bin/tool", tar::EntryType::Directory, None),
                    image,
                )
                .is_err()
        );
        sequence
            .judge(
                &member("usr/bin/tool", tar::EntryType::Regular, None),
                image,
            )
            .unwrap();
        // Crossing a planted file refuses.
        assert!(
            sequence
                .judge(
                    &member("usr/bin/tool/sub", tar::EntryType::Regular, None),
                    image,
                )
                .is_err()
        );
    }

    #[test]
    fn sequence_component_bound_refuses_past_the_declared_limit() {
        // Past the declared distinct-component bound the
        // sequence refuses naming it; re-naming recorded
        // components still judges on its own shape.
        let image = Path::new("image.tar");
        let mut sequence = Sequence {
            planted: ArchivePathTrie::new(4),
        };
        let member = |path: &str| Member {
            path: PathBuf::from(path),
            kind: tar::EntryType::Regular,
            hard_link_target: None,
            mode: 0o644,
            mtime: 0,
            uid: 0,
            gid: 0,
            apply_judged: false,
        };
        sequence.judge(&member("a/b/c"), image).unwrap();
        sequence.judge(&member("a/b/d"), image).unwrap();
        let error = sequence.judge(&member("a/e"), image).unwrap_err();
        assert!(error.to_string().contains("\"a/e\""), "{error}");
        sequence.judge(&member("a/b/c"), image).unwrap();
    }
}
