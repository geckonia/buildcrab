//! Executor-side ordering of pax extended-attribute
//! records in a tar archive a step just wrote.
//!
//! GNU tar archives a member's extended attributes in
//! the root filesystem's `listxattr` order and spells
//! no sort for them, so a member carrying more than one
//! archived attribute can archive to different bytes on
//! filesystems that list attributes in different
//! orders. The reproducible profile therefore sorts
//! the `SCHILY.xattr.*` records of each pax extended
//! header after the tar step, in the executor, where
//! the archive is a plain file under the root: the
//! root closure carries no tool that can rewrite the
//! archive, and re-setting the attributes themselves
//! in a chosen order does not make `listxattr` return
//! that order on every filesystem.
//!
//! The rewrite is record order only. Every header
//! block, member data block, padding block, and
//! non-attribute pax record keeps its bytes and its
//! relative order; the attribute records of one header
//! gather, sorted bytewise by keyword, at the first
//! attribute record's position. The archive size never
//! changes, so the sorted header data overwrites the
//! original in place and the archive keeps its inode,
//! mode, and owner. A header whose attribute records
//! are already sorted is not rewritten.
//!
//! The framing judged here is the profile archive
//! shape, fail-closed outside it: ustar/GNU-magic
//! header blocks with a valid checksum, the member
//! typeflags GNU tar writes for a root tree (regular,
//! hard and symbolic link, character and block device,
//! directory, fifo, contiguous, and the pax `x`/`g`
//! headers), octal or base-256 size fields, a pax
//! `size` record overriding the following member's
//! header size, and length-prefixed pax records whose
//! values are arbitrary bytes. Anything else — a
//! truncated or concatenated archive, a malformed
//! record, a duplicated attribute keyword in one
//! header (sorting duplicates could change which
//! value wins), an attribute or `size` record in a
//! global header, two extended headers for one member,
//! the `LIBARCHIVE.xattr.*` spelling the profile does
//! not write, or a pax header over the size bound —
//! refuses instead of guessing. The duplicate-keyword
//! refusal also covers attribute names that differ
//! only past an `=` in the name (`user.a` beside
//! `user.a=b`): a pax record splits keyword from value
//! at the first `=`, so both names spell the keyword
//! `SCHILY.xattr.user.a` and sorting the pair could
//! change which value an extractor keeps. A framing
//! refusal after an earlier header was sorted leaves a
//! valid archive whose later headers keep the tar
//! step's order; a write failure part-way through
//! overwriting a header can leave that header torn.
//! Either way the step fails, so the archive is never
//! published.

#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// One tar block.
const BLOCK: u64 = 512;
/// Bound on one pax extended header's data. Attribute
/// values are filesystem-bounded (64 KiB each on the
/// filesystems a root tree lives on) and the remaining
/// records are names and numbers, so a header past
/// this bound is not a profile archive shape; refusing
/// keeps the in-memory header bounded however the
/// archive is shaped.
const MAX_PAX_DATA: u64 = 16 * 1024 * 1024;
/// The extended-attribute record keyword prefix GNU
/// tar writes.
const XATTR_KEYWORD: &[u8] = b"SCHILY.xattr.";
/// The extended-attribute record keyword prefix
/// libarchive writes; the profile tar spelling is GNU
/// tar only, so this spelling refuses instead of
/// sorting under a shape no step declared.
const LIBARCHIVE_XATTR_KEYWORD: &[u8] = b"LIBARCHIVE.xattr.";

/// A tar archive shape the xattr ordering refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarXattrError {
    message: String,
}

impl TarXattrError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for TarXattrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TarXattrError {}

fn refuse<T>(message: impl Into<String>) -> Result<T, TarXattrError> {
    Err(TarXattrError::new(message))
}

/// Sort the `SCHILY.xattr.*` pax records of every
/// extended header in the tar archive at `archive`
/// below `root`, bytewise by keyword, in place.
/// `archive` is a plain relative path: every
/// intermediate component below the root must be a
/// plain directory and the archive a plain file,
/// never a symlink at any component. A symlinked
/// intermediate component resolves inside the root
/// for the step that wrote the archive but on the
/// host here, so sorting through it would rewrite a
/// file outside the root; the traversal refuses it
/// instead. The root itself is the executor's chosen
/// boundary and is opened as named.
pub fn sort_tar_pax_xattr_records_under_root(
    root: &Path,
    archive: &Path,
) -> Result<(), TarXattrError> {
    let mut components = Vec::new();
    for component in archive.components() {
        match component {
            std::path::Component::Normal(name) => components.push(name.to_owned()),
            _ => {
                return refuse(format!(
                    "tar archive {archive:?} is not a plain relative path below the root; \
                     refusing to order its xattrs"
                ));
            }
        }
    }
    if components.is_empty() {
        return refuse("tar archive path below the root is empty; refusing to order its xattrs");
    }
    let path = root.join(archive);
    // Judge each component as named before opening:
    // an intermediate symlink refuses here with the
    // component named, and the final component's
    // identity is the one the opened file must carry.
    let mut current = root.to_owned();
    for component in &components[..components.len() - 1] {
        current.push(component);
        let metadata = std::fs::symlink_metadata(&current).map_err(|error| {
            TarXattrError::new(format!(
                "tar archive {path:?} component {current:?} cannot be stat-ed for xattr \
                 ordering: {error}"
            ))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return refuse(format!(
                "tar archive {path:?} component {current:?} is not a plain directory \
                 below the root (a symlink component resolves outside the root on the \
                 host); refusing to order its xattrs"
            ));
        }
    }
    let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
        TarXattrError::new(format!(
            "tar archive {path:?} cannot be stat-ed for xattr ordering: {error}"
        ))
    })?;
    if !metadata.file_type().is_file() {
        return refuse(format!(
            "tar archive {path:?} is not a plain file; refusing to order its xattrs"
        ));
    }
    let mut file = open_archive_under_root(root, &components, &path)?;
    let opened = file.metadata().map_err(|error| {
        TarXattrError::new(format!(
            "tar archive {path:?} cannot be stat-ed for xattr ordering: {error}"
        ))
    })?;
    if !opened.file_type().is_file() {
        return refuse(format!(
            "tar archive {path:?} is not a plain file; refusing to order its xattrs"
        ));
    }
    // The opened file is the plain file judged above,
    // not a replacement swapped in between the stat
    // and the open.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return refuse(format!(
                "tar archive {path:?} changed identity between stat and open; \
                 refusing to order its xattrs"
            ));
        }
    }
    let len = opened.len();
    if len == 0 || len % BLOCK != 0 {
        return refuse(format!(
            "tar archive {path:?} is {len} bytes, not a whole number of tar blocks; \
             refusing to order its xattrs"
        ));
    }
    sort_archive(&mut file, len).map_err(|error| {
        TarXattrError::new(format!(
            "tar archive {path:?}: {}; refusing to order its xattrs",
            error.message
        ))
    })
}

/// Open the archive below `root` component by
/// component, pinning each intermediate directory as
/// a descriptor and opening every component without
/// following a symlink, so a component swapped for a
/// link after the named-component judgement above
/// cannot redirect the write outside the root.
#[cfg(unix)]
fn open_archive_under_root(
    root: &Path,
    components: &[std::ffi::OsString],
    path: &Path,
) -> Result<std::fs::File, TarXattrError> {
    use rustix::fs::{Mode, OFlags};
    let mut dir = rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        TarXattrError::new(format!(
            "tar archive {path:?} root {root:?} cannot be opened for xattr ordering: {error}"
        ))
    })?;
    for component in &components[..components.len() - 1] {
        dir = rustix::fs::openat(
            &dir,
            component,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            TarXattrError::new(format!(
                "tar archive {path:?} component {component:?} is not a plain directory \
                 below the root; refusing to order its xattrs: {error}"
            ))
        })?;
    }
    let file = rustix::fs::openat(
        &dir,
        &components[components.len() - 1],
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        TarXattrError::new(format!(
            "tar archive {path:?} cannot be opened for xattr ordering: {error}"
        ))
    })?;
    Ok(std::fs::File::from(file))
}

/// Platforms without descriptor-relative opens judge
/// the components as named (above) and open the
/// joined path; the final component was judged a
/// plain file there.
#[cfg(not(unix))]
fn open_archive_under_root(
    _root: &Path,
    _components: &[std::ffi::OsString],
    path: &Path,
) -> Result<std::fs::File, TarXattrError> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|error| {
            TarXattrError::new(format!(
                "tar archive {path:?} cannot be opened for xattr ordering: {error}"
            ))
        })
}

/// Walk the archive framing, sorting each extended
/// header's attribute records as it is reached. A
/// pending pax `size` override applies to the next
/// member header only.
fn sort_archive(file: &mut std::fs::File, len: u64) -> Result<(), TarXattrError> {
    let mut offset: u64 = 0;
    let mut pending_size: Option<u64> = None;
    let mut pending_header = false;
    loop {
        if offset >= len {
            return refuse("archive ends without the zero blocks that close a tar archive");
        }
        let header = read_block(file, offset)?;
        if header.iter().all(|byte| *byte == 0) {
            if pending_header {
                return refuse("pax extended header describes no following member");
            }
            if len - offset <= BLOCK {
                return refuse("archive carries a single zero block, not the closing pair");
            }
            // The zero blocks close the archive; only
            // zero padding may follow, never a second
            // archive whose attribute order would go
            // unjudged.
            let mut rest = offset;
            while rest < len {
                let block = read_block(file, rest)?;
                if block.iter().any(|byte| *byte != 0) {
                    return refuse("non-zero block follows the zero blocks closing the archive");
                }
                rest = rest.checked_add(BLOCK).unwrap_or(len);
            }
            return Ok(());
        }
        check_header(&header, offset)?;
        let typeflag = header[156];
        let header_size = parse_size_field(&header[124..136], offset)?;
        let data_offset = offset.checked_add(BLOCK).ok_or_else(|| {
            TarXattrError::new(format!("header at {offset} does not fit the archive"))
        })?;
        match typeflag {
            b'x' | b'g' => {
                if pending_header {
                    return refuse("two pax extended headers describe one member");
                }
                if header_size > MAX_PAX_DATA {
                    return refuse(format!(
                        "pax extended header at {offset} carries {header_size} bytes, \
                         over the {MAX_PAX_DATA} byte bound"
                    ));
                }
                let data = read_data(file, data_offset, header_size)?;
                let sorted = sort_pax_records(&data, typeflag == b'g')?;
                if typeflag == b'x' {
                    pending_size = pax_size_override(&data)?;
                    pending_header = true;
                }
                if sorted != data {
                    file.seek(SeekFrom::Start(data_offset))
                        .and_then(|_| file.write_all(&sorted))
                        .map_err(|error| {
                            TarXattrError::new(format!(
                                "sorted pax header at {offset} cannot be written: {error}"
                            ))
                        })?;
                }
                offset = next_offset(data_offset, header_size).ok_or_else(|| {
                    TarXattrError::new("pax header size does not fit the archive")
                })?;
            }
            b'0' | 0 | b'1' | b'2' | b'3' | b'4' | b'5' | b'6' | b'7' => {
                let size = pending_size.take().unwrap_or(header_size);
                pending_header = false;
                let member_offset = offset;
                offset = next_offset(data_offset, size).ok_or_else(|| {
                    TarXattrError::new(format!(
                        "member at {member_offset} size does not fit the archive"
                    ))
                })?;
                if offset > len {
                    return refuse(format!(
                        "member at {member_offset} runs past the end of the archive"
                    ));
                }
            }
            _ => {
                return refuse(format!(
                    "member at {offset} carries typeflag {:?}, which the profile \
                     archive shape does not write",
                    typeflag as char
                ));
            }
        }
        if offset > len {
            return refuse("archive framing runs past the end of the archive");
        }
    }
}

fn padded(size: u64) -> Option<u64> {
    size.div_ceil(BLOCK).checked_mul(BLOCK)
}

/// The offset just past a member's padded data. Both
/// the padding and the addition are checked: a size
/// near `u64::MAX` pads to itself, and an unchecked
/// addition wraps the next offset back into the
/// archive instead of refusing the framing.
fn next_offset(data_offset: u64, size: u64) -> Option<u64> {
    data_offset.checked_add(padded(size)?)
}

fn read_block(file: &mut std::fs::File, offset: u64) -> Result<[u8; 512], TarXattrError> {
    let mut block = [0u8; 512];
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut block))
        .map_err(|error| {
            TarXattrError::new(format!("block at {offset} cannot be read: {error}"))
        })?;
    Ok(block)
}

fn read_data(file: &mut std::fs::File, offset: u64, size: u64) -> Result<Vec<u8>, TarXattrError> {
    let mut data = vec![0u8; size as usize];
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut data))
        .map_err(|error| {
            TarXattrError::new(format!(
                "pax header data at {offset} cannot be read: {error}"
            ))
        })?;
    Ok(data)
}

/// The header block is a ustar or GNU tar header with
/// a valid checksum, so a framing desync refuses at
/// the next header instead of sorting member data.
fn check_header(header: &[u8; 512], offset: u64) -> Result<(), TarXattrError> {
    let ustar = &header[257..263] == b"ustar\0" && &header[263..265] == b"00";
    if !ustar && &header[257..265] != b"ustar  \0" {
        return refuse(format!(
            "block at {offset} carries no ustar/GNU tar magic; not a profile archive header"
        ));
    }
    let stored = parse_octal(&header[148..156]).ok_or_else(|| {
        TarXattrError::new(format!("header at {offset} carries no octal checksum"))
    })?;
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
        return refuse(format!(
            "header at {offset} checksum does not match its bytes"
        ));
    }
    Ok(())
}

/// A size field is octal ASCII or GNU base-256: the
/// first byte's high bit marks base-256, the rest is
/// a big-endian magnitude. A negative base-256 value
/// refuses; the value must fit the archive framing.
fn parse_size_field(field: &[u8], offset: u64) -> Result<u64, TarXattrError> {
    if field[0] & 0x80 != 0 {
        if field[0] & 0x40 != 0 {
            return refuse(format!(
                "header at {offset} carries a negative base-256 size"
            ));
        }
        let mut value: u128 = u128::from(field[0] & 0x3f);
        for byte in &field[1..] {
            value = (value << 8) | u128::from(*byte);
        }
        return u64::try_from(value).map_err(|_| {
            TarXattrError::new(format!("header at {offset} size does not fit the archive"))
        });
    }
    parse_octal(field)
        .ok_or_else(|| TarXattrError::new(format!("header at {offset} carries no octal size")))
}

/// Octal ASCII with leading spaces or zeros and a
/// trailing space or NUL terminator, the spellings
/// GNU tar writes. Anything else is not a number
/// field of the profile shape.
fn parse_octal(field: &[u8]) -> Option<u64> {
    let mut index = 0;
    while index < field.len() && field[index] == b' ' {
        index += 1;
    }
    let start = index;
    let mut value: u64 = 0;
    while index < field.len() && (b'0'..=b'7').contains(&field[index]) {
        value = value
            .checked_mul(8)?
            .checked_add(u64::from(field[index] - b'0'))?;
        index += 1;
    }
    if index == start {
        return None;
    }
    // The terminator run is spaces and NULs only; a
    // digit after it is a second number the framing
    // cannot judge.
    if field[index..]
        .iter()
        .any(|byte| *byte != b' ' && *byte != 0)
    {
        return None;
    }
    Some(value)
}

/// One pax record: the whole record bytes and its
/// keyword.
struct PaxRecord<'a> {
    bytes: &'a [u8],
    keyword: &'a [u8],
    value: &'a [u8],
}

/// Parse the length-prefixed pax records filling
/// `data` exactly. Values are arbitrary bytes; the
/// length prefix, never a newline scan, frames them.
fn parse_pax_records(data: &[u8]) -> Result<Vec<PaxRecord<'_>>, TarXattrError> {
    let mut records = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest.iter().position(|byte| *byte == b' ').ok_or_else(|| {
            TarXattrError::new("pax record carries no length separator".to_owned())
        })?;
        let length_text = std::str::from_utf8(&rest[..space])
            .map_err(|_| TarXattrError::new("pax record length is not decimal text".to_owned()))?;
        if length_text.is_empty()
            || !length_text.bytes().all(|byte| byte.is_ascii_digit())
            || (length_text.len() > 1 && length_text.starts_with('0'))
        {
            return refuse(format!(
                "pax record length {length_text:?} is not a decimal length"
            ));
        }
        let length: usize = length_text.parse().map_err(|_| {
            TarXattrError::new(format!("pax record length {length_text:?} does not fit"))
        })?;
        if length <= space + 1 || length > rest.len() {
            return refuse(format!(
                "pax record length {length} does not frame a record in the header data"
            ));
        }
        let record = &rest[..length];
        if record[length - 1] != b'\n' {
            return refuse("pax record does not end with a newline");
        }
        let body = &record[space + 1..length - 1];
        let equals = body.iter().position(|byte| *byte == b'=').ok_or_else(|| {
            TarXattrError::new("pax record carries no keyword separator".to_owned())
        })?;
        let keyword = &body[..equals];
        if keyword.is_empty() || keyword.contains(&0) {
            return refuse("pax record keyword is empty or carries a NUL");
        }
        records.push(PaxRecord {
            bytes: record,
            keyword,
            value: &body[equals + 1..],
        });
        rest = &rest[length..];
    }
    Ok(records)
}

/// The sorted header data: attribute records sorted
/// bytewise by keyword and gathered at the first
/// attribute record's position, every other record
/// keeping its bytes and relative order. A global
/// header carries no attribute or `size` record in
/// the profile shape; either refuses.
fn sort_pax_records(data: &[u8], global: bool) -> Result<Vec<u8>, TarXattrError> {
    let records = parse_pax_records(data)?;
    let mut attributes: Vec<&PaxRecord<'_>> = Vec::new();
    let mut seen_keywords: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    for record in &records {
        if record.keyword.starts_with(LIBARCHIVE_XATTR_KEYWORD) {
            return refuse(
                "pax header carries a LIBARCHIVE.xattr record, which the GNU tar \
                 profile spelling does not write",
            );
        }
        if record.keyword.starts_with(XATTR_KEYWORD) {
            if record.keyword.len() == XATTR_KEYWORD.len() {
                return refuse("pax xattr record names no attribute");
            }
            if global {
                return refuse("global pax header carries an xattr record");
            }
            if !seen_keywords.insert(record.keyword) {
                return refuse(format!(
                    "pax header repeats xattr keyword {:?}; sorting duplicates could \
                     change which value wins",
                    String::from_utf8_lossy(record.keyword)
                ));
            }
            attributes.push(record);
        }
        if global && record.keyword == b"size" {
            return refuse("global pax header carries a size record");
        }
    }
    if attributes.len() < 2 {
        return Ok(data.to_vec());
    }
    attributes.sort_by(|left, right| left.keyword.cmp(right.keyword));
    let mut sorted = Vec::with_capacity(data.len());
    let mut gathered = false;
    for record in &records {
        if record.keyword.starts_with(XATTR_KEYWORD) {
            if !gathered {
                for attribute in &attributes {
                    sorted.extend_from_slice(attribute.bytes);
                }
                gathered = true;
            }
        } else {
            sorted.extend_from_slice(record.bytes);
        }
    }
    Ok(sorted)
}

/// The pax `size` override for the following member,
/// when the header carries one. A repeated or
/// non-decimal size refuses: the framing cannot judge
/// which length the member data runs to.
fn pax_size_override(data: &[u8]) -> Result<Option<u64>, TarXattrError> {
    let records = parse_pax_records(data)?;
    let mut size = None;
    for record in &records {
        if record.keyword != b"size" {
            continue;
        }
        if size.is_some() {
            return refuse("pax header repeats the size record");
        }
        let text = std::str::from_utf8(record.value)
            .map_err(|_| TarXattrError::new("pax size record is not decimal text".to_owned()))?;
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return refuse(format!("pax size record {text:?} is not a decimal length"));
        }
        size =
            Some(text.parse::<u64>().map_err(|_| {
                TarXattrError::new(format!("pax size record {text:?} does not fit"))
            })?);
    }
    Ok(size)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    /// One header block for `name`/`typeflag`/`size`
    /// with the ustar magic and a valid checksum, the
    /// shape GNU tar writes.
    fn header(name: &str, typeflag: u8, size: u64) -> [u8; 512] {
        let mut block = [0u8; 512];
        block[..name.len()].copy_from_slice(name.as_bytes());
        block[100..108].copy_from_slice(b"0000644\0");
        block[108..116].copy_from_slice(b"0000000\0");
        block[116..124].copy_from_slice(b"0000000\0");
        block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        block[136..148].copy_from_slice(b"00000000000\0");
        block[156] = typeflag;
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        block[148..156].copy_from_slice(b"        ");
        let checksum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        block
    }

    pub(crate) fn record(keyword: &str, value: &[u8]) -> Vec<u8> {
        let mut length = keyword.len() + value.len() + 3;
        loop {
            let digits = length.to_string().len();
            if digits + 1 + keyword.len() + 1 + value.len() + 1 == length {
                break;
            }
            length = digits + 1 + keyword.len() + 1 + value.len() + 1;
        }
        let mut record = format!("{length} {keyword}=").into_bytes();
        record.extend_from_slice(value);
        record.push(b'\n');
        record
    }

    pub(crate) fn member(name: &str, typeflag: u8, data: &[u8]) -> Vec<u8> {
        let mut bytes = header(name, typeflag, data.len() as u64).to_vec();
        bytes.extend_from_slice(data);
        bytes.resize(bytes.len() + (512 - data.len() % 512) % 512, 0);
        bytes
    }

    pub(crate) fn archive(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes: Vec<u8> = parts.concat();
        bytes.resize(bytes.len() + 1024, 0);
        bytes.resize(bytes.len().div_ceil(10240) * 10240, 0);
        bytes
    }

    fn sort_bytes(bytes: &[u8]) -> Result<Vec<u8>, TarXattrError> {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-tar-xattr-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path: PathBuf = dir.join("archive.tar");
        std::fs::write(&path, bytes).unwrap();
        let result = sort_tar_pax_xattr_records_under_root(&dir, Path::new("archive.tar"));
        let sorted = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        result.map(|()| sorted)
    }

    #[test]
    fn multi_xattr_records_sort_by_keyword_and_nothing_else_moves() {
        let pax = [
            record("SCHILY.acl.access", b"user::rwx\nuser:12345:r--"),
            record("SCHILY.xattr.user.zeta", b"z"),
            record("SCHILY.xattr.user.alpha", b"a\nb\0c=d"),
            record("SCHILY.xattr.security.capability", &[1, 0, 0, 2]),
            record("path", b"usr/bin/tool"),
        ]
        .concat();
        let bytes = archive(&[
            member("usr/bin/PaxHeaders/tool", b'x', &pax),
            member("usr/bin/tool", b'0', b"payload"),
            member("etc/file", b'0', b"etc"),
        ]);
        let sorted = sort_bytes(&bytes).unwrap();
        assert_eq!(sorted.len(), bytes.len());
        let expected_pax = [
            record("SCHILY.acl.access", b"user::rwx\nuser:12345:r--"),
            record("SCHILY.xattr.security.capability", &[1, 0, 0, 2]),
            record("SCHILY.xattr.user.alpha", b"a\nb\0c=d"),
            record("SCHILY.xattr.user.zeta", b"z"),
            record("path", b"usr/bin/tool"),
        ]
        .concat();
        let expected = archive(&[
            member("usr/bin/PaxHeaders/tool", b'x', &expected_pax),
            member("usr/bin/tool", b'0', b"payload"),
            member("etc/file", b'0', b"etc"),
        ]);
        assert_eq!(sorted, expected);
        // Sorting a sorted archive changes nothing.
        assert_eq!(sort_bytes(&sorted).unwrap(), sorted);
    }

    #[test]
    fn single_and_no_xattr_members_keep_their_bytes() {
        let bytes = archive(&[
            member(
                "PaxHeaders/a",
                b'x',
                &record("SCHILY.xattr.user.only", b"1"),
            ),
            member("a", b'0', b"a"),
            member("b", b'5', b""),
            member("c", b'2', b""),
        ]);
        assert_eq!(sort_bytes(&bytes).unwrap(), bytes);
    }

    #[test]
    fn pax_size_override_frames_the_following_member() {
        // The header size is zero and the pax size
        // record carries the member length, the shape
        // GNU tar writes past the octal size bound.
        let pax = [
            record("size", b"600"),
            record("SCHILY.xattr.user.b", b"2"),
            record("SCHILY.xattr.user.a", b"1"),
        ]
        .concat();
        let mut huge = header("huge", b'0', 0).to_vec();
        huge.extend_from_slice(&[b'x'; 600]);
        huge.resize(huge.len() + 424, 0);
        let bytes = archive(&[
            member("PaxHeaders/huge", b'x', &pax),
            huge,
            member("after", b'0', b"after"),
        ]);
        let sorted = sort_bytes(&bytes).unwrap();
        let expected_pax = [
            record("size", b"600"),
            record("SCHILY.xattr.user.a", b"1"),
            record("SCHILY.xattr.user.b", b"2"),
        ]
        .concat();
        let mut huge = header("huge", b'0', 0).to_vec();
        huge.extend_from_slice(&[b'x'; 600]);
        huge.resize(huge.len() + 424, 0);
        let expected = archive(&[
            member("PaxHeaders/huge", b'x', &expected_pax),
            huge,
            member("after", b'0', b"after"),
        ]);
        assert_eq!(sorted, expected);
    }

    #[test]
    fn base_256_size_frames_the_member() {
        let mut block = header("big", b'0', 0);
        block[124..136].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x58]);
        block[148..156].copy_from_slice(b"        ");
        let checksum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        let mut big = block.to_vec();
        big.extend_from_slice(&[b'y'; 600]);
        big.resize(big.len() + 424, 0);
        let bytes = archive(&[big, member("after", b'0', b"after")]);
        assert_eq!(sort_bytes(&bytes).unwrap(), bytes);
    }

    #[test]
    fn unmodelled_shapes_refuse() {
        let duplicate = archive(&[
            member(
                "PaxHeaders/a",
                b'x',
                &[
                    record("SCHILY.xattr.user.a", b"1"),
                    record("SCHILY.xattr.user.a", b"2"),
                ]
                .concat(),
            ),
            member("a", b'0', b"a"),
        ]);
        assert!(sort_bytes(&duplicate).is_err(), "duplicate xattr keyword");

        // An attribute name carrying '=' past another
        // attribute's whole name (user.a beside user.a=b)
        // parses to the same pax keyword as that
        // attribute; the duplicate refusal is the
        // fail-closed shape, since sorting the pair could
        // change which value an extractor keeps.
        let equals_name = archive(&[
            member(
                "PaxHeaders/a",
                b'x',
                &[
                    record("SCHILY.xattr.user.a", b"1"),
                    record("SCHILY.xattr.user.a", b"b=2"),
                ]
                .concat(),
            ),
            member("a", b'0', b"a"),
        ]);
        assert!(sort_bytes(&equals_name).is_err(), "'=' in attribute name");

        let libarchive = archive(&[
            member(
                "PaxHeaders/a",
                b'x',
                &record("LIBARCHIVE.xattr.user.a", b"1"),
            ),
            member("a", b'0', b"a"),
        ]);
        assert!(sort_bytes(&libarchive).is_err(), "libarchive spelling");

        let global_xattr = archive(&[
            member("global", b'g', &record("SCHILY.xattr.user.a", b"1")),
            member("a", b'0', b"a"),
        ]);
        assert!(sort_bytes(&global_xattr).is_err(), "global xattr");

        let global_size = archive(&[
            member("global", b'g', &record("size", b"1")),
            member("a", b'0', b"a"),
        ]);
        assert!(sort_bytes(&global_size).is_err(), "global size");

        let two_headers = archive(&[
            member("PaxHeaders/a", b'x', &record("path", b"a")),
            member("PaxHeaders/a", b'x', &record("path", b"a")),
            member("a", b'0', b"a"),
        ]);
        assert!(sort_bytes(&two_headers).is_err(), "two extended headers");

        let dangling = archive(&[member(
            "PaxHeaders/a",
            b'x',
            &record("SCHILY.xattr.user.a", b"1"),
        )]);
        assert!(sort_bytes(&dangling).is_err(), "dangling extended header");

        let sparse = archive(&[member("sparse", b'S', b"data")]);
        assert!(sort_bytes(&sparse).is_err(), "sparse typeflag");

        let malformed = archive(&[
            member("PaxHeaders/a", b'x', b"9 path=a\nxx"),
            member("a", b'0', b"a"),
        ]);
        assert!(sort_bytes(&malformed).is_err(), "malformed record");

        let mut bad_checksum = archive(&[member("a", b'0', b"a")]);
        bad_checksum[10] ^= 0xff;
        assert!(sort_bytes(&bad_checksum).is_err(), "bad checksum");

        let mut concatenated = archive(&[member("a", b'0', b"a")]);
        concatenated.extend_from_slice(&archive(&[member("b", b'0', b"b")]));
        assert!(sort_bytes(&concatenated).is_err(), "concatenated archive");

        let truncated = archive(&[member("a", b'0', b"a")])[..1024].to_vec();
        assert!(sort_bytes(&truncated).is_err(), "no closing zero blocks");

        assert!(sort_bytes(&[]).is_err(), "empty file");
        assert!(sort_bytes(&[0u8; 512]).is_err(), "not a whole archive");
    }

    #[test]
    fn member_size_at_wrap_boundary_refuses() {
        // A pax size of 2^64 - 512 pads to itself; adding
        // the member data offset must refuse instead of
        // wrapping back onto the member header (release)
        // or panicking (debug).
        let pax = [
            record("size", b"18446744073709551104"),
            record("SCHILY.xattr.user.b", b"2"),
            record("SCHILY.xattr.user.a", b"1"),
        ]
        .concat();
        let bytes = archive(&[member("PaxHeaders/a", b'x', &pax), member("a", b'0', b"a")]);
        assert!(sort_bytes(&bytes).is_err(), "pax size wrap boundary");

        // The base-256 header spelling of the same size
        // refuses the same way.
        let mut block = header("a", b'0', 0);
        block[124..136].copy_from_slice(&[
            0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x00,
        ]);
        block[148..156].copy_from_slice(b"        ");
        let checksum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        let bytes = archive(&[block.to_vec()]);
        assert!(sort_bytes(&bytes).is_err(), "base-256 size wrap boundary");
    }

    #[test]
    fn plain_file_only() {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-tar-xattr-plain-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(
            sort_tar_pax_xattr_records_under_root(&dir, Path::new(".")).is_err(),
            "directory"
        );
        #[cfg(unix)]
        {
            let target = dir.join("target.tar");
            std::fs::write(&target, archive(&[member("a", b'0', b"a")])).unwrap();
            let link = dir.join("link.tar");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(
                sort_tar_pax_xattr_records_under_root(&dir, Path::new("link.tar")).is_err(),
                "symlink"
            );
            // A symlinked intermediate component refuses
            // too, and the archive outside the root keeps
            // its bytes: the step resolved the link inside
            // the root, the host would resolve it outside.
            let outside = dir.join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let outside_archive = archive(&[member("a", b'0', b"a")]);
            std::fs::write(outside.join("archive.tar"), &outside_archive).unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("OTHER")).unwrap();
            assert!(
                sort_tar_pax_xattr_records_under_root(&dir, Path::new("OTHER/archive.tar"))
                    .is_err(),
                "symlinked intermediate component"
            );
            assert_eq!(
                std::fs::read(outside.join("archive.tar")).unwrap(),
                outside_archive
            );
            // A relative escape spelling refuses the same
            // way.
            std::os::unix::fs::symlink("../outside", dir.join("ESCAPE")).unwrap();
            assert!(
                sort_tar_pax_xattr_records_under_root(&dir, Path::new("ESCAPE/archive.tar"))
                    .is_err(),
                "relative symlinked intermediate component"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn many_xattr_records_sort_without_quadratic_duplicate_scan() {
        let mut data = Vec::new();
        for index in (0..40_000u32).rev() {
            data.extend_from_slice(&record(&format!("SCHILY.xattr.user.a{index:06}"), b"v"));
        }
        // The time bound pins the linear duplicate scan: a
        // quadratic keyword scan over 40k records takes
        // seconds even before sorting, the hashed scan
        // milliseconds; the bound is generous against a
        // slow shared runner and still separates the two.
        let started = std::time::Instant::now();
        let sorted = sort_pax_records(&data, false).unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "40k-record sort took {:?}",
            started.elapsed()
        );
        assert_eq!(sorted.len(), data.len());
        let records = parse_pax_records(&sorted).unwrap();
        assert_eq!(records.len(), 40_000);
        assert_eq!(records[0].keyword, b"SCHILY.xattr.user.a000000");
        assert_eq!(records[39_999].keyword, b"SCHILY.xattr.user.a039999");
    }

    #[test]
    fn octal_size_spellings_parse_exactly() {
        // Leading spaces are skipped, then octal digits
        // run to a space/NUL terminator or the field end.
        assert_eq!(parse_octal(b"  17\0"), Some(15));
        assert_eq!(parse_octal(b"   777 "), Some(511));
        assert_eq!(parse_octal(b"17"), Some(15));
        assert_eq!(parse_octal(b"0"), Some(0));
        // No digits at all is not a number field, whether
        // the field is empty, all spaces, or terminator
        // only.
        assert_eq!(parse_octal(b""), None);
        assert_eq!(parse_octal(b"    "), None);
        assert_eq!(parse_octal(b"\0\0"), None);
        // A digit after the terminator run is a second
        // number and refuses.
        assert_eq!(parse_octal(b"17 1"), None);
        assert_eq!(parse_octal(b"18"), None);
    }
}
