//! Duplicate/conflict index over archive entry names.
//!
//! Judging an archive listing must refuse a repeated name, a
//! file where earlier entries need a directory (or the
//! reverse order), and an entry under an earlier file, while
//! an explicit directory over an implied ancestor stands.
//! Recording every ancestor as a full path string makes that
//! judgement quadratic in name depth: each entry re-joins,
//! re-hashes or re-compares, and stores every ancestor, so a
//! small archive of deep names costs minutes and gigabytes
//! against its stated size bound. This index is a component
//! trie instead: one node per distinct component path, each
//! component stored once under its parent, so recording an
//! entry costs its own name bytes and total state is linear
//! in the archive's name bytes however deep the names run.
//! Linear is not bounded, though: a node carries its own
//! child map and boxed component key, a few hundred bytes
//! of state per distinct component path, so a small archive
//! of deep distinct names could still force state far past
//! its stated size bound. Recording therefore refuses past
//! a distinct-component-path bound each trie judge declares:
//! [`MAX_ARCHIVE_NAME_COMPONENTS`] for overlay/cache
//! listings, a larger declared bound for a full root image,
//! whose member count runs orders of magnitude higher. The
//! trie and the member-name bounds below are the shared
//! judging layer; a judge hand-rolling weaker name rules
//! beside them is the drift this module exists to stop.

use std::collections::HashMap;

/// Distinct component paths one overlay/cache archive
/// listing may carry before judging refuses naming the
/// bound: the state bound for [`ArchiveNameIndex`].
/// Shared ancestors count once, so a deep shared chain or
/// many entries under common directories cost their
/// distinct components, never the sum over entries. A
/// judge over a listing whose legitimate shape runs far
/// larger (a full root image) declares its own bound on
/// the same trie instead of inheriting this number.
pub const MAX_ARCHIVE_NAME_COMPONENTS: usize = 262_144;

/// Longest archive member name, in bytes, the shared
/// judges admit: past the filesystem path bound a member
/// cannot land whole, and an unbounded name is the
/// deep-name amplification vector, so it refuses before
/// any ancestor is recorded. A judge with a stricter
/// local bound keeps it.
pub const MAX_ARCHIVE_MEMBER_NAME_BYTES: usize = 4096;

/// Longest single member-name component, in bytes: the
/// filesystem name bound, past which a member cannot land.
pub const MAX_ARCHIVE_COMPONENT_BYTES: usize = 255;

/// Judge one container-wrapper member name from its raw
/// bytes: strict UTF-8 (a lossy rewrite silently renames
/// or collides members), bounded, relative, plain
/// components only, no backslash separator shape, no
/// control bytes (a NUL truncates the name in C
/// extractors, judging a different member than lands).
/// Leading `./` spellings and trailing slashes normalise
/// away, as stock wrapper writers emit them. The error
/// names the refusal class for the caller to frame.
pub fn judge_wrapper_member_name(raw: &[u8]) -> Result<String, &'static str> {
    let mut name = raw;
    while let Some(stripped) = name.strip_prefix(b"./") {
        name = stripped;
    }
    while let Some(stripped) = name.strip_suffix(b"/") {
        name = stripped;
    }
    if name.is_empty() {
        return Err("empty member name");
    }
    if name.len() > MAX_ARCHIVE_MEMBER_NAME_BYTES {
        return Err("member name over the byte bound");
    }
    let name = std::str::from_utf8(name).map_err(|_| "member name is not utf-8")?;
    if name.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err("member name carries control bytes");
    }
    if name.starts_with('/')
        || name.contains('\\')
        || name
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err("member name is not a bounded relative name");
    }
    if name
        .split('/')
        .any(|part| part.len() > MAX_ARCHIVE_COMPONENT_BYTES)
    {
        return Err("member name component over the byte bound");
    }
    Ok(name.to_owned())
}

/// Duplicate/ancestor index over container-wrapper
/// member names, on the shared trie at the shared
/// [`MAX_ARCHIVE_NAME_COMPONENTS`] bound — a modelled
/// wrapper (container config and layer tars, a kiwi
/// wrapper, an appx/wsl zip) carries a handful of
/// members, so the shared bound sits orders of
/// magnitude past it while keeping trie state at the
/// overlay/cache ceiling however deep the names run:
/// a repeated explicit name, a file where
/// another member needs a directory, and a member under
/// an earlier file all refuse, in either order, while an
/// explicit directory over an implied ancestor stands.
/// Recording costs the name's own bytes; ancestors are
/// trie nodes, never stored full-path strings.
#[derive(Debug)]
pub struct WrapperNameIndex {
    index: ArchiveNameIndex,
}

impl Default for WrapperNameIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl WrapperNameIndex {
    pub fn new() -> Self {
        Self {
            index: ArchiveNameIndex::new(),
        }
    }

    pub fn record(&mut self, name: &str, directory: bool) -> Result<(), &'static str> {
        let components: Vec<&[u8]> = name.split('/').map(str::as_bytes).collect();
        self.index
            .record(&components, directory)
            .map_err(|conflict| match conflict {
                ArchiveNameConflict::Duplicate => "duplicate member",
                ArchiveNameConflict::FileWhereDirectoryNeeded => {
                    "file member where a directory is needed"
                }
                ArchiveNameConflict::UnderFile { .. } => "member sits under a file member",
                ArchiveNameConflict::ComponentBoundExceeded => {
                    "member names over the component bound"
                }
            })
    }
}

/// Most pax records one member may carry before judging
/// refuses: a modelled member carries a handful (path,
/// size, timestamps, ownership, xattrs), so the bound
/// sits orders of magnitude past that while keeping
/// judging linear in a bounded record count — tiny
/// distinct keys otherwise make a small header carry
/// hundreds of thousands of records.
pub const MAX_PAX_RECORDS: usize = 4096;

/// Most key-plus-value bytes one member's pax records
/// may carry before judging refuses, on the same
/// reasoning as [`MAX_PAX_RECORDS`].
pub const MAX_PAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// Why the shared plain-pax judge refused a member:
/// a typed classification callers match on, never a
/// diagnostic string whose rewording would silently
/// reroute a refusal class. The parse/IO detail a
/// malformed or unreadable record carries stays in
/// the variant for the caller's diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaxRefusal {
    /// A `GNU.sparse*` record: sparse encoding
    /// amplifies apparent size beyond archive bytes.
    Sparse,
    /// The same key twice: readers resolve repeated
    /// keys first-record or last-record, so the member
    /// judged is not the member extracted.
    RepeatedKey,
    /// Past [`MAX_PAX_RECORDS`] or
    /// [`MAX_PAX_RECORD_BYTES`].
    OverBound,
    /// A numeric record whose value does not parse in
    /// the shape and range every reader agrees on.
    UnreadableNumeric { key: String },
    /// A record the pax parser itself refuses.
    Malformed { detail: String },
    /// A record key that is not readable text.
    UnreadableKey { detail: String },
    /// The pax extension block cannot be read.
    Unreadable { detail: String },
}

impl PaxRefusal {
    /// The refusal reason for a caller diagnostic,
    /// naming the class and, where the parser gave
    /// one, the underlying detail.
    pub fn reason(&self) -> String {
        match self {
            Self::Sparse => "sparse-encoded member".to_owned(),
            Self::RepeatedKey => "repeated pax record key".to_owned(),
            Self::OverBound => "pax records over the bound".to_owned(),
            Self::UnreadableNumeric { key } => {
                format!("unreadable numeric pax record {key}")
            }
            Self::Malformed { detail } => format!("malformed pax record: {detail}"),
            Self::UnreadableKey { detail } => format!("unreadable pax key: {detail}"),
            Self::Unreadable { detail } => format!("unreadable pax records: {detail}"),
        }
    }
}

/// Judge an entry's pax records plain and return
/// their keys for the caller's own key policy:
/// malformed records, unreadable keys, sparse
/// encoding, repeated keys, numeric records whose
/// value does not parse, and records past the
/// count/byte bounds refuse. Values are judged in
/// place and never copied — a caller consuming only
/// keys does not materialise up to
/// [`MAX_PAX_RECORD_BYTES`] of values per member.
pub fn pax_keys_plain<R: std::io::Read>(
    entry: &mut tar::Entry<'_, R>,
) -> Result<Vec<String>, PaxRefusal> {
    judge_pax_records(entry, true)
}

/// Judge an entry's pax records plain, for callers
/// with no policy past plainness.
pub fn judge_pax_plain<R: std::io::Read>(entry: &mut tar::Entry<'_, R>) -> Result<(), PaxRefusal> {
    judge_pax_records(entry, false).map(|_| ())
}

fn judge_pax_records<R: std::io::Read>(
    entry: &mut tar::Entry<'_, R>,
    collect_keys: bool,
) -> Result<Vec<String>, PaxRefusal> {
    match entry.pax_extensions() {
        Ok(Some(extensions)) => {
            let mut keys: Vec<String> = Vec::new();
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut bytes = 0usize;
            for extension in extensions {
                let extension = extension.map_err(|error| PaxRefusal::Malformed {
                    detail: error.to_string(),
                })?;
                let key = extension.key().map_err(|error| PaxRefusal::UnreadableKey {
                    detail: error.to_string(),
                })?;
                if key.starts_with("GNU.sparse") {
                    return Err(PaxRefusal::Sparse);
                }
                let value = extension.value_bytes();
                bytes = bytes.saturating_add(key.len() + value.len());
                if seen.len() >= MAX_PAX_RECORDS || bytes > MAX_PAX_RECORD_BYTES {
                    return Err(PaxRefusal::OverBound);
                }
                if !seen.insert(key.to_owned()) {
                    return Err(PaxRefusal::RepeatedKey);
                }
                if !pax_numeric_value_plain(key, value) {
                    return Err(PaxRefusal::UnreadableNumeric {
                        key: key.to_owned(),
                    });
                }
                if collect_keys {
                    keys.push(key.to_owned());
                }
            }
            Ok(keys)
        }
        Ok(None) => Ok(Vec::new()),
        Err(error) => Err(PaxRefusal::Unreadable {
            detail: error.to_string(),
        }),
    }
}

fn digits_only(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether a numeric pax record's value parses in the
/// shape and range every reader agrees on — a digit
/// string past the field's width parses in no reader,
/// so one falls back to the header value while the next
/// refuses; non-numeric keys stand.
pub fn pax_numeric_value_plain(key: &str, value: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(value) else {
        return !matches!(
            key,
            "size"
                | "uid"
                | "gid"
                | "mtime"
                | "atime"
                | "ctime"
                | "SCHILY.devmajor"
                | "SCHILY.devminor"
                | "SCHILY.ino"
                | "SCHILY.nlink"
        );
    };
    match key {
        "size" | "SCHILY.devmajor" | "SCHILY.devminor" | "SCHILY.ino" | "SCHILY.nlink" => {
            digits_only(text) && text.parse::<u64>().is_ok()
        }
        "uid" | "gid" => digits_only(text) && text.parse::<u32>().is_ok(),
        "mtime" | "atime" | "ctime" => {
            let digits = text.strip_prefix('-').unwrap_or(text);
            let (whole, fraction) = match digits.split_once('.') {
                Some((whole, fraction)) => (whole, Some(fraction)),
                None => (digits, None),
            };
            // The whole component range-checks as `u64`
            // like the integer fields: an arbitrarily
            // long digit string is finite as `f64` yet
            // out of width for every reader, so one
            // falls back to the header value while the
            // next refuses. The fraction stays digits.
            !whole.is_empty()
                && whole.bytes().all(|byte| byte.is_ascii_digit())
                && whole.parse::<u64>().is_ok()
                && fraction.is_none_or(|part| {
                    !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                })
        }
        _ => true,
    }
}

/// Whether a pax timestamp value sits past `epoch`:
/// the one pre-epoch policy every path shares with
/// [`pax_numeric_value_plain`] — a negative value is
/// plain and never past the bound, so an applier
/// preserves it verbatim instead of refusing what the
/// judge admitted. `None` when the value is not a
/// plain timestamp at all.
pub fn pax_timestamp_past_epoch(value: &[u8], epoch: u64) -> Option<bool> {
    if !pax_numeric_value_plain("mtime", value) {
        return None;
    }
    let text = std::str::from_utf8(value).ok()?;
    if text.starts_with('-') {
        return Some(false);
    }
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (text, ""),
    };
    let whole: u64 = whole.parse().ok()?;
    Some(whole > epoch || (whole == epoch && fraction.bytes().any(|byte| byte != b'0')))
}

/// How an archive entry name conflicts with the names
/// recorded before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveNameConflict {
    /// The name was already recorded as an explicit entry,
    /// file or directory.
    Duplicate,
    /// The name is a regular file where earlier entries
    /// need a directory: it was recorded as an implied
    /// ancestor of an earlier entry.
    FileWhereDirectoryNeeded,
    /// An ancestor of the name was recorded as an explicit
    /// regular file; `depth` is that ancestor's component
    /// count, so the caller can name it from its own
    /// components.
    UnderFile { depth: usize },
    /// Recording the name would carry the listing past
    /// [`MAX_ARCHIVE_NAME_COMPONENTS`] distinct component
    /// paths.
    ComponentBoundExceeded,
}

#[derive(Debug)]
struct TrieNode<T> {
    /// `None` is an implied ancestor directory; `Some`
    /// is the state the judge recorded for the explicit
    /// entry at this component path.
    state: Option<T>,
    children: HashMap<Box<[u8]>, usize>,
}

/// Creating a trie node past the declared
/// distinct-component-path bound refuses; the error
/// [`ArchivePathTrie::descend`] returns for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentBoundExceeded;

/// Component trie over archive entry names with a
/// declared distinct-component-path bound: one node per
/// distinct component path, each component stored once
/// under its parent, so recording costs the entry's own
/// name bytes and total state stays linear in distinct
/// components however deep the names run. Creating a
/// node past the bound refuses; naming an
/// already-recorded component never refuses on it.
#[derive(Debug)]
pub struct ArchivePathTrie<T> {
    /// Node 0 is the root: the empty name.
    nodes: Vec<TrieNode<T>>,
    max_components: usize,
}

impl<T: Copy> ArchivePathTrie<T> {
    pub fn new(max_components: usize) -> Self {
        Self {
            nodes: vec![TrieNode {
                state: None,
                children: HashMap::new(),
            }],
            max_components,
        }
    }

    /// The declared distinct-component-path bound.
    pub fn max_components(&self) -> usize {
        self.max_components
    }

    /// The child of `parent` for `component`, created as
    /// an implied directory when absent; the flag says
    /// whether it already existed.
    pub fn descend(
        &mut self,
        parent: usize,
        component: &[u8],
    ) -> Result<(usize, bool), ComponentBoundExceeded> {
        if let Some(&child) = self.nodes[parent].children.get(component) {
            return Ok((child, true));
        }
        if self.nodes.len() > self.max_components {
            return Err(ComponentBoundExceeded);
        }
        let child = self.nodes.len();
        self.nodes.push(TrieNode {
            state: None,
            children: HashMap::new(),
        });
        self.nodes[parent]
            .children
            .insert(Box::from(component), child);
        Ok((child, false))
    }

    /// The node for `components` when every component is
    /// already recorded, without creating anything.
    pub fn lookup(&self, components: &[&[u8]]) -> Option<usize> {
        let mut current = 0;
        for component in components {
            current = *self.nodes[current].children.get(*component)?;
        }
        Some(current)
    }

    pub fn state(&self, node: usize) -> Option<T> {
        self.nodes[node].state
    }

    pub fn set_state(&mut self, node: usize, state: T) {
        self.nodes[node].state = Some(state);
    }
}

/// Duplicate/conflict index over one archive listing,
/// on the shared trie at the overlay/cache bound.
#[derive(Debug)]
pub struct ArchiveNameIndex {
    trie: ArchivePathTrie<bool>,
}

impl Default for ArchiveNameIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchiveNameIndex {
    pub fn new() -> Self {
        Self::with_bound(MAX_ARCHIVE_NAME_COMPONENTS)
    }

    /// The same index at a declared bound for a listing
    /// whose legitimate shape runs larger than an
    /// overlay/cache listing.
    pub fn with_bound(max_components: usize) -> Self {
        Self {
            trie: ArchivePathTrie::new(max_components),
        }
    }

    /// Record one entry: `components` is its normalised
    /// name, `directory` whether it is a directory entry
    /// rather than a regular file. Ancestors become
    /// implied directories; an explicit directory over an
    /// implied ancestor stands. On conflict nothing is
    /// recorded for the entry itself (ancestors already
    /// walked stay implied), so callers refuse the archive
    /// rather than recording past the conflict.
    pub fn record(
        &mut self,
        components: &[&[u8]],
        directory: bool,
    ) -> Result<(), ArchiveNameConflict> {
        let Some((last, ancestors)) = components.split_last() else {
            return self.record_at(0, true, directory);
        };
        let mut current = 0;
        for (index, component) in ancestors.iter().enumerate() {
            current = self
                .trie
                .descend(current, component)
                .map_err(|_| ArchiveNameConflict::ComponentBoundExceeded)?
                .0;
            if self.trie.state(current) == Some(false) {
                return Err(ArchiveNameConflict::UnderFile { depth: index + 1 });
            }
        }
        let (node, existed) = self
            .trie
            .descend(current, last)
            .map_err(|_| ArchiveNameConflict::ComponentBoundExceeded)?;
        self.record_at(node, existed, directory)
    }

    fn record_at(
        &mut self,
        node: usize,
        existed: bool,
        directory: bool,
    ) -> Result<(), ArchiveNameConflict> {
        match self.trie.state(node) {
            Some(_) => Err(ArchiveNameConflict::Duplicate),
            None if existed && !directory => Err(ArchiveNameConflict::FileWhereDirectoryNeeded),
            None => {
                self.trie.set_state(node, directory);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        index: &mut ArchiveNameIndex,
        name: &str,
        directory: bool,
    ) -> Result<(), ArchiveNameConflict> {
        let components: Vec<&[u8]> = name.split('/').map(str::as_bytes).collect();
        index.record(&components, directory)
    }

    #[test]
    fn wrapper_member_names_judge_strictly() {
        assert_eq!(judge_wrapper_member_name(b"./a/b/").unwrap(), "a/b");
        for raw in [
            &b""[..],
            b"../escape",
            b"/absolute",
            b"a//b",
            b"a\\b",
            b"a/./b",
            b"a\xff",
            b"a\x00b",
            b"a\x1fb",
            b"a\x7fb",
        ] {
            assert!(judge_wrapper_member_name(raw).is_err(), "{raw:?}");
        }
        let long = "a/".repeat(2100) + "f";
        assert!(judge_wrapper_member_name(long.as_bytes()).is_err());
        assert!(judge_wrapper_member_name("a".repeat(256).as_bytes()).is_err());
    }

    #[test]
    fn pax_records_refuse_repeated_keys_and_unreadable_numerics() {
        // Readers disagree on repeated keys (first record
        // in tar-rs, last in POSIX/GNU tar), so a repeated
        // path/size judges one member and extracts another;
        // a numeric record that does not parse is read as
        // absent by one reader and honoured by the next.
        // Both refuse at the shared judge.
        fn judge(records: &[(&str, &str)]) -> Result<Vec<String>, PaxRefusal> {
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
            let mut bytes = Vec::new();
            let mut pax = tar::Header::new_ustar();
            pax.set_entry_type(tar::EntryType::XHeader);
            pax.set_size(payload.len() as u64);
            pax.set_mode(0o644);
            pax.set_path("pax").unwrap();
            pax.set_cksum();
            bytes.extend_from_slice(pax.as_bytes());
            bytes.extend_from_slice(&payload);
            bytes.resize(bytes.len().next_multiple_of(512), 0);
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(1);
            header.set_mode(0o644);
            header.set_path("a").unwrap();
            header.set_cksum();
            bytes.extend_from_slice(header.as_bytes());
            bytes.extend_from_slice(b"x");
            bytes.resize(bytes.len().next_multiple_of(512), 0);
            bytes.resize(bytes.len() + 1024, 0);
            let mut archive = tar::Archive::new(&bytes[..]);
            let mut entries = archive.entries().unwrap();
            let mut entry = entries.next().unwrap().unwrap();
            pax_keys_plain(&mut entry)
        }
        assert_eq!(
            judge(&[("path", "clean"), ("path", "../../escape")]),
            Err(PaxRefusal::RepeatedKey)
        );
        assert_eq!(
            judge(&[("size", "1"), ("size", "999999999")]),
            Err(PaxRefusal::RepeatedKey)
        );
        assert_eq!(judge(&[("GNU.sparse.major", "1")]), Err(PaxRefusal::Sparse));
        for records in [
            &[("size", "abc")][..],
            &[("size", "12x")][..],
            &[("size", "-1")][..],
            &[("uid", "root")][..],
            &[("mtime", "soon")][..],
            &[("mtime", "1.2.3")][..],
            &[("size", "99999999999999999999999999")][..],
            &[("uid", "4294967296")][..],
            &[("mtime", "99999999999999999999999999")][..],
            &[("mtime", "-99999999999999999999999999.5")][..],
            &[("atime", "18446744073709551616")][..],
            &[("ctime", "18446744073709551616.5")][..],
            &[("size", "+5")][..],
            &[("uid", "+0")][..],
            &[("gid", "+0")][..],
            &[("SCHILY.ino", "+1")][..],
            &[("mtime", "+123")][..],
            &[("mtime", "-+123.5")][..],
        ] {
            assert!(
                matches!(judge(records), Err(PaxRefusal::UnreadableNumeric { .. })),
                "{records:?}"
            );
        }
        let keys = judge(&[
            ("path", "a/b"),
            ("size", "1"),
            ("mtime", "18446744073709551615.5"),
        ])
        .unwrap();
        assert_eq!(keys, ["path", "size", "mtime"]);
        // Pre-epoch timestamps are plain: the shared
        // judge admits them and every applier preserves
        // them under the epoch bound.
        assert_eq!(
            judge(&[("mtime", "-1.5"), ("atime", "-0.5")]).unwrap(),
            ["mtime", "atime"]
        );
        assert!(judge(&[]).unwrap().is_empty());
        // Tiny distinct keys past the record bound refuse
        // instead of making judging quadratic in a small
        // header's record count.
        let many: Vec<(String, String)> = (0..=MAX_PAX_RECORDS)
            .map(|index| (format!("k{index}"), "v".to_owned()))
            .collect();
        let many: Vec<(&str, &str)> = many
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        assert_eq!(judge(&many), Err(PaxRefusal::OverBound));
    }

    #[test]
    fn wrapper_name_index_conflicts_both_orders() {
        let mut index = WrapperNameIndex::new();
        index.record("a/b", false).unwrap();
        index.record("a", true).unwrap();
        assert!(index.record("a", true).is_err());
        assert!(index.record("a/b/c", false).is_err());
        let mut index = WrapperNameIndex::new();
        index.record("a/b", false).unwrap();
        assert!(index.record("a", false).is_err());
        let mut index = WrapperNameIndex::new();
        index.record("a", false).unwrap();
        assert!(index.record("a/b", true).is_err());
    }

    #[test]
    fn conflicts_and_implied_directories() {
        let mut index = ArchiveNameIndex::new();
        // Contents first, explicit directory over the
        // implied ancestors after: the stock archive shape.
        record(&mut index, "a/b/c", false).unwrap();
        record(&mut index, "a/b", true).unwrap();
        record(&mut index, "a", true).unwrap();
        // A component boundary is identity: `ab` is not
        // under `a`, and `a/bc` is not `a/b`.
        record(&mut index, "ab", false).unwrap();
        record(&mut index, "a/bc", false).unwrap();
        // Repeats refuse, file or directory alike.
        assert_eq!(
            record(&mut index, "a/b/c", false),
            Err(ArchiveNameConflict::Duplicate)
        );
        assert_eq!(
            record(&mut index, "a/b", true),
            Err(ArchiveNameConflict::Duplicate)
        );
        // A file where earlier entries need a directory,
        // and an entry under an earlier file naming the
        // ancestor depth, refuse in either order.
        let mut index = ArchiveNameIndex::new();
        record(&mut index, "x/y/z", false).unwrap();
        assert_eq!(
            record(&mut index, "x/y", false),
            Err(ArchiveNameConflict::FileWhereDirectoryNeeded)
        );
        let mut index = ArchiveNameIndex::new();
        record(&mut index, "x/y", false).unwrap();
        assert_eq!(
            record(&mut index, "x/y/z/w", false),
            Err(ArchiveNameConflict::UnderFile { depth: 2 })
        );
        // The empty name is the root: a directory records
        // it, a file needs it as a directory, a repeat
        // duplicates.
        let mut index = ArchiveNameIndex::new();
        assert_eq!(
            index.record(&[], false),
            Err(ArchiveNameConflict::FileWhereDirectoryNeeded)
        );
        index.record(&[], true).unwrap();
        assert_eq!(index.record(&[], true), Err(ArchiveNameConflict::Duplicate));
    }

    #[test]
    fn deep_names_store_one_node_per_component() {
        // Structural bound, not a timing assertion: state
        // is one node per distinct component path, so deep
        // names cost their name bytes however the ancestors
        // are shared or distinct — never the sum of every
        // ancestor's full length.
        // Distinct deep chains: 16 entries of 102
        // components each share nothing but the root.
        let mut index = ArchiveNameIndex::new();
        let firsts: Vec<String> = (0..16).map(|entry| format!("d{entry}")).collect();
        for first in &firsts {
            let mut components: Vec<&[u8]> = vec![first.as_bytes()];
            components.extend(std::iter::repeat_n(&b"a"[..], 100));
            components.push(b"control");
            index.record(&components, false).unwrap();
        }
        assert_eq!(index.trie.nodes.len(), 1 + 16 * 102);
        // One shared deep chain under many leaves: the
        // chain is stored once, not once per entry.
        let mut index = ArchiveNameIndex::new();
        let leaves: Vec<String> = (0..256).map(|entry| format!("f{entry}")).collect();
        for leaf in &leaves {
            let mut components: Vec<&[u8]> = std::iter::repeat_n(&b"a"[..], 100).collect();
            components.push(leaf.as_bytes());
            index.record(&components, false).unwrap();
        }
        assert_eq!(index.trie.nodes.len(), 1 + 100 + 256);
    }

    #[test]
    fn component_bound_refuses_past_the_distinct_limit() {
        // Exactly the bound in distinct component paths
        // stands; one more distinct component refuses, and
        // re-naming a recorded component still judges on its
        // own conflict rather than the bound.
        let mut index = ArchiveNameIndex::new();
        let chain: Vec<&[u8]> =
            std::iter::repeat_n(&b"a"[..], MAX_ARCHIVE_NAME_COMPONENTS).collect();
        index.record(&chain, true).unwrap();
        assert_eq!(index.trie.nodes.len(), 1 + MAX_ARCHIVE_NAME_COMPONENTS);
        let mut deeper = chain.clone();
        deeper.push(b"b");
        assert_eq!(
            index.record(&deeper, false),
            Err(ArchiveNameConflict::ComponentBoundExceeded)
        );
        assert_eq!(
            index.record(&chain, true),
            Err(ArchiveNameConflict::Duplicate)
        );
    }
}
