//! Artifact collection from a finished build root.
//!
//! A backend declares output globs relative to the root; collection
//! walks only directories a glob can match under, hashes every matched
//! regular file, and returns a manifest sorted by path. Collection
//! assumes a quiescent root: the build has finished and nothing
//! mutates the tree while it is collected.
//!
//! A reused root can hold a previous run's artifacts matching the
//! same globs. The engine snapshots matching files before the
//! build steps and collects fresh: a file unchanged since the
//! snapshot (same path, size, hash, mtime, inode, and inode
//! change time) is stale and neither enters the manifest nor
//! satisfies a required spec, for glob and exact-path specs
//! alike. A build that rewrites an artifact, even
//! byte-identically with the mtime clamped back for
//! reproducibility, moves the inode change time and counts as
//! produced; only a file the build never touched is stale.
//! The marker is the inode change time, so the bound is
//! exact: a metadata-only touch by a build step (chmod,
//! chown, xattr, hardlink) counts as produced, a rewrite
//! inside one change-time tick of a coarse-granularity
//! filesystem still judges stale, and off Unix, where no
//! inode or change time is available, identity is path,
//! size, hash, and mtime, so a byte-identical rewrite with
//! the mtime clamped back judges stale there. The engine
//! snapshots after its own pre-build preparation (the
//! executor's ownership hand-over and payload perturbation),
//! so engine touches never resurrect a stale artifact. A
//! snapshot whose walk failed partway is incomplete — a
//! pre-existing artifact it never reached would count as fresh —
//! so fresh collection against it refuses instead. A root that
//! does not exist yet snapshots empty.
//!
//! Symlinked directories are never traversed. An unmatched
//! symlink only fails collection when a declared artifact could
//! match below it and that match would not also be collected
//! through the link target's real path; ordinary root links
//! (`usr/lib64` to `lib` under a recursive spec, dangling or
//! absolute file links) are ignored.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use globset::{GlobBuilder, GlobMatcher};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::metrics::Metrics;

/// Manifest format version emitted by [`Manifest::to_json`].
pub const MANIFEST_VERSION: u32 = 1;

/// Copy `reader` to `writer`, returning the byte count and the
/// lowercase hex SHA-256 of the bytes actually copied. The one
/// hashing copy: collection digests a file through it (writer
/// `io::sink`) and artifact staging verifies the copied bytes
/// against the manifest digest through it, so the digest always
/// covers exactly the bytes that moved.
pub fn copy_hashing_sha256(
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> std::io::Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    // Heap buffer: 64 KiB on the stack is a large frame for
    // every hashing caller.
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        writer.write_all(&buffer[..read])?;
        hasher.update(&buffer[..read]);
        size = size.saturating_add(read as u64);
    }
    let sha256 = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok((size, sha256))
}

#[derive(Debug, Clone)]
enum PatternComponent {
    Recursive,
    Matcher(GlobMatcher, String),
}

/// One backend-declared output glob, relative to the build root.
///
/// Pattern syntax is globset's with literal separators: `*` and `?`
/// do not cross `/`, a `**` segment matches zero or more path
/// segments, `**` inside an alternate or beside other characters
/// stays within one segment, `[...]` is a character class, and
/// `{a,b}` alternates within one segment. Delimiters inside a
/// character class (`{`, `}`, `,`, `/`) are class members.
/// Absolute patterns, `.`/`..` segments (including through
/// alternates), empty segments, backslashes, and alternates spanning
/// segments are rejected at construction.
#[derive(Clone)]
pub struct ArtifactSpec {
    kind: String,
    pattern: String,
    matcher: GlobMatcher,
    alternatives: Vec<Vec<PatternComponent>>,
    required: bool,
}

impl std::fmt::Debug for ArtifactSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArtifactSpec")
            .field("kind", &self.kind)
            .field("pattern", &self.pattern)
            .field("required", &self.required)
            .finish()
    }
}

impl ArtifactSpec {
    /// Declare outputs of `kind` (opaque to the core, e.g. `rpm`)
    /// matching `pattern` under the build root. A required spec that
    /// matches nothing fails collection; see [`ArtifactSpec::optional`].
    pub fn new(kind: impl Into<String>, pattern: impl Into<String>) -> Result<Self, ArtifactError> {
        let kind = kind.into();
        let pattern = pattern.into();
        validate_token(&kind).map_err(|reason| ArtifactError::InvalidSpec {
            pattern: pattern.clone(),
            reason: format!("kind: {reason}"),
        })?;
        let matcher = compile_pattern(&pattern)?;
        let alternatives = pattern_alternatives(&pattern)?;
        Ok(Self {
            kind,
            pattern,
            matcher,
            alternatives,
            required: true,
        })
    }

    /// Mark the spec optional: matching nothing is not an error.
    pub fn optional(mut self) -> Self {
        self.required = false;
        self
    }

    /// Backend-defined output kind.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Declared glob, as given.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Whether matching nothing fails collection.
    pub fn required(&self) -> bool {
        self.required
    }

    pub(crate) fn matches(&self, relative: &Path) -> bool {
        self.matcher.is_match(relative)
    }

    pub(crate) fn can_contain(&self, dir: &[&OsStr]) -> bool {
        self.alternatives.iter().any(|components| {
            let mut memo = vec![vec![None; dir.len() + 1]; components.len() + 1];
            can_contain_at(components, dir, 0, 0, &mut memo)
        })
    }

    /// Remaining-pattern keys for matches strictly below `dir`:
    /// one key per way an alternative can consume `dir` as a
    /// prefix, spelling the components a descendant suffix must
    /// still match. The key carries the spec's kind and
    /// requiredness: a descendant collected through the real
    /// path under a different kind does not cover the link
    /// spelling, and a required link spelling is covered
    /// only by a required real spelling (an optional real
    /// spelling still collects the descendant, but the
    /// required spec would match nothing through it). Two
    /// directories whose key sets stand in that coverage
    /// relation collect the same declared descendants: every
    /// suffix matching below the first also matches below
    /// the second under an identical remaining pattern. Keys are
    /// syntactic beyond single-character class normalization
    /// (`[x].rpm` keys as `x.rpm`): a semantically equal
    /// spelling the key does not recognize fails closed as a
    /// symlinked directory, never as a silent miss.
    fn prefix_keys(&self, dir: &[&OsStr]) -> BTreeSet<PrefixKey> {
        let mut keys = BTreeSet::new();
        for components in &self.alternatives {
            let mut visited = BTreeSet::new();
            prefix_keys_at(components, dir, 0, 0, &mut visited, &mut keys);
        }
        keys.into_iter()
            .map(|remaining| PrefixKey {
                kind: self.kind.clone(),
                required: self.required,
                remaining,
            })
            .collect()
    }
}

/// One remaining-pattern key: the declaring spec's kind and
/// requiredness plus the components a descendant suffix must
/// still match. A `Matcher` segment spelled `**` (from an
/// alternate such as `{**}`) matches one segment and keys
/// differently from `Recursive`, which matches any depth.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PrefixKey {
    kind: String,
    required: bool,
    remaining: Vec<ComponentKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ComponentKey {
    Recursive,
    Matcher(String),
}

/// The key spelling of one matcher segment: a
/// single-character class (`[x]`, or the degenerate range
/// `[x-x]`) keys as the literal character when that
/// character carries no glob meaning of its own, so
/// `[x].rpm` and `x.rpm` cover each other. Every other
/// spelling keys as written.
fn segment_key(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut key = String::with_capacity(segment.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let end = class_end(segment, i);
            if end > i + 1 && bytes[end - 1] == b']' {
                let inner = &segment[i + 1..end - 1];
                let single = match inner.chars().collect::<Vec<_>>().as_slice() {
                    [c] => Some(*c),
                    [lo, '-', hi] if lo == hi => Some(*lo),
                    _ => None,
                };
                if let Some(c) = single
                    && !matches!(
                        c,
                        '*' | '?' | '[' | ']' | '{' | '}' | ',' | '/' | '\\' | '!' | '^'
                    )
                {
                    key.push(c);
                    i = end;
                    continue;
                }
            }
            key.push_str(&segment[i..end]);
            i = end;
        } else {
            let ch_len = segment[i..].chars().next().unwrap().len_utf8();
            key.push_str(&segment[i..i + ch_len]);
            i += ch_len;
        }
    }
    key
}

fn prefix_keys_at(
    pattern: &[PatternComponent],
    dir: &[&OsStr],
    pi: usize,
    di: usize,
    visited: &mut BTreeSet<(usize, usize)>,
    keys: &mut BTreeSet<Vec<ComponentKey>>,
) {
    if !visited.insert((pi, di)) {
        return;
    }
    if di == dir.len() {
        if pi < pattern.len() {
            keys.insert(
                pattern[pi..]
                    .iter()
                    .map(|component| match component {
                        PatternComponent::Recursive => ComponentKey::Recursive,
                        PatternComponent::Matcher(_, segment) => {
                            ComponentKey::Matcher(segment_key(segment))
                        }
                    })
                    .collect(),
            );
        }
        return;
    }
    match pattern.get(pi) {
        None => {}
        Some(PatternComponent::Recursive) => {
            prefix_keys_at(pattern, dir, pi, di + 1, visited, keys);
            prefix_keys_at(pattern, dir, pi + 1, di, visited, keys);
        }
        Some(PatternComponent::Matcher(matcher, _)) if matcher.is_match(Path::new(dir[di])) => {
            prefix_keys_at(pattern, dir, pi + 1, di + 1, visited, keys);
        }
        Some(PatternComponent::Matcher(_, _)) => {}
    }
}

fn validate_token(token: &str) -> Result<(), &'static str> {
    crate::contract::validate_identifier("kind", token).map_err(|_| "must be a bounded identifier")
}

fn invalid(pattern: &str, reason: impl Into<String>) -> ArtifactError {
    ArtifactError::InvalidSpec {
        pattern: pattern.to_owned(),
        reason: reason.into(),
    }
}

fn compile_pattern(pattern: &str) -> Result<GlobMatcher, ArtifactError> {
    if pattern.is_empty() {
        return Err(invalid(pattern, "pattern must not be empty"));
    }
    if pattern.contains('\\') {
        return Err(invalid(pattern, "backslash is not a path separator"));
    }
    if pattern.contains('\0') {
        return Err(invalid(pattern, "pattern must not contain NUL"));
    }
    if pattern.starts_with('/') {
        return Err(invalid(pattern, "pattern must be relative to the root"));
    }
    let bytes = pattern.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(invalid(pattern, "pattern must be relative to the root"));
    }
    for segment in split_segments(pattern) {
        match segment {
            "" => return Err(invalid(pattern, "pattern has an empty segment")),
            "." | ".." => {
                return Err(invalid(
                    pattern,
                    "pattern must not contain `.` or `..` segments",
                ));
            }
            _ => {}
        }
    }
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .backslash_escape(false)
        .build()
        .map(|glob| glob.compile_matcher())
        .map_err(|err| invalid(pattern, err.to_string()))
}

/// Expand a validated pattern into per-segment matcher sequences,
/// one per alternate combination, for directory pruning. Alternates
/// must stay within one segment; anything else is rejected so
/// pruning and symlink relevance stay exact. Only a literal `**`
/// segment is recursive: `**` produced by expanding an alternate
/// (for example `{**}` or `*{*}`) matches one segment in globset.
fn pattern_alternatives(pattern: &str) -> Result<Vec<Vec<PatternComponent>>, ArtifactError> {
    let mut alternatives: Vec<Vec<PatternComponent>> = vec![Vec::new()];
    for segment in split_segments(pattern) {
        let choices = if segment == "**" {
            vec![PatternComponent::Recursive]
        } else {
            expand_segment(pattern, segment)?
                .iter()
                .map(|choice| {
                    if matches!(choice.as_str(), "" | "." | "..") {
                        return Err(invalid(
                            pattern,
                            "pattern must not contain `.` or `..` segments",
                        ));
                    }
                    GlobBuilder::new(choice)
                        .literal_separator(true)
                        .backslash_escape(false)
                        .build()
                        .map(|glob| {
                            PatternComponent::Matcher(glob.compile_matcher(), choice.clone())
                        })
                        .map_err(|err| invalid(pattern, err.to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut next = Vec::new();
        for prefix in &alternatives {
            for choice in &choices {
                let mut combined = prefix.clone();
                combined.push(choice.clone());
                next.push(combined);
            }
        }
        if next.len() > 128 {
            return Err(invalid(pattern, "pattern has too many alternates"));
        }
        alternatives = next;
    }
    Ok(alternatives)
}

/// Split on `/` outside character classes. A `/` inside a class is a
/// class member and never matches a separator under literal
/// separators, so it does not split segments.
fn split_segments(pattern: &str) -> Vec<&str> {
    let bytes = pattern.as_bytes();
    let mut segments = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => i = class_end(pattern, i),
            b'/' => {
                segments.push(&pattern[start..i]);
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    segments.push(&pattern[start..]);
    segments
}

/// Index just past the character class starting at `start`,
/// following globset's class parser: optional `!`/`^` negation, a
/// `]` in first position is a member, `-` after a member starts a
/// range and the next character ends it, and a `[:name:]` sequence
/// is tried only when `[` is not a range end. An unclosed class
/// runs to the end; globset rejects it when the whole pattern
/// compiles.
fn class_end(text: &str, start: usize) -> usize {
    let mut chars = text[start + 1..].char_indices().peekable();
    if matches!(chars.peek(), Some((_, '!' | '^'))) {
        chars.next();
    }
    let mut first = true;
    let mut in_range = false;
    while let Some((offset, c)) = chars.next() {
        let index = start + 1 + offset;
        match c {
            ']' if !first => return index + 1,
            '-' if first => {}
            '-' if in_range => in_range = false,
            '-' => in_range = true,
            '[' if !in_range && matches!(chars.peek(), Some((_, ':'))) => {
                if let Some(end) = posix_class_consumed_end(text, index) {
                    while matches!(chars.peek(), Some((offset, _)) if start + 1 + offset < end) {
                        chars.next();
                    }
                }
                in_range = false;
            }
            _ => in_range = false,
        }
        first = false;
    }
    text.len()
}

/// Index just past a `[:name:]` sequence at `start` when globset
/// consumes it: `name` is at most eight lowercase ASCII letters,
/// possibly empty, whether or not globset supports the name. An
/// unsupported name adds only `[` to the class. Otherwise the `[`
/// is a class member and the following characters are parsed as
/// class members.
fn posix_class_consumed_end(text: &str, start: usize) -> Option<usize> {
    let rest = &text[start + 2..];
    let mut name_len = 0;
    for (offset, c) in rest.char_indices() {
        match c {
            ':' if rest[offset + 1..].starts_with(']') => {
                return Some(start + 2 + offset + 2);
            }
            c if c.is_ascii_lowercase() && name_len < 8 => name_len += 1,
            _ => return None,
        }
    }
    None
}

/// Expand `{a,b}` groups in one segment. Delimiters inside character
/// classes are class members. Nested groups and unmatched braces are
/// rejected; a group spanning segments never reaches here whole, so
/// its braces are unmatched within each segment.
fn expand_segment(pattern: &str, segment: &str) -> Result<Vec<String>, ArtifactError> {
    let bytes = segment.as_bytes();
    let mut open = None;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => i = class_end(segment, i),
            b'{' => {
                open = Some(i);
                break;
            }
            b'}' => return Err(invalid(pattern, "unmatched `}` in pattern")),
            _ => i += 1,
        }
    }
    let Some(open) = open else {
        return Ok(vec![segment.to_owned()]);
    };
    let mut choices = Vec::new();
    let mut choice_start = open + 1;
    let mut close = None;
    i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => i = class_end(segment, i),
            b'{' => return Err(invalid(pattern, "nested alternates are not supported")),
            b',' => {
                choices.push(&segment[choice_start..i]);
                i += 1;
                choice_start = i;
            }
            b'}' => {
                choices.push(&segment[choice_start..i]);
                close = Some(i);
                break;
            }
            _ => i += 1,
        }
    }
    let Some(close) = close else {
        return Err(invalid(pattern, "unmatched `{` in pattern"));
    };
    let suffixes = expand_segment(pattern, &segment[close + 1..])?;
    let mut expanded = Vec::new();
    for choice in choices {
        if choice.is_empty() {
            return Err(invalid(pattern, "alternate must not be empty"));
        }
        for suffix in &suffixes {
            expanded.push(format!("{}{choice}{suffix}", &segment[..open]));
        }
    }
    if expanded.len() > 128 {
        return Err(invalid(pattern, "pattern has too many alternates"));
    }
    Ok(expanded)
}

fn can_contain_at(
    pattern: &[PatternComponent],
    dir: &[&OsStr],
    pi: usize,
    di: usize,
    memo: &mut [Vec<Option<bool>>],
) -> bool {
    if let Some(cached) = memo[pi][di] {
        return cached;
    }
    let result = if di == dir.len() {
        pi < pattern.len()
    } else {
        match pattern.get(pi) {
            None => false,
            Some(PatternComponent::Recursive) => {
                can_contain_at(pattern, dir, pi, di + 1, memo)
                    || can_contain_at(pattern, dir, pi + 1, di, memo)
            }
            Some(PatternComponent::Matcher(matcher, _)) => {
                matcher.is_match(Path::new(dir[di]))
                    && can_contain_at(pattern, dir, pi + 1, di + 1, memo)
            }
        }
    };
    memo[pi][di] = Some(result);
    result
}

/// One collected artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Artifact {
    /// Path relative to the build root, `/`-separated.
    pub path: String,
    /// Kind from the first declared spec that matched.
    pub kind: String,
    /// Size in bytes, counted while hashing.
    pub size: u64,
    /// Lowercase hex SHA-256 of the file contents.
    pub sha256: String,
}

/// Collected artifacts for one build, sorted by path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Manifest {
    pub version: u32,
    /// Backend id the artifacts were collected for.
    pub backend: String,
    pub artifacts: Vec<Artifact>,
}

impl Manifest {
    /// Sum of artifact sizes.
    pub fn total_size(&self) -> u64 {
        self.artifacts
            .iter()
            .fold(0u64, |total, artifact| total.saturating_add(artifact.size))
    }

    /// Deterministic JSON: fixed field order, artifacts sorted by
    /// path, trailing newline.
    pub fn to_json(&self) -> String {
        let mut json =
            serde_json::to_string_pretty(self).expect("manifest fields always serialize");
        json.push('\n');
        json
    }
}

#[derive(Debug)]
pub enum ArtifactError {
    /// A declared spec or the declaration itself is invalid.
    InvalidSpec { pattern: String, reason: String },
    /// No specs were declared.
    EmptyDeclaration,
    /// The backend id is invalid.
    InvalidBackend { backend: String, reason: String },
    /// The root does not exist as a directory.
    RootNotDirectory { root: PathBuf },
    /// A required spec matched no file.
    NoMatch { pattern: String },
    /// A matched file resolves outside the root.
    PathEscape { path: PathBuf },
    /// A relevant symlink resolves outside the root.
    SymlinkEscape { path: PathBuf, target: PathBuf },
    /// A relevant symlink points at a directory; declared outputs
    /// are files, and symlinked directories are never traversed.
    SymlinkDirectory { path: PathBuf },
    /// A matched path is not a regular file.
    UnsupportedFileType { path: PathBuf },
    /// A matched path is not valid UTF-8 and cannot enter the manifest.
    NonUtf8Path { path: PathBuf },
    /// The pre-build snapshot walk failed partway, so freshness
    /// cannot be judged: a pre-existing artifact the snapshot
    /// never reached would count as freshly produced.
    /// `recipe` records whether the snapshot failure itself
    /// was recipe-shaped (an escaping symlink in the reused
    /// root, say) rather than an engine-side inability to
    /// walk, so the verdict kind names the cause.
    SnapshotInvalid { reason: String, recipe: bool },
    /// Filesystem access failed.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

impl std::fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ArtifactError::InvalidSpec { pattern, reason } => {
                write!(f, "invalid artifact spec {pattern:?}: {reason}")
            }
            ArtifactError::EmptyDeclaration => write!(f, "no artifact specs declared"),
            ArtifactError::InvalidBackend { backend: _, reason } => {
                write!(f, "invalid backend id: {reason}")
            }
            ArtifactError::RootNotDirectory { root } => {
                write!(f, "artifact root is not a directory: {}", root.display())
            }
            ArtifactError::NoMatch { pattern } => {
                write!(f, "declared artifact glob matched nothing: {pattern:?}")
            }
            ArtifactError::PathEscape { path } => {
                write!(f, "artifact path escapes the root: {}", path.display())
            }
            ArtifactError::SymlinkEscape { path, target } => write!(
                f,
                "artifact symlink escapes the root: {} -> {}",
                path.display(),
                target.display()
            ),
            ArtifactError::SymlinkDirectory { path } => {
                write!(
                    f,
                    "artifact symlink points at a directory: {}",
                    path.display()
                )
            }
            ArtifactError::UnsupportedFileType { path } => {
                write!(f, "artifact is not a regular file: {}", path.display())
            }
            ArtifactError::NonUtf8Path { path } => {
                write!(f, "artifact path is not valid UTF-8: {}", path.display())
            }
            ArtifactError::SnapshotInvalid { reason, recipe: _ } => {
                write!(f, "artifact snapshot is incomplete: {reason}")
            }
            ArtifactError::Io { path, source } => {
                write!(
                    f,
                    "artifact collection failed at {}: {source}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for ArtifactError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ArtifactError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn io(path: &Path, source: std::io::Error) -> ArtifactError {
    ArtifactError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Whether the failure is the recipe's shape (its declared
/// outputs, or the tree it left in a reused root) rather
/// than the engine's inability to walk or judge.
fn recipe_shaped(error: &ArtifactError) -> bool {
    matches!(
        error,
        ArtifactError::NoMatch { .. }
            | ArtifactError::PathEscape { .. }
            | ArtifactError::SymlinkEscape { .. }
            | ArtifactError::SymlinkDirectory { .. }
            | ArtifactError::UnsupportedFileType { .. }
            | ArtifactError::NonUtf8Path { .. }
    )
}

/// Identity of one filesystem object at snapshot time. The
/// inode change time is the generation marker: rewriting a file
/// in place, even byte-identically with the mtime clamped back,
/// moves it, and no unprivileged step can set it back.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileIdentity {
    inode: Option<(u64, u64)>,
    modified: SystemTime,
    changed: Option<(i64, i64)>,
}

fn file_identity(path: &Path, metadata: &std::fs::Metadata) -> Result<FileIdentity, ArtifactError> {
    #[cfg(unix)]
    let (inode, changed) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some((metadata.dev(), metadata.ino())),
            Some((metadata.ctime(), metadata.ctime_nsec())),
        )
    };
    #[cfg(not(unix))]
    let (inode, changed) = (None, None);
    Ok(FileIdentity {
        inode,
        modified: metadata.modified().map_err(|err| io(path, err))?,
        changed,
    })
}

/// Identity of one artifact-matching file at snapshot time: its
/// contents plus the target object, and the link object itself
/// when the artifact path is a symlink, so recreating the link
/// counts as produced even when the target is untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ArtifactIdentity {
    size: u64,
    sha256: String,
    target: FileIdentity,
    link: Option<FileIdentity>,
}

fn artifact_identity(root: &Path, artifact: &Artifact) -> Result<ArtifactIdentity, ArtifactError> {
    let relative = Path::new(&artifact.path);
    let absolute = root.join(relative);
    let target = std::fs::metadata(&absolute).map_err(|err| io(relative, err))?;
    let link_metadata = std::fs::symlink_metadata(&absolute).map_err(|err| io(relative, err))?;
    let link = if link_metadata.file_type().is_symlink() {
        Some(file_identity(relative, &link_metadata)?)
    } else {
        None
    };
    Ok(ArtifactIdentity {
        size: artifact.size,
        sha256: artifact.sha256.clone(),
        target: file_identity(relative, &target)?,
        link,
    })
}

/// Artifact-matching files present before the build steps, by
/// root-relative path. Collection against a snapshot excludes
/// files unchanged since it was taken. A snapshot whose walk
/// failed partway carries the failure and fresh collection
/// against it refuses: the partial entry set cannot judge
/// freshness for artifacts it never reached.
#[derive(Debug, Clone, Default)]
pub struct ArtifactSnapshot {
    entries: BTreeMap<String, ArtifactIdentity>,
    invalid: Option<(String, bool)>,
}

impl ArtifactSnapshot {
    fn is_stale(&self, root: &Path, artifact: &Artifact) -> Result<bool, ArtifactError> {
        match self.entries.get(&artifact.path) {
            None => Ok(false),
            Some(identity) => Ok(*identity == artifact_identity(root, artifact)?),
        }
    }
}

/// Snapshot the files `specs` match under `root` before the
/// build steps run. A root that does not exist yet, is not a
/// directory yet (itself a file, or sitting under one), or
/// simply matches nothing snapshots empty and valid: no
/// pre-existing artifact can hide there, and the post-build
/// collection reports a still-broken root itself. Any other
/// walk failure — an unreadable root included, which may
/// hide pre-existing artifacts — invalidates the snapshot,
/// and fresh collection against it refuses rather than
/// counting a pre-existing artifact the walk never reached
/// as produced.
pub fn snapshot_artifacts(root: &Path, specs: &[ArtifactSpec]) -> ArtifactSnapshot {
    let (manifest, error) = collect_inner(root, "snapshot", specs, None);
    let mut invalid = match &error {
        None
        | Some(ArtifactError::NoMatch { .. })
        | Some(ArtifactError::EmptyDeclaration)
        | Some(ArtifactError::RootNotDirectory { .. }) => None,
        Some(ArtifactError::Io { path, source })
            if path == root
                && matches!(
                    source.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
        {
            None
        }
        Some(error) => Some((error.to_string(), recipe_shaped(error))),
    };
    let mut entries = BTreeMap::new();
    for artifact in &manifest.artifacts {
        match artifact_identity(root, artifact) {
            Ok(identity) => {
                entries.insert(artifact.path.clone(), identity);
            }
            Err(error) => {
                invalid.get_or_insert_with(|| (error.to_string(), recipe_shaped(&error)));
            }
        }
    }
    ArtifactSnapshot { entries, invalid }
}

/// Collect the artifacts `specs` declare under `root` for `backend`.
///
/// Records `stage.artifacts` timing, one `artifacts.collected` per
/// artifact, and `artifacts.<backend>.ok` or
/// `artifacts.<backend>.error` per call. An invalid backend id
/// records `artifacts.error.invalid_backend` instead.
pub fn collect(
    root: &Path,
    backend: &str,
    specs: &[ArtifactSpec],
    metrics: &Arc<Metrics>,
) -> Result<Manifest, ArtifactError> {
    let (manifest, error) = collect_partial(root, backend, specs, metrics);
    match error {
        None => Ok(manifest),
        Some(error) => Err(error),
    }
}

/// Collect artifacts, retaining the partial set collected before a
/// failure. The returned manifest is sorted by path in both cases;
/// the error is `None` only when every required spec matched and
/// the walk completed.
pub fn collect_partial(
    root: &Path,
    backend: &str,
    specs: &[ArtifactSpec],
    metrics: &Arc<Metrics>,
) -> (Manifest, Option<ArtifactError>) {
    collect_partial_snapshot(root, backend, specs, metrics, None)
}

/// Collect artifacts produced since `snapshot` was taken,
/// retaining the partial set collected before a failure. Files
/// unchanged since the snapshot are stale: they neither enter
/// the manifest nor satisfy a required spec.
pub fn collect_partial_fresh(
    root: &Path,
    backend: &str,
    specs: &[ArtifactSpec],
    metrics: &Arc<Metrics>,
    snapshot: &ArtifactSnapshot,
) -> (Manifest, Option<ArtifactError>) {
    collect_partial_snapshot(root, backend, specs, metrics, Some(snapshot))
}

fn collect_partial_snapshot(
    root: &Path,
    backend: &str,
    specs: &[ArtifactSpec],
    metrics: &Arc<Metrics>,
    snapshot: Option<&ArtifactSnapshot>,
) -> (Manifest, Option<ArtifactError>) {
    let _timer = metrics.timer("stage.artifacts");
    if let Err(error) = validate_backend(backend) {
        metrics.increment("artifacts.error.invalid_backend");
        return (
            Manifest {
                version: MANIFEST_VERSION,
                backend: backend.to_owned(),
                artifacts: Vec::new(),
            },
            Some(error),
        );
    }
    let (manifest, error) = match snapshot.and_then(|snapshot| snapshot.invalid.clone()) {
        Some((reason, recipe)) => (
            Manifest {
                version: MANIFEST_VERSION,
                backend: backend.to_owned(),
                artifacts: Vec::new(),
            },
            Some(ArtifactError::SnapshotInvalid { reason, recipe }),
        ),
        None => collect_inner(root, backend, specs, snapshot),
    };
    for _ in &manifest.artifacts {
        metrics.increment("artifacts.collected");
    }
    metrics.increment(&format!(
        "artifacts.{backend}.{}",
        if error.is_none() { "ok" } else { "error" }
    ));
    (manifest, error)
}

fn validate_backend(backend: &str) -> Result<(), ArtifactError> {
    crate::contract::validate_identifier("backend", backend).map_err(|_| {
        ArtifactError::InvalidBackend {
            backend: backend.to_owned(),
            reason: "must be a bounded identifier".to_owned(),
        }
    })
}

fn collect_inner(
    root: &Path,
    backend: &str,
    specs: &[ArtifactSpec],
    snapshot: Option<&ArtifactSnapshot>,
) -> (Manifest, Option<ArtifactError>) {
    let empty = |error| {
        (
            Manifest {
                version: MANIFEST_VERSION,
                backend: backend.to_owned(),
                artifacts: Vec::new(),
            },
            Some(error),
        )
    };
    if specs.is_empty() {
        return empty(ArtifactError::EmptyDeclaration);
    }
    let canonical_root = match root.canonicalize() {
        Ok(root) => root,
        Err(error) => return empty(io(root, error)),
    };
    if !canonical_root.is_dir() {
        return empty(ArtifactError::RootNotDirectory {
            root: root.to_owned(),
        });
    }

    let mut match_counts = vec![0usize; specs.len()];
    let mut artifacts = Vec::new();
    let mut failure = None;
    let mut stack: Vec<PathBuf> = vec![PathBuf::new()];
    'walk: while let Some(dir) = stack.pop() {
        let entries = match read_sorted(&canonical_root, &dir) {
            Ok(entries) => entries,
            Err(error) => {
                failure = Some(error);
                break;
            }
        };
        let mut subdirs = Vec::new();
        for entry in entries {
            let relative = dir.join(entry.file_name());
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(error) => {
                    failure = Some(io(&relative, error));
                    break 'walk;
                }
            };
            let matched: Vec<usize> = specs
                .iter()
                .enumerate()
                .filter(|(_, spec)| spec.matches(&relative))
                .map(|(index, _)| index)
                .collect();
            let result = if file_type.is_symlink() {
                collect_symlink(
                    &canonical_root,
                    &relative,
                    specs,
                    &matched,
                    snapshot,
                    &mut match_counts,
                    &mut artifacts,
                )
            } else if file_type.is_dir() {
                let components: Vec<&OsStr> = relative.iter().collect();
                if specs.iter().any(|spec| spec.can_contain(&components)) {
                    subdirs.push(relative);
                }
                Ok(())
            } else if file_type.is_file() {
                match matched.first() {
                    Some(&first) => {
                        match hash_file(&canonical_root, &relative, specs[first].kind()) {
                            Ok(artifact) => {
                                let stale = match snapshot {
                                    Some(snapshot) => snapshot.is_stale(&canonical_root, &artifact),
                                    None => Ok(false),
                                };
                                match stale {
                                    Ok(stale) => {
                                        if !stale {
                                            for &index in &matched {
                                                match_counts[index] += 1;
                                            }
                                            artifacts.push(artifact);
                                        }
                                        Ok(())
                                    }
                                    Err(error) => Err(error),
                                }
                            }
                            Err(error) => Err(error),
                        }
                    }
                    None => Ok(()),
                }
            } else if !matched.is_empty() {
                Err(ArtifactError::UnsupportedFileType { path: relative })
            } else {
                Ok(())
            };
            if let Err(error) = result {
                failure = Some(error);
                break 'walk;
            }
        }
        subdirs.reverse();
        stack.extend(subdirs);
    }

    if failure.is_none() {
        for (spec, &count) in specs.iter().zip(&match_counts) {
            if spec.required() && count == 0 {
                failure = Some(ArtifactError::NoMatch {
                    pattern: spec.pattern().to_owned(),
                });
                break;
            }
        }
    }
    artifacts.sort_by(|a, b| a.path.cmp(&b.path));
    (
        Manifest {
            version: MANIFEST_VERSION,
            backend: backend.to_owned(),
            artifacts,
        },
        failure,
    )
}

fn read_sorted(canonical_root: &Path, dir: &Path) -> Result<Vec<std::fs::DirEntry>, ArtifactError> {
    let absolute = canonical_root.join(dir);
    let reader = std::fs::read_dir(&absolute).map_err(|err| {
        io(
            if dir.as_os_str().is_empty() {
                canonical_root
            } else {
                dir
            },
            err,
        )
    })?;
    let mut entries = Vec::new();
    for entry in reader {
        entries.push(entry.map_err(|err| io(dir, err))?);
    }
    entries.sort_by_key(|entry| entry.file_name());
    Ok(entries)
}

fn collect_symlink(
    canonical_root: &Path,
    relative: &Path,
    specs: &[ArtifactSpec],
    matched: &[usize],
    snapshot: Option<&ArtifactSnapshot>,
    match_counts: &mut [usize],
    artifacts: &mut Vec<Artifact>,
) -> Result<(), ArtifactError> {
    if matched.is_empty() {
        return collect_unmatched_symlink(canonical_root, relative, specs);
    }
    let absolute = canonical_root.join(relative);
    let target = absolute.canonicalize().map_err(|err| io(relative, err))?;
    if !target.starts_with(canonical_root) {
        return Err(ArtifactError::SymlinkEscape {
            path: relative.to_owned(),
            target,
        });
    }
    if target.is_dir() {
        return Err(ArtifactError::SymlinkDirectory {
            path: relative.to_owned(),
        });
    }
    if !target.is_file() {
        return Err(ArtifactError::UnsupportedFileType {
            path: relative.to_owned(),
        });
    }
    let artifact = hash_file(canonical_root, relative, specs[matched[0]].kind())?;
    let stale = match snapshot {
        Some(snapshot) => snapshot.is_stale(canonical_root, &artifact)?,
        None => false,
    };
    if !stale {
        for &index in matched {
            match_counts[index] += 1;
        }
        artifacts.push(artifact);
    }
    Ok(())
}

/// An unmatched symlink is never traversed and never collected,
/// so it only matters when a declared artifact could match
/// below it and would be missed: the remaining-pattern keys
/// below the link are not a subset of those below the target's
/// real path. Ordinary root links — `usr/lib64` to `lib` under
/// a recursive spec, dangling links, absolute file links —
/// collect everything they shadow through the real path and
/// are ignored. The target is judged in root terms first
/// (`/opt/pkg/bin` naming the root's own `opt/pkg/bin`, the
/// meaning it carries inside the build root), resolving
/// nested links in root terms too, whatever the host has at
/// those paths: a host-dangling or host-file target does not
/// make an in-root directory's descendants any less missed,
/// and an in-root file answers the link even where the host
/// path is a directory. Only when the in-root target is
/// absent does the host target judge the link, so an
/// absolute link naming a host directory outside the root
/// still escapes. Nothing is read through the link either
/// way. A target that cannot be resolved for a reason other
/// than absence (missing, looping) may hide a descendant
/// and fails collection instead of reading as dangling.
fn collect_unmatched_symlink(
    canonical_root: &Path,
    relative: &Path,
    specs: &[ArtifactSpec],
) -> Result<(), ArtifactError> {
    let components: Vec<&OsStr> = relative.iter().collect();
    let link_keys: BTreeSet<PrefixKey> = specs
        .iter()
        .flat_map(|spec| spec.prefix_keys(&components))
        .collect();
    if link_keys.is_empty() {
        return Ok(());
    }
    let covered_by = |real: &Path| -> bool {
        let real_components: Vec<&OsStr> = real.iter().collect();
        let real_keys: BTreeSet<PrefixKey> = specs
            .iter()
            .flat_map(|spec| spec.prefix_keys(&real_components))
            .collect();
        link_keys.iter().all(|link| {
            real_keys.iter().any(|real| {
                real.kind == link.kind
                    && real.remaining == link.remaining
                    && (real.required || !link.required)
            })
        })
    };
    // Judge a resolved directory: inside the root it covers
    // the link or the link's descendants would be missed;
    // outside the root it escapes.
    let judge_dir = |real: &Path| -> Result<(), ArtifactError> {
        match real.strip_prefix(canonical_root) {
            Ok(real) if covered_by(real) => Ok(()),
            Ok(_) => Err(ArtifactError::SymlinkDirectory {
                path: relative.to_owned(),
            }),
            Err(_) => Err(ArtifactError::SymlinkEscape {
                path: relative.to_owned(),
                target: real.to_owned(),
            }),
        }
    };
    let absolute = canonical_root.join(relative);
    let raw_target = std::fs::read_link(&absolute).map_err(|err| io(relative, err))?;
    match resolve_in_root(canonical_root, relative, &raw_target) {
        RootResolution::Directory(real) => return judge_dir(&canonical_root.join(real)),
        RootResolution::NonDirectory => return Ok(()),
        RootResolution::Absent => {}
        RootResolution::Indeterminate(error) => return Err(io(relative, error)),
    }
    match absolute.canonicalize() {
        Ok(target) if target.is_dir() => judge_dir(&target),
        Ok(_) => Ok(()),
        Err(error) if dangling(&error) => Ok(()),
        Err(error) => Err(io(relative, error)),
    }
}

/// Where a symlink target lands judged in root terms: the
/// resolution a process inside the build root would see,
/// with absolute targets (the link's own and any nested
/// link's) naming paths below the root and `..` clamped at
/// the root. Host canonicalization cannot answer this: it
/// follows a nested absolute link out of the root, judging
/// an in-root directory as a host escape (or, host-absent,
/// as dangling) and an in-root file by whatever directory
/// the host keeps at that path.
enum RootResolution {
    /// The target is this real directory below the root
    /// (empty for the root itself); coverage judges it.
    Directory(PathBuf),
    /// The target is a file or other non-directory below
    /// the root, or passes through one: no descendant can
    /// hide below it in root terms.
    NonDirectory,
    /// No in-root target answers (a component is missing,
    /// or links loop): the host target judges the link, so
    /// an absolute link naming a host directory outside the
    /// root still escapes.
    Absent,
    /// Resolution failed for a reason other than absence
    /// (permission, I/O): a descendant may hide behind it.
    Indeterminate(std::io::Error),
}

fn resolve_in_root(canonical_root: &Path, relative: &Path, raw_target: &Path) -> RootResolution {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::Component;

    enum Pending {
        Normal(OsString),
        Parent,
        Current,
    }
    // The components of one link target, or `None` for a
    // spelling with no root-terms meaning (a Windows
    // prefix), which leaves judgement to the host target.
    fn pending(target: &Path) -> Option<VecDeque<Pending>> {
        let mut queue = VecDeque::new();
        for component in target.components() {
            match component {
                Component::RootDir => {}
                Component::CurDir => queue.push_back(Pending::Current),
                Component::ParentDir => queue.push_back(Pending::Parent),
                Component::Normal(name) => queue.push_back(Pending::Normal(name.to_owned())),
                Component::Prefix(_) => return None,
            }
        }
        Some(queue)
    }

    // Real directory components below the root resolved so
    // far. The walk never traverses a symlinked directory,
    // so a relative target starts from real components.
    let mut resolved: Vec<OsString> = if raw_target.is_absolute() {
        Vec::new()
    } else {
        relative
            .parent()
            .map(|parent| {
                parent
                    .components()
                    .filter_map(|component| match component {
                        Component::Normal(name) => Some(name.to_owned()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let Some(mut queue) = pending(raw_target) else {
        return RootResolution::Absent;
    };
    // The kernel's nested-link bound: past it the target
    // loops, which reads as dangling exactly as the host
    // canonicalization's ELOOP does.
    let mut expansions = 0;
    while let Some(next) = queue.pop_front() {
        match next {
            Pending::Current => {}
            Pending::Parent => {
                resolved.pop();
            }
            Pending::Normal(name) => {
                let mut candidate = canonical_root.to_owned();
                candidate.extend(&resolved);
                candidate.push(&name);
                let metadata = match std::fs::symlink_metadata(&candidate) {
                    Ok(metadata) => metadata,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return RootResolution::Absent;
                    }
                    Err(error) => return RootResolution::Indeterminate(error),
                };
                if metadata.file_type().is_symlink() {
                    expansions += 1;
                    if expansions > 40 {
                        return RootResolution::Absent;
                    }
                    let target = match std::fs::read_link(&candidate) {
                        Ok(target) => target,
                        Err(error) => return RootResolution::Indeterminate(error),
                    };
                    if target.is_absolute() {
                        resolved.clear();
                    }
                    let Some(mut head) = pending(&target) else {
                        return RootResolution::Absent;
                    };
                    head.extend(queue);
                    queue = head;
                } else if metadata.is_dir() {
                    resolved.push(name);
                } else {
                    return RootResolution::NonDirectory;
                }
            }
        }
    }
    RootResolution::Directory(resolved.into_iter().collect())
}

/// Canonicalization failed because no directory answers:
/// the target is absent, sits under a file, or loops. Any
/// other failure (permission, I/O) may hide a descendant.
fn dangling(error: &std::io::Error) -> bool {
    let looped = {
        #[cfg(unix)]
        {
            error.raw_os_error() == Some(libc::ELOOP)
        }
        #[cfg(not(unix))]
        {
            false
        }
    };
    looped
        || matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        )
}

fn hash_file(
    canonical_root: &Path,
    relative: &Path,
    kind: &str,
) -> Result<Artifact, ArtifactError> {
    let mut segments = Vec::new();
    for segment in relative.iter() {
        segments.push(segment.to_str().ok_or_else(|| ArtifactError::NonUtf8Path {
            path: relative.to_owned(),
        })?);
    }
    let path = segments.join("/");
    let absolute = canonical_root.join(relative);
    let canonical = absolute.canonicalize().map_err(|err| io(relative, err))?;
    if !canonical.starts_with(canonical_root) {
        return Err(ArtifactError::PathEscape {
            path: relative.to_owned(),
        });
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file: File = options.open(&absolute).map_err(|err| io(relative, err))?;
    if !file.metadata().map_err(|err| io(relative, err))?.is_file() {
        return Err(ArtifactError::UnsupportedFileType {
            path: relative.to_owned(),
        });
    }
    let (size, sha256) =
        copy_hashing_sha256(&mut file, &mut std::io::sink()).map_err(|err| io(relative, err))?;
    Ok(Artifact {
        path,
        kind: kind.to_owned(),
        size,
        sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(kind: &str, pattern: &str) -> ArtifactSpec {
        ArtifactSpec::new(kind, pattern).unwrap()
    }

    fn write(root: &Path, relative: &str, contents: &[u8]) {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }

    fn collect_ok(root: &Path, specs: &[ArtifactSpec]) -> Manifest {
        collect(root, "demo", specs, &Metrics::new()).unwrap()
    }

    fn paths(manifest: &Manifest) -> Vec<&str> {
        manifest
            .artifacts
            .iter()
            .map(|artifact| artifact.path.as_str())
            .collect()
    }

    #[test]
    fn collects_sorted_with_checksums_and_manifest_json() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "RPMS/z.rpm", b"abc");
        write(dir.path(), "RPMS/a.rpm", b"");
        write(dir.path(), "OTHER/b.flatpak", b"abc");
        write(dir.path(), "OTHER/notes.txt", b"ignored");
        let manifest = collect_ok(
            dir.path(),
            &[
                spec("rpm", "RPMS/*.rpm"),
                spec("flatpak-bundle", "OTHER/*.flatpak"),
            ],
        );
        assert_eq!(
            paths(&manifest),
            ["OTHER/b.flatpak", "RPMS/a.rpm", "RPMS/z.rpm"]
        );
        assert_eq!(manifest.total_size(), 6);
        assert_eq!(
            manifest.to_json(),
            "{\n  \"version\": 1,\n  \"backend\": \"demo\",\n  \"artifacts\": [\n    {\n      \"path\": \"OTHER/b.flatpak\",\n      \"kind\": \"flatpak-bundle\",\n      \"size\": 3,\n      \"sha256\": \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"\n    },\n    {\n      \"path\": \"RPMS/a.rpm\",\n      \"kind\": \"rpm\",\n      \"size\": 0,\n      \"sha256\": \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"\n    },\n    {\n      \"path\": \"RPMS/z.rpm\",\n      \"kind\": \"rpm\",\n      \"size\": 3,\n      \"sha256\": \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"\n    }\n  ]\n}\n"
        );
    }

    #[test]
    fn ordering_is_deterministic_across_creation_order() {
        let specs = [spec("pkg", "**/*.pkg")];
        let first = tempfile::tempdir().unwrap();
        for name in ["b/x.pkg", "a.pkg", "b/a.pkg", "a/z.pkg"] {
            write(first.path(), name, name.as_bytes());
        }
        let second = tempfile::tempdir().unwrap();
        for name in ["a/z.pkg", "b/a.pkg", "a.pkg", "b/x.pkg"] {
            write(second.path(), name, name.as_bytes());
        }
        let a = collect_ok(first.path(), &specs);
        let b = collect_ok(second.path(), &specs);
        assert_eq!(a, b);
        assert_eq!(a.to_json(), b.to_json());
        assert_eq!(paths(&a), ["a.pkg", "a/z.pkg", "b/a.pkg", "b/x.pkg"]);
    }

    #[test]
    fn star_stays_in_segment_and_recursive_crosses() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "RPMS/top.rpm", b"1");
        write(dir.path(), "RPMS/x86_64/deep.rpm", b"2");
        write(dir.path(), "RPMS/x86_64/nested/deeper.rpm", b"3");
        write(dir.path(), "OTHER/top.rpm", b"4");
        let shallow = collect_ok(dir.path(), &[spec("rpm", "RPMS/*.rpm")]);
        assert_eq!(paths(&shallow), ["RPMS/top.rpm"]);
        let deep = collect_ok(dir.path(), &[spec("rpm", "RPMS/**/*.rpm")]);
        assert_eq!(
            paths(&deep),
            [
                "RPMS/top.rpm",
                "RPMS/x86_64/deep.rpm",
                "RPMS/x86_64/nested/deeper.rpm"
            ]
        );
        let exact = collect_ok(dir.path(), &[spec("rpm", "RPMS/x86_64/deep.rpm")]);
        assert_eq!(paths(&exact), ["RPMS/x86_64/deep.rpm"]);
    }

    #[test]
    fn overlapping_specs_collect_once_with_first_kind() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "RPMS/a.rpm", b"abc");
        let manifest = collect_ok(
            dir.path(),
            &[spec("rpm", "RPMS/*.rpm"), spec("any", "**/*.rpm")],
        );
        assert_eq!(manifest.artifacts.len(), 1);
        assert_eq!(manifest.artifacts[0].kind, "rpm");
    }

    #[test]
    fn snapshot_excludes_stale_and_counts_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "OTHER/pkg.deb", b"same");
        let specs = [spec("deb", "OTHER/*.deb")];
        let snapshot = snapshot_artifacts(dir.path(), &specs);
        // Unchanged since the snapshot: stale, required spec
        // matches nothing fresh.
        let (manifest, error) =
            collect_partial_fresh(dir.path(), "demo", &specs, &Metrics::new(), &snapshot);
        assert!(matches!(error, Some(ArtifactError::NoMatch { .. })));
        assert!(manifest.artifacts.is_empty());
        // An optional spec with only a stale match collects
        // nothing and passes.
        let optional = [spec("deb", "OTHER/*.deb").optional()];
        let snapshot = snapshot_artifacts(dir.path(), &optional);
        let (manifest, error) =
            collect_partial_fresh(dir.path(), "demo", &optional, &Metrics::new(), &snapshot);
        assert!(error.is_none(), "{error:?}");
        assert!(manifest.artifacts.is_empty());
        // Rewritten with identical bytes but a new mtime counts
        // as produced this run.
        let snapshot = snapshot_artifacts(dir.path(), &specs);
        let file = std::fs::File::options()
            .write(true)
            .open(dir.path().join("OTHER/pkg.deb"))
            .unwrap();
        file.set_modified(SystemTime::now() + std::time::Duration::from_secs(60))
            .unwrap();
        drop(file);
        let (manifest, error) =
            collect_partial_fresh(dir.path(), "demo", &specs, &Metrics::new(), &snapshot);
        assert!(error.is_none(), "{error:?}");
        assert_eq!(paths(&manifest), ["OTHER/pkg.deb"]);
    }

    #[test]
    fn partial_collection_retains_artifacts_before_failure() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "RPMS/a.rpm", b"a");
        let metrics = Metrics::new();
        let (manifest, error) = collect_partial(
            dir.path(),
            "demo",
            &[spec("rpm", "RPMS/*.rpm"), spec("srpm", "SRPMS/*.rpm")],
            &metrics,
        );
        assert!(matches!(error, Some(ArtifactError::NoMatch { .. })));
        assert_eq!(paths(&manifest), ["RPMS/a.rpm"]);
    }

    #[test]
    fn required_no_match_fails_and_optional_passes() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "RPMS/a.rpm", b"abc");
        let err = collect(
            dir.path(),
            "demo",
            &[spec("rpm", "RPMS/*.rpm"), spec("srpm", "SRPMS/*.rpm")],
            &Metrics::new(),
        )
        .unwrap_err();
        assert!(matches!(err, ArtifactError::NoMatch { .. }), "{err}");
        let manifest = collect_ok(
            dir.path(),
            &[
                spec("rpm", "RPMS/*.rpm"),
                spec("srpm", "SRPMS/*.rpm").optional(),
            ],
        );
        assert_eq!(paths(&manifest), ["RPMS/a.rpm"]);
    }

    #[test]
    fn empty_declaration_and_bad_root_fail() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            collect(dir.path(), "demo", &[], &Metrics::new()).unwrap_err(),
            ArtifactError::EmptyDeclaration
        ));
        write(dir.path(), "file", b"x");
        assert!(matches!(
            collect(
                &dir.path().join("file"),
                "demo",
                &[spec("pkg", "*")],
                &Metrics::new()
            )
            .unwrap_err(),
            ArtifactError::RootNotDirectory { .. }
        ));
        assert!(matches!(
            collect(
                &dir.path().join("missing"),
                "demo",
                &[spec("pkg", "*")],
                &Metrics::new()
            )
            .unwrap_err(),
            ArtifactError::Io { .. }
        ));
        assert!(matches!(
            collect(dir.path(), "", &[spec("pkg", "*")], &Metrics::new()).unwrap_err(),
            ArtifactError::InvalidBackend { .. }
        ));
        assert!(matches!(
            collect(dir.path(), "a/b", &[spec("pkg", "*")], &Metrics::new()).unwrap_err(),
            ArtifactError::InvalidBackend { .. }
        ));
        assert!(collect(dir.path(), "a.b", &[spec("pkg", "*")], &Metrics::new()).is_ok());
    }

    #[test]
    fn escaping_and_malformed_patterns_are_rejected() {
        for pattern in [
            "",
            "/etc/*",
            "../*.rpm",
            "RPMS/../../etc/*",
            "RPMS/../OTHER/*",
            "./RPMS/*.rpm",
            "RPMS//*.rpm",
            "RPMS/",
            "RPMS\\*.rpm",
            "..\\*.rpm",
            "C:/RPMS/*.rpm",
            "RPMS/[.rpm",
        ] {
            assert!(
                matches!(
                    ArtifactSpec::new("rpm", pattern),
                    Err(ArtifactError::InvalidSpec { .. })
                ),
                "pattern {pattern:?} must be rejected"
            );
        }
        for kind in ["", "a b", "a\nb"] {
            assert!(ArtifactSpec::new(kind, "*.rpm").is_err(), "kind {kind:?}");
        }
    }

    #[test]
    fn segment_alternates_collect_each_choice() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "RPMS/a.rpm", b"a");
        write(dir.path(), "SRPMS/b.rpm", b"b");
        write(dir.path(), "OTHER/c.rpm", b"c");
        let manifest = collect_ok(dir.path(), &[spec("rpm", "{RPMS,SRPMS}/*.rpm")]);
        assert_eq!(paths(&manifest), ["RPMS/a.rpm", "SRPMS/b.rpm"]);
    }

    #[test]
    fn literal_brace_directories_collect_through_classes() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "{/a.rpm", b"a");
        write(dir.path(), "}/b.rpm", b"b");
        write(dir.path(), "x/c.rpm", b"c");
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[{]/*.rpm")]);
        assert_eq!(paths(&manifest), ["{/a.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[{}]/*.rpm")]);
        assert_eq!(paths(&manifest), ["{/a.rpm", "}/b.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[}]/*.rpm")]);
        assert_eq!(paths(&manifest), ["}/b.rpm"]);
    }

    #[test]
    fn class_delimiters_do_not_split_alternates_or_segments() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            ",/a.rpm", "x/b.rpm", "{/c.rpm", "}/d.rpm", "a/e.rpm", "1/f.rpm",
        ] {
            write(dir.path(), name, b"x");
        }
        let manifest = collect_ok(dir.path(), &[spec("rpm", "{[,],x}/*.rpm")]);
        assert_eq!(paths(&manifest), [",/a.rpm", "x/b.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "{[{],[}]}/*.rpm")]);
        assert_eq!(paths(&manifest), ["{/c.rpm", "}/d.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[a/]/*.rpm")]);
        assert_eq!(paths(&manifest), ["a/e.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[[:alpha:]{]/*.rpm")]);
        assert_eq!(paths(&manifest), ["a/e.rpm", "x/b.rpm", "{/c.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[]{}]/*.rpm")]);
        assert_eq!(paths(&manifest), ["{/c.rpm", "}/d.rpm"]);
    }

    #[test]
    fn unsupported_posix_names_are_consumed_like_globset() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "{/a.rpm", "}/b.rpm", ",/c.rpm", "x/d.rpm", "a/e.rpm", "[/g.rpm", "]/h.rpm",
        ] {
            write(dir.path(), name, b"x");
        }
        for pattern in [
            "[[:bogus:]{]/*.rpm",
            "[[:word:]{]/*.rpm",
            "[[:ascii:]{]/*.rpm",
            "[[::]{]/*.rpm",
            "[[:abcdefgh:]{]/*.rpm",
        ] {
            let manifest = collect_ok(dir.path(), &[spec("rpm", pattern)]);
            assert_eq!(
                paths(&manifest),
                ["[/g.rpm", "{/a.rpm"],
                "pattern {pattern:?}"
            );
        }
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[[:bogus:]}]/*.rpm")]);
        assert_eq!(paths(&manifest), ["[/g.rpm", "}/b.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[[:bogus:]/]/*.rpm")]);
        assert_eq!(paths(&manifest), ["[/g.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[![:bogus:]{]/*.rpm")]);
        assert_eq!(
            paths(&manifest),
            [",/c.rpm", "]/h.rpm", "a/e.rpm", "x/d.rpm", "}/b.rpm"]
        );
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[][:bogus:]{]/*.rpm")]);
        assert_eq!(paths(&manifest), ["[/g.rpm", "]/h.rpm", "{/a.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "{[[:bogus:],],x}/*.rpm")]);
        assert_eq!(paths(&manifest), [",/c.rpm", "[/g.rpm", "x/d.rpm"]);
        for pattern in [
            "[[:abcdefghi:]{]/*.rpm",
            "[[:Alpha:]{]/*.rpm",
            "[[:bogus9:]{]/*.rpm",
        ] {
            assert!(
                matches!(
                    ArtifactSpec::new("rpm", pattern),
                    Err(ArtifactError::InvalidSpec { .. })
                ),
                "pattern {pattern:?} must be rejected"
            );
        }
    }

    #[test]
    fn posix_syntax_at_range_end_is_class_members() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "9/x]/a.rpm",
            "a/x]/b.rpm",
            "[/x]/c.rpm",
            "x/x]/d.rpm",
            "-/x]/e.rpm",
            "b/x]/f.rpm",
            "9/]/g.rpm",
            "a/]/h.rpm",
            "[/]/n.rpm",
            "[/i.rpm",
            "a/j.rpm",
            "x/k.rpm",
            "]/l.rpm",
            "9/m.rpm",
        ] {
            write(dir.path(), name, b"x");
        }
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[9-[:alpha:]/x]/*.rpm")]);
        assert_eq!(paths(&manifest), ["9/x]/a.rpm", "[/x]/c.rpm", "a/x]/b.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[9-[:alpha:]/]/*.rpm")]);
        assert_eq!(paths(&manifest), ["9/]/g.rpm", "[/]/n.rpm", "a/]/h.rpm"]);
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[--[:alpha:]/x]/*.rpm")]);
        assert_eq!(
            paths(&manifest),
            ["-/x]/e.rpm", "9/x]/a.rpm", "[/x]/c.rpm", "a/x]/b.rpm"]
        );
        let manifest = collect_ok(dir.path(), &[spec("rpm", "{[9-[:alpha:],],x}/*.rpm")]);
        assert_eq!(
            paths(&manifest),
            ["9/m.rpm", "[/i.rpm", "]/l.rpm", "a/j.rpm", "x/k.rpm"]
        );
        let manifest = collect_ok(dir.path(), &[spec("rpm", "[9-[:bogus:]/x]/*.rpm")]);
        assert_eq!(paths(&manifest), ["9/x]/a.rpm", "[/x]/c.rpm", "b/x]/f.rpm"]);
    }

    fn assert_collect_matches_raw(root: &Path, candidates: &[String], pattern: &str) {
        let raw = GlobBuilder::new(pattern)
            .literal_separator(true)
            .backslash_escape(false)
            .build();
        let declared = ArtifactSpec::new("rpm", pattern);
        match (raw, declared) {
            (Err(_), Err(_)) => {}
            (Err(err), Ok(_)) => {
                panic!("pattern {pattern:?} rejected by globset ({err}) but accepted as a spec")
            }
            (Ok(_), Err(err)) => {
                panic!("pattern {pattern:?} accepted by globset but rejected as a spec: {err}")
            }
            (Ok(glob), Ok(declared)) => {
                let matcher = glob.compile_matcher();
                let mut expected: Vec<&str> = candidates
                    .iter()
                    .map(String::as_str)
                    .filter(|candidate| matcher.is_match(candidate))
                    .collect();
                expected.sort_unstable();
                let manifest = collect_ok(root, &[declared.optional()]);
                assert_eq!(paths(&manifest), expected, "pattern {pattern:?}");
            }
        }
    }

    #[test]
    fn generated_class_forms_match_raw_globset() {
        let dir = tempfile::tempdir().unwrap();
        let mut candidates = Vec::new();
        // Uppercase candidates use letters with no lowercase candidate:
        // a/A and z/Z would collide on case-insensitive filesystems.
        for name in [
            "a", "b", "f", "h", "l", "p", "x", "z", "C", "Y", "0", "9", "[", "]", "{", "}", ",",
            "-", "!", "^", "é",
        ] {
            let candidate = format!("{name}/m.rpm");
            write(dir.path(), &candidate, b"x");
            candidates.push(candidate);
        }
        write(dir.path(), "m.rpm", b"x");
        candidates.push("m.rpm".to_owned());
        let prefixes = ["", "!", "^", "]"];
        let cores = [
            "a",
            "a-f",
            "z-a",
            "a-",
            "-",
            "--",
            "---",
            "[{",
            "[,",
            "a-{",
            ",-/",
            "a-é",
            "é-[:alpha:",
            "[:alpha:]",
            "[:bogus:]",
            "[::]",
            "[:word:]",
            "[:abcdefgh:]",
            "[:abcdefghi:",
            "[:Alpha:",
            "[:bogus9:",
            "[:alpha",
            "[:alpha:",
            "[:bogus:",
            "9-[:alpha:",
            "9-[:bogus:",
            "--[:alpha:",
            "a-[:digit:]",
            "[:alpha:]-z",
            "[:bogus:]-z",
            "-[:digit:]",
            "a-f[:digit:]",
        ];
        let suffixes = ["", "{", "}", ",", "/"];
        for prefix in prefixes {
            for core in cores {
                for suffix in suffixes {
                    let class = format!("[{prefix}{core}{suffix}]");
                    for pattern in [format!("{class}/*.rpm"), format!("{{{class},x}}/*.rpm")] {
                        assert_collect_matches_raw(dir.path(), &candidates, &pattern);
                    }
                }
            }
        }
    }

    #[test]
    fn star_forms_match_raw_globset() {
        let dir = tempfile::tempdir().unwrap();
        let candidates: Vec<String> = [
            "x.rpm",
            "a/x.rpm",
            "a/b/x.rpm",
            "x/a.rpm",
            "deep/deeper/x.rpm",
            "a/b/c.rpm",
        ]
        .iter()
        .map(|name| name.to_string())
        .collect();
        for candidate in &candidates {
            write(dir.path(), candidate, b"x");
        }
        for pattern in [
            "**",
            "{**}",
            "{**,x}",
            "{x,**}",
            "*{*}",
            "{*}*",
            "{*,x}*",
            "*{*,x}",
            "***",
            "****",
            "{***,x}",
            "**{**}",
            "{**}{**}",
            "**/*.rpm",
            "{**}/*.rpm",
            "{**,x}/*.rpm",
            "a/**",
            "a/{**}",
            "a/{**,x}",
            "a/**/*.rpm",
            "a/{**}/*.rpm",
        ] {
            assert_collect_matches_raw(dir.path(), &candidates, pattern);
        }
    }

    #[test]
    fn escaping_alternates_are_rejected() {
        for pattern in [
            "{../outside,inside}/*.txt",
            "{..,inside}/*.txt",
            "{.,inside}/*.txt",
            "{a/b,c}/*.txt",
            "{{a,b},c}/*.txt",
            "{a,,b}/*.txt",
            "{a,b/*.txt",
            "a,b}/*.txt",
        ] {
            assert!(
                matches!(
                    ArtifactSpec::new("text", pattern),
                    Err(ArtifactError::InvalidSpec { .. })
                ),
                "pattern {pattern:?} must be rejected"
            );
        }
    }

    #[test]
    fn directories_matching_a_glob_are_not_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "RPMS/sub.rpm/inner.txt", b"x");
        write(dir.path(), "RPMS/a.rpm", b"abc");
        let manifest = collect_ok(dir.path(), &[spec("rpm", "RPMS/*.rpm")]);
        assert_eq!(paths(&manifest), ["RPMS/a.rpm"]);
    }

    #[test]
    fn metrics_record_timing_collected_and_result() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a.pkg", b"abc");
        write(dir.path(), "b.pkg", b"abc");
        let metrics = Metrics::new();
        collect(dir.path(), "demo", &[spec("pkg", "*.pkg")], &metrics).unwrap();
        assert!(collect(dir.path(), "demo", &[spec("pkg", "*.missing")], &metrics).is_err());
        let snapshot = metrics.snapshot();
        let count = |name: &str| {
            snapshot
                .iter()
                .find(|entry| entry.name == name)
                .map(|entry| entry.counter.count)
        };
        assert_eq!(count("stage.artifacts"), Some(2));
        assert_eq!(count("artifacts.collected"), Some(2));
        assert_eq!(count("artifacts.demo.ok"), Some(1));
        assert_eq!(count("artifacts.demo.error"), Some(1));
    }

    #[test]
    fn invalid_backend_id_records_fixed_metric() {
        let dir = tempfile::tempdir().unwrap();
        let metrics = Metrics::new();
        for backend in ["bad\nid", ""] {
            assert!(matches!(
                collect(dir.path(), backend, &[], &metrics).unwrap_err(),
                ArtifactError::InvalidBackend { .. }
            ));
        }
        for backend in ["bad_id", "invalid_backend", "error"] {
            assert!(matches!(
                collect(dir.path(), backend, &[], &metrics).unwrap_err(),
                ArtifactError::EmptyDeclaration
            ));
        }
        let snapshot = metrics.snapshot();
        let count = |name: &str| {
            snapshot
                .iter()
                .find(|entry| entry.name == name)
                .map(|entry| entry.counter.count)
        };
        assert_eq!(count("artifacts.error.invalid_backend"), Some(2));
        assert_eq!(count("artifacts.bad_id.error"), Some(1));
        assert_eq!(count("artifacts.invalid_backend.error"), Some(1));
        assert_eq!(count("artifacts.error.error"), Some(1));
    }

    #[cfg(not(windows))]
    #[test]
    fn manifest_json_escapes_paths() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a\"b.pkg", b"abc");
        let manifest = collect_ok(dir.path(), &[spec("pkg", "*.pkg")]);
        let parsed: serde_json::Value = serde_json::from_str(&manifest.to_json()).unwrap();
        assert_eq!(parsed["artifacts"][0]["path"], "a\"b.pkg");
    }

    #[test]
    fn hidden_files_match_star() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), ".hidden.pkg", b"abc");
        write(dir.path(), "visible.pkg", b"abc");
        let manifest = collect_ok(dir.path(), &[spec("pkg", "*.pkg")]);
        assert_eq!(paths(&manifest), [".hidden.pkg", "visible.pkg"]);
    }

    #[test]
    fn large_file_is_hashed_in_full() {
        let dir = tempfile::tempdir().unwrap();
        let contents: Vec<u8> = (0..=255u8).cycle().take(1024 * 1024).collect();
        write(dir.path(), "big.pkg", &contents);
        let manifest = collect_ok(dir.path(), &[spec("pkg", "*.pkg")]);
        assert_eq!(manifest.artifacts[0].size, 1024 * 1024);
        assert_eq!(
            manifest.artifacts[0].sha256,
            "fbbab289f7f94b25736c58be46a994c441fd02552cc6022352e3d86d2fab7c83"
        );
    }

    fn invalid_reason(result: Result<impl Sized, ArtifactError>) -> String {
        match result {
            Err(ArtifactError::InvalidSpec { reason, .. }) => reason,
            Err(other) => panic!("expected InvalidSpec, got {other}"),
            Ok(_) => panic!("expected InvalidSpec, got Ok"),
        }
    }

    #[test]
    fn mutants_spec_debug_and_error_display_and_source() {
        use std::error::Error as _;
        assert_eq!(
            format!("{:?}", spec("rpm", "RPMS/*.rpm")),
            "ArtifactSpec { kind: \"rpm\", pattern: \"RPMS/*.rpm\", required: true }"
        );
        assert_eq!(
            format!("{:?}", spec("rpm", "RPMS/*.rpm").optional()),
            "ArtifactSpec { kind: \"rpm\", pattern: \"RPMS/*.rpm\", required: false }"
        );
        let cases: Vec<(ArtifactError, &str)> = vec![
            (
                ArtifactError::InvalidSpec {
                    pattern: "a//b".into(),
                    reason: "empty segment".into(),
                },
                "invalid artifact spec \"a//b\": empty segment",
            ),
            (
                ArtifactError::EmptyDeclaration,
                "no artifact specs declared",
            ),
            (
                ArtifactError::InvalidBackend {
                    backend: "bad".into(),
                    reason: "bounded".into(),
                },
                "invalid backend id: bounded",
            ),
            (
                ArtifactError::RootNotDirectory {
                    root: PathBuf::from("/root"),
                },
                "artifact root is not a directory: /root",
            ),
            (
                ArtifactError::NoMatch {
                    pattern: "*.rpm".into(),
                },
                "declared artifact glob matched nothing: \"*.rpm\"",
            ),
            (
                ArtifactError::PathEscape {
                    path: PathBuf::from("a.rpm"),
                },
                "artifact path escapes the root: a.rpm",
            ),
            (
                ArtifactError::SymlinkEscape {
                    path: PathBuf::from("a.rpm"),
                    target: PathBuf::from("/outside"),
                },
                "artifact symlink escapes the root: a.rpm -> /outside",
            ),
            (
                ArtifactError::SymlinkDirectory {
                    path: PathBuf::from("link"),
                },
                "artifact symlink points at a directory: link",
            ),
            (
                ArtifactError::UnsupportedFileType {
                    path: PathBuf::from("pipe"),
                },
                "artifact is not a regular file: pipe",
            ),
            (
                ArtifactError::NonUtf8Path {
                    path: PathBuf::from("bad"),
                },
                "artifact path is not valid UTF-8: bad",
            ),
            (
                ArtifactError::Io {
                    path: PathBuf::from("a.rpm"),
                    source: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
                },
                "artifact collection failed at a.rpm: gone",
            ),
        ];
        for (error, expected) in &cases {
            assert_eq!(error.to_string(), *expected);
        }
        let io_error = ArtifactError::Io {
            path: PathBuf::from("a.rpm"),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        };
        assert_eq!(
            io_error.source().map(|source| source.to_string()),
            Some("gone".to_owned())
        );
        assert!(ArtifactError::EmptyDeclaration.source().is_none());
    }

    #[test]
    fn mutants_copy_hashing_reads_in_64k_chunks() {
        struct RecordingReader {
            max_buffer: usize,
        }
        impl Read for RecordingReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.max_buffer = self.max_buffer.max(buffer.len());
                Ok(0)
            }
        }
        let mut reader = RecordingReader { max_buffer: 0 };
        let (size, sha256) = copy_hashing_sha256(&mut reader, &mut std::io::sink()).unwrap();
        assert_eq!(size, 0);
        assert_eq!(
            sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(reader.max_buffer, 64 * 1024);
    }

    #[test]
    fn mutants_can_contain_exact_depth() {
        let one = spec("pkg", "a");
        assert!(one.can_contain(&[]));
        assert!(!one.can_contain(&[OsStr::new("a")]));
        let two = spec("pkg", "a/b");
        assert!(two.can_contain(&[OsStr::new("a")]));
        assert!(!two.can_contain(&[OsStr::new("a"), OsStr::new("b")]));
        assert!(!two.can_contain(&[OsStr::new("x")]));
        let recursive = spec("pkg", "**/b");
        assert!(recursive.can_contain(&[OsStr::new("x")]));
        let tail = spec("pkg", "a/**");
        assert!(tail.can_contain(&[OsStr::new("a")]));
    }

    #[test]
    fn mutants_alternate_bounds_are_exact() {
        let choices = |count: usize| {
            let names: Vec<String> = (0..count).map(|index| format!("a{index}")).collect();
            format!("{{{}}}", names.join(","))
        };
        // One segment: exactly 128 expansions pass, 129 refuse.
        assert_eq!(expand_segment("p", &choices(128)).unwrap().len(), 128);
        assert_eq!(
            invalid_reason(expand_segment("p", &choices(129))),
            "pattern has too many alternates"
        );
        // Across segments: the product bound is exact too.
        let exact = format!("{}/{}", choices(8), choices(16));
        assert_eq!(pattern_alternatives(&exact).unwrap().len(), 128);
        let over = format!("{}/{}", choices(3), choices(43));
        assert_eq!(
            invalid_reason(pattern_alternatives(&over)),
            "pattern has too many alternates"
        );
    }

    #[test]
    fn mutants_compile_pattern_segment_reasons() {
        assert_eq!(
            invalid_reason(compile_pattern("a//b")),
            "pattern has an empty segment"
        );
        for pattern in ["a/./b", "a/../b"] {
            assert_eq!(
                invalid_reason(compile_pattern(pattern)),
                "pattern must not contain `.` or `..` segments",
                "{pattern}"
            );
        }
    }

    #[test]
    fn mutants_expand_segment_brace_reasons() {
        assert_eq!(
            invalid_reason(expand_segment("a}b", "a}b")),
            "unmatched `}` in pattern"
        );
        assert_eq!(
            invalid_reason(expand_segment("{a,{b}}", "{a,{b}}")),
            "nested alternates are not supported"
        );
        assert_eq!(
            invalid_reason(expand_segment("{a,b", "{a,b")),
            "unmatched `{` in pattern"
        );
    }

    #[test]
    fn mutants_class_end_boundaries() {
        assert_eq!(class_end("[a]x", 0), 3);
        assert_eq!(class_end("[]a]x", 0), 4);
        assert_eq!(class_end("[!a]x", 0), 4);
        // `[` as a range end is a member, not a POSIX class
        // opener: the class closes at the first `]`.
        assert_eq!(class_end("[a-[:alpha:]]", 0), 12);
        assert_eq!(class_end("[[:alpha:]]x", 0), 11);
        // A second "-" ends the range state, so a following
        // POSIX class is consumed whole.
        assert_eq!(class_end("[a--[:alpha:]]", 0), 14);
        // A POSIX sequence is consumed only with its closing
        // ":]": a colon followed by anything else leaves the
        // "[" a class member.
        assert_eq!(posix_class_consumed_end("[:alpha:]]", 0), Some(9));
        assert_eq!(posix_class_consumed_end("[:alpha:x]", 0), None);
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::os::unix::fs::symlink;

        #[test]
        fn symlink_file_escaping_the_root_is_rejected() {
            let parent = tempfile::tempdir().unwrap();
            write(parent.path(), "outside/secret.rpm", b"secret");
            write(parent.path(), "root/RPMS/a.rpm", b"abc");
            symlink(
                parent.path().join("outside/secret.rpm"),
                parent.path().join("root/RPMS/evil.rpm"),
            )
            .unwrap();
            let err = collect(
                &parent.path().join("root"),
                "demo",
                &[spec("rpm", "RPMS/*.rpm")],
                &Metrics::new(),
            )
            .unwrap_err();
            assert!(matches!(err, ArtifactError::SymlinkEscape { .. }), "{err}");
        }

        #[test]
        fn symlink_file_inside_the_root_is_collected() {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "RPMS/real.rpm", b"abc");
            symlink("real.rpm", dir.path().join("RPMS/link.rpm")).unwrap();
            let manifest = collect_ok(dir.path(), &[spec("rpm", "RPMS/*.rpm")]);
            assert_eq!(paths(&manifest), ["RPMS/link.rpm", "RPMS/real.rpm"]);
            assert_eq!(manifest.artifacts[0].sha256, manifest.artifacts[1].sha256);
        }

        #[test]
        fn mutants_symlink_only_match_satisfies_required_spec() {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "real/target.txt", b"abc");
            std::fs::create_dir_all(dir.path().join("RPMS")).unwrap();
            symlink("../real/target.txt", dir.path().join("RPMS/link.rpm")).unwrap();
            let manifest = collect_ok(dir.path(), &[spec("rpm", "RPMS/*.rpm")]);
            assert_eq!(paths(&manifest), ["RPMS/link.rpm"]);
        }

        #[test]
        fn symlinked_directory_is_never_traversed() {
            let parent = tempfile::tempdir().unwrap();
            write(parent.path(), "outside/secret.rpm", b"secret");
            write(parent.path(), "root/RPMS/a.rpm", b"abc");
            symlink(
                parent.path().join("outside"),
                parent.path().join("root/RPMS/link"),
            )
            .unwrap();
            // A glob that can match under the link fails loudly.
            let err = collect(
                &parent.path().join("root"),
                "demo",
                &[spec("rpm", "RPMS/**/*.rpm")],
                &Metrics::new(),
            )
            .unwrap_err();
            assert!(matches!(err, ArtifactError::SymlinkEscape { .. }), "{err}");
            // A glob confined to RPMS itself never reaches the link.
            let manifest = collect_ok(&parent.path().join("root"), &[spec("rpm", "RPMS/*.rpm")]);
            assert_eq!(paths(&manifest), ["RPMS/a.rpm"]);
        }

        #[test]
        fn internal_symlinked_directory_fails_when_relevant() {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "real/a.rpm", b"abc");
            symlink("real", dir.path().join("link")).unwrap();
            let err = collect(
                dir.path(),
                "demo",
                &[spec("rpm", "link/*.rpm")],
                &Metrics::new(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ArtifactError::SymlinkDirectory { .. }),
                "{err}"
            );
        }

        #[test]
        fn broken_symlink_matching_a_glob_fails() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("RPMS")).unwrap();
            symlink("missing.rpm", dir.path().join("RPMS/broken.rpm")).unwrap();
            let err = collect(
                dir.path(),
                "demo",
                &[spec("rpm", "RPMS/*.rpm")],
                &Metrics::new(),
            )
            .unwrap_err();
            assert!(matches!(err, ArtifactError::Io { .. }), "{err}");
        }

        #[test]
        fn unrelated_symlinks_are_ignored() {
            let parent = tempfile::tempdir().unwrap();
            write(parent.path(), "outside/secret.txt", b"secret");
            write(parent.path(), "root/RPMS/a.rpm", b"abc");
            symlink(
                parent.path().join("outside"),
                parent.path().join("root/evil"),
            )
            .unwrap();
            symlink(
                parent.path().join("outside/secret.txt"),
                parent.path().join("root/evil.txt"),
            )
            .unwrap();
            let manifest = collect_ok(&parent.path().join("root"), &[spec("rpm", "RPMS/*.rpm")]);
            assert_eq!(paths(&manifest), ["RPMS/a.rpm"]);
        }

        #[test]
        fn fifo_matching_a_glob_is_rejected() {
            let dir = tempfile::tempdir().unwrap();
            let fifo = dir.path().join("pipe.pkg");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap();
            assert!(status.success());
            let err =
                collect(dir.path(), "demo", &[spec("pkg", "*.pkg")], &Metrics::new()).unwrap_err();
            assert!(
                matches!(err, ArtifactError::UnsupportedFileType { .. }),
                "{err}"
            );
        }

        #[test]
        fn root_may_be_a_symlink_to_the_build_root() {
            let parent = tempfile::tempdir().unwrap();
            write(parent.path(), "root/RPMS/a.rpm", b"abc");
            symlink(parent.path().join("root"), parent.path().join("link")).unwrap();
            let manifest = collect_ok(&parent.path().join("link"), &[spec("rpm", "RPMS/*.rpm")]);
            assert_eq!(paths(&manifest), ["RPMS/a.rpm"]);
        }

        #[test]
        fn alternate_spec_ignores_unrelated_escaping_symlink() {
            let parent = tempfile::tempdir().unwrap();
            write(parent.path(), "outside/secret.txt", b"secret");
            write(parent.path(), "root/RPMS/a.rpm", b"a");
            write(parent.path(), "root/SRPMS/b.rpm", b"b");
            symlink(
                parent.path().join("outside"),
                parent.path().join("root/evil"),
            )
            .unwrap();
            symlink("missing", parent.path().join("root/broken")).unwrap();
            let manifest = collect_ok(
                &parent.path().join("root"),
                &[spec("rpm", "{RPMS,SRPMS}/*.rpm")],
            );
            assert_eq!(paths(&manifest), ["RPMS/a.rpm", "SRPMS/b.rpm"]);
        }

        #[test]
        fn alternate_double_star_ignores_unrelated_escaping_symlink() {
            let parent = tempfile::tempdir().unwrap();
            write(parent.path(), "outside/secret.txt", b"secret");
            write(parent.path(), "root/x.rpm", b"x");
            write(parent.path(), "root/a/x.rpm", b"x");
            write(parent.path(), "root/x/b.rpm", b"x");
            std::fs::create_dir_all(parent.path().join("root/deep/deeper")).unwrap();
            symlink(
                parent.path().join("outside"),
                parent.path().join("root/deep/deeper/evil"),
            )
            .unwrap();
            for (pattern, expected) in [
                ("{**}", vec!["x.rpm"]),
                ("{**,x}/*.rpm", vec!["a/x.rpm", "x/b.rpm"]),
                ("*{*}/*.rpm", vec!["a/x.rpm", "x/b.rpm"]),
            ] {
                let manifest = collect_ok(&parent.path().join("root"), &[spec("rpm", pattern)]);
                assert_eq!(paths(&manifest), expected, "pattern {pattern:?}");
            }
            let err = collect(
                &parent.path().join("root"),
                "demo",
                &[spec("rpm", "**/*.rpm")],
                &Metrics::new(),
            )
            .unwrap_err();
            assert!(matches!(err, ArtifactError::SymlinkEscape { .. }), "{err}");

            let parent = tempfile::tempdir().unwrap();
            write(parent.path(), "outside/secret.txt", b"secret");
            write(parent.path(), "root/x.rpm", b"x");
            symlink(
                parent.path().join("outside/secret.txt"),
                parent.path().join("root/evil.rpm"),
            )
            .unwrap();
            let err = collect(
                &parent.path().join("root"),
                "demo",
                &[spec("rpm", "{**}")],
                &Metrics::new(),
            )
            .unwrap_err();
            assert!(matches!(err, ArtifactError::SymlinkEscape { .. }), "{err}");
        }

        #[test]
        fn alternate_double_star_ignores_unreadable_deep_directory() {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "a/x.rpm", b"x");
            write(dir.path(), "deep/deeper/b.txt", b"b");
            let deeper = dir.path().join("deep/deeper");
            std::fs::set_permissions(&deeper, std::fs::Permissions::from_mode(0o000)).unwrap();
            let result = collect(
                dir.path(),
                "demo",
                &[spec("rpm", "{**,x}/*.rpm")],
                &Metrics::new(),
            );
            std::fs::set_permissions(&deeper, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(paths(&result.unwrap()), ["a/x.rpm"]);
        }

        #[test]
        fn unreadable_pruned_directory_is_ignored_relevant_one_fails() {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "RPMS/a.rpm", b"abc");
            write(dir.path(), "OTHER/b.txt", b"b");
            let other = dir.path().join("OTHER");
            std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o000)).unwrap();
            let manifest = collect_ok(dir.path(), &[spec("rpm", "RPMS/*.rpm")]);
            assert_eq!(paths(&manifest), ["RPMS/a.rpm"]);
            std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o755)).unwrap();
            let rpms = dir.path().join("RPMS");
            std::fs::set_permissions(&rpms, std::fs::Permissions::from_mode(0o000)).unwrap();
            let err = collect(
                dir.path(),
                "demo",
                &[spec("rpm", "RPMS/*.rpm")],
                &Metrics::new(),
            )
            .unwrap_err();
            std::fs::set_permissions(&rpms, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(err, ArtifactError::Io { .. }), "{err}");
        }

        #[test]
        fn reproducible_rewrite_with_clamped_mtime_counts_fresh() {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "OTHER/pkg.deb", b"same-bytes");
            let clamped = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            let file = std::fs::File::options()
                .write(true)
                .open(dir.path().join("OTHER/pkg.deb"))
                .unwrap();
            file.set_modified(clamped).unwrap();
            drop(file);
            let specs = [spec("deb", "OTHER/*.deb")];
            let snapshot = snapshot_artifacts(dir.path(), &specs);
            // Rewrite in place with identical bytes and clamp the
            // mtime back: path, size, hash, mtime, and inode all
            // match the snapshot, yet the artifact was produced.
            // Repeat until the change time actually moves, so
            // the test does not assume a filesystem granularity
            // finer than one fixed sleep; the bound is generous
            // against a one-second tick.
            use std::os::unix::fs::MetadataExt;
            let changed = |path: &Path| {
                let metadata = std::fs::metadata(path).unwrap();
                (metadata.ctime(), metadata.ctime_nsec())
            };
            let path = dir.path().join("OTHER/pkg.deb");
            let before = changed(&path);
            for _ in 0..500 {
                std::thread::sleep(std::time::Duration::from_millis(2));
                std::fs::write(&path, b"same-bytes").unwrap();
                let file = std::fs::File::options().write(true).open(&path).unwrap();
                file.set_modified(clamped).unwrap();
                drop(file);
                if changed(&path) != before {
                    break;
                }
            }
            assert_ne!(changed(&path), before, "change time never moved");
            let (manifest, error) =
                collect_partial_fresh(dir.path(), "demo", &specs, &Metrics::new(), &snapshot);
            assert!(error.is_none(), "{error:?}");
            assert_eq!(paths(&manifest), ["OTHER/pkg.deb"]);
        }

        #[test]
        fn snapshot_walk_failure_invalidates_freshness() {
            let dir = tempfile::tempdir().unwrap();
            // The dangling matched link sorts first, so the
            // snapshot walk fails before reaching the pre-existing
            // artifact; a partial snapshot must not let that
            // artifact count as freshly produced once the link is
            // gone.
            symlink("missing.rpm", dir.path().join("a.rpm")).unwrap();
            write(dir.path(), "z.rpm", b"stale");
            let specs = [spec("rpm", "*.rpm")];
            let snapshot = snapshot_artifacts(dir.path(), &specs);
            std::fs::remove_file(dir.path().join("a.rpm")).unwrap();
            let (manifest, error) =
                collect_partial_fresh(dir.path(), "demo", &specs, &Metrics::new(), &snapshot);
            let error = error.expect("incomplete snapshot must refuse fresh collection");
            assert!(error.to_string().contains("snapshot"), "{error}");
            assert!(manifest.artifacts.is_empty());
        }

        #[test]
        fn snapshot_missing_root_is_valid_empty() {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            let specs = [spec("rpm", "*.rpm")];
            let snapshot = snapshot_artifacts(&root, &specs);
            write(&root, "a.rpm", b"fresh");
            let (manifest, error) =
                collect_partial_fresh(&root, "demo", &specs, &Metrics::new(), &snapshot);
            assert!(error.is_none(), "{error:?}");
            assert_eq!(paths(&manifest), ["a.rpm"]);
        }

        #[test]
        fn recursive_spec_ignores_ordinary_root_symlinks() {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "usr/lib/a.rpm", b"abc");
            write(dir.path(), "usr/bin/tool", b"tool");
            symlink("lib", dir.path().join("usr/lib64")).unwrap();
            symlink("usr/bin", dir.path().join("bin")).unwrap();
            symlink("/usr/bin", dir.path().join("sbin")).unwrap();
            std::fs::create_dir_all(dir.path().join("etc")).unwrap();
            symlink("/run/resolv.conf", dir.path().join("etc/resolv.conf")).unwrap();
            symlink("/etc/hosts", dir.path().join("etc/hosts-link")).unwrap();
            let manifest = collect_ok(dir.path(), &[spec("rpm", "**/*.rpm")]);
            assert_eq!(paths(&manifest), ["usr/lib/a.rpm"]);
            // A spec that can only match through the link still
            // fails: those artifacts would be missed silently.
            let err = collect(
                dir.path(),
                "demo",
                &[spec("rpm", "usr/lib64/*.rpm")],
                &Metrics::new(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ArtifactError::SymlinkDirectory { .. }),
                "{err}"
            );
        }

        #[test]
        fn absolute_symlink_judged_in_root_terms_when_host_target_dangling() {
            // bin -> /opt/pkg/bin names the root's own
            // opt/pkg/bin inside the build root, whatever the
            // host has at /opt/pkg/bin. A descendant there that
            // only the link spelling would collect is missed
            // silently if the host-dangling target is ignored
            // before the in-root target is judged.
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "opt/pkg/bin/x.rpm", b"x");
            symlink("/opt/pkg/bin", dir.path().join("bin")).unwrap();
            let err = collect(
                dir.path(),
                "demo",
                &[spec("rpm", "bin/*.rpm").optional()],
                &Metrics::new(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ArtifactError::SymlinkDirectory { .. }),
                "{err}"
            );
            // Covered in root terms: the same descendant
            // collects through its real path, so the link is
            // ordinary and ignored.
            let manifest = collect_ok(
                dir.path(),
                &[
                    spec("rpm", "bin/*.rpm").optional(),
                    spec("rpm", "opt/pkg/bin/*.rpm"),
                ],
            );
            assert_eq!(paths(&manifest), ["opt/pkg/bin/x.rpm"]);
        }

        #[test]
        fn absolute_symlink_to_in_root_file_ignores_host_directory() {
            // The link names a host directory, but in root
            // terms the same spelling is a plain file: no
            // descendant can hide below it inside the build
            // root, so the host directory does not make it
            // an escape. A looping link likewise dangles in
            // root terms and is ignored.
            let parent = tempfile::tempdir().unwrap();
            write(parent.path(), "outside/secret.txt", b"secret");
            write(parent.path(), "root/RPMS/a.rpm", b"abc");
            let in_root_file = parent
                .path()
                .join("root")
                .join(parent.path().strip_prefix("/").unwrap())
                .join("outside");
            std::fs::create_dir_all(in_root_file.parent().unwrap()).unwrap();
            std::fs::write(&in_root_file, b"file").unwrap();
            symlink(
                parent.path().join("outside"),
                parent.path().join("root/bin"),
            )
            .unwrap();
            symlink("loop", parent.path().join("root/loop")).unwrap();
            let manifest = collect_ok(
                &parent.path().join("root"),
                &[
                    spec("rpm", "RPMS/*.rpm"),
                    spec("rpm", "bin/*.rpm").optional(),
                    spec("rpm", "loop/*.rpm").optional(),
                ],
            );
            assert_eq!(paths(&manifest), ["RPMS/a.rpm"]);
        }

        #[test]
        fn nested_absolute_symlink_resolves_in_root_terms() {
            // bin -> /opt/pkg/bin with opt -> /srv inside
            // the root names the root's own srv/pkg/bin.
            // Host canonicalization follows opt out of the
            // root and judges the host path instead —
            // dangling here, an escape where the host keeps
            // a directory there — missing that the in-root
            // descendant collects only through the link
            // spelling. The relative spelling of the same
            // link judges identically.
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "srv/pkg/bin/x.rpm", b"x");
            symlink("/srv", dir.path().join("opt")).unwrap();
            symlink("/opt/pkg/bin", dir.path().join("bin")).unwrap();
            symlink("opt/pkg/bin", dir.path().join("bin2")).unwrap();
            for pattern in ["bin/*.rpm", "bin2/*.rpm"] {
                let err = collect(
                    dir.path(),
                    "demo",
                    &[spec("rpm", pattern).optional()],
                    &Metrics::new(),
                )
                .unwrap_err();
                assert!(
                    matches!(err, ArtifactError::SymlinkDirectory { .. }),
                    "{pattern}: {err}"
                );
            }
            // Covered in root terms: the descendant
            // collects through its real path.
            let manifest = collect_ok(
                dir.path(),
                &[
                    spec("rpm", "bin/*.rpm").optional(),
                    spec("rpm", "srv/pkg/bin/*.rpm"),
                ],
            );
            assert_eq!(paths(&manifest), ["srv/pkg/bin/x.rpm"]);
        }

        #[test]
        fn prefix_keys_keep_kind_and_required_identity() {
            // The descendant through the link would collect as
            // optional rpm; the real path collects it as
            // required deb. Pooling remaining-pattern keys
            // across specs loses that identity and ignores the
            // link although the rpm-kind descendant is never
            // collected as rpm.
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "b/x.rpm", b"x");
            symlink("b", dir.path().join("a")).unwrap();
            let err = collect(
                dir.path(),
                "demo",
                &[spec("rpm", "a/*.rpm").optional(), spec("deb", "b/*.rpm")],
                &Metrics::new(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ArtifactError::SymlinkDirectory { .. }),
                "{err}"
            );
        }

        #[test]
        fn matcher_double_star_key_differs_from_recursive() {
            // A Matcher segment spelled `**` (from `{**}`)
            // matches one segment; Recursive `**` matches any
            // depth. Keying both as the string "**" lets the
            // one-segment real path cover the recursive link
            // spelling, silently missing deep descendants.
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "b/x", b"x");
            symlink("b", dir.path().join("a")).unwrap();
            let err = collect(
                dir.path(),
                "demo",
                &[
                    spec("rpm", "a/**").optional(),
                    spec("rpm", "b/{**}").optional(),
                ],
                &Metrics::new(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ArtifactError::SymlinkDirectory { .. }),
                "{err}"
            );
        }

        #[test]
        fn single_char_class_key_covers_literal_spelling() {
            // `[x].rpm` and `x.rpm` are the same remaining
            // pattern; the real path collecting the descendant
            // under the literal spelling covers the link.
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "b/x.rpm", b"x");
            symlink("b", dir.path().join("a")).unwrap();
            let manifest = collect_ok(
                dir.path(),
                &[
                    spec("rpm", "a/[x].rpm").optional(),
                    spec("rpm", "b/x.rpm").optional(),
                ],
            );
            assert_eq!(paths(&manifest), ["b/x.rpm"]);
        }

        #[test]
        fn snapshot_root_under_a_file_is_valid_empty() {
            // No pre-existing artifact can hide below a root
            // that is not a directory yet, whether the root
            // itself is a file or sits under one; the snapshot
            // is valid-empty and the post-build collection
            // judges the root it finds then.
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "blocker", b"x");
            let root = dir.path().join("blocker/sub");
            let specs = [spec("rpm", "*.rpm")];
            let snapshot = snapshot_artifacts(&root, &specs);
            std::fs::remove_file(dir.path().join("blocker")).unwrap();
            write(&root, "a.rpm", b"fresh");
            let (manifest, error) =
                collect_partial_fresh(&root, "demo", &specs, &Metrics::new(), &snapshot);
            assert!(error.is_none(), "{error:?}");
            assert_eq!(paths(&manifest), ["a.rpm"]);
        }

        #[test]
        fn snapshot_invalid_names_recipe_shaped_cause() {
            // A relevant escaping symlink in the reused root
            // invalidates the snapshot; fresh collection
            // refuses with the recipe shape named, not as an
            // engine inability to walk.
            let parent = tempfile::tempdir().unwrap();
            write(parent.path(), "outside/secret.rpm", b"secret");
            write(parent.path(), "root/RPMS/a.rpm", b"abc");
            symlink(
                parent.path().join("outside"),
                parent.path().join("root/link"),
            )
            .unwrap();
            let root = parent.path().join("root");
            let specs = [spec("rpm", "link/*.rpm").optional()];
            let snapshot = snapshot_artifacts(&root, &specs);
            std::fs::remove_file(root.join("link")).unwrap();
            let (manifest, error) =
                collect_partial_fresh(&root, "demo", &specs, &Metrics::new(), &snapshot);
            assert!(manifest.artifacts.is_empty());
            assert!(
                matches!(
                    error,
                    Some(ArtifactError::SnapshotInvalid { recipe: true, .. })
                ),
                "{error:?}"
            );
        }

        #[test]
        fn snapshot_unreadable_root_invalidates_not_empty() {
            // An unreadable root may hide pre-existing
            // artifacts, unlike a missing or not-a-directory
            // root: the snapshot invalidates (engine-shaped)
            // and fresh collection refuses.
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "root/a.rpm", b"stale");
            let root = dir.path().join("root");
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o000)).unwrap();
            let specs = [spec("rpm", "*.rpm")];
            let snapshot = snapshot_artifacts(&root, &specs);
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
            let (manifest, error) =
                collect_partial_fresh(&root, "demo", &specs, &Metrics::new(), &snapshot);
            assert!(manifest.artifacts.is_empty());
            assert!(
                matches!(
                    error,
                    Some(ArtifactError::SnapshotInvalid { recipe: false, .. })
                ),
                "{error:?}"
            );
        }

        #[test]
        fn symlink_target_permission_error_is_not_dangling() {
            // A target that cannot be canonicalized for
            // permission reasons may hide a descendant; only a
            // genuinely absent or looping target is dangling
            // and ignorable.
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "b/c/x.rpm", b"x");
            symlink("b/c", dir.path().join("a")).unwrap();
            let target = dir.path().join("b");
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o000)).unwrap();
            let result = collect(
                dir.path(),
                "demo",
                &[spec("rpm", "a/*.rpm")],
                &Metrics::new(),
            );
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
            let err = result.unwrap_err();
            assert!(matches!(err, ArtifactError::Io { .. }), "{err}");
        }

        #[test]
        fn metadata_only_touch_counts_as_produced() {
            // The ctime generation marker cannot tell a
            // metadata-only touch (chmod, chown, xattr) from a
            // rewrite: either counts as produced. That is the
            // bound of the freshness identity, pinned here so
            // it stays a stated property, not a surprise.
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "OTHER/pkg.deb", b"same");
            let specs = [spec("deb", "OTHER/*.deb")];
            let snapshot = snapshot_artifacts(dir.path(), &specs);
            std::thread::sleep(std::time::Duration::from_millis(2));
            std::fs::set_permissions(
                dir.path().join("OTHER/pkg.deb"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let (manifest, error) =
                collect_partial_fresh(dir.path(), "demo", &specs, &Metrics::new(), &snapshot);
            assert!(error.is_none(), "{error:?}");
            assert_eq!(paths(&manifest), ["OTHER/pkg.deb"]);
        }

        // APFS rejects non-UTF-8 names at creation, so this case
        // only exists on Linux filesystems.
        #[cfg(target_os = "linux")]
        #[test]
        fn non_utf8_matched_path_is_rejected() {
            use std::os::unix::ffi::OsStrExt;
            let dir = tempfile::tempdir().unwrap();
            let name = OsStr::from_bytes(b"bad-\xff.pkg");
            std::fs::write(dir.path().join(name), b"abc").unwrap();
            let err =
                collect(dir.path(), "demo", &[spec("pkg", "*.pkg")], &Metrics::new()).unwrap_err();
            assert!(matches!(err, ArtifactError::NonUtf8Path { .. }), "{err}");
        }
    }
}
