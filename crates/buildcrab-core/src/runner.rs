//! Container runner: root preparation and podman/docker invocation.
//!
//! The prepared root is a host directory bind-mounted into the
//! container at a fixed mount point. Host `proc`, `sys`, `dev/pts`
//! and shared memory are never bind-mounted in: the root's
//! `dev/pts` is a fresh devpts and its shared-memory directory a
//! private tmpfs, and `proc`/`sys` stay empty directories, so a
//! build cannot see host processes or host shared memory. A
//! read-only image rootfs still gets bounded tmpfs scratch at
//! the standard temp, runtime, and shared-memory directories
//! on both engines, so tools using default temp paths work
//! without a host-sized tmpfs. Root
//! preparation itself creates only directories, engine-owned
//! files, and the build user/group entries inside the root; it never
//! mounts anything, never follows a symlink inside the root, and
//! never writes a hardlinked file inside the root.
//! Commands are typed argv throughout: no shell is involved in
//! constructing or executing an invocation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::Stage;
use crate::backend::BuildCommand;
use crate::install::{
    BoundedStepOutput, CapturePreparation, ExecutorError, Step, StepExecutor, StepOutcome,
    expand_step_argv_globs, normalize_step_tar_xattrs, prepare_output_capture, run_typed_step,
    step_combination_refusal, typed_step_env,
};
use crate::metrics::{Metrics, stage_metric};

/// Absolute POSIX path inside the container or the prepared root.
/// Kept as a string so construction is identical on every host OS.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PosixPath(String);

impl PosixPath {
    pub fn new(path: impl Into<String>) -> Result<Self, RunnerError> {
        let path = path.into();
        let invalid = |reason: &str| RunnerError::InvalidPosixPath {
            path: path.clone(),
            reason: reason.to_owned(),
        };
        if !path.starts_with('/') {
            return Err(invalid("path must be absolute"));
        }
        if path.chars().any(|c| c == ':' || c.is_control()) {
            return Err(invalid("path must not contain ':' or control characters"));
        }
        if path.len() > 1 && path.ends_with('/') {
            return Err(invalid("path must not end with '/'"));
        }
        for component in path[1..].split('/') {
            if path.len() > 1 && component.is_empty() {
                return Err(invalid("path must not contain empty components"));
            }
            if component == "." || component == ".." {
                return Err(invalid("path must not contain '.' or '..' components"));
            }
        }
        Ok(Self(path))
    }

    /// The root itself (`/`).
    pub fn root() -> Self {
        Self("/".to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Path relative to the root, without the leading `/`.
    pub fn relative(&self) -> &str {
        self.0.strip_prefix('/').unwrap_or(&self.0)
    }

    /// Append one path component.
    pub fn join(&self, component: &str) -> Result<Self, RunnerError> {
        if component.is_empty()
            || component.contains('/')
            || component == "."
            || component == ".."
            || component.chars().any(|c| c == ':' || c.is_control())
        {
            return Err(RunnerError::InvalidPosixPath {
                path: component.to_owned(),
                reason: "join component must be a single name".to_owned(),
            });
        }
        if self.0 == "/" {
            Self::new(format!("/{component}"))
        } else {
            Self::new(format!("{}/{component}", self.0))
        }
    }

    /// Append another absolute path below this one.
    pub fn join_path(&self, other: &PosixPath) -> Self {
        if other.0 == "/" {
            self.clone()
        } else if self.0 == "/" {
            other.clone()
        } else {
            Self(format!("{}{}", self.0, other.0))
        }
    }
}

impl std::fmt::Display for PosixPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Text a plan step carries in argv or environment: literal
/// segments and root-relative paths. A root-relative path names
/// a directory inside the prepared root (`/OTHER`,
/// `/home/.config/abuild`); the executor resolves it against
/// the root as the step sees it — the container mount point, or
/// the prepared root directory itself for in-root execution —
/// never against the host path the layout was planned with, so
/// key generation, signing, and artifact collection name the
/// same tree when host root and mount point differ. Literal
/// text is caller/backend data in the executor namespace and
/// passes through unchanged.
///
/// A resolved root path must be expansion-safe
/// ([`expansion_safe_path`]): downstream tools shell-split,
/// source, glob, or macro-expand values carrying it (`abuild`
/// expands `$APK` unquoted, rpm expands the `_topdir` macro
/// body and into spec shell sections), so an executor refuses
/// an unsafe resolved prefix — a custom mount point or
/// prepared root directory the plan never saw — before
/// running the step, instead of rewriting the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepText {
    segments: Vec<StepTextSegment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StepTextSegment {
    Literal(String),
    RootPath(PosixPath),
    /// A root-relative path pattern whose final component
    /// carries glob characters; the executor expands it
    /// against the prepared root before spawning (see
    /// [`StepText::root_glob`]).
    RootGlob(PosixPath),
}

impl StepText {
    /// Literal text, passed through unchanged.
    pub fn literal(text: impl Into<String>) -> Self {
        Self {
            segments: vec![StepTextSegment::Literal(text.into())],
        }
    }

    /// A path inside the prepared root, resolved by the
    /// executor at run time.
    pub fn root_path(path: PosixPath) -> Self {
        Self {
            segments: vec![StepTextSegment::RootPath(path)],
        }
    }

    /// A root-relative path pattern the executor expands
    /// against the prepared root before spawning: the final
    /// component carries glob characters (`*`, `?`, `[...]`)
    /// and every earlier component is a plain directory
    /// name. Expansion is typed argv, never a shell: matches
    /// sort bytewise and each becomes one argument rendered
    /// against the executor prefix, and an unmatched pattern
    /// stays one literal argument so the program itself
    /// fails naming it. A pattern with glob characters in a
    /// directory component, or none in the final component,
    /// refuses here instead of expanding differently than
    /// declared.
    pub fn root_glob(pattern: PosixPath) -> Result<Self, RunnerError> {
        let (parent, leaf) = pattern
            .as_str()
            .rsplit_once('/')
            .expect("a PosixPath is absolute");
        let glob = |text: &str| text.contains(['*', '?', '[']);
        if parent.split('/').any(glob) || !glob(leaf) {
            return Err(RunnerError::InvalidPosixPath {
                path: pattern.to_string(),
                reason: "glob characters belong in the final component only".to_owned(),
            });
        }
        Ok(Self {
            segments: vec![StepTextSegment::RootGlob(pattern)],
        })
    }

    /// Whether this value is a root glob pattern.
    pub fn is_root_glob(&self) -> bool {
        matches!(self.segments.as_slice(), [StepTextSegment::RootGlob(_)])
    }

    /// Expand this value to argv entries against
    /// `root_prefix`, resolving a root glob against the
    /// prepared root at `host_root` as the executor sees it
    /// on the host. Every other value expands to exactly its
    /// [`StepText::resolve_checked`] rendering. A glob whose
    /// directory is absent or matches nothing stays literal;
    /// a symlinked or non-directory component below the root
    /// refuses, so expansion never lists a tree outside the
    /// root the step will see.
    pub fn expand(&self, root_prefix: &str, host_root: &Path) -> Result<Vec<String>, RunnerError> {
        let [StepTextSegment::RootGlob(pattern)] = self.segments.as_slice() else {
            return Ok(vec![self.resolve_checked(root_prefix)?]);
        };
        // The prefix check every root path gets; the pattern
        // itself carries glob characters deliberately.
        self.resolve_checked(root_prefix)?;
        let (parent, leaf) = pattern
            .as_str()
            .rsplit_once('/')
            .expect("a PosixPath is absolute");
        let mut directory = host_root.to_owned();
        for component in parent.split('/').filter(|part| !part.is_empty()) {
            directory.push(component);
            match std::fs::symlink_metadata(&directory) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(RunnerError::Unsupported(format!(
                        "root glob {pattern} crosses symlinked component {component:?}; \
                         refusing to expand outside the prepared root"
                    )));
                }
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => {
                    return Err(RunnerError::Unsupported(format!(
                        "root glob {pattern} crosses non-directory component \
                         {component:?}; refusing"
                    )));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(vec![self.resolve(root_prefix)]);
                }
                Err(error) => {
                    return Err(RunnerError::Unsupported(format!(
                        "root glob {pattern} directory cannot be judged: {error}"
                    )));
                }
            }
        }
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(vec![self.resolve(root_prefix)]);
            }
            Err(error) => {
                return Err(RunnerError::Unsupported(format!(
                    "root glob {pattern} directory cannot be listed: {error}"
                )));
            }
        };
        let mut names: Vec<String> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                RunnerError::Unsupported(format!(
                    "root glob {pattern} directory cannot be listed: {error}"
                ))
            })?;
            // Filter by the native name first: an
            // unrelated non-UTF-8 filename must not fail
            // the expansion; only a match that cannot be
            // represented refuses.
            let file_name = entry.file_name();
            match file_name.to_str() {
                Some(name) => {
                    if glob_match(leaf, name) {
                        names.push(name.to_owned());
                    }
                }
                None => {
                    if glob_match(leaf, &file_name.to_string_lossy()) {
                        return Err(RunnerError::Unsupported(format!(
                            "root glob {pattern} matches a non-UTF-8 name; refusing"
                        )));
                    }
                }
            }
        }
        if names.is_empty() {
            return Ok(vec![self.resolve(root_prefix)]);
        }
        names.sort();
        let prefix = root_prefix.strip_suffix('/').unwrap_or(root_prefix);
        Ok(names
            .into_iter()
            .map(|name| format!("{prefix}{parent}/{name}"))
            .collect())
    }

    /// Literal text followed by a root-relative path, for values
    /// that embed a path (`apk --keys-dir <dir>`,
    /// `_topdir <dir>`).
    pub fn literal_then_root_path(literal: impl Into<String>, path: PosixPath) -> Self {
        Self {
            segments: vec![
                StepTextSegment::Literal(literal.into()),
                StepTextSegment::RootPath(path),
            ],
        }
    }

    /// Render against `root_prefix`: the root as the step sees
    /// it, without a trailing slash (`/buildroot` in a
    /// container, the prepared root directory in-root). An
    /// empty prefix renders the root-relative form itself.
    /// Rendering only; executors resolve through
    /// [`StepText::resolve_checked`].
    pub fn resolve(&self, root_prefix: &str) -> String {
        let prefix = root_prefix.strip_suffix('/').unwrap_or(root_prefix);
        let mut rendered = String::new();
        for segment in &self.segments {
            match segment {
                StepTextSegment::Literal(text) => rendered.push_str(text),
                StepTextSegment::RootPath(path) | StepTextSegment::RootGlob(path) => {
                    if path.as_str() == "/" {
                        rendered.push_str(if prefix.is_empty() { "/" } else { prefix });
                    } else {
                        rendered.push_str(prefix);
                        rendered.push_str(path.as_str());
                    }
                }
            }
        }
        rendered
    }

    /// Render against `root_prefix`, refusing a resolved root
    /// path that is not expansion-safe, and refusing a
    /// root-relative path under a prefix that is not absolute:
    /// a relative prefix resolves against the step workdir and
    /// an empty one at the filesystem root, neither of which
    /// names the prepared root. Literal segments pass through:
    /// only the substituted path is checked, so
    /// `apk --keys-dir <dir>` keeps its separating space while
    /// a mount point or root directory carrying whitespace or
    /// shell, glob, or macro characters refuses before the
    /// step runs.
    pub fn resolve_checked(&self, root_prefix: &str) -> Result<String, RunnerError> {
        let prefix = root_prefix.strip_suffix('/').unwrap_or(root_prefix);
        for segment in &self.segments {
            if let StepTextSegment::RootPath(path) | StepTextSegment::RootGlob(path) = segment {
                if !root_prefix.starts_with('/') {
                    return Err(RunnerError::NonAbsoluteRootPrefix(root_prefix.to_owned()));
                }
                let resolved = if path.as_str() == "/" {
                    if prefix.is_empty() { "/" } else { prefix }.to_owned()
                } else {
                    format!("{prefix}{path}")
                };
                // A glob pattern carries glob characters
                // deliberately; only the substituted prefix
                // must be expansion-safe there.
                let judged = if matches!(segment, StepTextSegment::RootGlob(_)) {
                    prefix
                } else {
                    &resolved
                };
                if !expansion_safe_path(judged) {
                    return Err(RunnerError::ExpansionUnsafeRootPath(resolved));
                }
            }
        }
        Ok(self.resolve(root_prefix))
    }

    /// Whether this value carries a root-relative path the
    /// executor must resolve.
    pub fn has_root_path(&self) -> bool {
        self.segments.iter().any(|segment| {
            matches!(
                segment,
                StepTextSegment::RootPath(_) | StepTextSegment::RootGlob(_)
            )
        })
    }

    /// The literal text, when this value carries no
    /// root-relative path.
    pub fn as_literal(&self) -> Option<&str> {
        match self.segments.as_slice() {
            [StepTextSegment::Literal(text)] => Some(text),
            _ => None,
        }
    }

    /// Whether the root-relative rendering contains `needle`.
    pub fn contains(&self, needle: &str) -> bool {
        self.resolve("").contains(needle)
    }
}

impl From<String> for StepText {
    fn from(text: String) -> Self {
        Self::literal(text)
    }
}

impl From<&str> for StepText {
    fn from(text: &str) -> Self {
        Self::literal(text)
    }
}

impl PartialEq<str> for StepText {
    fn eq(&self, other: &str) -> bool {
        self.resolve("") == other
    }
}

impl PartialEq<&str> for StepText {
    fn eq(&self, other: &&str) -> bool {
        self.resolve("") == *other
    }
}

impl std::fmt::Display for StepText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.resolve(""))
    }
}

/// Shell-pattern match for one path component: `*` and `?`
/// never match a leading dot the pattern does not spell,
/// `[...]` is a character class with ranges and `!`
/// negation, and a backslash quotes the next character. An
/// unterminated class matches literally, as the shell
/// leaves it.
fn glob_match(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    // Dynamic programming over (pattern, name) suffixes;
    // both are one file name, so the table stays tiny.
    let mut table = vec![vec![false; name.len() + 1]; pattern.len() + 1];
    table[pattern.len()][name.len()] = true;
    for pi in (0..pattern.len()).rev() {
        for ni in (0..=name.len()).rev() {
            table[pi][ni] = match pattern[pi] {
                '*' => table[pi + 1][ni] || (ni < name.len() && table[pi][ni + 1]),
                '?' => ni < name.len() && table[pi + 1][ni + 1],
                '\\' if pi + 1 < pattern.len() => {
                    ni < name.len() && pattern[pi + 1] == name[ni] && table[pi + 2][ni + 1]
                }
                '[' => match glob_class(&pattern[pi..]) {
                    Some((matched, consumed)) => {
                        ni < name.len() && matched(name[ni]) && table[pi + consumed][ni + 1]
                    }
                    None => ni < name.len() && name[ni] == '[' && table[pi + 1][ni + 1],
                },
                literal => ni < name.len() && literal == name[ni] && table[pi + 1][ni + 1],
            };
        }
    }
    table[0][0]
}

/// Parse a `[...]` class at the head of `pattern`: the
/// matcher and the pattern characters consumed, or `None`
/// for an unterminated class.
fn glob_class(pattern: &[char]) -> Option<(impl Fn(char) -> bool, usize)> {
    let mut index = 1;
    let negated = pattern.get(index) == Some(&'!');
    if negated {
        index += 1;
    }
    // A `]` first is a literal member, not the close.
    let start = index;
    if pattern.get(index) == Some(&']') {
        index += 1;
    }
    while index < pattern.len() && pattern[index] != ']' {
        index += 1;
    }
    if index >= pattern.len() || index == start {
        return None;
    }
    let members: Vec<char> = pattern[start..index].to_vec();
    Some((
        move |candidate: char| {
            let mut inside = false;
            let mut member = 0;
            while member < members.len() {
                if member + 2 < members.len() && members[member + 1] == '-' {
                    inside |= members[member] <= candidate && candidate <= members[member + 2];
                    member += 3;
                } else {
                    inside |= members[member] == candidate;
                    member += 1;
                }
            }
            inside != negated
        },
        index + 1,
    ))
}

/// The unprivileged user builds run as inside the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildUser {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PosixPath,
    pub shell: PosixPath,
}

impl BuildUser {
    pub fn new(
        name: impl Into<String>,
        uid: u32,
        gid: u32,
        home: PosixPath,
        shell: PosixPath,
    ) -> Result<Self, RunnerError> {
        let name = name.into();
        if !valid_user_name(&name) {
            return Err(RunnerError::InvalidUserName);
        }
        if uid == 0 || gid == 0 || uid == u32::MAX || gid == u32::MAX {
            return Err(RunnerError::InvalidUserId { uid, gid });
        }
        for (path, what) in [(&home, "home"), (&shell, "shell")] {
            if collides_engine_file(path) {
                return Err(RunnerError::InvalidPosixPath {
                    path: path.to_string(),
                    reason: format!(
                        "build user {what} must not be at or under an engine-owned file"
                    ),
                });
            }
        }
        let home_first = home.relative().split('/').next().unwrap_or("");
        if home.as_str() == "/" || matches!(home_first, "proc" | "sys" | "dev") {
            return Err(RunnerError::InvalidPosixPath {
                path: home.to_string(),
                reason: "build user home must be a directory inside the root".to_owned(),
            });
        }
        let shell_first = shell.relative().split('/').next().unwrap_or("");
        if shell.as_str() == "/" || matches!(shell_first, "proc" | "sys" | "dev") {
            return Err(RunnerError::InvalidPosixPath {
                path: shell.to_string(),
                reason: "build user shell must name a file inside the root".to_owned(),
            });
        }
        if path_at_or_under(&home, shell.as_str()) {
            return Err(RunnerError::InvalidPosixPath {
                path: home.to_string(),
                reason: "build user home must not be at or under the shell".to_owned(),
            });
        }
        for (path, what) in [(&home, "home"), (&shell, "shell")] {
            if path
                .as_str()
                .chars()
                .any(|c| c == ':' || c == '\\' || c.is_control())
            {
                return Err(RunnerError::InvalidPosixPath {
                    path: path.to_string(),
                    reason: format!(
                        "build user {what} must not contain ':', '\\' or control characters"
                    ),
                });
            }
        }
        Ok(Self {
            name,
            uid,
            gid,
            home,
            shell,
        })
    }

    /// The `abuild` user with a caller-chosen fixed uid/gid mapping.
    pub fn abuild(uid: u32, gid: u32) -> Result<Self, RunnerError> {
        Self::new(
            "abuild",
            uid,
            gid,
            PosixPath::new("/home/abuild")?,
            PosixPath::new("/bin/sh")?,
        )
    }
}

/// Engine-owned files inside the root; a home at or under one
/// would create a directory where the file belongs, and a shell
/// at or under one can never name a program.
const ENGINE_FILES: &[&str] = &["/etc/passwd", "/etc/group", "/etc/hostname", "/etc/hosts"];

fn path_at_or_under(path: &PosixPath, ancestor: &str) -> bool {
    path.as_str() == ancestor
        || path
            .as_str()
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn collides_engine_file(path: &PosixPath) -> bool {
    ENGINE_FILES.iter().any(|file| path_at_or_under(path, file))
}

fn valid_user_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// Directory layout of the prepared root. Legacy roots differ from
/// current ones in merged-`/usr`, the runtime directory, and where
/// shared memory lives; all three are data here, not assumptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootLayout {
    pub merged_usr: bool,
    pub runtime_dir: Option<PosixPath>,
    pub shm_dir: PosixPath,
}

impl RootLayout {
    pub fn modern() -> Self {
        Self {
            merged_usr: true,
            runtime_dir: Some(PosixPath("/run".to_owned())),
            shm_dir: PosixPath("/dev/shm".to_owned()),
        }
    }

    /// Pre-merged-`/usr` root with no runtime directory.
    pub fn legacy() -> Self {
        Self {
            merged_usr: false,
            runtime_dir: None,
            shm_dir: PosixPath("/dev/shm".to_owned()),
        }
    }
}

impl Default for RootLayout {
    fn default() -> Self {
        Self::modern()
    }
}

/// A prepared root: host directory, container mount point, hostname,
/// build user, and layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSpec {
    pub host_root: PathBuf,
    pub mount_point: PosixPath,
    pub hostname: String,
    pub user: BuildUser,
    pub layout: RootLayout,
}

impl RootSpec {
    pub fn new(
        host_root: PathBuf,
        hostname: impl Into<String>,
        user: BuildUser,
    ) -> Result<Self, RunnerError> {
        let hostname = hostname.into();
        if host_root.as_os_str().is_empty() {
            return Err(RunnerError::InvalidRootPath(
                "host root must not be empty".to_owned(),
            ));
        }
        if !valid_hostname(&hostname) {
            return Err(RunnerError::InvalidHostname(hostname));
        }
        Ok(Self {
            host_root,
            mount_point: PosixPath("/buildroot".to_owned()),
            hostname,
            user,
            layout: RootLayout::default(),
        })
    }

    pub fn with_mount_point(mut self, mount_point: PosixPath) -> Result<Self, RunnerError> {
        let first = mount_point.relative().split('/').next().unwrap_or("");
        if mount_point.as_str() == "/" || matches!(first, "proc" | "sys" | "dev") {
            return Err(RunnerError::InvalidMountPoint(mount_point.to_string()));
        }
        self.mount_point = mount_point;
        Ok(self)
    }

    pub fn with_layout(mut self, layout: RootLayout) -> Self {
        self.layout = layout;
        self
    }
}

fn valid_hostname(hostname: &str) -> bool {
    !hostname.is_empty()
        && hostname.len() <= 253
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// How a mount is provided. Only `Bind` names a host path;
/// `Tmpfs` and `Devpts` are fresh filesystems the runtime
/// creates for this container alone, never host state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MountKind {
    #[default]
    Bind,
    Tmpfs,
    Devpts,
}

/// One mount. For `Bind`, `source` is a path on the
/// container-engine host; `target` is inside the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindMount {
    pub source: String,
    pub target: PosixPath,
    pub read_only: bool,
    pub kind: MountKind,
}

impl BindMount {
    pub fn new(
        source: impl Into<String>,
        target: PosixPath,
        read_only: bool,
    ) -> Result<Self, RunnerError> {
        let mount = Self {
            source: source.into(),
            target,
            read_only,
            kind: MountKind::Bind,
        };
        mount.validate()?;
        Ok(mount)
    }

    /// A private tmpfs at `target` (shared memory): fresh for
    /// this container, size-bounded at render time.
    pub fn tmpfs(target: PosixPath) -> Self {
        Self {
            source: String::new(),
            target,
            read_only: false,
            kind: MountKind::Tmpfs,
        }
    }

    /// A fresh devpts at `target`: this container's terminals
    /// only, never the host's.
    pub fn devpts(target: PosixPath) -> Self {
        Self {
            source: String::new(),
            target,
            read_only: false,
            kind: MountKind::Devpts,
        }
    }
}

impl BindMount {
    fn validate(&self) -> Result<(), RunnerError> {
        // `--mount` values are comma-separated; a comma or control
        // character in either side cannot be represented. A `//`
        // source prefix is the rendered Windows UNC form, not a
        // POSIX engine path.
        let unrepresentable = |value: &str| {
            value
                .chars()
                .any(|c| c == ',' || c == '\0' || c.is_control())
        };
        if self.kind == MountKind::Bind
            && (!self.source.starts_with('/')
                || self.source.starts_with("//")
                || unrepresentable(&self.source))
        {
            return Err(RunnerError::InvalidBindSource(self.source.clone()));
        }
        if unrepresentable(self.target.as_str()) {
            return Err(RunnerError::InvalidBindTarget(self.target.to_string()));
        }
        Ok(())
    }
}

/// Directory to create inside the root, relative to the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirSpec {
    pub relative: String,
    pub mode: u32,
}

/// Engine-owned file to write inside the root, relative to the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSpec {
    pub relative: String,
    pub contents: String,
    pub mode: u32,
}

/// Local layout of the prepared root: directories and engine-owned
/// files, derived from a [`RootSpec`] without touching the
/// filesystem. Holds no bind mounts, so planning local preparation
/// never applies runtime bind-source rules to the host root path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootLayoutPlan {
    pub dirs: Vec<DirSpec>,
    pub files: Vec<FileSpec>,
}

/// Everything container invocation needs, derived from a
/// [`RootSpec`] without touching the filesystem: the local layout
/// plus the runtime bind mounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootPrepPlan {
    pub dirs: Vec<DirSpec>,
    pub files: Vec<FileSpec>,
    /// Root bind, fresh devpts, and private shared-memory tmpfs.
    pub binds: Vec<BindMount>,
    /// Device-node binds (`null`, `zero`, …) under the root's `dev`.
    pub devices: Vec<BindMount>,
}

const DEVICE_NAMES: &[&str] = &["null", "zero", "full", "random", "urandom"];

fn push_dir(dirs: &mut Vec<DirSpec>, relative: &str, mode: u32) {
    if !dirs.iter().any(|d| d.relative == relative) {
        dirs.push(DirSpec {
            relative: relative.to_owned(),
            mode,
        });
    }
}

fn push_dir_with_parents(dirs: &mut Vec<DirSpec>, relative: &str, mode: u32) {
    let mut prefix = String::new();
    for component in relative.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(component);
        push_dir(dirs, &prefix, if prefix == relative { mode } else { 0o755 });
    }
}

impl RootLayoutPlan {
    pub fn new(root: &RootSpec) -> Result<Self, RunnerError> {
        if root.host_root.as_os_str().is_empty() {
            return Err(RunnerError::InvalidRootPath(
                "host root must not be empty".to_owned(),
            ));
        }
        if !valid_hostname(&root.hostname) {
            return Err(RunnerError::InvalidHostname(root.hostname.clone()));
        }
        let mount_first = root.mount_point.relative().split('/').next().unwrap_or("");
        if root.mount_point.as_str() == "/" || matches!(mount_first, "proc" | "sys" | "dev") {
            return Err(RunnerError::InvalidMountPoint(root.mount_point.to_string()));
        }
        // Re-run user validation: fields are public.
        BuildUser::new(
            root.user.name.clone(),
            root.user.uid,
            root.user.gid,
            root.user.home.clone(),
            root.user.shell.clone(),
        )?;
        let shm = &root.layout.shm_dir;
        if !(shm.as_str().starts_with("/dev/") || shm.as_str().starts_with("/run/")) {
            return Err(RunnerError::InvalidLayout(format!(
                "shared-memory directory {shm} is not under /dev or /run"
            )));
        }
        let shm_component = shm.relative().split('/').nth(1).unwrap_or("");
        if shm.as_str().starts_with("/dev/")
            && (matches!(shm_component, "pts" | "tty") || DEVICE_NAMES.contains(&shm_component))
        {
            return Err(RunnerError::InvalidLayout(format!(
                "shared-memory directory {shm} collides with a reserved device bind"
            )));
        }
        if let Some(runtime) = &root.layout.runtime_dir
            && runtime.relative().split('/').next() != Some("run")
        {
            return Err(RunnerError::InvalidLayout(format!(
                "runtime directory {runtime} is not under /run"
            )));
        }
        for (path, what) in [(&root.user.home, "home"), (&root.user.shell, "shell")] {
            if path_at_or_under(path, shm.as_str()) {
                return Err(RunnerError::InvalidLayout(format!(
                    "build user {what} {path} is under the shared-memory bind {shm}"
                )));
            }
        }
        if let Some(runtime) = &root.layout.runtime_dir
            && path_at_or_under(runtime, shm.as_str())
        {
            return Err(RunnerError::InvalidLayout(format!(
                "runtime directory {runtime} is under the shared-memory bind {shm}"
            )));
        }
        if shm.as_str().contains('\\')
            || root
                .layout
                .runtime_dir
                .as_ref()
                .is_some_and(|runtime| runtime.as_str().contains('\\'))
        {
            return Err(RunnerError::InvalidLayout(
                "shared-memory and runtime directories must not contain '\\'".to_owned(),
            ));
        }

        let mut dirs: Vec<DirSpec> = Vec::new();
        push_dir(&mut dirs, "etc", 0o755);
        push_dir(&mut dirs, "proc", 0o555);
        push_dir(&mut dirs, "sys", 0o555);
        push_dir(&mut dirs, "dev", 0o755);
        push_dir(&mut dirs, "dev/pts", 0o755);
        push_dir(&mut dirs, "tmp", 0o1777);
        push_dir_with_parents(&mut dirs, shm.relative(), 0o1777);
        if let Some(runtime) = &root.layout.runtime_dir {
            push_dir_with_parents(&mut dirs, runtime.relative(), 0o755);
        }
        if root.layout.merged_usr {
            push_dir(&mut dirs, "usr", 0o755);
            push_dir(&mut dirs, "usr/bin", 0o755);
            push_dir(&mut dirs, "usr/lib", 0o755);
        } else {
            push_dir(&mut dirs, "bin", 0o755);
            push_dir(&mut dirs, "lib", 0o755);
            push_dir(&mut dirs, "sbin", 0o755);
            push_dir(&mut dirs, "usr", 0o755);
            push_dir(&mut dirs, "usr/bin", 0o755);
            push_dir(&mut dirs, "usr/lib", 0o755);
        }
        push_dir_with_parents(&mut dirs, root.user.home.relative(), 0o755);

        // A shell naming a planned directory can never be
        // executed: preparation creates it as a directory. The
        // mount point is the root itself inside the container,
        // likewise a directory there.
        let shell = &root.user.shell;
        if shell == &root.mount_point || dirs.iter().any(|dir| dir.relative == shell.relative()) {
            return Err(RunnerError::InvalidLayout(format!(
                "build user shell {shell} coincides with a planned directory"
            )));
        }

        let files = vec![
            FileSpec {
                relative: "etc/hostname".to_owned(),
                contents: format!("{}\n", root.hostname),
                mode: 0o644,
            },
            FileSpec {
                relative: "etc/hosts".to_owned(),
                contents: format!(
                    "127.0.0.1 localhost {}\n::1 localhost ip6-localhost\n",
                    root.hostname
                ),
                mode: 0o644,
            },
        ];

        Ok(Self { dirs, files })
    }
}

impl RootPrepPlan {
    pub fn new(root: &RootSpec) -> Result<Self, RunnerError> {
        let layout = RootLayoutPlan::new(root)?;
        let mount = &root.mount_point;
        let shm = &root.layout.shm_dir;
        let host_root = host_path_string(&root.host_root)?;
        // No host proc/sys/pts/shm binds: host processes and
        // host shared memory are outside the isolation
        // boundary. proc/sys stay empty directories in the
        // root; a step needing them fails on the empty
        // directory instead of reading host state.
        let binds = vec![
            BindMount::new(host_root, mount.clone(), false)?,
            BindMount::devpts(mount.join_path(&PosixPath::new("/dev/pts")?)),
            BindMount::tmpfs(mount.join_path(shm)),
        ];
        let mut devices = Vec::new();
        for name in DEVICE_NAMES {
            devices.push(BindMount::new(
                format!("/dev/{name}"),
                mount.join_path(&PosixPath::new(format!("/dev/{name}"))?),
                false,
            )?);
        }

        let mut targets = std::collections::BTreeSet::new();
        for mount in binds.iter().chain(devices.iter()) {
            if !targets.insert(mount.target.as_str()) {
                return Err(RunnerError::DuplicateMountTarget(mount.target.to_string()));
            }
        }

        Ok(Self {
            dirs: layout.dirs,
            files: layout.files,
            binds,
            devices,
        })
    }

    /// All mounts in nesting order: root first, then its children.
    pub fn mounts(&self) -> impl Iterator<Item = &BindMount> {
        self.binds.iter().chain(self.devices.iter())
    }
}

/// Host path as the container engine sees it. Invocation requires an
/// absolute POSIX path; local preparation does not use this.
/// Separator normalization applies on Windows only: on Unix a
/// backslash is a literal name character and is preserved.
fn host_path_string(path: &Path) -> Result<String, RunnerError> {
    let rendered = path
        .to_str()
        .ok_or_else(|| RunnerError::NonUtf8Path(path.to_path_buf()))?;
    // A leading backslash is a Windows UNC, rooted, or verbatim
    // prefix form; separator replacement would render it as a
    // POSIX-looking path naming a different source.
    if rendered.starts_with('\\') {
        return Err(RunnerError::InvalidBindSource(rendered.to_owned()));
    }
    #[cfg(windows)]
    let rendered = rendered.replace('\\', "/");
    #[cfg(not(windows))]
    let rendered = rendered.to_owned();
    if rendered.is_empty() {
        return Err(RunnerError::InvalidRootPath(
            "host root must not be empty".to_owned(),
        ));
    }
    Ok(rendered)
}

/// Whether a path can be carried in step text downstream
/// tools shell-split, source, glob, or macro-expand: no
/// whitespace, control characters, or shell quoting,
/// expansion, operator, or glob characters, and no `%` —
/// RPM macro syntax (`%nil` in a `_topdir` body expands
/// away, naming a different tree). A leading `~` or a
/// `:~` sequence is shell tilde expansion in assignment
/// contexts (`TOP=/build:~root/topdir` names
/// `/build:/root/topdir`), so both refuse; a `~` elsewhere
/// in an absolute path is a plain name character. Slashes
/// and plain name characters pass.
pub fn expansion_safe_path(path: &str) -> bool {
    !path.starts_with('~')
        && !path.contains(":~")
        && !path.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '"' | '\''
                        | '$'
                        | '`'
                        | '\\'
                        | '*'
                        | '?'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ';'
                        | '&'
                        | '|'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '#'
                        | '%'
                )
        })
}

/// Validate one environment entry for typed argv passing.
pub fn validate_env(key: &str, value: &str) -> Result<(), RunnerError> {
    let mut chars = key.chars();
    let valid_key = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_key {
        return Err(RunnerError::InvalidEnvKey(key.to_owned()));
    }
    if value.contains('\0') {
        return Err(RunnerError::InvalidEnvValue {
            key: key.to_owned(),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerError {
    /// A construct this engine/shape cannot honour; refused
    /// naming it, never silently approximated.
    Unsupported(String),
    InvalidPosixPath {
        path: String,
        reason: String,
    },
    InvalidUserName,
    InvalidUserId {
        uid: u32,
        gid: u32,
    },
    InvalidHostname(String),
    InvalidImage(String),
    InvalidRootPath(String),
    InvalidMountPoint(String),
    InvalidLayout(String),
    InvalidBindSource(String),
    /// A bind source whose resolution failed (permission
    /// denied, a vanished working directory): refused, but
    /// no policy match was established, so the diagnostic
    /// carries the resolution error instead of naming the
    /// source invalid.
    UnresolvableBindSource {
        source: String,
        kind: std::io::ErrorKind,
        message: String,
    },
    InvalidBindTarget(String),
    DuplicateMountTarget(String),
    InvalidEnvKey(String),
    InvalidEnvValue {
        key: String,
    },
    ExpansionUnsafeRootPath(String),
    NonAbsoluteRootPrefix(String),
    InvalidLimit(&'static str),
    NonUtf8Path(PathBuf),
}

impl std::fmt::Display for RunnerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunnerError::Unsupported(reason) => write!(f, "unsupported: {reason}"),
            RunnerError::InvalidPosixPath { path, reason } => {
                write!(f, "invalid path {path:?}: {reason}")
            }
            RunnerError::InvalidUserName => write!(f, "invalid user name"),
            RunnerError::InvalidUserId { uid, gid } => {
                write!(f, "build user uid/gid must not be root: {uid}:{gid}")
            }
            RunnerError::InvalidHostname(hostname) => {
                write!(f, "invalid hostname {hostname:?}")
            }
            RunnerError::InvalidImage(image) => write!(f, "invalid image reference {image:?}"),
            RunnerError::InvalidRootPath(reason) => write!(f, "invalid host root: {reason}"),
            RunnerError::InvalidMountPoint(path) => {
                write!(f, "invalid root mount point {path:?}")
            }
            RunnerError::InvalidLayout(reason) => write!(f, "invalid root layout: {reason}"),
            RunnerError::InvalidBindSource(source) => {
                write!(f, "invalid bind source {source:?}")
            }
            RunnerError::UnresolvableBindSource {
                source,
                kind,
                message,
            } => write!(
                f,
                "cannot resolve bind source {source:?}: {message} ({kind:?})"
            ),
            RunnerError::InvalidBindTarget(target) => {
                write!(f, "invalid bind target {target:?}")
            }
            RunnerError::DuplicateMountTarget(target) => {
                write!(f, "duplicate mount target {target:?}")
            }
            RunnerError::InvalidEnvKey(key) => write!(f, "invalid environment key {key:?}"),
            RunnerError::InvalidEnvValue { key } => {
                write!(f, "invalid environment value for {key}")
            }
            RunnerError::ExpansionUnsafeRootPath(path) => {
                write!(
                    f,
                    "root path {path:?} is not expansion-safe: step text carrying \
                     it is shell-split, sourced, globbed, or macro-expanded \
                     downstream"
                )
            }
            RunnerError::NonAbsoluteRootPrefix(prefix) => {
                write!(
                    f,
                    "root prefix {prefix:?} is not absolute: root-relative \
                     step text cannot be resolved against it"
                )
            }
            RunnerError::InvalidLimit(what) => write!(f, "invalid resource limit: {what}"),
            RunnerError::NonUtf8Path(path) => write!(f, "path is not UTF-8: {}", path.display()),
        }
    }
}

impl std::error::Error for RunnerError {}

/// Outcome of ensuring the build user/group entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountOutcome {
    Created,
    Existing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepReport {
    pub created_dirs: usize,
    pub existing_dirs: usize,
    /// Directories left untouched because a symlink already occupies
    /// the path; the link target is never followed.
    pub symlinked_dirs: usize,
    pub written_files: usize,
    pub user: AccountOutcome,
    pub group: AccountOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepError {
    Plan(RunnerError),
    /// The host root names or resolves into a host system
    /// tree; preparation refuses by policy, whatever the
    /// path's filesystem type.
    ProhibitedRoot {
        path: PathBuf,
    },
    NotDirectory {
        path: PathBuf,
    },
    NotRegularFile {
        path: PathBuf,
    },
    UnsafeSymlink {
        path: PathBuf,
    },
    HardlinkedFile {
        path: PathBuf,
    },
    AccountConflict {
        file: &'static str,
        detail: String,
    },
    MalformedAccountFile {
        file: &'static str,
        line: String,
    },
    Io {
        path: PathBuf,
        kind: std::io::ErrorKind,
        message: String,
    },
}

impl PrepError {
    /// Preparation failures are always the init stage.
    pub fn stage(&self) -> Stage {
        Stage::Init
    }

    fn io(path: &Path, error: &std::io::Error) -> Self {
        PrepError::Io {
            path: path.to_path_buf(),
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

impl std::fmt::Display for PrepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrepError::Plan(error) => write!(f, "root prep plan: {error}"),
            PrepError::ProhibitedRoot { path } => {
                write!(
                    f,
                    "prohibited host root (host system tree): {}",
                    path.display()
                )
            }
            PrepError::NotDirectory { path } => {
                write!(f, "not a directory: {}", path.display())
            }
            PrepError::NotRegularFile { path } => {
                write!(f, "not a regular file: {}", path.display())
            }
            PrepError::UnsafeSymlink { path } => {
                write!(f, "refusing to follow symlink: {}", path.display())
            }
            PrepError::HardlinkedFile { path } => {
                write!(f, "refusing hardlinked file: {}", path.display())
            }
            PrepError::AccountConflict { file, detail } => {
                write!(f, "account conflict in {file}: {detail}")
            }
            PrepError::MalformedAccountFile { file, line } => {
                write!(f, "malformed line in {file}: {line:?}")
            }
            PrepError::Io {
                path,
                kind,
                message,
            } => write!(f, "I/O error ({kind:?}) at {}: {message}", path.display()),
        }
    }
}

impl std::error::Error for PrepError {}

/// Prepare the host root directory: directories, engine-owned files,
/// and the build user/group entries. Bind mounts from the plan are
/// created by the container runtime at invocation time, not here.
/// Idempotent: a second run over a prepared root changes nothing.
pub fn prepare_root(root: &RootSpec, metrics: &Arc<Metrics>) -> Result<PrepReport, PrepError> {
    let _timer = metrics.timer(&stage_metric(Stage::Init));
    match prepare_root_inner(root) {
        Ok(report) => {
            metrics.increment("runner.prep.ok");
            for _ in 0..report.created_dirs {
                metrics.increment("runner.prep.dirs_created");
            }
            Ok(report)
        }
        Err(error) => {
            metrics.increment("runner.prep.failed");
            Err(error)
        }
    }
}

fn prepare_root_inner(root: &RootSpec) -> Result<PrepReport, PrepError> {
    // A host root naming or resolving into a host system tree
    // is never a build root; preparing it would write layout
    // directories into host state.
    match resolved_sensitive(&root.host_root) {
        Ok(true) => {
            return Err(PrepError::ProhibitedRoot {
                path: root.host_root.clone(),
            });
        }
        Ok(false) => {}
        // Inaccessible, not established sensitive: refuse
        // with the resolution error, never the policy
        // diagnostic.
        Err(error) => {
            return Err(PrepError::Io {
                path: error.path,
                kind: error.kind,
                message: format!("resolving host root: {}", error.message),
            });
        }
    }
    let plan = RootLayoutPlan::new(root).map_err(PrepError::Plan)?;
    let host_root = &root.host_root;
    match std::fs::symlink_metadata(host_root) {
        // Symlink-to-directory is the intended root
        // container; symlink-to-file must refuse before
        // sanitize chmods through the link. A resolution
        // failure propagates as itself; only a dangling
        // or non-directory target is NotDirectory.
        Ok(metadata) if metadata.is_dir() => {}
        Ok(metadata) if metadata.file_type().is_symlink() => {
            match crate::paths::symlink_target_is_dir(host_root) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(PrepError::NotDirectory {
                        path: host_root.clone(),
                    });
                }
                Err(error) => return Err(PrepError::io(host_root, &error)),
            }
        }
        Ok(_) => {
            return Err(PrepError::NotDirectory {
                path: host_root.clone(),
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::paths::create_dir_all_leaf_pinned(host_root)
                .map_err(|e| PrepError::io(host_root, &e))?;
        }
        Err(error) => return Err(PrepError::io(host_root, &error)),
    }
    crate::paths::sanitize_dir_mode(host_root).map_err(|e| PrepError::io(host_root, &e))?;

    let mut report = PrepReport {
        created_dirs: 0,
        existing_dirs: 0,
        symlinked_dirs: 0,
        written_files: 0,
        user: AccountOutcome::Existing,
        group: AccountOutcome::Existing,
    };
    for dir in &plan.dirs {
        prepare_dir(host_root, dir, &mut report)?;
    }
    for file in &plan.files {
        if write_engine_file(host_root, file)? {
            report.written_files += 1;
        }
    }
    (report.user, report.group) = ensure_accounts(host_root, &root.user)?;
    Ok(report)
}

/// Prepare one planned directory. Invariant, by
/// construction in [`RootLayoutPlan::new`]: every ancestor
/// of a planned directory is itself planned earlier in the
/// list (fixed directories name their parents explicitly,
/// custom directories go through `push_dir_with_parents`),
/// so each intermediate component already took its planned
/// mode as its own planned directory (tmp stays 0o1777 even
/// when a home nests under it) and needs no mode handling
/// here. There is no unplanned intermediate to fall back
/// for; `plan_includes_every_ancestor_before_its_descendants`
/// pins the invariant.
fn prepare_dir(host_root: &Path, dir: &DirSpec, report: &mut PrepReport) -> Result<(), PrepError> {
    let mut current = host_root.to_path_buf();
    let components: Vec<&str> = dir.relative.split('/').collect();
    for (index, component) in components.iter().enumerate() {
        current.push(component);
        let last = index + 1 == components.len();
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                report.symlinked_dirs += 1;
                return Ok(());
            }
            Ok(metadata) if metadata.is_dir() => {
                if last {
                    report.existing_dirs += 1;
                    crate::paths::set_dir_mode(&current, dir.mode)
                        .map_err(|e| PrepError::io(&current, &e))?;
                }
            }
            Ok(_) => {
                return Err(PrepError::NotDirectory { path: current });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::paths::create_dir_capped(&current)
                    .map_err(|e| PrepError::io(&current, &e))?;
                if last {
                    report.created_dirs += 1;
                    crate::paths::set_dir_mode(&current, dir.mode)
                        .map_err(|e| PrepError::io(&current, &e))?;
                }
            }
            Err(error) => return Err(PrepError::io(&current, &error)),
        }
    }
    Ok(())
}

/// Join a root-relative path, refusing a symlinked parent component
/// so writes cannot escape the root through a planted link.
fn checked_join(host_root: &Path, relative: &str) -> Result<PathBuf, PrepError> {
    let mut current = host_root.to_path_buf();
    let components: Vec<&str> = relative.split('/').collect();
    for component in &components[..components.len().saturating_sub(1)] {
        current.push(component);
        if let Ok(metadata) = std::fs::symlink_metadata(&current)
            && metadata.file_type().is_symlink()
        {
            return Err(PrepError::UnsafeSymlink { path: current });
        }
    }
    Ok(host_root.join(relative))
}

/// Refuse an existing root file that is a symlink, is not a regular
/// file, or has more than one hard link. Writing a hardlinked file
/// would modify the file outside the root sharing its inode.
fn check_existing_file(path: &Path, metadata: &std::fs::Metadata) -> Result<(), PrepError> {
    if metadata.file_type().is_symlink() {
        return Err(PrepError::UnsafeSymlink {
            path: path.to_path_buf(),
        });
    }
    if !metadata.is_file() {
        return Err(PrepError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    refuse_hardlink(path, metadata)
}

#[cfg(unix)]
fn refuse_hardlink(path: &Path, metadata: &std::fs::Metadata) -> Result<(), PrepError> {
    use std::os::unix::fs::MetadataExt;
    if metadata.nlink() > 1 {
        return Err(PrepError::HardlinkedFile {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn refuse_hardlink(_path: &Path, _metadata: &std::fs::Metadata) -> Result<(), PrepError> {
    Ok(())
}

fn write_engine_file(host_root: &Path, file: &FileSpec) -> Result<bool, PrepError> {
    let path = checked_join(host_root, &file.relative)?;
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            check_existing_file(&path, &metadata)?;
            // Normalize the mode before reading, so an unreadable
            // or read-only engine file is readable and writable.
            set_mode(&path, file.mode)?;
            // Only equality with the engine contents matters,
            // so the comparison read caps one byte past them:
            // a planted multi-GB file is never materialised.
            let existing = read_capped(&path, file.contents.len() as u64 + 1)
                .map_err(|e| PrepError::io(&path, &e))?;
            if existing == file.contents.as_bytes() {
                return Ok(false);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(PrepError::io(&path, &error)),
    }
    std::fs::write(&path, &file.contents).map_err(|e| PrepError::io(&path, &e))?;
    set_mode(&path, file.mode)?;
    Ok(true)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), PrepError> {
    // Through a no-follow handle, never by pathname after
    // the symlink/hardlink checks: a swapped name refuses
    // instead of chmodding its target. An unreadable
    // owner file normalizes through its path handle on
    // Linux; on other Unix systems the mode change
    // refuses as unsupported and preparation fails
    // closed with the file untouched.
    crate::paths::set_file_mode_no_follow(path, mode).map_err(|e| PrepError::io(path, &e))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), PrepError> {
    Ok(())
}

/// Read at most `bound` bytes of a regular file.
fn read_capped(path: &Path, bound: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut contents = Vec::new();
    std::fs::File::open(path)?
        .take(bound)
        .read_to_end(&mut contents)?;
    Ok(contents)
}

/// Account files (`etc/passwd`, `etc/group`, `etc/shadow`)
/// are small; a reused root carrying one past this bound is
/// not an account database this preparation judges.
const MAX_ACCOUNT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Read an account file, normalizing its mode first so an
/// unreadable file can be read. Returns the contents and the
/// prior mode; a failed read restores that mode, and callers
/// restore it when a later validation or apply step fails.
fn read_account_file(
    host_root: &Path,
    file: &'static str,
) -> Result<(String, Option<u32>), PrepError> {
    let path = checked_join(host_root, file)?;
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            check_existing_file(&path, &metadata)?;
            let original_mode = file_mode(&metadata);
            set_mode(&path, 0o644)?;
            // Capped read: one byte past the bound proves
            // the file over it without materialising it.
            let read = match read_capped(&path, MAX_ACCOUNT_FILE_BYTES + 1) {
                Ok(bytes) if bytes.len() as u64 > MAX_ACCOUNT_FILE_BYTES => Err(PrepError::Io {
                    path: path.clone(),
                    kind: std::io::ErrorKind::InvalidData,
                    message: format!(
                        "account file {file} exceeds the {MAX_ACCOUNT_FILE_BYTES} \
                             byte bound"
                    ),
                }),
                Ok(bytes) => {
                    String::from_utf8(bytes).map_err(|_| PrepError::MalformedAccountFile {
                        file,
                        line: "<non-UTF-8>".to_owned(),
                    })
                }
                Err(error) => Err(PrepError::io(&path, &error)),
            };
            match read {
                Ok(contents) => Ok((contents, original_mode)),
                Err(error) => {
                    if let Some(mode) = original_mode {
                        let _ = set_mode(&path, mode);
                    }
                    Err(error)
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok((String::new(), None)),
        Err(error) => Err(PrepError::io(&path, &error)),
    }
}

fn restore_account_mode(host_root: &Path, file: &'static str, original_mode: Option<u32>) {
    if let Some(mode) = original_mode
        && let Ok(path) = checked_join(host_root, file)
    {
        let _ = set_mode(&path, mode);
    }
}

/// Account-file entry lines: non-empty, non-comment, LF-terminated,
/// free of control characters and leading whitespace. A carriage
/// return is malformed; `str::lines` would strip it and accept a
/// shell field that still carries the CR byte on disk. Other
/// controls are malformed too: a NUL in a name truncates it for C
/// parsers, shadowing the real entry with the ids on that line.
/// Leading whitespace is malformed because glibc strips spaces
/// before the name, so ` abuild` and ` +abuild` parse as the plain
/// and NIS names the conflict checks compare against.
fn account_lines<'a>(file: &'static str, existing: &'a str) -> Result<Vec<&'a str>, PrepError> {
    let mut lines = Vec::new();
    for line in existing.split('\n') {
        if line.starts_with(char::is_whitespace)
            || line.contains('\r')
            || (!line.starts_with('#') && line.chars().any(char::is_control))
        {
            return Err(PrepError::MalformedAccountFile {
                file,
                line: line.to_owned(),
            });
        }
        if !line.is_empty() && !line.starts_with('#') {
            lines.push(line);
        }
    }
    Ok(lines)
}

/// Split one account-file line into exactly `expected` fields with a
/// non-empty name. `passwd` lines have 7 fields, `group` lines 4.
fn account_fields<'a>(
    file: &'static str,
    line: &'a str,
    expected: usize,
) -> Result<Vec<&'a str>, PrepError> {
    let fields: Vec<&str> = line.split(':').collect();
    // A `+`/`-`-prefixed name is an NIS compat entry: under a
    // compat nsswitch it overrides the entries around it.
    if fields.len() != expected || fields[0].is_empty() || fields[0].starts_with(['+', '-']) {
        return Err(PrepError::MalformedAccountFile {
            file,
            line: line.to_owned(),
        });
    }
    Ok(fields)
}

/// Parse a numeric uid/gid field in canonical decimal form: digits
/// only, no sign, no leading zeros except `0` itself.
fn account_id(file: &'static str, line: &str, value: &str) -> Result<u32, PrepError> {
    let canonical = !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value.len() == 1 || !value.starts_with('0'));
    if !canonical {
        return Err(PrepError::MalformedAccountFile {
            file,
            line: line.to_owned(),
        });
    }
    let id: u32 = value.parse().map_err(|_| PrepError::MalformedAccountFile {
        file,
        line: line.to_owned(),
    })?;
    // The all-ones id is the C sentinel for "no id", not an entry.
    if id == u32::MAX {
        return Err(PrepError::MalformedAccountFile {
            file,
            line: line.to_owned(),
        });
    }
    Ok(id)
}

/// A validated account-file addition: the current contents and the
/// line to append, or `None` when the entry already exists. Both
/// files are planned before either is appended, so a rejected group
/// cannot leave a new passwd entry (or the reverse) behind.
struct AccountPlan {
    file: &'static str,
    existing: String,
    addition: Option<String>,
    original_mode: Option<u32>,
}

impl AccountPlan {
    fn outcome(&self) -> AccountOutcome {
        if self.addition.is_some() {
            AccountOutcome::Created
        } else {
            AccountOutcome::Existing
        }
    }
}

fn ensure_accounts(
    host_root: &Path,
    user: &BuildUser,
) -> Result<(AccountOutcome, AccountOutcome), PrepError> {
    let user_plan = plan_user(host_root, user)?;
    let group_plan = match plan_group(host_root, user) {
        Ok(plan) => plan,
        Err(error) => {
            restore_account_mode(host_root, user_plan.file, user_plan.original_mode);
            return Err(error);
        }
    };
    let plans = [user_plan, group_plan];
    let outcomes = (plans[0].outcome(), plans[1].outcome());
    // Open every append handle before writing either file, then
    // write and normalize modes; any failure rolls both files back
    // to their prior contents and modes, so a rejected or failed
    // attempt leaves no partial entry for a corrected retry.
    let mut applies: Vec<AccountApply<'_>> = Vec::new();
    for plan in &plans {
        match AccountApply::open(host_root, plan) {
            Ok(apply) => applies.push(apply),
            Err(error) => {
                rollback_accounts(&mut applies);
                // Plans not yet opened still had their modes
                // normalized while planning; restore those too.
                for unopened in &plans[applies.len()..] {
                    restore_account_mode(host_root, unopened.file, unopened.original_mode);
                }
                return Err(error);
            }
        }
    }
    for apply in &mut applies {
        if let Err(error) = apply.write_addition() {
            rollback_accounts(&mut applies);
            return Err(error);
        }
    }
    for apply in &applies {
        if let Err(error) = set_mode(&apply.path, 0o644) {
            rollback_accounts(&mut applies);
            return Err(error);
        }
    }
    Ok(outcomes)
}

/// One account file opened for its planned addition, carrying the
/// state rollback needs: prior existence, length, and mode.
struct AccountApply<'a> {
    plan: &'a AccountPlan,
    path: PathBuf,
    handle: Option<std::fs::File>,
    existed: bool,
    original_len: u64,
    original_mode: Option<u32>,
}

impl<'a> AccountApply<'a> {
    fn open(host_root: &Path, plan: &'a AccountPlan) -> Result<Self, PrepError> {
        let path = checked_join(host_root, plan.file)?;
        let (existed, original_len, original_mode) = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                check_existing_file(&path, &metadata)?;
                (true, metadata.len(), plan.original_mode)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (false, 0, None),
            Err(error) => return Err(PrepError::io(&path, &error)),
        };
        let handle = if plan.addition.is_some() {
            if existed {
                set_mode(&path, 0o644)?;
            }
            // Rollback truncates through this handle. An
            // append handle cannot do that on Windows, and
            // std drops write access beside append there, so
            // Windows opens for write and write_addition
            // seeks to the end; elsewhere append keeps its
            // atomic end-of-file writes.
            let mut options = std::fs::OpenOptions::new();
            options.create(true);
            #[cfg(windows)]
            options.write(true);
            #[cfg(not(windows))]
            options.append(true);
            match options.open(&path) {
                Ok(handle) => Some(handle),
                Err(error) => {
                    if let Some(mode) = original_mode {
                        let _ = set_mode(&path, mode);
                    }
                    return Err(PrepError::io(&path, &error));
                }
            }
        } else {
            None
        };
        Ok(Self {
            plan,
            path,
            handle,
            existed,
            original_len,
            original_mode,
        })
    }

    fn write_addition(&mut self) -> Result<(), PrepError> {
        let Some(line) = &self.plan.addition else {
            return Ok(());
        };
        use std::io::Write;
        #[cfg(windows)]
        use std::io::{Seek, SeekFrom};
        let mut payload = String::new();
        if !self.plan.existing.is_empty() && !self.plan.existing.ends_with('\n') {
            payload.push('\n');
        }
        payload.push_str(line);
        payload.push('\n');
        let handle = self
            .handle
            .as_mut()
            .expect("addition implies an open handle");
        // The Windows write handle (see open) starts at the
        // beginning; appending means seeking to the end
        // first.
        #[cfg(windows)]
        handle
            .seek(SeekFrom::End(0))
            .map_err(|e| PrepError::io(&self.path, &e))?;
        handle
            .write_all(payload.as_bytes())
            .map_err(|e| PrepError::io(&self.path, &e))
    }
}

/// Best-effort undo of opened account applies: truncate additions
/// back to the prior length, remove files the attempt created, and
/// restore prior modes. The original error is what the caller sees.
fn rollback_accounts(applies: &mut [AccountApply<'_>]) {
    for apply in applies.iter_mut().rev() {
        if apply.plan.addition.is_some() {
            if apply.existed {
                if let Some(handle) = &apply.handle {
                    let _ = handle.set_len(apply.original_len);
                }
            } else {
                apply.handle = None;
                let _ = std::fs::remove_file(&apply.path);
            }
        }
        if apply.existed
            && let Some(mode) = apply.original_mode
        {
            let _ = set_mode(&apply.path, mode);
        }
    }
}

#[cfg(unix)]
fn file_mode(metadata: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(metadata.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn file_mode(_metadata: &std::fs::Metadata) -> Option<u32> {
    None
}

fn plan_user(host_root: &Path, user: &BuildUser) -> Result<AccountPlan, PrepError> {
    let file = "etc/passwd";
    let (existing, original_mode) = read_account_file(host_root, file)?;
    match plan_user_inner(file, &existing, user) {
        Ok(addition) => Ok(AccountPlan {
            file,
            existing,
            addition,
            original_mode,
        }),
        Err(error) => {
            restore_account_mode(host_root, file, original_mode);
            Err(error)
        }
    }
}

fn plan_user_inner(
    file: &'static str,
    existing: &str,
    user: &BuildUser,
) -> Result<Option<String>, PrepError> {
    let mut seen_names = std::collections::BTreeSet::new();
    let mut existing_entry = false;
    for line in account_lines(file, existing)? {
        let fields = account_fields(file, line, 7)?;
        if fields[1].is_empty() {
            return Err(PrepError::MalformedAccountFile {
                file,
                line: line.to_owned(),
            });
        }
        let uid = account_id(file, line, fields[2])?;
        let gid = account_id(file, line, fields[3])?;
        if !seen_names.insert(fields[0]) {
            return Err(PrepError::AccountConflict {
                file,
                detail: format!("duplicate entry for {}", fields[0]),
            });
        }
        if fields[0] == user.name {
            if uid != user.uid || gid != user.gid {
                return Err(PrepError::AccountConflict {
                    file,
                    detail: format!(
                        "user {} has uid:gid {uid}:{gid}, expected {}:{}",
                        user.name, user.uid, user.gid
                    ),
                });
            }
            if fields[5] != user.home.as_str() || fields[6] != user.shell.as_str() {
                return Err(PrepError::AccountConflict {
                    file,
                    detail: format!(
                        "user {} has home {} shell {}, expected {} {}",
                        user.name, fields[5], fields[6], user.home, user.shell
                    ),
                });
            }
            existing_entry = true;
        } else if uid == user.uid {
            return Err(PrepError::AccountConflict {
                file,
                detail: format!("uid {} is taken by {}", user.uid, fields[0]),
            });
        }
    }
    let addition = if existing_entry {
        None
    } else {
        Some(format!(
            "{}:x:{}:{}::{}:{}",
            user.name, user.uid, user.gid, user.home, user.shell
        ))
    };
    Ok(addition)
}

fn plan_group(host_root: &Path, user: &BuildUser) -> Result<AccountPlan, PrepError> {
    let file = "etc/group";
    let (existing, original_mode) = read_account_file(host_root, file)?;
    match plan_group_inner(file, &existing, user) {
        Ok(addition) => Ok(AccountPlan {
            file,
            existing,
            addition,
            original_mode,
        }),
        Err(error) => {
            restore_account_mode(host_root, file, original_mode);
            Err(error)
        }
    }
}

fn plan_group_inner(
    file: &'static str,
    existing: &str,
    user: &BuildUser,
) -> Result<Option<String>, PrepError> {
    let mut seen_names = std::collections::BTreeSet::new();
    let mut existing_entry = false;
    for line in account_lines(file, existing)? {
        let fields = account_fields(file, line, 4)?;
        if fields[3]
            .split(',')
            .any(|member| member.starts_with(char::is_whitespace) || member.starts_with(['+', '-']))
        {
            return Err(PrepError::MalformedAccountFile {
                file,
                line: line.to_owned(),
            });
        }
        if fields[1].is_empty() {
            return Err(PrepError::MalformedAccountFile {
                file,
                line: line.to_owned(),
            });
        }
        let gid = account_id(file, line, fields[2])?;
        if !seen_names.insert(fields[0]) {
            return Err(PrepError::AccountConflict {
                file,
                detail: format!("duplicate entry for {}", fields[0]),
            });
        }
        if fields[0] == user.name {
            if gid != user.gid {
                return Err(PrepError::AccountConflict {
                    file,
                    detail: format!("group {} has gid {gid}, expected {}", user.name, user.gid),
                });
            }
            existing_entry = true;
        } else if gid == user.gid {
            return Err(PrepError::AccountConflict {
                file,
                detail: format!("gid {} is taken by {}", user.gid, fields[0]),
            });
        }
    }
    let addition = if existing_entry {
        None
    } else {
        Some(format!("{}:x:{}:", user.name, user.gid))
    };
    Ok(addition)
}

/// Container engine used for local invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerEngine {
    Podman,
    Docker,
}

impl ContainerEngine {
    pub fn program(self) -> &'static str {
        match self {
            ContainerEngine::Podman => "podman",
            ContainerEngine::Docker => "docker",
        }
    }

    pub fn name(self) -> &'static str {
        self.program()
    }
}

/// SELinux relabel for bind mounts. `Shared` (the default)
/// labels the root and extra binds `container_file_t` shared,
/// so an SELinux-enforcing host lets the container read and
/// write them without a caller-side `chcon`; `Private` labels
/// them for this container alone; `None` emits no relabel and
/// the caller owns labelling. Podman renders the option;
/// docker's `--mount` has no relabel form, so a docker spec
/// asking for one refuses naming it instead of silently
/// running unlabelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Relabel {
    None,
    #[default]
    Shared,
    Private,
}

/// Who the container command runs as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RunAs {
    #[default]
    Root,
    BuildUser,
}

impl RunAs {
    fn uid_gid(self, user: &BuildUser) -> (u32, u32) {
        match self {
            RunAs::Root => (0, 0),
            RunAs::BuildUser => (user.uid, user.gid),
        }
    }
}

/// Executor resource limits. Memory is a container
/// (cgroup) limit only: no data-segment or virtual-memory
/// cap (RLIMIT_DATA/RLIMIT_AS) is ever set,
/// so mmap-heavy builds see the same address space in every
/// isolation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// CPU limit in thousandths of a core.
    pub cpus_milli: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub pids: Option<u32>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            cpus_milli: None,
            memory_bytes: None,
            // A build step always runs under a pids ceiling: a
            // fork bomb in untrusted recipe code is bounded
            // even when the caller sets no limits. Callers
            // raise or lower it explicitly; `None` (unbounded)
            // is a deliberate opt-out, never the default.
            pids: Some(2048),
        }
    }
}

impl ResourceLimits {
    fn validate(&self) -> Result<(), RunnerError> {
        if self.cpus_milli == Some(0) {
            return Err(RunnerError::InvalidLimit("cpus must be positive"));
        }
        if self.memory_bytes == Some(0) {
            return Err(RunnerError::InvalidLimit("memory must be positive"));
        }
        if self.pids == Some(0) {
            return Err(RunnerError::InvalidLimit("pids must be positive"));
        }
        Ok(())
    }
}

/// One container invocation over a prepared root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSpec {
    pub engine: ContainerEngine,
    pub image: String,
    pub root: RootSpec,
    pub command: BuildCommand,
    pub run_as: RunAs,
    /// Environment in the container namespace, verbatim. Plan
    /// step environment is [`StepText`] and resolves against
    /// the mount point before it reaches a spec.
    pub env: BTreeMap<String, String>,
    /// Working directory inside the root; `None` is the root
    /// itself, the same rule as `Step::effective_workdir`.
    pub workdir: Option<PosixPath>,
    pub limits: ResourceLimits,
    pub extra_binds: Vec<BindMount>,
    pub read_only_rootfs: bool,
    pub relabel: Relabel,
    /// The step creates its own user namespace (flatpak's
    /// bubblewrap sandbox). On an SELinux-enforcing host that
    /// needs the container label disabled and the /proc masks
    /// lifted for this invocation; every other step keeps
    /// both. Docker cannot scope the unmask to /proc, so a
    /// nested step on docker refuses.
    pub nested_userns: bool,
    /// The step chroots into the prepared root (or, for
    /// a build-user step declaring `nested_userns`, into
    /// a subtree inside its own user namespace). Adds
    /// CAP_SYS_CHROOT to this invocation alone; every
    /// other invocation keeps cap-drop=ALL unamended. A
    /// non-root spec declaring it without
    /// `nested_userns` refuses: the capability is
    /// meaningless unprivileged outside a nested
    /// namespace and must not be granted silently.
    pub sys_chroot: bool,
    /// Image-declared `VOLUME` paths are unbounded writable
    /// scratch outside the prepared root. Podman ignores
    /// them by pin; docker has no equivalent, so a docker
    /// spec refuses unless the caller explicitly allows
    /// image volumes, accepting the anonymous volumes.
    pub allow_image_volumes: bool,
    /// The file-creation mask the container process
    /// runs under (a step's declared `umask`). Podman
    /// spells it `--umask`; docker spells no equivalent,
    /// so a docker spec carrying one refuses instead of
    /// dropping it. `None` keeps the runtime default.
    pub umask: Option<u32>,
}

impl ContainerSpec {
    pub fn new(
        engine: ContainerEngine,
        image: impl Into<String>,
        root: RootSpec,
        command: BuildCommand,
    ) -> Result<Self, RunnerError> {
        let image = image.into();
        validate_image(&image)?;
        Ok(Self {
            engine,
            image,
            root,
            command,
            run_as: RunAs::Root,
            env: BTreeMap::new(),
            workdir: None,
            limits: ResourceLimits::default(),
            extra_binds: Vec::new(),
            // The image rootfs is read-only by default: a build
            // writes the prepared root and the bounded tmpfs
            // scratch mounts, never the image. Writable rootfs
            // is an explicit opt-out.
            read_only_rootfs: true,
            relabel: Relabel::default(),
            nested_userns: false,
            sys_chroot: false,
            allow_image_volumes: false,
            umask: None,
        })
    }

    pub fn with_run_as(mut self, run_as: RunAs) -> Self {
        self.run_as = run_as;
        self
    }

    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }

    pub fn with_workdir(mut self, workdir: PosixPath) -> Self {
        self.workdir = Some(workdir);
        self
    }

    pub fn with_relabel(mut self, relabel: Relabel) -> Self {
        self.relabel = relabel;
        self
    }

    pub fn with_nested_userns(mut self, nested: bool) -> Self {
        self.nested_userns = nested;
        self
    }

    pub fn with_sys_chroot(mut self, chroot: bool) -> Self {
        self.sys_chroot = chroot;
        self
    }

    pub fn with_limits(mut self, limits: ResourceLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn with_extra_binds(mut self, extra_binds: Vec<BindMount>) -> Self {
        self.extra_binds = extra_binds;
        self
    }

    pub fn with_read_only_rootfs(mut self, read_only: bool) -> Self {
        self.read_only_rootfs = read_only;
        self
    }

    pub fn with_allow_image_volumes(mut self, allow: bool) -> Self {
        self.allow_image_volumes = allow;
        self
    }

    pub fn with_umask(mut self, umask: Option<u32>) -> Self {
        self.umask = umask;
        self
    }
}

fn validate_image(image: &str) -> Result<(), RunnerError> {
    if image.is_empty()
        || image.starts_with('-')
        || image.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(RunnerError::InvalidImage(image.to_owned()));
    }
    Ok(())
}

/// A fully constructed engine invocation: program plus typed argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub program: String,
    pub args: Vec<String>,
}

impl Invocation {
    pub fn to_command(&self) -> std::process::Command {
        let mut command = std::process::Command::new(&self.program);
        command.args(&self.args);
        scrub_client_env(&mut command);
        command
    }
}

/// Host environment the container client may inherit:
/// `PATH` to find the client and its helpers, `HOME` and
/// `XDG_RUNTIME_DIR` for rootless podman storage and its
/// runtime directory. Everything else is scrubbed, so
/// ambient `DOCKER_HOST`, `CONTAINERS_CONF`, registry, or
/// proxy variables cannot redirect the client or change
/// the invocation the plan constructed.
const CLIENT_ENV_ALLOWLIST: &[&str] = &["PATH", "HOME", "XDG_RUNTIME_DIR"];

fn client_env(
    get: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<(&'static str, std::ffi::OsString)> {
    CLIENT_ENV_ALLOWLIST
        .iter()
        .filter_map(|name| get(name).map(|value| (*name, value)))
        .collect()
}

/// Clear a host-side client command's environment down to
/// [`CLIENT_ENV_ALLOWLIST`]. Every spawn of the container
/// client goes through this, including timeout cleanup:
/// a remove under a different ambient `DOCKER_HOST` than
/// the run would target another daemon and leave the
/// container behind.
fn scrub_client_env(command: &mut std::process::Command) {
    command.env_clear();
    for (name, value) in client_env(|name| std::env::var_os(name)) {
        command.env(name, value);
    }
}

/// Host system sources a bind must never name: the whole
/// filesystem, host processes/kernel/devices, and the runtime
/// directory holding engine sockets, and host configuration.
/// Lexical here (dot
/// components refuse outright, so `/./proc` and `/srv/../proc`
/// cannot spell around the prefixes); both execution entries
/// re-check the resolved source, so a symlink into a
/// sensitive tree refuses too.
fn sensitive_bind_source(source: &str) -> bool {
    if source == "/"
        || source
            .split('/')
            .any(|component| component == "." || component == "..")
    {
        return true;
    }
    // First component, folded like the resolved comparison
    // so `/ETC` and Win32 trailing spellings refuse at argv
    // construction too, not only at the execution entries.
    let first = source
        .strip_prefix('/')
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("");
    SENSITIVE_TREES
        .iter()
        .any(|tree| normalize_component(std::ffi::OsStr::new(first)) == *tree)
}

/// Host system trees a root or bind source must never name
/// or resolve into.
const SENSITIVE_TREES: &[&str] = &["proc", "sys", "dev", "run", "etc"];

/// A path component that could not be resolved, so no policy
/// verdict could be established for the path carrying it.
#[derive(Debug)]
struct ResolutionError {
    path: PathBuf,
    kind: std::io::ErrorKind,
    message: String,
}

impl ResolutionError {
    fn new(path: &Path, error: &std::io::Error) -> Self {
        Self {
            path: path.to_path_buf(),
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

/// Resolve `path` component by component and report whether
/// the result names a host system tree. Both spellings are
/// protected: the named tree (`/etc`) and its resolved target
/// (macOS `/private/etc`), so canonicalizing a symlinked
/// system directory cannot launder the name away, and naming
/// the target directly refuses too. Relative paths resolve
/// against the working directory, named and resolved alike,
/// so a relative root under a symlinked system directory is
/// sensitive however it is spelled. Dot components resolve
/// against the stack built so far, and each existing
/// component is canonicalized as it is pushed, so a symlinked
/// component resolves to its target before later components
/// (including `..`) apply, and a not-yet-existing child of a
/// symlinked system tree still resolves into that tree.
/// Component-based, not string-based: a non-UTF-8 child name
/// under a sensitive tree is still sensitive. A component
/// that cannot be resolved refuses with the resolution
/// error, distinct from an established policy match; a
/// policy match established by name alone still reports as
/// one even when resolution also failed.
fn resolved_sensitive(path: &Path) -> Result<bool, ResolutionError> {
    if path.is_absolute() {
        resolved_sensitive_from(path, Path::new("/"))
    } else {
        match std::env::current_dir() {
            Ok(cwd) => resolved_sensitive_from(path, &cwd),
            // No working directory to resolve against: the
            // relative spelling cannot be proven safe, and no
            // policy match is established either.
            Err(error) => Err(ResolutionError::new(path, &error)),
        }
    }
}

fn resolved_sensitive_from(path: &Path, cwd: &Path) -> Result<bool, ResolutionError> {
    let protected: Vec<PathBuf> = SENSITIVE_TREES
        .iter()
        .map(|tree| PathBuf::from(format!("/{tree}")))
        .collect();
    resolved_sensitive_against(path, cwd, &protected, true)
}

fn resolved_sensitive_against(
    path: &Path,
    cwd: &Path,
    protected: &[PathBuf],
    protect_root: bool,
) -> Result<bool, ResolutionError> {
    use std::path::Component;
    // The named stack keeps the caller's spelling (relative
    // paths against the named working directory); the
    // resolved stack canonicalizes each existing component
    // and follows dangling symlinks to their named target,
    // so a not-yet-existing child of a dangling link into a
    // system tree resolves into that tree before anything
    // creates it. A resolution failure is recorded, not
    // returned at once: the named walk may still establish
    // a policy match.
    let mut named = PathBuf::new();
    let mut resolved = PathBuf::new();
    let mut failure: Option<ResolutionError> = None;
    if path.is_absolute() {
        named.push("/");
        resolved.push("/");
    } else {
        for component in cwd.components() {
            match component {
                Component::RootDir => {
                    named.push("/");
                    resolved.push("/");
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    named.pop();
                    resolved.pop();
                }
                Component::Normal(name) => {
                    named.push(name);
                    resolved.push(name);
                }
                // A Windows drive prefix on the working
                // directory is part of both stacks; a rooted
                // candidate (`/etc`) still resets them at its
                // root component below.
                Component::Prefix(prefix) => {
                    named.push(prefix.as_os_str());
                    resolved.push(prefix.as_os_str());
                }
            }
        }
        match std::fs::canonicalize(cwd) {
            Ok(canonical) => resolved = canonical,
            Err(error) => {
                failure = Some(ResolutionError::new(cwd, &error));
            }
        }
    }
    for component in path.components() {
        match component {
            Component::RootDir => named = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                named.pop();
            }
            Component::Normal(name) => named.push(name),
            Component::Prefix(prefix) => named.push(prefix.as_os_str()),
        }
    }
    let mut budget = WALK_BUDGET;
    walk_resolved(&mut resolved, path, &mut failure, 0, &mut budget);
    // At, under, or above a protected tree: an ancestor of
    // a system tree (the filesystem root reached through a
    // symlink, `/private` above `/private/etc`, a Windows
    // drive root) exposes the tree just as naming it does.
    // Comparison is over normal components only, so a
    // drive-rooted spelling (`C:\etc`, `\\?\C:\etc`)
    // touches the rooted tree it names; on case-insensitive
    // filesystems the comparison folds case (and Win32
    // trailing dot/space spellings) so an absent system
    // tree cannot be spelled around.
    let touches = |candidate: &Path, tree: &Path| {
        let normal = |path: &Path| -> Vec<String> {
            path.components()
                .filter_map(|component| match component {
                    Component::Normal(name) => Some(normalize_component(name)),
                    _ => None,
                })
                .collect()
        };
        let candidate = normal(candidate);
        let tree = normal(tree);
        candidate.starts_with(&tree) || tree.starts_with(&candidate)
    };
    // Named trees and their resolved targets both protect:
    // `/etc/newroot` by name, `/private/etc/newroot` by
    // target, and either spelling reached through any other
    // symlink by resolution. A dangling protected tree
    // protects its link-target spelling too, so naming the
    // absent target directly refuses instead of creating
    // the system tree.
    let targets: Vec<PathBuf> = protected
        .iter()
        .filter_map(|tree| protected_target(tree, &mut failure))
        .collect();
    let sensitive = (protect_root && (named == Path::new("/") || resolved == Path::new("/")))
        || protected.iter().any(|tree| touches(&named, tree))
        || protected
            .iter()
            .chain(targets.iter())
            .any(|tree| touches(&resolved, tree));
    if sensitive {
        return Ok(true);
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(false),
    }
}

/// Component spelling for protected-tree comparison: exact
/// on case-sensitive filesystems, case-folded (with Win32
/// trailing dot/space forms stripped) where the filesystem
/// itself folds.
fn normalize_component(name: &std::ffi::OsStr) -> String {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let folded = name.to_string_lossy().to_lowercase();
        #[cfg(windows)]
        let folded = folded.trim_end_matches(['.', ' ']).to_owned();
        folded
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        name.to_string_lossy().into_owned()
    }
}

/// The tree a protected name resolves to: its canonical
/// target, or the link-target spelling when the target does
/// not exist yet. A protected tree that exists but whose
/// target cannot be established records the failure, so
/// the caller refuses instead of protecting a partial
/// spelling; an absent non-symlink tree has no target.
fn protected_target(tree: &Path, failure: &mut Option<ResolutionError>) -> Option<PathBuf> {
    let canonical_error = match std::fs::canonicalize(tree) {
        Ok(canonical) => return Some(canonical),
        Err(error) => error,
    };
    match std::fs::read_link(tree) {
        Ok(target) => {
            let mut stack = if target.is_absolute() {
                PathBuf::from("/")
            } else {
                tree.parent()
                    .map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
            };
            let mut budget = WALK_BUDGET;
            walk_resolved(&mut stack, &target, failure, 0, &mut budget);
            Some(stack)
        }
        Err(_) => {
            if tree.symlink_metadata().is_ok() {
                failure.get_or_insert_with(|| ResolutionError::new(tree, &canonical_error));
            }
            None
        }
    }
}

/// Total component budget for one resolution walk: depth
/// alone does not bound branching dangling links
/// (`a -> b/b`), whose walk doubles per level.
const WALK_BUDGET: usize = 4096;

/// Walk `path`'s components onto the resolved stack:
/// existing components canonicalize, dangling symlinks are
/// replaced by their target spelling (relative targets
/// against the link's parent) and the walk continues over
/// the remaining components, so `link/child` and
/// `link/../child` resolve where creation through the link
/// would land. Unresolvable components record the first
/// failure and keep the lexical stack.
fn walk_resolved(
    resolved: &mut PathBuf,
    path: &Path,
    failure: &mut Option<ResolutionError>,
    depth: usize,
    budget: &mut usize,
) {
    use std::path::Component;
    if depth > 40 {
        failure.get_or_insert_with(|| ResolutionError {
            path: resolved.clone(),
            kind: std::io::ErrorKind::InvalidInput,
            message: "too many symlinks resolving path".to_owned(),
        });
        return;
    }
    for component in path.components() {
        if *budget == 0 {
            failure.get_or_insert_with(|| ResolutionError {
                path: resolved.clone(),
                kind: std::io::ErrorKind::InvalidInput,
                message: "path resolution budget exceeded".to_owned(),
            });
            return;
        }
        *budget -= 1;
        match component {
            Component::RootDir => *resolved = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
            Component::Normal(name) => {
                resolved.push(name);
                match resolved.symlink_metadata() {
                    Ok(metadata) => match std::fs::canonicalize(&*resolved) {
                        Ok(canonical) => *resolved = canonical,
                        Err(error) => {
                            // A symlink whose target cannot be
                            // canonicalized (dangling, or
                            // inaccessible) still names where
                            // creation through the link lands:
                            // resolve the target spelling, so a
                            // system-tree target establishes the
                            // policy match. The canonicalize
                            // failure is recorded either way; a
                            // non-symlink keeps the lexical
                            // stack.
                            if error.kind() != std::io::ErrorKind::NotFound {
                                failure
                                    .get_or_insert_with(|| ResolutionError::new(resolved, &error));
                            }
                            if metadata.file_type().is_symlink() {
                                match std::fs::read_link(&*resolved) {
                                    Ok(target) => {
                                        resolved.pop();
                                        walk_resolved(
                                            resolved,
                                            &target,
                                            failure,
                                            depth + 1,
                                            budget,
                                        );
                                    }
                                    Err(error) => {
                                        failure.get_or_insert_with(|| {
                                            ResolutionError::new(resolved, &error)
                                        });
                                    }
                                }
                            }
                        }
                    },
                    // Not there (yet), or an intermediate
                    // regular file that cannot resolve
                    // further: the lexical stack stands. Any
                    // other metadata failure (a non-executable
                    // parent hiding a symlink, say) leaves the
                    // component unproven; a rootful engine
                    // could still resolve it.
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) => {}
                    Err(error) => {
                        failure.get_or_insert_with(|| ResolutionError::new(resolved, &error));
                    }
                }
            }
        }
    }
}

/// Canonical sensitive-source re-check for every execution
/// entry (`run_container` and the step executor alike): argv
/// construction is pure and lexical, so a symlinked root or
/// extra-bind source into a host system tree is caught here,
/// before the engine runs.
fn check_canonical_bind_sources(spec: &ContainerSpec) -> Result<(), RunnerError> {
    let check = |source: &Path, named: &str| match resolved_sensitive(source) {
        Ok(true) => Err(RunnerError::InvalidBindSource(named.to_owned())),
        Ok(false) => Ok(()),
        Err(error) => Err(RunnerError::UnresolvableBindSource {
            source: named.to_owned(),
            kind: error.kind,
            message: error.message,
        }),
    };
    check(
        &spec.root.host_root,
        &spec.root.host_root.display().to_string(),
    )?;
    for mount in spec
        .extra_binds
        .iter()
        .filter(|mount| mount.kind == MountKind::Bind)
    {
        check(Path::new(&mount.source), &mount.source)?;
    }
    Ok(())
}

/// One bounded tmpfs scratch mount over an image directory a
/// read-only rootfs would otherwise leave unwritable.
struct ScratchMount {
    target: &'static str,
    mode: u32,
    size: u64,
}

/// Scratch mounts for a read-only image rootfs: the standard
/// temp directories, the runtime directory, and image shared
/// memory, each explicitly size-bounded (the caller's memory
/// limit, else 64 MiB; the runtime directory at most
/// 16 MiB). Docker's `--read-only` adds none of these;
/// podman's `--read-only-tmpfs` adds them host-sized, so the
/// explicit bounded mounts override that default on podman
/// and provide the directories on docker, one model for
/// both engines. A caller extra bind or root mount exactly
/// at a scratch target owns that tree and the default
/// yields; a mount above a scratch target does not, since
/// podman's read-only tmpfs default would otherwise add
/// its host-sized tmpfs nested inside it, shadowing the
/// tree unbounded — the bounded scratch mount takes that
/// subdirectory instead. A writable image rootfs needs no
/// scratch mounts.
fn scratch_mounts(spec: &ContainerSpec) -> Vec<ScratchMount> {
    if !spec.read_only_rootfs {
        return Vec::new();
    }
    let bound = spec.limits.memory_bytes.unwrap_or(64 * 1024 * 1024);
    let candidates = [
        ("/tmp", 0o1777, bound),
        ("/var/tmp", 0o1777, bound),
        ("/run", 0o755, bound.min(16 * 1024 * 1024)),
        ("/dev/shm", 0o1777, bound),
    ];
    candidates
        .into_iter()
        .filter(|(target, _, _)| {
            spec.root.mount_point.as_str() != *target
                && !spec
                    .extra_binds
                    .iter()
                    .any(|mount| mount.target.as_str() == *target)
        })
        .map(|(target, mode, size)| ScratchMount { target, mode, size })
        .collect()
}

fn scratch_mount_arg(engine: ContainerEngine, mount: &ScratchMount) -> String {
    // nosuid/noexec/nodev like host /tmp: scratch is data,
    // never a program or device. Docker tmpfs carries those
    // by default and has no option spelling for them.
    if engine == ContainerEngine::Docker {
        format!(
            "--mount=type=tmpfs,target={},tmpfs-mode={:o},tmpfs-size={}",
            mount.target, mount.mode, mount.size
        )
    } else {
        format!(
            "--mount=type=tmpfs,target={},tmpfs-mode={:o},tmpfs-size={},nosuid,noexec,nodev",
            mount.target, mount.mode, mount.size
        )
    }
}

/// Construct the podman/docker argv for a spec. Pure: no filesystem
/// or engine access, so argv is unit-testable without a container.
pub fn build_invocation(spec: &ContainerSpec) -> Result<Invocation, RunnerError> {
    validate_image(&spec.image)?;
    spec.limits.validate()?;
    for (key, value) in &spec.env {
        validate_env(key, value)?;
    }
    let host_root = host_path_string(&spec.root.host_root)?;
    if sensitive_bind_source(&host_root) {
        return Err(RunnerError::InvalidBindSource(host_root));
    }
    if !host_root.starts_with('/') {
        return Err(RunnerError::InvalidRootPath(
            "host root must be absolute for a bind mount".to_owned(),
        ));
    }
    let plan = RootPrepPlan::new(&spec.root)?;

    if spec.engine == ContainerEngine::Docker && spec.nested_userns {
        // Docker's only form, systempaths=unconfined, drops
        // every system path mask; it cannot scope the
        // exception to /proc the way podman's unmask does.
        return Err(RunnerError::Unsupported(
            "docker cannot scope the nested user namespace unmask to /proc; \
             systempaths=unconfined would drop every system path mask, \
             use podman for nested steps"
                .to_owned(),
        ));
    }
    if spec.engine == ContainerEngine::Docker && !spec.allow_image_volumes {
        return Err(RunnerError::Unsupported(
            concat!(
                "docker cannot ignore image-declared VOLUME paths; they would ",
                "mount as unbounded anonymous volumes, set allow_image_volumes ",
                "to accept them, or use podman"
            )
            .to_owned(),
        ));
    }
    if spec.engine == ContainerEngine::Docker && spec.umask.is_some() {
        return Err(RunnerError::Unsupported(
            "docker spells no container umask option; the declared step umask \
             would be dropped, use podman"
                .to_owned(),
        ));
    }
    if spec.umask.is_some_and(|umask| umask > 0o777) {
        return Err(RunnerError::Unsupported(
            "container umask past 0o777 refuses".to_owned(),
        ));
    }
    if spec.engine == ContainerEngine::Docker && spec.relabel != Relabel::None {
        return Err(RunnerError::Unsupported(
            "docker --mount has no SELinux relabel form; set Relabel::None and label the root caller-side, or use podman"
                .to_owned(),
        ));
    }
    // No network, ever: declared inputs are materialized on
    // the host before invocation, and no spec field can ask
    // for host networking.
    let mut args: Vec<String> = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "--network=none".to_owned(),
        format!("--hostname={}", spec.root.hostname),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
    ];
    if spec.sys_chroot {
        if spec.run_as != RunAs::Root && !spec.nested_userns {
            return Err(RunnerError::Unsupported(
                "sys_chroot requires a root invocation or a nested \
                 user namespace; CAP_SYS_CHROOT is not granted to \
                 plain build-user steps"
                    .to_owned(),
            ));
        }
        // Root steps chroot directly. A build-user step
        // declaring nested_userns chroots inside its own
        // user namespace (docker packages
        // introspection): cap-drop=ALL's seccomp profile
        // still gates the chroot syscall there, so
        // SYS_CHROOT must ride this invocation. Podman
        // grants it ambient/effective to the build user
        // (probed CapEff=0x40000, plain chroot also
        // succeeds), so the judgement is a scoped chroot
        // capability in this disposable
        // no-new-privileges, network-none invocation,
        // declared on the step, never a default.
        args.push("--cap-add=SYS_CHROOT".to_owned());
    }
    if spec.engine == ContainerEngine::Podman {
        if !spec.allow_image_volumes {
            // Image-declared VOLUME paths never become
            // anonymous volumes: scratch is the prepared
            // root and the bounded tmpfs mounts, nothing
            // else.
            args.push("--image-volume=ignore".to_owned());
        }
        // A build step is never systemd init: systemd mode
        // would add host-sized tmpfs at /run/lock and
        // /var/lib/journal for a command so named.
        args.push("--systemd=false".to_owned());
    }
    if spec.nested_userns {
        // Bubblewrap inside the container mounts devpts/proc
        // in its own user+pid namespaces. SELinux confinement
        // denies the devpts mount on an enforcing host, and
        // the runtime's masked /proc overmounts deny the proc
        // mount in the child pid namespace. Only a step
        // declaring nested user namespaces gets the label
        // disabled and /proc unmasked, for that invocation
        // alone; masks outside /proc stay masked. Docker
        // refused above: it cannot express this scope.
        debug_assert_eq!(spec.engine, ContainerEngine::Podman);
        args.push("--security-opt=label=disable".to_owned());
        args.push("--security-opt=unmask=/proc/*".to_owned());
    }
    if let Some(cpus_milli) = spec.limits.cpus_milli {
        args.push(format!(
            "--cpus={}.{:03}",
            cpus_milli / 1000,
            cpus_milli % 1000
        ));
    }
    if let Some(memory_bytes) = spec.limits.memory_bytes {
        args.push(format!("--memory={memory_bytes}"));
    }
    if let Some(pids) = spec.limits.pids {
        args.push(format!("--pids-limit={pids}"));
    }
    if !spec.read_only_rootfs {
        // Image shared memory stays bounded on a writable
        // rootfs too, where no scratch mount replaces the
        // runtime default. A read-only rootfs gets the
        // bounded scratch mount instead.
        let bound = spec.limits.memory_bytes.unwrap_or(64 * 1024 * 1024);
        args.push(format!("--shm-size={bound}"));
    }
    let (uid, gid) = spec.run_as.uid_gid(&spec.root.user);
    // Numeric user only, and no `--group-add` is ever emitted
    // (caller extra args carrying it are refused): the step's
    // supplementary groups are the runtime's numeric-user
    // default, the primary gid alone. The empty-supplementary
    // guarantee is the in-root executor's engine-owned drop,
    // not this shape's.
    if spec.engine == ContainerEngine::Podman && spec.run_as == RunAs::BuildUser {
        args.push(format!("--userns=keep-id:uid={uid},gid={gid}"));
    }
    args.push(format!("--user={uid}:{gid}"));
    if let Some(umask) = spec.umask {
        // Podman only: docker refused above.
        args.push(format!("--umask={umask:04o}"));
    }

    let workdir = spec.workdir.clone().unwrap_or_else(PosixPath::root);
    args.push(format!(
        "--workdir={}",
        spec.root.mount_point.join_path(&workdir)
    ));
    for (key, value) in &spec.env {
        args.push(format!("--env={key}={value}"));
    }

    // An extra bind nested with a plan mount (devpts, shared
    // memory, devices) or with another extra bind shadows
    // part of it; nesting under the root bind itself is the point
    // of an extra bind and stays allowed. Exact duplicates keep
    // the DuplicateMountTarget error below.
    let nests = |outer: &str, inner: &str| {
        inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    for mount in &spec.extra_binds {
        // An extra bind is caller-declared input, never host
        // system state (see `sensitive_bind_source`).
        if mount.kind == MountKind::Bind && sensitive_bind_source(&mount.source) {
            return Err(RunnerError::InvalidBindSource(mount.source.clone()));
        }
        let target = mount.target.as_str();
        let mount_point = spec.root.mount_point.as_str();
        if target == "/" || nests(target, mount_point) {
            return Err(RunnerError::InvalidBindTarget(target.to_owned()));
        }
        if target == mount_point {
            continue;
        }
        let shadowed = plan
            .mounts()
            .skip(1)
            .map(|plan_mount| plan_mount.target.as_str())
            .filter(|other| *other != target)
            .chain(
                spec.extra_binds
                    .iter()
                    .map(|other| other.target.as_str())
                    .filter(|other| *other != target),
            )
            .any(|other| nests(target, other) || nests(other, target));
        if shadowed {
            return Err(RunnerError::InvalidBindTarget(target.to_owned()));
        }
    }
    let mut targets = std::collections::BTreeSet::new();
    // Bounded scratch first, then plan mounts and caller
    // extra binds: a root or extra bind nested inside a
    // scratch directory mounts over it, and the scratch
    // defaults already yielded to any mount exactly at
    // their target.
    let scratch = scratch_mounts(spec);
    for mount in &scratch {
        if !targets.insert(mount.target.to_owned()) {
            return Err(RunnerError::DuplicateMountTarget(mount.target.to_owned()));
        }
        args.push(scratch_mount_arg(spec.engine, mount));
    }
    for mount in plan.mounts().chain(spec.extra_binds.iter()) {
        mount.validate()?;
        if !targets.insert(mount.target.as_str().to_owned()) {
            return Err(RunnerError::DuplicateMountTarget(mount.target.to_string()));
        }
        let rendered = match mount.kind {
            MountKind::Bind => {
                let mut rendered = format!(
                    "--mount=type=bind,source={},target={}",
                    mount.source, mount.target
                );
                if mount.read_only {
                    rendered.push_str(",readonly");
                }
                // The prepared root and caller extra binds carry
                // the relabel; device binds never do (relabelling
                // a host device node is not the caller's to ask).
                let is_device = plan
                    .devices
                    .iter()
                    .any(|device| device.target == mount.target);
                if !is_device {
                    match spec.relabel {
                        Relabel::None => {}
                        Relabel::Shared => rendered.push_str(",relabel=shared"),
                        Relabel::Private => rendered.push_str(",relabel=private"),
                    }
                }
                rendered
            }
            MountKind::Tmpfs => {
                // Private shared memory, bounded: the memory
                // limit when the caller set one, else 64 MiB.
                let size = spec.limits.memory_bytes.unwrap_or(64 * 1024 * 1024);
                // nosuid/noexec/nodev like host /dev/shm: shared
                // memory is data, never a program or device.
                // noswap is rootful-only in podman; the size
                // bound above is the rootless control.
                // Docker tmpfs carries those by default and has
                // no option spelling for them.
                if spec.engine == ContainerEngine::Docker {
                    format!(
                        "--mount=type=tmpfs,target={},tmpfs-mode=1777,tmpfs-size={size}",
                        mount.target
                    )
                } else {
                    format!(
                        "--mount=type=tmpfs,target={},tmpfs-mode=1777,tmpfs-size={size},nosuid,noexec,nodev",
                        mount.target
                    )
                }
            }
            MountKind::Devpts => {
                if spec.engine == ContainerEngine::Docker {
                    // Docker has no devpts mount type; an empty
                    // tmpfs keeps the directory present with no
                    // terminals, never the host's. Explicitly
                    // capped: a directory meant to stay empty
                    // never gets a host-sized default.
                    format!(
                        "--mount=type=tmpfs,target={},tmpfs-mode=755,tmpfs-size=1048576",
                        mount.target
                    )
                } else {
                    // No nosuid/noexec spelling exists for a
                    // podman devpts mount (mode/ptmxmode/uid/gid
                    // only); the mount is fresh and private, and
                    // no-new-privileges covers setuid execution.
                    // ptmxmode=666: the runtime default 000 makes
                    // ptmx unopenable even for container root
                    // under cap-drop=ALL, so the fresh devpts
                    // would be decoration. mode=620 matches the
                    // image's own /dev/pts.
                    format!(
                        "--mount=type=devpts,target={},mode=620,ptmxmode=666",
                        mount.target
                    )
                }
            }
        };
        args.push(rendered);
    }
    if spec.read_only_rootfs {
        args.push("--read-only".to_owned());
        if spec.engine == ContainerEngine::Podman {
            // Pinned, not host-configured: the bounded
            // scratch mounts override the host-sized tmpfs
            // defaults this would otherwise add, and /dev
            // keeps its runtime tmpfs.
            args.push("--read-only-tmpfs=true".to_owned());
        }
    }
    args.push(spec.image.clone());
    args.push(spec.command.program().to_owned());
    // Root-relative argv paths resolve against the mount point:
    // the root as the container sees it, not the host root.
    // Root glob patterns expand against the host root, the
    // same tree the mount point names inside the container.
    args.extend(
        spec.command
            .resolved_args_expanding(spec.root.mount_point.as_str(), &spec.root.host_root)?,
    );

    Ok(Invocation {
        program: spec.engine.program().to_owned(),
        args,
    })
}

/// Result of one executed process, with captured output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessOutcome {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// Combined stdout/stderr captured from the process,
    /// retained head-and-tail at the shared
    /// retained-output bound with a truncation marker
    /// naming dropped bytes.
    pub output: String,
    /// The process's stdout and stderr apart, bounded
    /// as `output`, in the step outcome's shared type.
    pub streams: Option<crate::install::SeparateStreams>,
    /// Writing a declared capture spool failed naming
    /// the error; publication fails explicitly instead
    /// of publishing a truncated report.
    pub spool_error: Option<String>,
    /// The timeout expired, killing the process or
    /// ending a busy-spawn retry before it started.
    pub timed_out: bool,
}

impl ProcessOutcome {
    pub fn exited(exit_code: i32) -> Self {
        Self {
            exit_code: Some(exit_code),
            ..Self::default()
        }
    }

    pub fn success(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessError {
    pub kind: std::io::ErrorKind,
    pub message: String,
}

impl std::fmt::Display for ProcessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "process error ({:?}): {}", self.kind, self.message)
    }
}

impl std::error::Error for ProcessError {}

/// Executes a constructed invocation, capturing combined output
/// and killing the process at `timeout` when given.
pub trait ProcessExecutor {
    fn execute(
        &mut self,
        invocation: &Invocation,
        timeout: Option<std::time::Duration>,
    ) -> Result<ProcessOutcome, ProcessError>;

    /// Execute spooling the process's full stdout to
    /// `spool` beside the bounded retention: a declared
    /// output capture publishes the spool whole. The
    /// default writes the bounded outcome output, which
    /// is all a fake executor captured; the system
    /// executor spools every chunk as it drains.
    fn execute_spooled(
        &mut self,
        invocation: &Invocation,
        timeout: Option<std::time::Duration>,
        spool: std::sync::Arc<std::sync::Mutex<std::fs::File>>,
    ) -> Result<ProcessOutcome, ProcessError> {
        let mut outcome = self.execute(invocation, timeout)?;
        use std::io::Write;
        // The spool carries stdout whole: the separate
        // capture when the executor kept one (empty
        // included), else the combined output a fake
        // executor captured.
        let spooled = match &outcome.streams {
            Some(streams) => streams.stdout.clone(),
            None => outcome.output.clone(),
        };
        let written = spool
            .lock()
            .map_err(|_| "capture spool lock poisoned".to_owned())
            .and_then(|mut file| {
                file.write_all(spooled.as_bytes())
                    .map_err(|error| format!("cannot spool captured output: {error}"))
            });
        if let Err(error) = written {
            outcome.spool_error = Some(error);
        }
        Ok(outcome)
    }
}

#[derive(Debug, Default)]
pub struct SystemExecutor;

/// Grace for pipe readers to reach EOF after the process exits or
/// is killed, before the process group / container is killed and
/// the readers are abandoned. A background grandchild holding a
/// pipe must not hang the executor.
const PIPE_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// Queued output chunks between the pipe readers and the
/// collector. Each chunk is at most one 8 KiB pipe read, so
/// the queue holds at most 512 KiB however chatty the step.
const OUTPUT_CHANNEL_CHUNKS: usize = 64;

/// Bound on each container-cleanup phase: waiting for the
/// runtime to write the cidfile, inspecting the container
/// to verify ownership, spawning the `rm -f` child, and
/// waiting for it to finish.
const CONTAINER_REMOVE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Bound on retrying a spawn that refuses with
/// `ExecutableFileBusy`: long enough for a writer holding
/// the program file open to release it under load, short
/// enough that a genuinely busy program fails the step
/// instead of hanging it. Every spawn retries under this
/// bound: step programs, container cleanup, the process
/// group kill, and host tools.
pub const SPAWN_BUSY_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Bounds the system executor runs under. Production uses
/// `Default`; tests widen individual fields so they do not
/// race host scheduling delay against production values.
struct ExecutorBounds {
    spawn_wait: std::time::Duration,
    remove_wait: std::time::Duration,
    drain_grace: std::time::Duration,
}

impl Default for ExecutorBounds {
    fn default() -> Self {
        Self {
            spawn_wait: SPAWN_BUSY_WAIT,
            remove_wait: CONTAINER_REMOVE_WAIT,
            drain_grace: PIPE_DRAIN_GRACE,
        }
    }
}

/// A container run the executor can remove on timeout. Cleanup
/// identity is the runtime-written container id in a cidfile
/// plus an ownership label injected into the run: the label
/// key and value carry an unguessable per-run token, and
/// cleanup verifies the container inspect reports that exact
/// id and token before `rm -f`, so a stale caller cidfile, a
/// pre-planted id, or a caller `--name` naming somebody
/// else's container can never be removed. Without a caller
/// `--cidfile` the cidfile lives in a fresh private directory
/// only this run owns; a caller `--cidfile` is honoured for
/// the runtime to write, but its contents alone never
/// authorise removal. There is no name fallback: no verified
/// id, no removal.
#[derive(Debug)]
struct ContainerRun {
    program: String,
    cidfile: String,
    /// Private directory holding the injected cidfile, when
    /// this run created one; removed on drop. `None` for a
    /// caller cidfile, which is never deleted here.
    private_dir: Option<PathBuf>,
    ownership_token: String,
}

/// Ownership label injected into a container run: key and
/// value both carry the per-run token.
fn ownership_label(token: &str) -> String {
    format!("buildcrab.cleanup.{token}={token}")
}

impl Drop for ContainerRun {
    fn drop(&mut self) {
        if let Some(dir) = &self.private_dir {
            let _ = std::fs::remove_file(&self.cidfile);
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// Unguessable per-run ownership token (hex). Read from the
/// OS random source where available; the fallback mixes pid,
/// time, and a process counter, which still keeps the label
/// distinct from any container created before this run.
fn ownership_token() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok()
    {
        return bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    }
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    format!(
        "{:016x}{:016x}",
        nanos as u64,
        (std::process::id() as u64) << 32 | unique
    )
}

/// Fresh private directory for an injected cidfile: created
/// exclusively (never a predictable path another process can
/// pre-plant in the shared temp dir) with owner-only access
/// on unix, so only this run and the runtime it spawns can
/// write the cidfile inside it.
fn private_cidfile_dir() -> std::io::Result<PathBuf> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    loop {
        let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-run-{}-{nanos}-{unique}",
            std::process::id()
        ));
        #[cfg(unix)]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(not(unix))]
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    // The creation mode is umask-filtered; pin
                    // owner-only exactly, or fail closed.
                    if let Err(error) =
                        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    {
                        let _ = std::fs::remove_dir(&dir);
                        return Err(error);
                    }
                }
                return Ok(dir);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Long `podman run` / `docker run` options that take a value.
/// The tables exist only to locate a caller `--cidfile` in
/// the runtime section before the image;
/// they are not the cleanup mechanism, and an option missing
/// from them must not leak a container. An unknown option
/// without `=` stops the scan (whether it takes a value is
/// unknowable here): a later `--name` is then simply not
/// scanned, which is harmless (names are never cleanup
/// identity), while a later
/// `--cidfile` could override the injected one (last wins), so
/// that one ambiguous shape is refused naming it. Tokens after
/// the image are the container command and never identity.
const RUN_VALUE_OPTIONS: &[&str] = &[
    "add-host",
    "annotation",
    "arch",
    "attach",
    "authfile",
    "blkio-weight",
    "blkio-weight-device",
    "cap-add",
    "cap-drop",
    "cgroup-conf",
    "cgroup-parent",
    "cgroupns",
    "cgroups",
    "cidfile",
    "conmon-pidfile",
    "cpu-count",
    "cpu-percent",
    "cpu-period",
    "cpu-quota",
    "cpu-rt-period",
    "cpu-rt-runtime",
    "cpu-shares",
    "cpus",
    "cpuset-cpus",
    "cpuset-mems",
    "detach-keys",
    "device",
    "device-cgroup-rule",
    "device-read-bps",
    "device-read-iops",
    "device-write-bps",
    "device-write-iops",
    "dns",
    "dns-option",
    "dns-search",
    "entrypoint",
    "env",
    "env-file",
    "expose",
    "gidmap",
    "gpus",
    "group-add",
    "health-cmd",
    "health-interval",
    "health-max-log-count",
    "health-max-log-size",
    "health-on-failure",
    "health-retries",
    "health-start-period",
    "health-startup-cmd",
    "health-startup-interval",
    "health-startup-retries",
    "health-startup-success",
    "health-startup-timeout",
    "health-timeout",
    "hostname",
    "image-volume",
    "io-maxbandwidth",
    "io-maxiops",
    "ip",
    "ip6",
    "ipc",
    "isolation",
    "kernel-memory",
    "label",
    "label-file",
    "link",
    "link-local-ip",
    "log-driver",
    "log-opt",
    "mac-address",
    "memory",
    "memory-reservation",
    "memory-swap",
    "memory-swappiness",
    "mount",
    "name",
    "net",
    "network",
    "network-alias",
    "oom-score-adj",
    "os",
    "passwd-entry",
    "personality",
    "pid",
    "pids-limit",
    "platform",
    "pod",
    "pod-id-file",
    "publish",
    "pull",
    "requires",
    "restart",
    "retry",
    "retry-delay",
    "runtime",
    "runtime-flag",
    "sdnotify",
    "secret",
    "security-opt",
    "shm-size",
    "shm-size-systemd",
    "stop-signal",
    "stop-timeout",
    "storage-opt",
    "subgidname",
    "subuidname",
    "sysctl",
    "systemd",
    "time",
    "timeout",
    "tmpfs",
    "tz",
    "uidmap",
    "ulimit",
    "umask",
    "unsetenv",
    "user",
    "userns",
    "uts",
    "variant",
    "volume",
    "volumes-from",
    "workdir",
];

/// Long `run` options that take no value.
const RUN_BOOL_OPTIONS: &[&str] = &[
    "detach",
    "help",
    "http-proxy",
    "init",
    "interactive",
    "no-healthcheck",
    "oom-kill-disable",
    "privileged",
    "publish-all",
    "read-only",
    "read-only-tmpfs",
    "replace",
    "rm",
    "rmi",
    "sig-proxy",
    "tls-verify",
    "tty",
    "unsetenv-all",
    "version",
];

/// What the runtime-section scan found: a caller
/// `--cidfile` before the image positional (`--` ends the
/// section, value-taking options consume their value even when
/// it looks like an option), plus where the scan stopped at an
/// option it cannot classify, if it did.
struct RuntimeScan {
    cidfile: Option<String>,
    unknown_stop: Option<usize>,
}

fn runtime_scan(args: &[String]) -> RuntimeScan {
    let mut cidfile = None;
    let mut index = 1;
    while index < args.len() {
        let arg = &args[index];
        index += 1;
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (option, inline) = match long.split_once('=') {
                Some((option, value)) => (option, Some(value.to_owned())),
                None => (long, None),
            };
            let value = match inline {
                Some(value) => Some(value),
                None if RUN_VALUE_OPTIONS.contains(&option) => {
                    let value = args.get(index).cloned();
                    index += 1;
                    value
                }
                None if RUN_BOOL_OPTIONS.contains(&option) => None,
                None => {
                    return RuntimeScan {
                        cidfile,
                        unknown_stop: Some(index - 1),
                    };
                }
            };
            if option == "cidfile" {
                cidfile = value;
            }
            continue;
        }
        // Short cluster: value-taking letters consume the rest
        // of the token or the next token; boolean letters
        // (`-ditP`) continue the cluster. An unknown letter
        // stops the scan: whether it takes a value is
        // unknowable here.
        let cluster = arg[1..].split('=').next().unwrap_or_default();
        let mut stop = false;
        for (offset, letter) in cluster.char_indices() {
            if "acehlmpuvw".contains(letter) {
                if offset + letter.len_utf8() == cluster.len() && !arg.contains('=') {
                    index += 1;
                }
                break;
            }
            if !"ditP".contains(letter) {
                stop = true;
                break;
            }
        }
        if stop {
            return RuntimeScan {
                cidfile,
                unknown_stop: Some(index - 1),
            };
        }
    }
    RuntimeScan {
        cidfile,
        unknown_stop: None,
    }
}

fn container_run(
    invocation: &Invocation,
) -> Result<Option<(ContainerRun, Invocation)>, ProcessError> {
    let Some(program_name) = Path::new(&invocation.program)
        .file_name()
        .and_then(|name| name.to_str())
    else {
        return Ok(None);
    };
    if !matches!(program_name, "podman" | "docker")
        || invocation.args.first().map(String::as_str) != Some("run")
    {
        return Ok(None);
    }
    let scan = runtime_scan(&invocation.args);
    if let Some(stop) = scan.unknown_stop {
        // A --cidfile past an unclassifiable option might be a
        // runtime option overriding the injected cidfile (last
        // wins) or a command token; the two cannot be told
        // apart, so refuse naming it rather than risk cleanup
        // reading a cidfile the runtime never wrote.
        if invocation.args[stop..]
            .iter()
            .any(|arg| arg == "--cidfile" || arg.starts_with("--cidfile="))
        {
            return Err(ProcessError {
                kind: std::io::ErrorKind::Unsupported,
                message: format!(
                    "container run carries a --cidfile after option {:?}, which buildcrab cannot classify; refusing rather than guess the cleanup identity",
                    invocation.args[stop]
                ),
            });
        }
    }
    let ownership_token = ownership_token();
    let label = format!("--label={}", ownership_label(&ownership_token));
    if let Some(cidfile) = scan.cidfile {
        if cidfile.is_empty() {
            return Err(ProcessError {
                kind: std::io::ErrorKind::Unsupported,
                message: "container run carries an empty --cidfile; refusing rather than guess the cleanup identity".into(),
            });
        }
        // The caller's cidfile is where the runtime writes
        // the id, read only and never deleted here; the
        // injected ownership label is what authorises
        // cleanup to remove the id found there.
        let mut args = vec!["run".to_owned(), label];
        args.extend(invocation.args.iter().skip(1).cloned());
        return Ok(Some((
            ContainerRun {
                program: invocation.program.clone(),
                cidfile,
                private_dir: None,
                ownership_token,
            },
            Invocation {
                program: invocation.program.clone(),
                args,
            },
        )));
    }
    // Inject a cidfile inside a fresh private directory the
    // runtime creates the file in: both podman and docker
    // write the container id there whatever --name or
    // unclassified options follow, and no other process can
    // pre-plant an id at a path inside the private dir.
    let private_dir = private_cidfile_dir().map_err(|error| ProcessError {
        kind: error.kind(),
        message: format!("creating the private cidfile directory failed: {error}"),
    })?;
    let cidfile = private_dir.join("cidfile").display().to_string();
    let mut args = vec!["run".to_owned(), format!("--cidfile={cidfile}"), label];
    args.extend(invocation.args.iter().skip(1).cloned());
    Ok(Some((
        ContainerRun {
            program: invocation.program.clone(),
            cidfile,
            private_dir: Some(private_dir),
            ownership_token,
        },
        Invocation {
            program: invocation.program.clone(),
            args,
        },
    )))
}

/// Spawn, retrying `ExecutableFileBusy` until `bound`
/// expires: a program file another process still holds
/// open for writing (a just-written script whose write fd
/// a forked sibling inherited, an engine binary being
/// replaced) refuses exec transiently, and under load the
/// holder can take a while to release it. Other spawn
/// errors return at once.
pub fn spawn_retry_busy(
    command: &mut std::process::Command,
    bound: std::time::Duration,
) -> std::io::Result<std::process::Child> {
    // A bound too large to represent as an instant never
    // expires; checked_add refuses the overflow panic.
    spawn_retry_busy_until(command, std::time::Instant::now().checked_add(bound))
}

/// [`spawn_retry_busy`] against an absolute deadline, so a
/// caller with its own deadline (a step timeout) retries
/// until that instant exactly, never past it: no attempt
/// starts after the deadline, including the first and the
/// one after a capped sleep. `None` never expires. A
/// deadline already reached refuses with
/// `ExecutableFileBusy` without starting the program.
pub fn spawn_retry_busy_until(
    command: &mut std::process::Command,
    deadline: Option<std::time::Instant>,
) -> std::io::Result<std::process::Child> {
    if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
        return Err(std::io::ErrorKind::ExecutableFileBusy.into());
    }
    loop {
        match command.spawn() {
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                let Some(deadline) = deadline else {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                };
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(error);
                }
                std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
                // No attempt starts after the bound expires.
                if std::time::Instant::now() >= deadline {
                    return Err(error);
                }
            }
            result => return result,
        }
    }
}

/// Read a cidfile's id, or `None` when it does not hold a
/// plausible one yet. Only a regular file is read, opened
/// non-blocking on unix and judged by the opened handle, so
/// a FIFO or device planted at a caller cidfile path cannot
/// block cleanup past its bound; the read itself is capped.
fn read_cidfile_id(path: &str) -> Option<String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut contents = String::new();
    file.by_ref()
        .take(4096)
        .read_to_string(&mut contents)
        .ok()?;
    let id = contents.trim().to_owned();
    // A runtime-written id is a single token; anything else
    // (empty, whitespace, a leading dash that argv parsing
    // could read as an option) is not an identity.
    if id.is_empty()
        || id.len() > 128
        || id.starts_with('-')
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    Some(id)
}

/// Wait for `child` for at most `bound`; on expiry kill and
/// reap it. Returns the exit status when it finished inside
/// the bound.
fn wait_bounded(
    child: &mut std::process::Child,
    bound: std::time::Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + bound;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Run a short engine-client command capturing stdout, each
/// phase (spawn retry, wait, capture drain) bounded by
/// `bound`; `None` on any failure, non-zero exit, or expiry.
/// Captured output is capped; excess drains and discards so
/// a spewing client cannot grow memory or block on the pipe.
fn run_capture_bounded(program: &str, args: &[&str], bound: std::time::Duration) -> Option<String> {
    use std::io::Read;
    let mut command = std::process::Command::new(program);
    scrub_client_env(&mut command);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = spawn_retry_busy(&mut command, bound).ok()?;
    let mut stdout = child.stdout.take()?;
    let (sender, receiver) = std::sync::mpsc::sync_channel::<Vec<u8>>(1);
    std::thread::spawn(move || {
        let mut retained = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match stdout.read(&mut buffer) {
                Ok(0) => break,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Ok(read) => {
                    let take = (4096usize.saturating_sub(retained.len())).min(read);
                    retained.extend_from_slice(&buffer[..take]);
                }
                Err(_) => break,
            }
        }
        let _ = sender.send(retained);
    });
    let status = wait_bounded(&mut child, bound)?;
    if !status.success() {
        return None;
    }
    let bytes = receiver.recv_timeout(bound).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

impl ContainerRun {
    /// Remove the container (`rm -f`) when, and only when,
    /// it is verified as this run's: the cidfile id must
    /// inspect back as that exact id carrying this run's
    /// ownership token. Each phase (cidfile wait, inspect,
    /// `rm -f` spawn, rm wait) is bounded separately by
    /// `bound`, and a hung engine
    /// client is killed when its phase expires. Production
    /// passes `CONTAINER_REMOVE_WAIT`; tests pass explicit
    /// bounds so they widen the margin between a slow fake
    /// runtime and the bound instead of racing host
    /// scheduling delay against the production value.
    fn remove(&self, wait_for_cidfile: bool, bound: std::time::Duration) {
        // The runtime may not have written the cidfile yet
        // when a short timeout fires under load; wait bounded
        // for it. No id inside the bound means no removal:
        // there is no name fallback to guess from.
        let deadline = std::time::Instant::now()
            + if wait_for_cidfile {
                bound
            } else {
                std::time::Duration::ZERO
            };
        let mut previous: Option<String> = None;
        let id = loop {
            let id = read_cidfile_id(&self.cidfile);
            // A stable repeat read guards against accepting a
            // partially written id.
            if id.is_some() && (!wait_for_cidfile || id == previous) {
                break id;
            }
            if std::time::Instant::now() >= deadline {
                break id;
            }
            previous = id;
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let Some(id) = id else {
            return;
        };
        if !self.verified(&id, bound) {
            return;
        }
        let mut rm_command = std::process::Command::new(&self.program);
        scrub_client_env(&mut rm_command);
        rm_command
            .args(["rm", "-f", &id])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let Ok(mut child) = spawn_retry_busy(&mut rm_command, bound) else {
            return;
        };
        let _ = wait_bounded(&mut child, bound);
    }

    /// Verify `id` is the container this run created: its
    /// inspect must report that exact id and this run's
    /// ownership token. A stale or planted cidfile id, a
    /// name resolving to somebody else's container, an
    /// already-removed container, and a hung or failing
    /// inspect all verify as false and remove nothing.
    fn verified(&self, id: &str, bound: std::time::Duration) -> bool {
        let format = format!(
            "{{{{.Id}}}} {{{{index .Config.Labels \"buildcrab.cleanup.{token}\"}}}}",
            token = self.ownership_token
        );
        let Some(output) =
            run_capture_bounded(&self.program, &["inspect", "--format", &format, id], bound)
        else {
            return false;
        };
        let mut fields = output.split_whitespace();
        fields.next() == Some(id)
            && fields.next() == Some(self.ownership_token.as_str())
            && fields.next().is_none()
    }
}

/// Kill a whole process group on unix (the caller spawns the
/// child as group leader, `process_group(0)`), so background
/// grandchildren die with the step. `unsafe_code` is forbidden
/// workspace-wide, so the group signal goes through the `kill`
/// utility instead of `libc::kill`. A no-op off unix, where the
/// caller kills the child itself.
pub fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    {
        let mut command = std::process::Command::new("kill");
        scrub_client_env(&mut command);
        command
            .args(["-KILL", &format!("-{pid}")])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // The host `kill` binary being replaced refuses
        // exec busy transiently, like any step program;
        // retry bounded or the group survives its kill.
        if let Ok(mut child) = spawn_retry_busy(&mut command, SPAWN_BUSY_WAIT) {
            // Bounded like every other cleanup phase: a hung
            // kill utility must not hang the timeout path.
            let _ = wait_bounded(&mut child, SPAWN_BUSY_WAIT);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
}

/// One chunk from a step output reader thread, tagged
/// by stream so a declared capture spools stdout whole
/// and keeps stderr apart from the machine document.
enum OutputChunk {
    Data { stdout: bool, bytes: Vec<u8> },
    ReadError { stdout: bool, message: String },
    Done,
}

/// Drain queued output chunks into `output` for at most
/// `wait`; returns true when every reader reached EOF.
#[allow(clippy::too_many_arguments)]
fn collect_chunks(
    receiver: &std::sync::mpsc::Receiver<OutputChunk>,
    output: &mut BoundedStepOutput,
    stdout: &mut BoundedStepOutput,
    stderr: &mut BoundedStepOutput,
    readers_done: &mut usize,
    readers: usize,
    wait: std::time::Duration,
    read_error: &mut Option<String>,
    spooling: bool,
) -> bool {
    let deadline = std::time::Instant::now() + wait;
    loop {
        if *readers_done >= readers {
            return true;
        }
        // Check the deadline before receiving, never after:
        // recv_timeout(0) still returns a queued chunk, so a
        // queue that never empties would drain past the
        // deadline and starve the caller's timeout check.
        let now = std::time::Instant::now();
        if now >= deadline {
            return false;
        }
        match receiver.recv_timeout(deadline - now) {
            Ok(OutputChunk::Data {
                stdout: is_stdout,
                bytes,
            }) => {
                output.push(&bytes);
                if is_stdout {
                    stdout.push(&bytes);
                } else {
                    stderr.push(&bytes);
                }
            }
            Ok(OutputChunk::ReadError {
                stdout: is_stdout,
                message,
            }) => {
                output.push(message.as_bytes());
                if is_stdout {
                    stdout.push(message.as_bytes());
                    // A stdout read failure leaves a
                    // declared spool partial: record it
                    // so the capture does not publish as
                    // whole. Without a spool the note in
                    // the captured streams is the record
                    // and no spool error is invented.
                    if spooling && read_error.is_none() {
                        *read_error = Some(message.trim().to_owned());
                    }
                } else {
                    stderr.push(message.as_bytes());
                }
                *readers_done += 1;
            }
            Ok(OutputChunk::Done) => *readers_done += 1,
            Err(_) => return *readers_done >= readers,
        }
    }
}

impl ProcessExecutor for SystemExecutor {
    fn execute(
        &mut self,
        invocation: &Invocation,
        timeout: Option<std::time::Duration>,
    ) -> Result<ProcessOutcome, ProcessError> {
        self.execute_within(invocation, timeout, ExecutorBounds::default(), None)
    }

    fn execute_spooled(
        &mut self,
        invocation: &Invocation,
        timeout: Option<std::time::Duration>,
        spool: std::sync::Arc<std::sync::Mutex<std::fs::File>>,
    ) -> Result<ProcessOutcome, ProcessError> {
        self.execute_within(invocation, timeout, ExecutorBounds::default(), Some(spool))
    }
}

impl SystemExecutor {
    /// `execute` with explicit bounds, so tests can widen
    /// the margin between a slow fake runtime and the
    /// bounds instead of racing host scheduling delay
    /// against the production values.
    fn execute_within(
        &self,
        invocation: &Invocation,
        timeout: Option<std::time::Duration>,
        bounds: ExecutorBounds,
        spool: Option<std::sync::Arc<std::sync::Mutex<std::fs::File>>>,
    ) -> Result<ProcessOutcome, ProcessError> {
        use std::io::Read;
        use std::process::Stdio;
        let process_error = |error: std::io::Error| ProcessError {
            kind: error.kind(),
            message: error.to_string(),
        };
        let (container, invocation) = match container_run(invocation)? {
            Some((container, invocation)) => (Some(container), invocation),
            None => (None, invocation.clone()),
        };
        // The timeout clock starts before spawning, so time
        // spent retrying a busy executable counts against it.
        // A timeout too large to represent as an instant never
        // expires; checked_add refuses the overflow panic.
        let deadline = timeout.and_then(|timeout| std::time::Instant::now().checked_add(timeout));
        let mut command = invocation.to_command();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        // Busy-spawn retry runs until the earlier of the step
        // deadline and the busy bound, as an absolute instant,
        // so the program never starts after its deadline: the
        // wait loop enforcing it only starts once the spawn
        // returns.
        let busy_deadline = std::time::Instant::now().checked_add(bounds.spawn_wait);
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
        let mut child = match spawn_retry_busy_until(&mut command, retry_deadline) {
            Ok(child) => child,
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && step_deadline_bounds_retry
                    && deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) =>
            {
                // The spawn never succeeded, so the engine
                // never ran and no container exists to
                // remove: cleanup would wait out the cidfile
                // bound past the deadline, then remove a
                // container this run never created.
                return Ok(ProcessOutcome {
                    exit_code: None,
                    signal: None,
                    output: String::new(),
                    streams: Some(crate::install::SeparateStreams::empty()),
                    spool_error: None,
                    timed_out: true,
                });
            }
            Err(error) => return Err(process_error(error)),
        };
        let pid = child.id();
        // Drain both pipes concurrently in chunks so a chatty
        // process cannot deadlock on a full pipe buffer, and the
        // output collected so far survives a drain deadline.
        // Bounded: a chatty process applies backpressure to
        // its pipes instead of growing an unbounded queue in
        // engine memory while the collector is descheduled.
        let (sender, receiver) =
            std::sync::mpsc::sync_channel::<OutputChunk>(OUTPUT_CHANNEL_CHUNKS);
        let mut readers = 0usize;
        let mut pipes: [Option<Box<dyn Read + Send>>; 2] = [
            child
                .stdout
                .take()
                .map(|pipe| Box::new(pipe) as Box<dyn Read + Send>),
            child
                .stderr
                .take()
                .map(|pipe| Box::new(pipe) as Box<dyn Read + Send>),
        ];
        for (name, mut pipe) in [("stdout", pipes[0].take()), ("stderr", pipes[1].take())]
            .into_iter()
            .filter_map(|(name, pipe)| pipe.map(|pipe| (name, pipe)))
        {
            readers += 1;
            let sender = sender.clone();
            std::thread::spawn(move || {
                let mut buffer = [0u8; 8192];
                loop {
                    match pipe.read(&mut buffer) {
                        Ok(0) => break,
                        // Interrupted reads retry, as
                        // read_to_end would; they are not
                        // output loss.
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                        Ok(read) => {
                            if sender
                                .send(OutputChunk::Data {
                                    stdout: name == "stdout",
                                    bytes: buffer[..read].to_vec(),
                                })
                                .is_err()
                            {
                                return;
                            }
                        }
                        // A read error is output loss, recorded in
                        // the step output like the adapter
                        // executor records it, never silent EOF.
                        Err(error) => {
                            let _ = sender.send(OutputChunk::ReadError {
                                stdout: name == "stdout",
                                message: format!(
                                    "\n[buildcrab: reading step {name} failed: {error}]\n"
                                ),
                            });
                            return;
                        }
                    }
                }
                let _ = sender.send(OutputChunk::Done);
            });
        }
        drop(sender);
        // Retained output is capped head-and-tail at the
        // shared bound; chunks past it drain and discard
        // so a spewing step cannot grow engine memory or
        // block on a full pipe. Stdout and stderr are
        // each retained apart from the combined output;
        // stdout also spools whole to a declared capture.
        let mut output = BoundedStepOutput::new();
        let spooling = spool.is_some();
        let mut stdout = match spool {
            Some(spool) => BoundedStepOutput::new().with_spool(spool),
            None => BoundedStepOutput::new(),
        };
        let mut stderr = BoundedStepOutput::new();
        let mut readers_done = 0usize;
        let mut read_error: Option<String> = None;
        let mut timed_out = false;
        let status = loop {
            // Keep draining while the process runs so output is
            // collected as it is produced, never past the step
            // deadline: queued output must not delay the kill.
            let collect_wait = match deadline {
                Some(deadline) => std::time::Duration::from_millis(10)
                    .min(deadline.saturating_duration_since(std::time::Instant::now())),
                None => std::time::Duration::from_millis(10),
            };
            collect_chunks(
                &receiver,
                &mut output,
                &mut stdout,
                &mut stderr,
                &mut readers_done,
                readers,
                collect_wait,
                &mut read_error,
                spooling,
            );
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
                        timed_out = true;
                        // Killing only the container client leaves
                        // the container running; remove it, then
                        // kill the client process group.
                        if let Some(container) = &container {
                            container.remove(true, bounds.remove_wait);
                        }
                        kill_process_group(pid);
                        let _ = child.kill();
                        match child.wait() {
                            Ok(status) => break status,
                            Err(error) => {
                                collect_chunks(
                                    &receiver,
                                    &mut output,
                                    &mut stdout,
                                    &mut stderr,
                                    &mut readers_done,
                                    readers,
                                    bounds.drain_grace,
                                    &mut read_error,
                                    spooling,
                                );
                                return Err(process_error(error));
                            }
                        }
                    }
                }
                Err(error) => {
                    // The child state is unknowable; remove the
                    // container, kill the group, and reap before
                    // reporting, never leaving either running.
                    if let Some(container) = &container {
                        container.remove(true, bounds.remove_wait);
                    }
                    kill_process_group(pid);
                    let _ = child.kill();
                    let _ = child.wait();
                    collect_chunks(
                        &receiver,
                        &mut output,
                        &mut stdout,
                        &mut stderr,
                        &mut readers_done,
                        readers,
                        bounds.drain_grace,
                        &mut read_error,
                        spooling,
                    );
                    return Err(process_error(error));
                }
            }
        };
        // Bounded drain: a step that exits (or was killed) leaving
        // a background process holding the pipes gets the grace,
        // then the group/container is killed and the drain is
        // abandoned rather than hanging on read_to_end.
        if !collect_chunks(
            &receiver,
            &mut output,
            &mut stdout,
            &mut stderr,
            &mut readers_done,
            readers,
            bounds.drain_grace,
            &mut read_error,
            spooling,
        ) {
            if let Some(container) = &container {
                container.remove(false, bounds.remove_wait);
            }
            kill_process_group(pid);
            collect_chunks(
                &receiver,
                &mut output,
                &mut stdout,
                &mut stderr,
                &mut readers_done,
                readers,
                bounds.drain_grace,
                &mut read_error,
                spooling,
            );
        }
        #[cfg(unix)]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            status.signal()
        };
        #[cfg(not(unix))]
        let signal = None;
        // Readers that never confirmed completion may
        // still be writing the spool: the capture is
        // partial and must not publish as whole.
        if spooling && read_error.is_none() && readers_done < readers {
            read_error =
                Some("output reader did not confirm completion; capture is partial".to_owned());
        }
        let spool_error = if spooling {
            stdout.take_spool_error().or(read_error)
        } else {
            None
        };
        Ok(ProcessOutcome {
            exit_code: status.code(),
            signal,
            output: String::from_utf8_lossy(&output.finish()).into_owned(),
            streams: Some(crate::install::SeparateStreams::new(
                String::from_utf8_lossy(&stdout.finish()).into_owned(),
                String::from_utf8_lossy(&stderr.finish()).into_owned(),
            )),
            spool_error,
            timed_out,
        })
    }
}

/// Build and execute one container invocation, recording the stage
/// timer and the engine result counter. A non-zero exit is an
/// outcome, not an error; spawn and construction failures are.
pub fn run_container(
    spec: &ContainerSpec,
    stage: Stage,
    executor: &mut dyn ProcessExecutor,
    metrics: &Arc<Metrics>,
) -> Result<ProcessOutcome, ContainerError> {
    let _timer = metrics.timer(&stage_metric(stage));
    if let Err(error) = check_canonical_bind_sources(spec) {
        metrics.increment(&format!("runner.{}.failed", spec.engine.name()));
        return Err(ContainerError::Invocation(error));
    }
    let result = build_invocation(spec)
        .map_err(ContainerError::Invocation)
        .and_then(|invocation| {
            executor
                .execute(&invocation, None)
                .map_err(ContainerError::Process)
        });
    match &result {
        Ok(outcome) if outcome.success() => {
            metrics.increment(&format!("runner.{}.ok", spec.engine.name()));
        }
        _ => {
            metrics.increment(&format!("runner.{}.failed", spec.engine.name()));
        }
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerError {
    Invocation(RunnerError),
    Process(ProcessError),
}

impl std::fmt::Display for ContainerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContainerError::Invocation(error) => write!(f, "container invocation: {error}"),
            ContainerError::Process(error) => write!(f, "container process: {error}"),
        }
    }
}

impl std::error::Error for ContainerError {}

/// Step executor backed by container invocations: each step
/// runs as its own `podman run`/`docker run` over the same prepared
/// root, so binds and user mapping are identical for every step.
///
/// Library and test shape only: deployment is the binary
/// running as root inside the per-build container or Pod
/// with the in-root executor, and this executor carries no
/// deployment claim.
///
/// Embedder contract: a build-user image operation whose
/// identity differs from the engine process runs its tools
/// through the buildcrab binary re-executed as the
/// identity-drop helper, and an install-helper op copies
/// that same binary into the root. The binary surfaces
/// re-execute themselves; an embedder driving this
/// executor from another process must name the buildcrab
/// binary with [`ContainerExecutor::with_helper_program`].
/// Without it the default re-executes the embedder's own
/// binary, which fails closed unless the embedder
/// implements the helper protocol itself.
pub struct ContainerExecutor {
    engine: ContainerEngine,
    image: String,
    root: RootSpec,
    relabel: Relabel,
    limits: ResourceLimits,
    extra_binds: Vec<BindMount>,
    read_only_rootfs: bool,
    allow_image_volumes: bool,
    base_env: BTreeMap<String, String>,
    /// The buildcrab binary re-executed as the
    /// identity-drop helper and installed by
    /// install-helper ops; the current executable
    /// unless an embedder names it explicitly.
    helper: Option<PathBuf>,
    executor: Box<dyn ProcessExecutor>,
}

impl ContainerExecutor {
    pub fn new(
        engine: ContainerEngine,
        image: impl Into<String>,
        root: RootSpec,
        executor: Box<dyn ProcessExecutor>,
    ) -> Result<Self, RunnerError> {
        let image = image.into();
        validate_image(&image)?;
        Ok(Self {
            engine,
            image,
            root,
            relabel: Relabel::default(),
            limits: ResourceLimits::default(),
            extra_binds: Vec::new(),
            read_only_rootfs: true,
            allow_image_volumes: false,
            base_env: BTreeMap::new(),
            helper: std::env::current_exe().ok(),
            executor,
        })
    }

    pub fn with_relabel(mut self, relabel: Relabel) -> Self {
        self.relabel = relabel;
        self
    }

    pub fn with_limits(mut self, limits: ResourceLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Caller extra binds. A bind shadowing a step's
    /// declared tar xattr archive (or an ancestor of
    /// it) inside the container refuses that step
    /// before it runs: the ordering sorts the plain
    /// file below the host root, which a shadowing
    /// bind would make a different file than the one
    /// the container step wrote.
    pub fn with_extra_binds(mut self, extra_binds: Vec<BindMount>) -> Self {
        self.extra_binds = extra_binds;
        self
    }

    /// Explicit writable-image-rootfs opt-out; read-only is
    /// the default on this path exactly as on the spec.
    pub fn with_read_only_rootfs(mut self, read_only: bool) -> Self {
        self.read_only_rootfs = read_only;
        self
    }

    pub fn with_allow_image_volumes(mut self, allow: bool) -> Self {
        self.allow_image_volumes = allow;
        self
    }

    pub fn with_base_env(mut self, base_env: BTreeMap<String, String>) -> Self {
        self.base_env = base_env;
        self
    }

    /// Point the identity-drop helper at `helper`
    /// instead of the current executable. An embedder
    /// whose own executable does not implement the
    /// buildcrab helper protocol must name the
    /// buildcrab binary explicitly: a build-user image
    /// operation needing a UID change otherwise
    /// launches the embedder, and an install-helper op
    /// installs it into the root. The name resolves
    /// to an absolute program here
    /// ([`crate::image_operation::resolve_helper_program`]):
    /// the helper launches with a cleared environment,
    /// so a bare name is searched on this process's
    /// `PATH` at naming time, never at launch.
    pub fn with_helper_program(mut self, helper: PathBuf) -> Self {
        self.helper = Some(crate::image_operation::resolve_helper_program(helper));
        self
    }
}

/// A declared tar xattr ordering sorts the plain file
/// below the host root after the container step
/// succeeds, so no mount inside the container may
/// shadow the declared archive or an ancestor of it:
/// a caller extra bind, or one of the root's own
/// device/tmpfs/devpts binds, over that path means
/// the container step writes a different file than
/// the host path sorted afterwards. The bounded
/// scratch mounts render before the root bind and the
/// root bind covers them, so only mounts rendered
/// after the root bind shadow. Allowed image volumes
/// mount at image-chosen paths that cannot be judged
/// against the archive, so the declaration refuses
/// there too. The refusal lands before the step runs.
fn refuse_shadowed_tar_xattr_archive(
    spec: &ContainerSpec,
    step: &Step,
) -> Result<(), ExecutorError> {
    let Some(archive) = &step.normalize_tar_xattrs else {
        return Ok(());
    };
    if spec.allow_image_volumes {
        return Err(ExecutorError::unsupported(format!(
            "unsupported: step {:?} declares tar xattr ordering for {archive}, but \
             allowed image volumes may shadow the archive inside the container; \
             refusing instead of sorting a different file below the host root",
            step.id
        )));
    }
    let container_archive = spec.root.mount_point.join_path(archive);
    let plan = RootPrepPlan::new(&spec.root)
        .map_err(|error| ExecutorError::invocation(error.to_string()))?;
    let shadowed = plan
        .mounts()
        .skip(1)
        .chain(spec.extra_binds.iter())
        .find(|mount| {
            let target = mount.target.as_str();
            container_archive.as_str() == target
                || container_archive
                    .as_str()
                    .strip_prefix(target)
                    .is_some_and(|rest| rest.starts_with('/'))
        });
    if let Some(mount) = shadowed {
        return Err(ExecutorError::unsupported(format!(
            "unsupported: step {:?} declares tar xattr ordering for {archive}, but \
             the mount at {} shadows the archive inside the container; refusing \
             instead of sorting a different file below the host root",
            step.id, mount.target
        )));
    }
    Ok(())
}

impl StepExecutor for ContainerExecutor {
    /// Settle the SELinux relabel before the first build
    /// step: podman applies the relabel to the root and
    /// extra binds at container start, moving inode change
    /// times where the label actually changes, so a first
    /// start inside the first build step — the reused-root
    /// shape, install skipped — would resurrect a stale
    /// artifact the relabel touched as produced. One no-op
    /// invocation carrying the same binds and relabel as a
    /// step moves that touch into preparation, before the
    /// engine's freshness snapshot. With `Relabel::None`
    /// nothing touches the binds and no invocation runs. A
    /// private relabel still re-labels per container (each
    /// carries its own MCS categories), so it touches at
    /// every step start by design; the shared relabel this
    /// settles is the stable one. A docker spec asking for
    /// a relabel refuses here exactly as it would at the
    /// first step, naming the construct.
    fn prepare_build_steps(&mut self) -> Result<(), ExecutorError> {
        if self.relabel == Relabel::None {
            return Ok(());
        }
        let spec = ContainerSpec::new(
            self.engine,
            self.image.clone(),
            self.root.clone(),
            BuildCommand::new("/bin/true", Vec::new())
                .map_err(|error| ExecutorError::invocation(error.to_string()))?,
        )
        .map_err(|error| ExecutorError::invocation(error.to_string()))?
        .with_relabel(self.relabel)
        .with_limits(self.limits)
        .with_read_only_rootfs(self.read_only_rootfs)
        .with_allow_image_volumes(self.allow_image_volumes)
        .with_extra_binds(self.extra_binds.clone());
        check_canonical_bind_sources(&spec)
            .map_err(|error| ExecutorError::invocation(error.to_string()))?;
        let invocation = match build_invocation(&spec) {
            Ok(invocation) => invocation,
            Err(error) => {
                return Err(ExecutorError::invocation(error.to_string()));
            }
        };
        let outcome = self
            .executor
            .execute(&invocation, None)
            .map_err(|error| ExecutorError::spawn(error.to_string()))?;
        if outcome.timed_out || outcome.exit_code != Some(0) {
            return Err(ExecutorError::invocation(format!(
                "build preparation could not settle the SELinux relabel: \
                 the no-op container exited {:?} (signal {:?}): {}",
                outcome.exit_code,
                outcome.signal,
                outcome.output.trim()
            )));
        }
        Ok(())
    }

    fn run_step(
        &mut self,
        step: &Step,
        timeout: Option<std::time::Duration>,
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
        // A typed image operation runs in the engine
        // process against the host root directory, host
        // step or not: the engine is the host side of
        // the bind mount, and no container or shell
        // substitutes for the operation. The step
        // environment alone and the step timeout judge
        // it, as in the in-root executor.
        if let Some(operation) = &step.image_operation {
            let env = typed_step_env(step, &self.root.host_root);
            let identity = match step.run_as {
                RunAs::BuildUser => Some(crate::image_operation::ToolIdentity::new(
                    self.root.user.uid,
                    self.root.user.gid,
                    self.helper.clone(),
                )),
                RunAs::Root => None,
            };
            return run_typed_step(timeout, || {
                Ok(
                    match crate::image_operation::run_image_operation_as(
                        operation,
                        &self.root.host_root,
                        &env,
                        identity,
                    ) {
                        Ok(output) => StepOutcome {
                            exit_code: Some(0),
                            signal: None,
                            streams: Some(crate::install::SeparateStreams::new(
                                output.clone(),
                                String::new(),
                            )),
                            output,
                            spool_error: None,
                            timed_out: false,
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
        // A declared stdin payload is fed by the in-root
        // executor; a container invocation here carries
        // no stdin, so the declaration refuses by name
        // instead of running the program without its
        // input (or smuggling it through argv).
        if step.stdin.is_some() {
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} declares stdin, which the \
                 container executor cannot feed; refusing instead of \
                 running it without its input",
                step.id
            )));
        }
        // A host step runs on the engine host; this
        // executor runs every step in a container, so it
        // refuses instead of substituting the container
        // (where host tools and host config paths do not
        // resolve) for the host.
        if step.host {
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} declares host execution, which the \
                 container executor cannot run; refusing instead of running \
                 it in a container",
                step.id
            )));
        }
        // A devtmpfs step declares kernel device nodes in
        // the chroot /dev; this executor cannot mount
        // devtmpfs into the container root, so it refuses
        // instead of dropping the declaration.
        if step.devtmpfs {
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} declares devtmpfs, which the \
                 container executor cannot mount; refusing instead of \
                 running without it",
                step.id
            )));
        }
        // A login-shell step sources the prepared root's
        // profile; in a container `/bin/bash -l` sources the
        // image's, and the root is only a bind mount, so
        // distro build policy from the root would silently
        // vanish. Refuse rather than run under the image
        // profile.
        if step.login_shell {
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} declares a login shell, which the \
                 container executor cannot source from the prepared root; \
                 refusing instead of sourcing the image profile",
                step.id
            )));
        }
        // A typed op runs in Rust on the host side of the
        // root bind mount, against the plain files below
        // the host root; no container invocation spawns.
        if step.op.is_some() {
            let env = typed_step_env(step, &self.root.host_root);
            let helper = self.helper.clone();
            return run_typed_step(timeout, || {
                crate::step_op::run_op(step, &self.root.host_root, &env, helper.as_deref())
            });
        }
        let expanded = expand_step_argv_globs(step, &self.root.host_root);
        let step = &expanded;
        let mut env = self.base_env.clone();
        // Root-relative step paths resolve against the mount
        // point, never the host root the plan was made with. A
        // mount point that is not expansion-safe refuses here,
        // before the step runs: the plan validated its layout,
        // not the prefix this executor substitutes.
        for (key, value) in &step.env {
            let resolved = value
                .resolve_checked(self.root.mount_point.as_str())
                .map_err(|error| {
                    ExecutorError::invocation(format!("step {:?}: {error}", step.id))
                })?;
            env.insert(key.clone(), resolved);
        }
        let spec = ContainerSpec::new(
            self.engine,
            self.image.clone(),
            self.root.clone(),
            step.effective_command(),
        )
        .map_err(|error| ExecutorError::invocation(error.to_string()))?
        .with_run_as(step.run_as)
        .with_env(env)
        // The step's effective workdir always: `None` is the
        // root, so root-relative install argv resolves there.
        .with_workdir(step.effective_workdir())
        .with_relabel(self.relabel)
        .with_nested_userns(step.nested_userns)
        .with_sys_chroot(step.sys_chroot)
        .with_limits(self.limits)
        .with_read_only_rootfs(self.read_only_rootfs)
        .with_allow_image_volumes(self.allow_image_volumes)
        .with_extra_binds(self.extra_binds.clone())
        .with_umask(step.umask);
        refuse_shadowed_tar_xattr_archive(&spec, step)?;
        check_canonical_bind_sources(&spec)
            .map_err(|error| ExecutorError::invocation(error.to_string()))?;
        // A run-if-program-absent step skips whole when
        // the primary program stands in the image,
        // present or broken, before any capture prepares:
        // the primary report stands untouched. Absence
        // is the same typed `test` probe the
        // missing-program policy uses.
        // One deadline for the condition probe, the
        // missing-program probes, and the invocation.
        let deadline = timeout.and_then(|timeout| std::time::Instant::now().checked_add(timeout));
        if let Some(program) = &step.run_if_program_absent {
            let mut probe_spec = spec.clone();
            probe_spec.command = BuildCommand::new(
                "/usr/bin/test",
                vec![
                    "-e".to_owned(),
                    program.clone(),
                    "-o".to_owned(),
                    "-L".to_owned(),
                    program.clone(),
                ],
            )
            .map_err(|error| ExecutorError::invocation(error.to_string()))?;
            let probe_invocation = build_invocation(&probe_spec)
                .map_err(|error| ExecutorError::invocation(error.to_string()))?;
            let probe = self
                .executor
                .execute(
                    &probe_invocation,
                    deadline.map(|deadline| {
                        deadline.saturating_duration_since(std::time::Instant::now())
                    }),
                )
                .map_err(|error| ExecutorError::spawn(error.to_string()))?;
            match probe.exit_code {
                Some(0) if !probe.timed_out => {
                    return Ok(StepOutcome {
                        exit_code: Some(0),
                        output: format!(
                            "step {:?} skipped: {program} present in build root\n",
                            step.id
                        ),
                        ..Default::default()
                    });
                }
                Some(1) if !probe.timed_out => {}
                _ => {
                    return Err(ExecutorError::other(format!(
                        "step {:?}: cannot prove program {program:?} present or \
                         absent in the container image: probe exited {:?} \
                         (signal {:?}, timed out {}): {}",
                        step.id,
                        probe.exit_code,
                        probe.signal,
                        probe.timed_out,
                        probe.output.trim()
                    )));
                }
            }
        }
        // A declared output capture prepares against the
        // host root before the container runs: the report
        // publishes host-side below the same tree the mount
        // point names inside the container.
        let capture = match prepare_output_capture(step, &self.root.host_root) {
            CapturePreparation::None => None,
            CapturePreparation::Refused(outcome) => return Ok(outcome),
            CapturePreparation::Ready(capture) => Some(capture),
        };
        // One deadline for probes and the invocation
        // alike: each receives the remaining budget, so
        // a step cannot take three times its bound.
        let remaining = || {
            deadline.map(|deadline| deadline.saturating_duration_since(std::time::Instant::now()))
        };
        let abort_capture = || {
            if let Some(capture) = &capture {
                for line in capture.abort() {
                    eprintln!("{line}");
                }
            }
        };
        if let Some(capture) = &capture
            && capture.missing_program().is_some()
        {
            // Prove the program state inside the image
            // before publishing any note: typed `test`
            // probes in the same container shape, never a
            // shell. Absent is neither `-e` nor `-L`;
            // present but not a regular executable file
            // is broken explicitly, never a noted skip —
            // the same judgement the in-root executor
            // makes host-side. A relative program cannot
            // be probed this way and refuses instead of
            // guessing from an exit code.
            let program = step.command.program();
            if !program.starts_with('/') {
                abort_capture();
                return Err(ExecutorError::unsupported(format!(
                    "unsupported: step {:?} declares a missing-program policy for \
                     relative program {program:?}, which the container executor \
                     cannot prove absent; refusing",
                    step.id
                )));
            }
            let mut probe = |args: Vec<String>| -> Result<bool, ExecutorError> {
                let mut probe_spec = spec.clone();
                probe_spec.command = BuildCommand::new("/usr/bin/test", args)
                    .map_err(|error| ExecutorError::invocation(error.to_string()))?;
                let probe_invocation = build_invocation(&probe_spec)
                    .map_err(|error| ExecutorError::invocation(error.to_string()))?;
                let probe = self
                    .executor
                    .execute(&probe_invocation, remaining())
                    .map_err(|error| ExecutorError::spawn(error.to_string()))?;
                match probe.exit_code {
                    Some(0) if !probe.timed_out => Ok(true),
                    Some(1) if !probe.timed_out => Ok(false),
                    _ => Err(ExecutorError::other(format!(
                        "step {:?}: cannot prove program {program:?} present or \
                         absent in the container image: probe exited {:?} \
                         (signal {:?}, timed out {}): {}",
                        step.id,
                        probe.exit_code,
                        probe.signal,
                        probe.timed_out,
                        probe.output.trim()
                    ))),
                }
            };
            let present = match probe(vec![
                "-e".to_owned(),
                program.to_owned(),
                "-o".to_owned(),
                "-L".to_owned(),
                program.to_owned(),
            ]) {
                Ok(present) => present,
                Err(error) => {
                    abort_capture();
                    return Err(error);
                }
            };
            if !present {
                if let Some(outcome) = capture.missing_program_outcome() {
                    return Ok(outcome);
                }
            } else {
                let executable = match probe(vec![
                    "-f".to_owned(),
                    program.to_owned(),
                    "-a".to_owned(),
                    "-x".to_owned(),
                    program.to_owned(),
                ]) {
                    Ok(executable) => executable,
                    Err(error) => {
                        abort_capture();
                        return Err(error);
                    }
                };
                if !executable {
                    return Ok(capture.broken_program_outcome(&format!(
                        "program {program} is present in the container image but is \
                         not a regular executable file"
                    )));
                }
            }
        }
        let invocation = match build_invocation(&spec) {
            Ok(invocation) => invocation,
            Err(error) => {
                abort_capture();
                return Err(ExecutorError::invocation(error.to_string()));
            }
        };
        // A declared capture spools the step's full
        // stdout host-side; publication never publishes
        // the bounded retention as the report.
        let (spool, spool_error) = match &capture {
            Some(capture) => match capture.spool_writer() {
                Ok(spool) => (Some(spool), None),
                Err(error) => (None, Some(error)),
            },
            None => (None, None),
        };
        let executed = match spool {
            Some(spool) => self
                .executor
                .execute_spooled(&invocation, remaining(), spool),
            None => self.executor.execute(&invocation, remaining()),
        };
        let outcome = match executed {
            Ok(outcome) => outcome,
            Err(error) => {
                // A spawn failure beside a declared
                // missing-program policy is a
                // present-but-broken program (a bad
                // interpreter, an exec format the probe
                // cannot see): publish the explicit note
                // instead of a bare spawn error with no
                // report artifact.
                if let Some(capture) = &capture
                    && capture.missing_program().is_some()
                {
                    return Ok(capture.broken_program_outcome(&format!("cannot spawn: {error}")));
                }
                abort_capture();
                return Err(ExecutorError::spawn(error.to_string()));
            }
        };
        let outcome = StepOutcome {
            exit_code: outcome.exit_code,
            signal: outcome.signal,
            output: outcome.output,
            streams: outcome.streams,
            spool_error: outcome.spool_error.or(spool_error),
            timed_out: outcome.timed_out,
            exported_env: BTreeMap::new(),
        };
        let outcome = match &capture {
            Some(capture) => capture.publish(outcome),
            None => outcome,
        };
        // A declared tar xattr ordering runs here, on
        // the host side of the bind mount: the archive
        // the container step wrote under the mount
        // point is the plain file below the host root,
        // and no tool inside the root rewrites it.
        normalize_step_tar_xattrs(step, &outcome, &self.root.host_root)?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::{InstallPhase, InstallPlan, execute_plan};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn root_spec(host_root: &str) -> RootSpec {
        RootSpec::new(
            PathBuf::from(host_root),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap()
    }

    fn command() -> BuildCommand {
        BuildCommand::new("build-tool", vec!["--flag".to_owned(), "value".to_owned()]).unwrap()
    }

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(name: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "buildcrab-runner-{name}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn step_text_resolves_root_paths_against_executor_root() {
        let other = StepText::root_path(PosixPath::new("/OTHER").unwrap());
        assert_eq!(other.resolve(""), "/OTHER");
        assert_eq!(other.resolve("/buildroot"), "/buildroot/OTHER");
        assert_eq!(other.resolve("/srv/root"), "/srv/root/OTHER");
        assert_eq!(other.resolve("/srv/root/"), "/srv/root/OTHER");
        let root = StepText::root_path(PosixPath::root());
        assert_eq!(root.resolve(""), "/");
        assert_eq!(root.resolve("/buildroot"), "/buildroot");
        let embedded = StepText::literal_then_root_path(
            "apk --keys-dir ",
            PosixPath::new("/home/.config/abuild").unwrap(),
        );
        assert_eq!(
            embedded.resolve("/buildroot"),
            "apk --keys-dir /buildroot/home/.config/abuild"
        );
        assert_eq!(StepText::literal("-j8").resolve("/buildroot"), "-j8");
        assert_eq!(StepText::literal("-j8").as_literal(), Some("-j8"));
        assert_eq!(other.as_literal(), None);
    }

    #[test]
    fn root_glob_expands_in_root_and_stays_literal_unmatched() {
        let root = TempRoot::new("glob");
        let other = root.0.join("OTHER dir");
        std::fs::create_dir_all(&other).unwrap();
        for name in [
            "demo-32bit-0.9-202612280506.x86_64.rpm",
            "demo-32bit-0.9-202612280505.x86_64.rpm",
            "demo-32bit-0.9-202612280506.src.rpm",
            ".demo-32bit-0.9-hidden.x86_64.rpm",
        ] {
            std::fs::write(other.join(name), "rpm").unwrap();
        }
        // A dated-release pattern expands sorted, a space in
        // the directory does not split it, and the hidden
        // file stays unmatched as the shell leaves it.
        let pattern =
            StepText::root_glob(PosixPath::new("/OTHER dir/demo-32bit-0.9-*.x86_64.rpm").unwrap())
                .unwrap();
        assert!(pattern.is_root_glob());
        assert_eq!(
            pattern.expand("/buildroot", &root.0).unwrap(),
            [
                "/buildroot/OTHER dir/demo-32bit-0.9-202612280505.x86_64.rpm",
                "/buildroot/OTHER dir/demo-32bit-0.9-202612280506.x86_64.rpm",
            ]
        );
        // Chroot rendering names the pattern in-root.
        assert_eq!(
            pattern.expand("/", &root.0).unwrap()[0],
            "/OTHER dir/demo-32bit-0.9-202612280505.x86_64.rpm"
        );
        // An unmatched pattern, and one whose directory is
        // absent, stays literal for the program to fail
        // naming.
        for text in ["/OTHER dir/demo-*.aarch64.rpm", "/absent/demo-*.rpm"] {
            let pattern = StepText::root_glob(PosixPath::new(text).unwrap()).unwrap();
            assert_eq!(
                pattern.expand("/buildroot", &root.0).unwrap(),
                [format!("/buildroot{text}")]
            );
        }
        // Glob characters belong in the final component.
        assert!(StepText::root_glob(PosixPath::new("/OTHER*/demo.rpm").unwrap()).is_err());
        assert!(StepText::root_glob(PosixPath::new("/OTHER/demo.rpm").unwrap()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn root_glob_refuses_symlinked_parent_component() {
        let root = TempRoot::new("glob-link");
        let outside = TempRoot::new("glob-outside");
        std::fs::write(outside.0.join("demo-1.x86_64.rpm"), "rpm").unwrap();
        std::os::unix::fs::symlink(&outside.0, root.0.join("OTHER")).unwrap();
        let pattern = StepText::root_glob(PosixPath::new("/OTHER/demo-*.rpm").unwrap()).unwrap();
        let error = pattern.expand("/buildroot", &root.0).unwrap_err();
        assert!(error.to_string().contains("symlink"), "{error}");
    }

    // APFS refuses non-UTF-8 names outright, so the
    // fixture only exists on Linux filesystems.
    #[cfg(target_os = "linux")]
    #[test]
    fn root_glob_ignores_unrelated_non_utf8_names() {
        use std::os::unix::ffi::OsStrExt as _;
        let root = TempRoot::new("glob-nonutf8");
        let other = root.0.join("OTHER");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("demo-1.changes"), "x").unwrap();
        std::fs::write(
            other.join(std::ffi::OsStr::from_bytes(b"unrelated-\xff.bin")),
            "x",
        )
        .unwrap();
        let pattern = StepText::root_glob(PosixPath::new("/OTHER/*.changes").unwrap()).unwrap();
        assert_eq!(
            pattern.expand("/buildroot", &root.0).unwrap(),
            ["/buildroot/OTHER/demo-1.changes"]
        );
        // A non-UTF-8 name the pattern matches refuses.
        std::fs::write(
            other.join(std::ffi::OsStr::from_bytes(b"bad-\xff.changes")),
            "x",
        )
        .unwrap();
        assert!(pattern.expand("/buildroot", &root.0).is_err());
    }

    #[test]
    fn glob_match_judges_classes_and_leading_dot() {
        assert!(glob_match("demo-*.rpm", "demo-1.rpm"));
        assert!(!glob_match("demo-*.rpm", ".demo-1.rpm"));
        assert!(glob_match(".demo-*.rpm", ".demo-1.rpm"));
        assert!(glob_match("demo-[0-9].rpm", "demo-7.rpm"));
        assert!(!glob_match("demo-[!0-9].rpm", "demo-7.rpm"));
        assert!(glob_match("demo-?.rpm", "demo-a.rpm"));
        assert!(!glob_match("demo-?.rpm", "demo-ab.rpm"));
        assert!(glob_match("demo-[.rpm", "demo-[.rpm"));
    }

    #[test]
    fn step_text_checked_resolution_refuses_expansion_unsafe_prefix() {
        let embedded = StepText::literal_then_root_path(
            "apk --keys-dir ",
            PosixPath::new("/home/.config/abuild").unwrap(),
        );
        assert_eq!(
            embedded.resolve_checked("/buildroot").unwrap(),
            "apk --keys-dir /buildroot/home/.config/abuild"
        );
        // The literal separating space passes; an unsafe prefix
        // or root-relative component refuses, naming the
        // resolved path.
        for prefix in [
            "/build root",
            "/build$HOME",
            "/build*",
            "/build?",
            "/build[0]",
            "/build;root",
            "/build#root",
            "/build%nil",
            "/build:~root",
            "/srv/my root",
        ] {
            let error = embedded.resolve_checked(prefix).unwrap_err();
            assert!(
                matches!(error, RunnerError::ExpansionUnsafeRootPath(_)),
                "{prefix}: {error}"
            );
            assert!(error.to_string().contains("expansion-safe"), "{error}");
        }
        let unsafe_path = StepText::root_path(PosixPath::new("/my dir").unwrap());
        assert!(unsafe_path.resolve_checked("/buildroot").is_err());
        assert!(unsafe_path.resolve_checked("").is_err());
        // A relative or empty prefix resolves against the step
        // workdir or the filesystem root, not the prepared
        // root, so a root-relative path refuses under either.
        let other = StepText::root_path(PosixPath::new("/OTHER").unwrap());
        for prefix in ["root", ""] {
            let error = other.resolve_checked(prefix).unwrap_err();
            assert!(
                matches!(error, RunnerError::NonAbsoluteRootPrefix(_)),
                "{prefix:?}: {error}"
            );
            assert!(error.to_string().contains("not absolute"), "{error}");
        }
        assert_eq!(other.resolve_checked("/").unwrap(), "/OTHER");
        // The root segment resolves to the prefix itself, so
        // the prefix alone must be expansion-safe.
        let root = StepText::root_path(PosixPath::root());
        assert!(root.resolve_checked("/build%nil").is_err());
        assert_eq!(root.resolve_checked("/buildroot").unwrap(), "/buildroot");
        // Literal text carries no substituted path and passes
        // under any prefix.
        assert_eq!(
            StepText::literal("plain value")
                .resolve_checked("/build root")
                .unwrap(),
            "plain value"
        );
        assert!(expansion_safe_path("/buildroot/TOPDIR"));
        assert!(expansion_safe_path("/buildroot/~cache"));
        assert!(!expansion_safe_path("~/TOPDIR"));
        assert!(!expansion_safe_path("/build:~root/TOPDIR"));
        assert!(!expansion_safe_path("/build root"));
        assert!(!expansion_safe_path("/build%nil/TOPDIR"));
    }

    #[test]
    fn podman_argv_is_typed_and_complete() {
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_run_as(RunAs::BuildUser)
        .with_env(BTreeMap::from([(
            "HOME".to_owned(),
            "/home/abuild".to_owned(),
        )]))
        .with_workdir(PosixPath::new("/home/abuild").unwrap())
        .with_limits(ResourceLimits {
            cpus_milli: Some(2500),
            memory_bytes: Some(1 << 30),
            pids: Some(512),
        })
        .with_read_only_rootfs(true);
        let invocation = build_invocation(&spec).unwrap();
        assert_eq!(invocation.program, "podman");
        assert_eq!(
            invocation.args,
            vec![
                "run",
                "--rm",
                "--network=none",
                "--hostname=buildhost",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--image-volume=ignore",
                "--systemd=false",
                "--cpus=2.500",
                "--memory=1073741824",
                "--pids-limit=512",
                "--userns=keep-id:uid=1000,gid=1000",
                "--user=1000:1000",
                "--workdir=/buildroot/home/abuild",
                "--env=HOME=/home/abuild",
                "--mount=type=tmpfs,target=/tmp,tmpfs-mode=1777,tmpfs-size=1073741824,nosuid,noexec,nodev",
                "--mount=type=tmpfs,target=/var/tmp,tmpfs-mode=1777,tmpfs-size=1073741824,nosuid,noexec,nodev",
                "--mount=type=tmpfs,target=/run,tmpfs-mode=755,tmpfs-size=16777216,nosuid,noexec,nodev",
                "--mount=type=tmpfs,target=/dev/shm,tmpfs-mode=1777,tmpfs-size=1073741824,nosuid,noexec,nodev",
                "--mount=type=bind,source=/srv/root,target=/buildroot,relabel=shared",
                "--mount=type=devpts,target=/buildroot/dev/pts,mode=620,ptmxmode=666",
                "--mount=type=tmpfs,target=/buildroot/dev/shm,tmpfs-mode=1777,tmpfs-size=1073741824,nosuid,noexec,nodev",
                "--mount=type=bind,source=/dev/null,target=/buildroot/dev/null",
                "--mount=type=bind,source=/dev/zero,target=/buildroot/dev/zero",
                "--mount=type=bind,source=/dev/full,target=/buildroot/dev/full",
                "--mount=type=bind,source=/dev/random,target=/buildroot/dev/random",
                "--mount=type=bind,source=/dev/urandom,target=/buildroot/dev/urandom",
                "--read-only",
                "--read-only-tmpfs=true",
                "example.invalid/build:latest",
                "build-tool",
                "--flag",
                "value",
            ]
        );
    }

    #[test]
    fn memory_limit_is_cgroup_only_never_ulimit() {
        for engine in [ContainerEngine::Podman, ContainerEngine::Docker] {
            for limits in [
                ResourceLimits::default(),
                ResourceLimits {
                    cpus_milli: Some(2000),
                    memory_bytes: Some(1 << 30),
                    pids: Some(512),
                },
            ] {
                let spec = ContainerSpec::new(
                    engine,
                    "example.invalid/build:latest",
                    root_spec("/srv/root"),
                    command(),
                )
                .unwrap()
                .with_limits(limits)
                .with_allow_image_volumes(true)
                .with_relabel(Relabel::None);
                let invocation = build_invocation(&spec).unwrap();
                assert!(
                    !invocation
                        .args
                        .iter()
                        .any(|arg| arg.starts_with("--ulimit")),
                    "{engine:?} {limits:?}: {:?}",
                    invocation.args
                );
                assert_eq!(
                    invocation
                        .args
                        .iter()
                        .filter(|arg| arg.starts_with("--memory"))
                        .count(),
                    usize::from(limits.memory_bytes.is_some())
                );
            }
        }
    }

    #[test]
    fn docker_argv_maps_user_without_userns() {
        let spec = ContainerSpec::new(
            ContainerEngine::Docker,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_run_as(RunAs::BuildUser)
        .with_relabel(Relabel::None)
        .with_allow_image_volumes(true)
        .with_workdir(PosixPath::new("/").unwrap());
        let invocation = build_invocation(&spec).unwrap();
        assert_eq!(invocation.program, "docker");
        // No devpts mount type on docker: empty tmpfs, no host
        // pts, explicitly capped so the placeholder cannot grow
        // to a host-sized default.
        assert!(
            invocation.args.contains(
                &"--mount=type=tmpfs,target=/buildroot/dev/pts,tmpfs-mode=755,tmpfs-size=1048576"
                    .to_owned()
            ),
            "{:?}",
            invocation.args
        );
        // --read-only adds no writable temp on docker: bounded
        // scratch tmpfs mounts provide the standard temp and
        // runtime directories while the image stays read-only.
        for expected in [
            "--mount=type=tmpfs,target=/tmp,tmpfs-mode=1777,tmpfs-size=67108864",
            "--mount=type=tmpfs,target=/var/tmp,tmpfs-mode=1777,tmpfs-size=67108864",
            "--mount=type=tmpfs,target=/run,tmpfs-mode=755,tmpfs-size=16777216",
            "--mount=type=tmpfs,target=/dev/shm,tmpfs-mode=1777,tmpfs-size=67108864",
            "--read-only",
        ] {
            assert!(
                invocation.args.contains(&expected.to_owned()),
                "{expected} in {:?}",
                invocation.args
            );
        }
        // Every docker tmpfs mount is explicitly size-bounded.
        for arg in invocation
            .args
            .iter()
            .filter(|arg| arg.contains("type=tmpfs"))
        {
            assert!(arg.contains("tmpfs-size="), "{arg}");
        }
        assert!(!invocation.args.iter().any(|arg| arg.contains("relabel")));
        assert!(invocation.args.contains(&"--user=1000:1000".to_owned()));
        assert!(
            !invocation
                .args
                .iter()
                .any(|arg| arg.starts_with("--userns"))
        );
        assert!(invocation.args.contains(&"--workdir=/buildroot".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_bind_source_into_system_tree_refuses_before_engine() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("inputs");
        std::os::unix::fs::symlink("/dev", &link).unwrap();
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_extra_binds(vec![
            BindMount::new(
                link.to_str().unwrap(),
                PosixPath::new("/inputs").unwrap(),
                true,
            )
            .unwrap(),
        ]);
        let mut executor = RecordingExecutor {
            invocations: Vec::new(),
            outcome: Ok(ProcessOutcome::exited(0)),
        };
        assert!(matches!(
            run_container(&spec, Stage::Build, &mut executor, &Metrics::new()),
            Err(ContainerError::Invocation(RunnerError::InvalidBindSource(
                _
            )))
        ));
        assert!(executor.invocations.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn executor_and_prepare_refuse_symlinked_system_sources() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("inputs");
        std::os::unix::fs::symlink("/dev", &link).unwrap();
        let root = root_spec(dir.path().join("root").to_str().unwrap());
        let executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root,
            Box::new(RecordingExecutor {
                invocations: Vec::new(),
                outcome: Ok(ProcessOutcome::exited(0)),
            }),
        )
        .unwrap()
        .with_extra_binds(vec![
            BindMount::new(
                link.to_str().unwrap(),
                PosixPath::new("/inputs").unwrap(),
                true,
            )
            .unwrap(),
        ]);
        let step = Step::new("build", Stage::Build, command());
        let mut executor = executor;
        assert!(executor.run_step(&step, None).is_err());

        // prepare_root refuses a not-yet-existing child of a
        // symlinked system tree, and creates nothing there.
        // The variant assertion pins the refusal itself, not
        // a permission denial on the target.
        let child = link.join("newchild");
        let root = root_spec(child.to_str().unwrap());
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::ProhibitedRoot { .. })
        ));
        assert!(!child.exists());

        // A non-UTF-8 child name under the same tree refuses
        // too: the resolved check is component-based.
        use std::os::unix::ffi::OsStrExt;
        let child = link.join(std::ffi::OsStr::from_bytes(b"newchild-\xff"));
        let root = RootSpec::new(
            child.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::ProhibitedRoot { .. })
        ));
        assert!(!child.exists());

        // Dot components over a non-UTF-8 child fail closed
        // too, in both spellings.
        for suffix in ["..", "../child"] {
            let child = link
                .join(std::ffi::OsStr::from_bytes(b"sib-\xff"))
                .join(suffix);
            let root = RootSpec::new(
                child.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap();
            assert!(matches!(
                prepare_root(&root, &Metrics::new()),
                Err(PrepError::ProhibitedRoot { .. })
            ));
        }
    }

    #[test]
    fn isolation_defaults_are_fail_closed() {
        // No caller limits, no opt-outs: network none, caps
        // dropped, no-new-privileges, pids ceiling, read-only
        // image rootfs, shared relabel, and no host proc/sys/
        // pts/shm/tty bind anywhere in the argv.
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_run_as(RunAs::BuildUser);
        let invocation = build_invocation(&spec).unwrap();
        for expected in [
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=2048",
            "--read-only",
        ] {
            assert!(invocation.args.contains(&expected.to_owned()), "{expected}");
        }
        for forbidden in [
            "source=/proc",
            "source=/sys",
            "source=/dev/pts",
            "source=/dev/shm",
            "source=/dev/tty",
            "label=disable",
            "--privileged",
            "--network=host",
        ] {
            assert!(
                !invocation.args.iter().any(|arg| arg.contains(forbidden)),
                "{forbidden} in {:?}",
                invocation.args
            );
        }
    }

    #[test]
    fn nested_userns_step_disables_label_for_that_invocation() {
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_nested_userns(true);
        let invocation = build_invocation(&spec).unwrap();
        assert!(
            invocation
                .args
                .contains(&"--security-opt=label=disable".to_owned())
        );
        // Scoped to /proc, the tree bubblewrap mounts: masks
        // outside it (/sys/firmware and friends) stay masked.
        assert!(
            invocation
                .args
                .contains(&"--security-opt=unmask=/proc/*".to_owned())
        );
        // Nested alone never grants the chroot capability:
        // only a sys_chroot declaration adds it.
        assert!(
            !invocation.args.iter().any(|arg| arg.contains("SYS_CHROOT")),
            "{:?}",
            invocation.args
        );
        for forbidden in ["unmask=ALL", "systempaths=unconfined", "/sys"] {
            assert!(
                !invocation.args.iter().any(|arg| arg.contains(forbidden)),
                "{forbidden} in {:?}",
                invocation.args
            );
        }
    }

    #[test]
    fn sys_chroot_root_step_adds_capability_for_that_invocation() {
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_sys_chroot(true);
        let invocation = build_invocation(&spec).unwrap();
        assert!(invocation.args.contains(&"--cap-drop=ALL".to_owned()));
        assert!(invocation.args.contains(&"--cap-add=SYS_CHROOT".to_owned()));
        // Undeclared invocations never carry it.
        let plain = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap();
        assert!(
            !build_invocation(&plain)
                .unwrap()
                .args
                .iter()
                .any(|arg| arg.contains("SYS_CHROOT"))
        );
    }

    #[test]
    fn sys_chroot_nested_build_user_adds_capability() {
        // Docker packages introspection: build-user step
        // chrooting inside its nested user namespace.
        // cap-drop=ALL's seccomp profile gates the chroot
        // syscall even there, so SYS_CHROOT rides this
        // invocation alone (podman grants it
        // ambient/effective to the build user; scoped to
        // this disposable invocation by declaration).
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_run_as(RunAs::BuildUser)
        .with_nested_userns(true)
        .with_sys_chroot(true);
        let invocation = build_invocation(&spec).unwrap();
        assert!(invocation.args.contains(&"--cap-drop=ALL".to_owned()));
        assert!(invocation.args.contains(&"--cap-add=SYS_CHROOT".to_owned()));
        assert!(
            invocation
                .args
                .contains(&"--security-opt=label=disable".to_owned())
        );
        assert!(
            invocation
                .args
                .contains(&"--security-opt=unmask=/proc/*".to_owned())
        );
    }

    #[test]
    fn sys_chroot_build_user_refuses() {
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_run_as(RunAs::BuildUser)
        .with_sys_chroot(true);
        assert!(matches!(
            build_invocation(&spec),
            Err(RunnerError::Unsupported(reason)) if reason.contains("sys_chroot")
        ));
    }

    #[test]
    fn docker_nested_userns_refuses_naming_the_construct() {
        // Docker cannot scope the unmask to /proc:
        // systempaths=unconfined drops every system path mask.
        // Refuse instead of widening the exception.
        let spec = ContainerSpec::new(
            ContainerEngine::Docker,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_relabel(Relabel::None)
        .with_allow_image_volumes(true)
        .with_nested_userns(true);
        assert!(matches!(
            build_invocation(&spec),
            Err(RunnerError::Unsupported(reason)) if reason.contains("nested")
        ));
    }

    #[test]
    fn prepare_refuses_host_system_root_as_prohibited_not_missing() {
        // /etc exists and is a directory; the refusal is policy,
        // and the diagnostic must say so.
        let root = root_spec("/etc");
        let error = prepare_root(&root, &Metrics::new()).unwrap_err();
        assert!(matches!(error, PrepError::ProhibitedRoot { .. }), "{error}");
        let message = error.to_string();
        assert!(message.contains("prohibited"), "{message}");
        assert!(!message.contains("not a directory"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn resolved_sensitive_resolves_relative_and_dot_spellings() {
        // A not-yet-existing relative root resolves against
        // the working directory: under a system tree it is
        // prohibited, however it is spelled.
        assert!(resolved_sensitive_from(Path::new("newroot"), Path::new("/etc")).unwrap());
        assert!(resolved_sensitive_from(Path::new("a/b"), Path::new("/etc")).unwrap());
        assert!(resolved_sensitive_from(Path::new("../etc"), Path::new("/srv")).unwrap());
        assert!(resolved_sensitive_from(Path::new("/srv/../etc"), Path::new("/srv")).unwrap());
        // Dot spellings of a safe root resolve to that root,
        // not to a prohibited system tree.
        let dir = tempfile::tempdir().unwrap();
        assert!(!resolved_sensitive_from(Path::new("./root"), dir.path()).unwrap());
        assert!(!resolved_sensitive_from(Path::new("new/../root"), dir.path()).unwrap());
        let spelled = format!("{}/./root", dir.path().display());
        prepare_root(&root_spec(&spelled), &Metrics::new()).unwrap();
        // A dangling symlink under a safe directory is not a
        // system tree.
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("missing"), &dangling).unwrap();
        assert!(!resolved_sensitive_from(&dangling, dir.path()).unwrap());
        // A component that cannot even be stat'ed (a
        // non-executable parent hiding a symlink to a system
        // tree) cannot be proven safe and fails closed; as
        // root the symlink resolves and is sensitive either
        // way.
        use std::os::unix::fs::PermissionsExt;
        let hidden = dir.path().join("hidden");
        std::fs::create_dir(&hidden).unwrap();
        std::os::unix::fs::symlink("/etc", hidden.join("link")).unwrap();
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
        let sensitive = resolved_sensitive_from(&hidden.join("link"), dir.path());
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Unprivileged the component cannot be stat'ed and
        // the refusal carries the resolution error; as root
        // the link resolves and the policy match is real.
        match sensitive {
            Ok(true) => {}
            Err(error) => assert_eq!(error.kind, std::io::ErrorKind::PermissionDenied),
            Ok(false) => panic!("hidden system link must refuse"),
        }

        // A symlinked system directory keeps both names
        // protected: the named tree and its resolved target,
        // for absolute and relative spellings alike. The
        // fixture mirrors macOS /etc -> /private/etc under a
        // temporary prefix.
        let fixture = tempfile::tempdir().unwrap();
        let private_etc = fixture.path().join("private/etc");
        std::fs::create_dir_all(&private_etc).unwrap();
        let named_etc = fixture.path().join("etc");
        std::os::unix::fs::symlink(&private_etc, &named_etc).unwrap();
        let protected = vec![named_etc.clone()];
        let against = |path: &Path, cwd: &Path| {
            resolved_sensitive_against(path, cwd, &protected, false).unwrap()
        };
        assert!(against(&named_etc.join("newroot"), fixture.path()));
        assert!(against(Path::new("newroot"), &named_etc));
        assert!(against(&private_etc.join("newroot"), fixture.path()));
        assert!(against(Path::new("../etc/newroot"), &named_etc));
        assert!(against(&named_etc, fixture.path()));
        // Escaping the named tree by `..` names the sibling
        // of the resolved target, not the tree itself.
        assert!(!against(&named_etc.join("../srv"), fixture.path()));
        assert!(!against(Path::new("../srv"), &named_etc));
        // Ancestors of the named tree or its target expose
        // the tree and refuse too.
        assert!(against(fixture.path(), fixture.path()));
        assert!(against(&fixture.path().join("private"), fixture.path()));
        assert!(resolved_sensitive_from(Path::new("/etc/.."), Path::new("/")).unwrap());
        let root_link = dir.path().join("root-link");
        std::os::unix::fs::symlink("/", &root_link).unwrap();
        assert!(resolved_sensitive_from(&root_link, dir.path()).unwrap());
        let root = root_spec(root_link.to_str().unwrap());
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::ProhibitedRoot { .. })
        ));
        // A dangling symlink into a system tree: the child
        // does not exist yet, but creation through the link
        // would land in the tree, in both spellings.
        let dangling_system = dir.path().join("dangling-system");
        std::os::unix::fs::symlink("/dev/shm/buildcrab-missing-root", &dangling_system).unwrap();
        assert!(resolved_sensitive_from(&dangling_system.join("child"), dir.path()).unwrap());
        assert!(resolved_sensitive_from(&dangling_system.join("../child"), dir.path()).unwrap());
        let root = root_spec(dangling_system.join("child").to_str().unwrap());
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::ProhibitedRoot { .. })
        ));
        assert!(!Path::new("/dev/shm/buildcrab-missing-root").exists());
        // A dangling protected tree protects its target
        // spelling: naming the absent target directly
        // refuses instead of creating the system tree.
        let dangling_etc = fixture.path().join("dangling-etc");
        std::os::unix::fs::symlink(fixture.path().join("private/missing-etc"), &dangling_etc)
            .unwrap();
        let protected = vec![dangling_etc];
        assert!(
            resolved_sensitive_against(
                &fixture.path().join("private/missing-etc/child"),
                fixture.path(),
                &protected,
                false,
            )
            .unwrap()
        );
        // Branching dangling links double the walk per
        // level; the shared budget fails closed instead of
        // hanging resolution.
        let branch = tempfile::tempdir().unwrap();
        for level in (0..24).rev() {
            std::os::unix::fs::symlink(
                format!("a{}/../a{}", level + 1, level + 1),
                branch.path().join(format!("a{level}")),
            )
            .unwrap();
        }
        let error = resolved_sensitive_from(&branch.path().join("a0"), branch.path()).unwrap_err();
        assert_eq!(error.kind, std::io::ErrorKind::InvalidInput);
        // The production spelling on a host whose /etc is a
        // symlink (macOS /etc -> /private/etc): named,
        // target, and relative spellings all refuse.
        #[cfg(target_os = "macos")]
        {
            assert!(resolved_sensitive_from(Path::new("/etc/newroot"), Path::new("/")).unwrap());
            assert!(
                resolved_sensitive_from(Path::new("/private/etc/newroot"), Path::new("/")).unwrap()
            );
            assert!(resolved_sensitive_from(Path::new("newroot"), Path::new("/etc")).unwrap());
            assert!(resolved_sensitive_from(Path::new("/ETC/newroot"), Path::new("/")).unwrap());
        }

        // An inaccessible component refuses as an I/O error,
        // not as a policy match that was never established.
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
        let root = root_spec(hidden.join("link").to_str().unwrap());
        let prepared = prepare_root(&root, &Metrics::new());
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o700)).unwrap();
        // As root the hidden link resolves to /etc and the
        // policy refusal is established; unprivileged, the
        // metadata denial is an I/O error, never the policy
        // diagnostic.
        let euid_root = std::fs::read_to_string("/proc/self/status")
            .map(|status| {
                status.lines().any(|line| {
                    line.strip_prefix("Uid:")
                        .is_some_and(|uids| uids.split_whitespace().nth(1) == Some("0"))
                })
            })
            .unwrap_or(false);
        if euid_root {
            assert!(
                matches!(prepared, Err(PrepError::ProhibitedRoot { .. })),
                "{prepared:?}"
            );
        } else {
            assert!(
                matches!(prepared, Err(PrepError::Io { .. })),
                "{prepared:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_drive_root_spellings_touch_rooted_trees() {
        // Drive-root and relative system spellings refuse,
        // including case variants of an absent tree.
        assert!(resolved_sensitive_from(Path::new("."), Path::new("C:\\")).unwrap());
        assert!(resolved_sensitive_from(Path::new("etc"), Path::new("C:\\")).unwrap());
        assert!(resolved_sensitive_from(Path::new("ETC"), Path::new("C:\\")).unwrap());
        assert!(resolved_sensitive_from(Path::new("etc."), Path::new("C:\\")).unwrap());
        assert!(resolved_sensitive_from(Path::new("etc "), Path::new("C:\\")).unwrap());
        assert!(resolved_sensitive_from(Path::new(".."), Path::new("C:\\srv")).unwrap());
    }

    #[test]
    fn docker_image_volumes_refuse_unless_allowed() {
        // Docker cannot ignore image VOLUME paths; without
        // the explicit opt-in the spec refuses naming the
        // construct instead of mounting anonymous volumes.
        let spec = ContainerSpec::new(
            ContainerEngine::Docker,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_relabel(Relabel::None);
        assert!(matches!(
            build_invocation(&spec),
            Err(RunnerError::Unsupported(reason)) if reason.contains("VOLUME")
        ));
        let spec = spec.with_allow_image_volumes(true);
        assert!(build_invocation(&spec).is_ok());
    }

    #[test]
    fn docker_relabel_refuses_naming_the_construct() {
        let spec = ContainerSpec::new(
            ContainerEngine::Docker,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_allow_image_volumes(true);
        assert!(matches!(
            build_invocation(&spec),
            Err(RunnerError::Unsupported(reason)) if reason.contains("relabel")
        ));
    }

    #[test]
    fn scratch_mounts_yield_to_caller_binds_and_writable_rootfs() {
        // A caller extra bind at a scratch target owns that
        // tree: no default tmpfs over it, the other scratch
        // directories still mount bounded.
        let spec = ContainerSpec::new(
            ContainerEngine::Docker,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_relabel(Relabel::None)
        .with_allow_image_volumes(true)
        .with_extra_binds(vec![
            BindMount::new("/srv/cache", PosixPath::new("/tmp").unwrap(), false).unwrap(),
        ]);
        let invocation = build_invocation(&spec).unwrap();
        assert!(
            invocation
                .args
                .contains(&"--mount=type=bind,source=/srv/cache,target=/tmp".to_owned())
        );
        assert!(
            !invocation
                .args
                .iter()
                .any(|arg| arg.contains("type=tmpfs,target=/tmp,")),
            "{:?}",
            invocation.args
        );
        assert!(
            invocation
                .args
                .iter()
                .any(|arg| arg.contains("type=tmpfs,target=/var/tmp,tmpfs-mode=1777,tmpfs-size="))
        );

        // A root mounted at a scratch target is the writable
        // tree there; no tmpfs over the root bind.
        let root = root_spec("/srv/root")
            .with_mount_point(PosixPath::new("/tmp").unwrap())
            .unwrap();
        let spec = ContainerSpec::new(
            ContainerEngine::Docker,
            "example.invalid/build:latest",
            root,
            command(),
        )
        .unwrap()
        .with_relabel(Relabel::None)
        .with_allow_image_volumes(true);
        let invocation = build_invocation(&spec).unwrap();
        assert!(
            invocation
                .args
                .contains(&"--mount=type=bind,source=/srv/root,target=/tmp".to_owned())
        );
        assert!(
            !invocation
                .args
                .iter()
                .any(|arg| arg.contains("type=tmpfs,target=/tmp,")),
            "{:?}",
            invocation.args
        );

        // A mount above a scratch target does not yield:
        // podman's read-only tmpfs default would otherwise
        // nest its host-sized tmpfs inside it. The bounded
        // scratch mount takes the subdirectory.
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_extra_binds(vec![
            BindMount::new("/srv/var", PosixPath::new("/var").unwrap(), false).unwrap(),
        ]);
        let invocation = build_invocation(&spec).unwrap();
        assert!(
            invocation.args.contains(
                &"--mount=type=tmpfs,target=/var/tmp,tmpfs-mode=1777,tmpfs-size=67108864,nosuid,noexec,nodev"
                    .to_owned()
            ),
            "{:?}",
            invocation.args
        );

        // Writable image rootfs: no scratch mounts, no
        // read-only flags, image shared memory still bounded
        // by an explicit shm-size.
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_read_only_rootfs(false);
        let invocation = build_invocation(&spec).unwrap();
        assert!(
            !invocation
                .args
                .iter()
                .any(|arg| arg.contains("target=/tmp,") || arg.starts_with("--read-only")),
            "{:?}",
            invocation.args
        );
        assert!(invocation.args.contains(&"--shm-size=67108864".to_owned()));
    }

    #[test]
    fn extra_bind_host_system_sources_refuse() {
        for source in [
            "/",
            "/.",
            "/..",
            "/./proc",
            "/srv/../proc",
            "/x/../../proc",
            "/run/user/1000/podman/podman.sock",
            "/etc",
            "/etc/shadow",
            "/proc",
            "/proc/self",
            "/sys",
            "/sys/kernel",
            "/dev",
            "/dev/shm",
        ] {
            let spec = ContainerSpec::new(
                ContainerEngine::Podman,
                "example.invalid/build:latest",
                root_spec("/srv/root"),
                command(),
            )
            .unwrap()
            .with_extra_binds(vec![
                BindMount::new(source, PosixPath::new("/sources").unwrap(), true).unwrap(),
            ]);
            assert!(
                matches!(
                    build_invocation(&spec),
                    Err(RunnerError::InvalidBindSource(_))
                ),
                "{source}"
            );
        }
    }

    #[test]
    fn root_invocation_has_no_keep_id_mapping() {
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap();
        let invocation = build_invocation(&spec).unwrap();
        assert!(invocation.args.contains(&"--user=0:0".to_owned()));
        assert!(
            !invocation
                .args
                .iter()
                .any(|arg| arg.starts_with("--userns"))
        );
    }

    #[test]
    fn plan_includes_every_ancestor_before_its_descendants() {
        // prepare_dir sets modes on planned directories only:
        // every intermediate component of a planned directory
        // is itself planned, earlier in the list, so no
        // unplanned-intermediate fallback exists to reach.
        let layouts = [
            RootLayout::modern(),
            RootLayout::legacy(),
            RootLayout {
                merged_usr: true,
                runtime_dir: Some(PosixPath::new("/run/user/1000").unwrap()),
                shm_dir: PosixPath::new("/run/shm").unwrap(),
            },
            RootLayout {
                merged_usr: false,
                runtime_dir: None,
                shm_dir: PosixPath::new("/dev/shm").unwrap(),
            },
        ];
        for layout in layouts {
            for home in ["/home/abuild", "/tmp/abuild", "/var/lib/build/home"] {
                let root = RootSpec::new(
                    PathBuf::from("/srv/root"),
                    "buildhost",
                    BuildUser::new(
                        "abuild",
                        1000,
                        1000,
                        PosixPath::new(home).unwrap(),
                        PosixPath::new("/bin/sh").unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap()
                .with_layout(layout.clone());
                let plan = RootLayoutPlan::new(&root).unwrap();
                for (index, dir) in plan.dirs.iter().enumerate() {
                    let parts: Vec<&str> = dir.relative.split('/').collect();
                    for end in 1..parts.len() {
                        let ancestor = parts[..end].join("/");
                        assert!(
                            plan.dirs[..index]
                                .iter()
                                .any(|planned| planned.relative == ancestor),
                            "{ancestor} of {} not planned earlier in {:?}",
                            dir.relative,
                            plan.dirs
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn legacy_layout_is_representable_in_the_plan() {
        let root = root_spec("/srv/root").with_layout(RootLayout::legacy());
        let plan = RootPrepPlan::new(&root).unwrap();
        let dirs: Vec<&str> = plan.dirs.iter().map(|dir| dir.relative.as_str()).collect();
        assert!(dirs.contains(&"bin"));
        assert!(dirs.contains(&"lib"));
        assert!(dirs.contains(&"sbin"));
        assert!(dirs.contains(&"dev/shm"));
        assert!(!dirs.contains(&"run"));

        let modern = RootPrepPlan::new(&root_spec("/srv/root")).unwrap();
        let dirs: Vec<&str> = modern
            .dirs
            .iter()
            .map(|dir| dir.relative.as_str())
            .collect();
        assert!(dirs.contains(&"run"));
        assert!(!dirs.contains(&"bin"));
        assert!(dirs.contains(&"usr/bin"));
    }

    #[test]
    fn alternate_shm_location_binds_to_that_target() {
        let layout = RootLayout {
            merged_usr: false,
            runtime_dir: None,
            shm_dir: PosixPath::new("/run/shm").unwrap(),
        };
        let root = root_spec("/srv/root").with_layout(layout);
        let plan = RootPrepPlan::new(&root).unwrap();
        assert!(
            plan.binds
                .iter()
                .any(|bind| bind.target.as_str() == "/buildroot/run/shm")
        );
        assert!(plan.dirs.iter().any(|dir| dir.relative == "run/shm"));
    }

    #[test]
    fn invocation_rejects_unrepresentable_input() {
        // Image that would parse as an engine option.
        assert!(matches!(
            ContainerSpec::new(
                ContainerEngine::Podman,
                "--privileged",
                root_spec("/srv/root"),
                command(),
            ),
            Err(RunnerError::InvalidImage(_))
        ));
        // Relative host root cannot be a bind source.
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("relative/root"),
            command(),
        )
        .unwrap();
        assert!(matches!(
            build_invocation(&spec),
            Err(RunnerError::InvalidRootPath(_))
        ));
        // Extra bind shadowing the shared-memory tmpfs.
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_extra_binds(vec![
            BindMount::new(
                "/srv/other",
                PosixPath::new("/buildroot/dev/shm").unwrap(),
                false,
            )
            .unwrap(),
        ]);
        assert!(matches!(
            build_invocation(&spec),
            Err(RunnerError::DuplicateMountTarget(_))
        ));
        // Comma in a bind source cannot be represented in --mount.
        assert!(matches!(
            BindMount::new("/srv/a,b", PosixPath::new("/sources").unwrap(), false,),
            Err(RunnerError::InvalidBindSource(_))
        ));
        // Zero limits and bad env keys fail before any engine runs.
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_limits(ResourceLimits {
            cpus_milli: Some(0),
            ..Default::default()
        });
        assert!(matches!(
            build_invocation(&spec),
            Err(RunnerError::InvalidLimit(_))
        ));
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_env(BTreeMap::from([("1BAD".to_owned(), "x".to_owned())]));
        assert!(matches!(
            build_invocation(&spec),
            Err(RunnerError::InvalidEnvKey(_))
        ));
    }

    #[test]
    fn spec_validation_rejects_bad_hostname_user_and_mount_point() {
        assert!(matches!(
            RootSpec::new(
                PathBuf::from("/srv/root"),
                "-bad-",
                BuildUser::abuild(1000, 1000).unwrap(),
            ),
            Err(RunnerError::InvalidHostname(_))
        ));
        assert!(matches!(
            BuildUser::abuild(0, 1000),
            Err(RunnerError::InvalidUserId { .. })
        ));
        assert!(matches!(
            root_spec("/srv/root").with_mount_point(PosixPath::new("/proc/root").unwrap()),
            Err(RunnerError::InvalidMountPoint(_))
        ));
        assert!(PosixPath::new("relative").is_err());
        assert!(PosixPath::new("/a/../b").is_err());
        assert!(PosixPath::new("/a//b").is_err());
        assert!(PosixPath::new("/bin/demo:foo").is_err());
        assert!(PosixPath::new("/home/a\nb").is_err());
        assert!(PosixPath::new("/home").unwrap().join("a:b").is_err());
    }

    #[test]
    fn prepare_root_creates_layout_and_accounts_idempotently() {
        let temp = TempRoot::new("prep");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(&temp.0).unwrap();
            std::fs::set_permissions(&temp.0, std::fs::Permissions::from_mode(0o2777)).unwrap();
        }
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap()
        .with_layout(RootLayout::legacy());
        let metrics = Metrics::new();
        let report = prepare_root(&root, &metrics).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&temp.0).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o755, "reused root sanitizes");
        }
        assert_eq!(report.user, AccountOutcome::Created);
        assert_eq!(report.group, AccountOutcome::Created);
        assert!(report.created_dirs > 0);
        for relative in [
            "proc",
            "sys",
            "dev/pts",
            "dev/shm",
            "tmp",
            "bin",
            "home/abuild",
        ] {
            assert!(temp.0.join(relative).is_dir(), "missing {relative}");
        }
        assert!(!temp.0.join("run").exists());
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/hostname")).unwrap(),
            "buildhost\n"
        );
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/passwd")).unwrap(),
            "abuild:x:1000:1000::/home/abuild:/bin/sh\n"
        );
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/group")).unwrap(),
            "abuild:x:1000:\n"
        );

        let report = prepare_root(&root, &metrics).unwrap();
        assert_eq!(report.user, AccountOutcome::Existing);
        // A home nested under tmp must not sanitize the
        // planned tmp mode away.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp_root = TempRoot::new("tmp-home");
            let tmp_home = RootSpec::new(
                tmp_root.0.clone(),
                "buildhost",
                BuildUser::new(
                    "abuild",
                    1000,
                    1000,
                    PosixPath::new("/tmp/abuild").unwrap(),
                    PosixPath::new("/bin/sh").unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
            prepare_root(&tmp_home, &Metrics::new()).unwrap();
            let mode = std::fs::metadata(tmp_root.0.join("tmp"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o1777);
        }
        assert_eq!(report.group, AccountOutcome::Existing);
        assert_eq!(report.created_dirs, 0);
        assert_eq!(report.written_files, 0);
        let snapshot = metrics.snapshot();
        assert!(
            snapshot
                .iter()
                .any(|metric| metric.name == "runner.prep.ok" && metric.counter.count == 2)
        );
        assert!(snapshot.iter().any(|metric| metric.name == "stage.init"));
    }

    #[test]
    fn prepare_root_preserves_existing_accounts_and_rejects_conflicts() {
        let temp = TempRoot::new("accounts");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        // No trailing newline: the appended entry starts a new line.
        std::fs::write(temp.0.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh").unwrap();
        std::fs::write(temp.0.join("etc/group"), "root:x:0:\n").unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        prepare_root(&root, &Metrics::new()).unwrap();
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/passwd")).unwrap(),
            "root:x:0:0:root:/root:/bin/sh\nabuild:x:1000:1000::/home/abuild:/bin/sh\n"
        );

        // Same name, different uid: conflict, file unchanged.
        let other = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1001, 1000).unwrap(),
        )
        .unwrap();
        let error = prepare_root(&other, &Metrics::new()).unwrap_err();
        assert!(matches!(error, PrepError::AccountConflict { .. }));
        assert_eq!(error.stage(), Stage::Init);

        // Uid taken by another name.
        let temp = TempRoot::new("uid-taken");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(
            temp.0.join("etc/passwd"),
            "other:x:1000:1000::/home/other:/bin/sh\n",
        )
        .unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::AccountConflict { .. })
        ));

        // Malformed account file fails loudly.
        let temp = TempRoot::new("malformed");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(temp.0.join("etc/passwd"), "not-an-entry\n").unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::MalformedAccountFile { .. })
        ));
    }

    #[test]
    fn prepare_root_rejected_account_leaves_no_partial_entry() {
        // Group gid taken, no passwd file: the rejection must not
        // leave a passwd entry behind, and a corrected retry works.
        let temp = TempRoot::new("group-conflict-retry");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(temp.0.join("etc/group"), "other:x:1000:\n").unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::AccountConflict { .. })
        ));
        assert!(!temp.0.join("etc/passwd").exists());
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/group")).unwrap(),
            "other:x:1000:\n"
        );

        let retry = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1001).unwrap(),
        )
        .unwrap();
        let report = prepare_root(&retry, &Metrics::new()).unwrap();
        assert_eq!(report.user, AccountOutcome::Created);
        assert_eq!(report.group, AccountOutcome::Created);
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/passwd")).unwrap(),
            "abuild:x:1000:1001::/home/abuild:/bin/sh\n"
        );
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/group")).unwrap(),
            "other:x:1000:\nabuild:x:1001:\n"
        );

        // Malformed group, no passwd file: same no-partial rule.
        let temp = TempRoot::new("group-malformed");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(temp.0.join("etc/group"), "not-an-entry\n").unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::MalformedAccountFile { .. })
        ));
        assert!(!temp.0.join("etc/passwd").exists());

        // Passwd uid taken, no group file: no group entry either.
        let temp = TempRoot::new("passwd-conflict");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(
            temp.0.join("etc/passwd"),
            "other:x:1000:1000::/home/other:/bin/sh\n",
        )
        .unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::AccountConflict { .. })
        ));
        assert!(!temp.0.join("etc/group").exists());
    }

    #[cfg(unix)]
    #[test]
    fn prepare_root_readonly_group_is_normalized_and_completed() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempRoot::new("group-readonly");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(temp.0.join("etc/group"), "other:x:1001:\n").unwrap();
        std::fs::set_permissions(
            temp.0.join("etc/group"),
            std::fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let report = prepare_root(&root, &Metrics::new()).unwrap();
        assert_eq!(report.user, AccountOutcome::Created);
        assert_eq!(report.group, AccountOutcome::Created);
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/passwd")).unwrap(),
            "abuild:x:1000:1000::/home/abuild:/bin/sh\n"
        );
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/group")).unwrap(),
            "other:x:1001:\nabuild:x:1000:\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn prepare_root_normalizes_existing_account_file_modes() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempRoot::new("account-modes");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(
            temp.0.join("etc/passwd"),
            "abuild:x:1000:1000::/home/abuild:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(temp.0.join("etc/group"), "abuild:x:1000:\n").unwrap();
        for (file, mode) in [("etc/passwd", 0o600), ("etc/group", 0o640)] {
            std::fs::set_permissions(temp.0.join(file), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let report = prepare_root(&root, &Metrics::new()).unwrap();
        assert_eq!(report.user, AccountOutcome::Existing);
        assert_eq!(report.group, AccountOutcome::Existing);
        for file in ["etc/passwd", "etc/group"] {
            let mode = std::fs::metadata(temp.0.join(file))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o644, "{file}");
        }
    }

    #[test]
    fn prepare_root_rejects_crlf_account_lines() {
        for (name, passwd, group) in [
            (
                "passwd-crlf",
                Some("abuild:x:1000:1000::/home/abuild:/bin/sh\r\n"),
                None,
            ),
            ("group-crlf", None, Some("abuild:x:1000:\r\n")),
        ] {
            let temp = TempRoot::new(name);
            std::fs::create_dir_all(temp.0.join("etc")).unwrap();
            if let Some(passwd) = passwd {
                std::fs::write(temp.0.join("etc/passwd"), passwd).unwrap();
            }
            if let Some(group) = group {
                std::fs::write(temp.0.join("etc/group"), group).unwrap();
            }
            let root = RootSpec::new(
                temp.0.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap();
            assert!(
                matches!(
                    prepare_root(&root, &Metrics::new()),
                    Err(PrepError::MalformedAccountFile { .. })
                ),
                "{name}"
            );
            if passwd.is_none() {
                assert!(!temp.0.join("etc/passwd").exists(), "{name}");
            }
            if group.is_none() {
                assert!(!temp.0.join("etc/group").exists(), "{name}");
            }
        }
    }

    #[test]
    fn prepare_root_rejects_control_characters_in_account_lines() {
        for (name, passwd, group) in [
            (
                "passwd-nul-shadow",
                Some("abuild\0x:x:0:0::/root:/bin/sh\n"),
                None,
            ),
            ("group-nul-shadow", None, Some("abuild\0x:x:0:\n")),
            (
                "passwd-esc-gecos",
                Some("other:x:1001:1001:\x1b[31m:/home/other:/bin/sh\n"),
                None,
            ),
            (
                "passwd-tab-name",
                Some("oth\ter:x:1001:1001::/home/other:/bin/sh\n"),
                None,
            ),
            (
                "passwd-del-shell",
                Some("other:x:1001:1001::/home/other:/bin/sh\x7f\n"),
                None,
            ),
            ("group-control-members", None, Some("other:x:1001:\x01\n")),
        ] {
            let temp = TempRoot::new(name);
            std::fs::create_dir_all(temp.0.join("etc")).unwrap();
            if let Some(passwd) = passwd {
                std::fs::write(temp.0.join("etc/passwd"), passwd).unwrap();
            }
            if let Some(group) = group {
                std::fs::write(temp.0.join("etc/group"), group).unwrap();
            }
            let root = RootSpec::new(
                temp.0.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap();
            assert!(
                matches!(
                    prepare_root(&root, &Metrics::new()),
                    Err(PrepError::MalformedAccountFile { .. })
                ),
                "{name}"
            );
            if passwd.is_none() {
                assert!(!temp.0.join("etc/passwd").exists(), "{name}");
            }
            if group.is_none() {
                assert!(!temp.0.join("etc/group").exists(), "{name}");
            }
        }
    }

    #[test]
    fn prepare_root_rejects_nis_compat_account_entries() {
        for (name, passwd, group) in [
            (
                "passwd-plus-user",
                Some("+abuild:x:0:0::/root:/bin/sh\n"),
                None,
            ),
            ("passwd-plus", Some("+:x:0:0::/root:/bin/sh\n"), None),
            (
                "passwd-minus-user",
                Some("-abuild:x:0:0::/root:/bin/sh\n"),
                None,
            ),
            ("group-plus-name", None, Some("+abuild:x:0:\n")),
            ("group-plus-member", None, Some("other:x:1001:+root\n")),
            (
                "group-minus-member",
                None,
                Some("other:x:1001:root,-abuild\n"),
            ),
        ] {
            let temp = TempRoot::new(name);
            std::fs::create_dir_all(temp.0.join("etc")).unwrap();
            if let Some(passwd) = passwd {
                std::fs::write(temp.0.join("etc/passwd"), passwd).unwrap();
            }
            if let Some(group) = group {
                std::fs::write(temp.0.join("etc/group"), group).unwrap();
            }
            let root = RootSpec::new(
                temp.0.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap();
            assert!(
                matches!(
                    prepare_root(&root, &Metrics::new()),
                    Err(PrepError::MalformedAccountFile { .. })
                ),
                "{name}"
            );
            if passwd.is_none() {
                assert!(!temp.0.join("etc/passwd").exists(), "{name}");
            }
            if group.is_none() {
                assert!(!temp.0.join("etc/group").exists(), "{name}");
            }
        }
    }

    #[test]
    fn prepare_root_rejects_leading_whitespace_account_entries() {
        for (name, passwd, group) in [
            (
                "passwd-space-duplicate",
                Some(" abuild:x:2000:2000::/home/other:/bin/sh\n"),
                None,
            ),
            ("group-space-duplicate", None, Some(" abuild:x:2000:\n")),
            (
                "passwd-space-nis",
                Some(" +abuild:x:0:0::/root:/bin/sh\n"),
                None,
            ),
            ("group-space-nis", None, Some(" +abuild:x:0:\n")),
            (
                "group-space-member-nis",
                None,
                Some("other:x:1001: +root\n"),
            ),
            (
                "group-space-member-minus",
                None,
                Some("other:x:1001:root, -abuild\n"),
            ),
        ] {
            let temp = TempRoot::new(name);
            std::fs::create_dir_all(temp.0.join("etc")).unwrap();
            if let Some(passwd) = passwd {
                std::fs::write(temp.0.join("etc/passwd"), passwd).unwrap();
            }
            if let Some(group) = group {
                std::fs::write(temp.0.join("etc/group"), group).unwrap();
            }
            let root = RootSpec::new(
                temp.0.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap();
            assert!(
                matches!(
                    prepare_root(&root, &Metrics::new()),
                    Err(PrepError::MalformedAccountFile { .. })
                ),
                "{name}"
            );
            if passwd.is_none() {
                assert!(!temp.0.join("etc/passwd").exists(), "{name}");
            }
            if group.is_none() {
                assert!(!temp.0.join("etc/group").exists(), "{name}");
            }
        }
    }

    #[test]
    fn shell_cannot_be_impossible() {
        // At or under an engine-owned file, or under a bind-mounted
        // pseudo-filesystem, the shell can never name a program.
        for shell in [
            "/etc/passwd",
            "/etc/passwd/bash",
            "/etc/group",
            "/etc/hostname",
            "/etc/hosts/bash",
            "/proc/sh",
            "/sys/sh",
            "/dev/sh",
            "/dev/null",
            "/home",
        ] {
            assert!(
                BuildUser::new(
                    "abuild",
                    1000,
                    1000,
                    PosixPath::new("/home/abuild").unwrap(),
                    PosixPath::new(shell).unwrap(),
                )
                .is_err(),
                "{shell}"
            );
        }
        // Coinciding with a planned directory: preparation would
        // create the shell path as a directory.
        for (shell, layout) in [
            ("/usr/bin", RootLayout::modern()),
            ("/etc", RootLayout::modern()),
            ("/tmp", RootLayout::modern()),
            ("/usr", RootLayout::modern()),
            ("/run", RootLayout::modern()),
            ("/buildroot", RootLayout::modern()),
            ("/bin", RootLayout::legacy()),
            ("/lib", RootLayout::legacy()),
            ("/sbin", RootLayout::legacy()),
        ] {
            let temp = TempRoot::new("shell-planned-dir");
            let user = BuildUser::new(
                "abuild",
                1000,
                1000,
                PosixPath::new("/home/abuild").unwrap(),
                PosixPath::new(shell).unwrap(),
            )
            .unwrap();
            let root = RootSpec::new(temp.0.clone(), "buildhost", user)
                .unwrap()
                .with_layout(layout);
            assert!(prepare_root(&root, &Metrics::new()).is_err(), "{shell}");
            assert!(!temp.0.join("usr").exists(), "{shell}");
            assert!(!temp.0.join("etc/passwd").exists(), "{shell}");
        }
        // Public fields cannot bypass the plan either.
        let temp = TempRoot::new("shell-bypass");
        let mut root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        root.user.shell = PosixPath::new("/usr/bin").unwrap();
        assert!(prepare_root(&root, &Metrics::new()).is_err());
        assert!(!temp.0.join("usr").exists());
        // A shell below a planned directory stays valid.
        let temp = TempRoot::new("shell-valid");
        let user = BuildUser::new(
            "abuild",
            1000,
            1000,
            PosixPath::new("/home/abuild").unwrap(),
            PosixPath::new("/usr/bin/bash").unwrap(),
        )
        .unwrap();
        let root = RootSpec::new(temp.0.clone(), "buildhost", user).unwrap();
        prepare_root(&root, &Metrics::new()).unwrap();
        assert!(temp.0.join("usr/bin").is_dir());
        assert!(!temp.0.join("usr/bin/bash").exists());
    }

    #[test]
    fn home_cannot_collide_with_engine_files() {
        for home in [
            "/etc/passwd",
            "/etc/passwd/sub",
            "/etc/group",
            "/etc/hostname",
            "/etc/hosts/sub",
        ] {
            let user = BuildUser::new(
                "abuild",
                1000,
                1000,
                PosixPath::new(home).unwrap(),
                PosixPath::new("/bin/sh").unwrap(),
            );
            assert!(user.is_err(), "{home}");
            // Public fields cannot bypass the layout plan either.
            let temp = TempRoot::new("home-collision");
            let mut root = RootSpec::new(
                temp.0.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap();
            root.user.home = PosixPath::new(home).unwrap();
            assert!(prepare_root(&root, &Metrics::new()).is_err(), "{home}");
            assert!(!temp.0.join("etc/passwd").is_dir(), "{home}");
        }
        assert!(
            BuildUser::new(
                "abuild",
                1000,
                1000,
                PosixPath::new("/etc/passwd2").unwrap(),
                PosixPath::new("/bin/sh").unwrap(),
            )
            .is_ok()
        );
    }

    #[cfg(unix)]
    #[test]
    fn prepare_root_writes_readonly_engine_and_account_files() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempRoot::new("readonly-files");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        for (file, contents) in [
            ("etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"),
            ("etc/group", "root:x:0:\n"),
            ("etc/hostname", "old\n"),
            ("etc/hosts", "old\n"),
        ] {
            std::fs::write(temp.0.join(file), contents).unwrap();
            std::fs::set_permissions(temp.0.join(file), std::fs::Permissions::from_mode(0o400))
                .unwrap();
        }
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let report = prepare_root(&root, &Metrics::new()).unwrap();
        assert_eq!(report.user, AccountOutcome::Created);
        assert_eq!(report.group, AccountOutcome::Created);
        assert!(
            std::fs::read_to_string(temp.0.join("etc/passwd"))
                .unwrap()
                .contains("abuild:x:1000:1000")
        );
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/hostname")).unwrap(),
            "buildhost\n"
        );
        for file in ["etc/passwd", "etc/group", "etc/hostname", "etc/hosts"] {
            let mode = std::fs::metadata(temp.0.join(file))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o644, "{file}");
        }
    }

    #[test]
    fn invalid_user_name_error_never_echoes_the_name() {
        let error = BuildUser::new(
            "Bad Name!",
            1000,
            1000,
            PosixPath::new("/home/abuild").unwrap(),
            PosixPath::new("/bin/sh").unwrap(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "invalid user name");
        assert!(!format!("{error:?}").contains("Bad Name!"));
    }

    #[test]
    fn build_user_rejects_sentinel_ids() {
        assert!(BuildUser::abuild(u32::MAX, 1000).is_err());
        assert!(BuildUser::abuild(1000, u32::MAX).is_err());
        assert!(BuildUser::abuild(u32::MAX - 1, u32::MAX - 1).is_ok());
    }

    #[test]
    fn extra_bind_duplicating_root_is_duplicate_target() {
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_extra_binds(vec![
            BindMount::new("/srv/other", PosixPath::new("/buildroot").unwrap(), false).unwrap(),
        ]);
        assert!(matches!(
            build_invocation(&spec),
            Err(RunnerError::DuplicateMountTarget(_))
        ));
    }

    // Unreadable owner files normalize through the
    // Linux path handle, so preparation reads and
    // rewrites them. Other Unix systems have no
    // metadata-only handle: preparation fails closed
    // unsupported with the files untouched, modelled
    // by the companion test below.
    #[cfg(all(unix, target_os = "linux"))]
    #[test]
    fn prepare_root_reads_unreadable_engine_and_account_files() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempRoot::new("unreadable-files");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        for (file, contents) in [
            ("etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"),
            ("etc/group", "root:x:0:\n"),
            ("etc/hostname", "old\n"),
            ("etc/hosts", "old\n"),
        ] {
            std::fs::write(temp.0.join(file), contents).unwrap();
            std::fs::set_permissions(temp.0.join(file), std::fs::Permissions::from_mode(0o000))
                .unwrap();
        }
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        prepare_root(&root, &Metrics::new()).unwrap();
        assert!(
            std::fs::read_to_string(temp.0.join("etc/passwd"))
                .unwrap()
                .contains("abuild:x:1000:1000")
        );
        for file in ["etc/passwd", "etc/group", "etc/hostname", "etc/hosts"] {
            let mode = std::fs::metadata(temp.0.join(file))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o644, "{file}");
        }

        // A rejected attempt restores the mode it normalized to read.
        let temp = TempRoot::new("unreadable-conflict");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(temp.0.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        std::fs::write(temp.0.join("etc/group"), "other:x:1000:\n").unwrap();
        for file in ["etc/passwd", "etc/group"] {
            std::fs::set_permissions(temp.0.join(file), std::fs::Permissions::from_mode(0o000))
                .unwrap();
        }
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::AccountConflict { .. })
        ));
        for file in ["etc/passwd", "etc/group"] {
            let mode = std::fs::metadata(temp.0.join(file))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o000, "{file}");
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[test]
    fn prepare_root_unreadable_files_fail_closed_unsupported() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempRoot::new("unreadable-unsupported");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        for (file, contents) in [
            ("etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"),
            ("etc/group", "root:x:0:\n"),
            ("etc/hostname", "old\n"),
            ("etc/hosts", "old\n"),
        ] {
            std::fs::write(temp.0.join(file), contents).unwrap();
            std::fs::set_permissions(temp.0.join(file), std::fs::Permissions::from_mode(0o000))
                .unwrap();
        }
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        // A privileged process reads mode-000 files
        // normally; only the unprivileged contract is
        // pinned here.
        match prepare_root(&root, &Metrics::new()) {
            Ok(_) => {}
            Err(PrepError::Io { kind, .. }) => {
                assert_eq!(kind, std::io::ErrorKind::Unsupported);
                for file in ["etc/passwd", "etc/group", "etc/hostname", "etc/hosts"] {
                    let mode = std::fs::metadata(temp.0.join(file))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o7777;
                    assert_eq!(mode, 0o000, "{file} untouched");
                }
            }
            Err(other) => panic!("unexpected prepare_root error: {other:?}"),
        }
    }

    #[test]
    fn prepare_root_rejects_sentinel_ids_in_existing_entries() {
        for (name, passwd, group) in [
            (
                "passwd-max-uid",
                Some("other:x:4294967295:1001::/home/other:/bin/sh\n"),
                None,
            ),
            (
                "passwd-max-gid",
                Some("other:x:1001:4294967295::/home/other:/bin/sh\n"),
                None,
            ),
            ("group-max-gid", None, Some("other:x:4294967295:\n")),
        ] {
            let temp = TempRoot::new(name);
            std::fs::create_dir_all(temp.0.join("etc")).unwrap();
            if let Some(passwd) = passwd {
                std::fs::write(temp.0.join("etc/passwd"), passwd).unwrap();
            }
            if let Some(group) = group {
                std::fs::write(temp.0.join("etc/group"), group).unwrap();
            }
            let root = RootSpec::new(
                temp.0.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap();
            assert!(
                matches!(
                    prepare_root(&root, &Metrics::new()),
                    Err(PrepError::MalformedAccountFile { .. })
                ),
                "{name}"
            );
            if passwd.is_none() {
                assert!(!temp.0.join("etc/passwd").exists(), "{name}");
            }
            if group.is_none() {
                assert!(!temp.0.join("etc/group").exists(), "{name}");
            }
        }
    }

    #[test]
    fn home_cannot_be_at_or_under_the_shell() {
        for home in ["/bin/sh", "/bin/sh/sub"] {
            assert!(
                BuildUser::new(
                    "abuild",
                    1000,
                    1000,
                    PosixPath::new(home).unwrap(),
                    PosixPath::new("/bin/sh").unwrap(),
                )
                .is_err(),
                "{home}"
            );
        }
        // Shell under home stays allowed.
        assert!(
            BuildUser::new(
                "abuild",
                1000,
                1000,
                PosixPath::new("/home/abuild").unwrap(),
                PosixPath::new("/home/abuild/bin/sh").unwrap(),
            )
            .is_ok()
        );
    }

    #[test]
    fn home_and_shell_cannot_be_under_the_shm_bind() {
        let layout = RootLayout {
            merged_usr: true,
            runtime_dir: Some(PosixPath::new("/run").unwrap()),
            shm_dir: PosixPath::new("/run/shm").unwrap(),
        };
        for (home, shell) in [
            ("/run/shm", "/bin/sh"),
            ("/run/shm/abuild", "/bin/sh"),
            ("/home/abuild", "/run/shm/sh"),
        ] {
            let temp = TempRoot::new("shm-home");
            let user = BuildUser::new(
                "abuild",
                1000,
                1000,
                PosixPath::new(home).unwrap(),
                PosixPath::new(shell).unwrap(),
            )
            .unwrap();
            let root = RootSpec::new(temp.0.clone(), "buildhost", user)
                .unwrap()
                .with_layout(layout.clone());
            assert!(
                prepare_root(&root, &Metrics::new()).is_err(),
                "{home} {shell}"
            );
        }
        // Home beside the shm bind stays allowed.
        let temp = TempRoot::new("shm-sibling");
        let user = BuildUser::new(
            "abuild",
            1000,
            1000,
            PosixPath::new("/run/home").unwrap(),
            PosixPath::new("/bin/sh").unwrap(),
        )
        .unwrap();
        let root = RootSpec::new(temp.0.clone(), "buildhost", user)
            .unwrap()
            .with_layout(layout);
        assert!(prepare_root(&root, &Metrics::new()).is_ok());
    }

    #[test]
    fn runtime_dir_cannot_be_at_or_under_the_shm_bind() {
        for runtime in ["/run/shm", "/run/shm/run"] {
            let layout = RootLayout {
                merged_usr: true,
                runtime_dir: Some(PosixPath::new(runtime).unwrap()),
                shm_dir: PosixPath::new("/run/shm").unwrap(),
            };
            let temp = TempRoot::new("runtime-shm");
            let root = RootSpec::new(
                temp.0.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap()
            .with_layout(layout);
            assert!(prepare_root(&root, &Metrics::new()).is_err(), "{runtime}");
        }
        // Shm under the runtime directory stays allowed.
        let layout = RootLayout {
            merged_usr: true,
            runtime_dir: Some(PosixPath::new("/run").unwrap()),
            shm_dir: PosixPath::new("/run/shm").unwrap(),
        };
        let temp = TempRoot::new("shm-under-runtime");
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap()
        .with_layout(layout);
        assert!(prepare_root(&root, &Metrics::new()).is_ok());
    }

    #[test]
    fn extra_bind_cannot_shadow_plan_mounts() {
        for target in [
            "/buildroot/dev",
            "/buildroot/dev/pts/0",
            "/buildroot/dev/null/sub",
            "/buildroot/dev/shm/sub",
        ] {
            let spec = ContainerSpec::new(
                ContainerEngine::Podman,
                "example.invalid/build:latest",
                root_spec("/srv/root"),
                command(),
            )
            .unwrap()
            .with_extra_binds(vec![
                BindMount::new("/srv/other", PosixPath::new(target).unwrap(), false).unwrap(),
            ]);
            assert!(
                matches!(
                    build_invocation(&spec),
                    Err(RunnerError::InvalidBindTarget(_))
                ),
                "{target}"
            );
        }
        // Nested extra binds shadow each other the same way.
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_extra_binds(vec![
            BindMount::new("/srv/a", PosixPath::new("/sources").unwrap(), true).unwrap(),
            BindMount::new("/srv/b", PosixPath::new("/sources/sub").unwrap(), true).unwrap(),
        ]);
        assert!(matches!(
            build_invocation(&spec),
            Err(RunnerError::InvalidBindTarget(_))
        ));
        // Non-reserved targets under the root stay allowed.
        for target in ["/buildroot/sources", "/buildroot/dev2", "/sources"] {
            let spec = ContainerSpec::new(
                ContainerEngine::Podman,
                "example.invalid/build:latest",
                root_spec("/srv/root"),
                command(),
            )
            .unwrap()
            .with_extra_binds(vec![
                BindMount::new("/srv/sources", PosixPath::new(target).unwrap(), true).unwrap(),
            ]);
            assert!(build_invocation(&spec).is_ok(), "{target}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn prepare_root_never_follows_symlinks_inside_the_root() {
        let temp = TempRoot::new("symlink");
        let outside = TempRoot::new("outside");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::os::unix::fs::symlink(outside.0.join("passwd"), temp.0.join("etc/passwd")).unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::UnsafeSymlink { .. })
        ));
        assert!(!outside.0.join("passwd").exists());

        // A symlinked directory is left in place, not followed.
        let temp = TempRoot::new("symlink-dir");
        std::fs::create_dir_all(temp.0.join("dev")).unwrap();
        std::os::unix::fs::symlink("/run/shm", temp.0.join("dev/shm")).unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap()
        .with_layout(RootLayout::legacy());
        let report = prepare_root(&root, &Metrics::new()).unwrap();
        assert_eq!(report.symlinked_dirs, 1);
    }

    struct RecordingExecutor {
        invocations: Vec<Invocation>,
        outcome: Result<ProcessOutcome, ProcessError>,
    }

    impl ProcessExecutor for RecordingExecutor {
        fn execute(
            &mut self,
            invocation: &Invocation,
            _timeout: Option<std::time::Duration>,
        ) -> Result<ProcessOutcome, ProcessError> {
            self.invocations.push(invocation.clone());
            self.outcome.clone()
        }
    }

    /// An executor whose invocation count stays
    /// readable after boxing into a container executor,
    /// so a refusal can pin that nothing was invoked.
    struct CountingExecutor {
        invocations: std::sync::Arc<AtomicUsize>,
    }

    impl ProcessExecutor for CountingExecutor {
        fn execute(
            &mut self,
            _invocation: &Invocation,
            _timeout: Option<std::time::Duration>,
        ) -> Result<ProcessOutcome, ProcessError> {
            self.invocations.fetch_add(1, Ordering::SeqCst);
            Ok(ProcessOutcome::exited(0))
        }
    }

    #[test]
    fn run_container_records_metrics_and_typed_spawn_failure() {
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap();
        let metrics = Metrics::new();
        let mut executor = RecordingExecutor {
            invocations: Vec::new(),
            outcome: Ok(ProcessOutcome::exited(0)),
        };
        let outcome = run_container(&spec, Stage::Build, &mut executor, &metrics).unwrap();
        assert!(outcome.success());
        assert_eq!(executor.invocations.len(), 1);

        let mut executor = RecordingExecutor {
            invocations: Vec::new(),
            outcome: Err(ProcessError {
                kind: std::io::ErrorKind::NotFound,
                message: "podman not found".to_owned(),
            }),
        };
        assert!(matches!(
            run_container(&spec, Stage::Build, &mut executor, &metrics),
            Err(ContainerError::Process(_))
        ));
        let snapshot = metrics.snapshot();
        assert!(
            snapshot
                .iter()
                .any(|metric| metric.name == "runner.podman.ok" && metric.counter.count == 1)
        );
        assert!(
            snapshot
                .iter()
                .any(|metric| metric.name == "runner.podman.failed" && metric.counter.count == 1)
        );
        assert!(
            snapshot
                .iter()
                .any(|metric| metric.name == "stage.build" && metric.counter.count == 2)
        );
    }

    #[cfg(unix)]
    #[test]
    fn prepare_root_refuses_symlinked_etc_parent() {
        let temp = TempRoot::new("symlink-etc");
        let outside = TempRoot::new("outside-etc");
        std::os::unix::fs::symlink(&outside.0, temp.0.join("etc")).unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::UnsafeSymlink { .. })
        ));
        assert!(!outside.0.join("hostname").exists());
        assert!(!outside.0.join("passwd").exists());
    }

    #[test]
    fn extra_bind_cannot_shadow_the_root_mount() {
        for target in ["/", "/buildroot2"] {
            let spec = ContainerSpec::new(
                ContainerEngine::Podman,
                "example.invalid/build:latest",
                root_spec("/srv/root"),
                command(),
            )
            .unwrap()
            .with_extra_binds(vec![
                BindMount::new("/srv/sources", PosixPath::new(target).unwrap(), true).unwrap(),
            ]);
            // `/buildroot2` is a sibling, not an ancestor: allowed.
            if target == "/" {
                assert!(matches!(
                    build_invocation(&spec),
                    Err(RunnerError::InvalidBindTarget(_))
                ));
            } else {
                assert!(build_invocation(&spec).is_ok());
            }
        }
        // Public fields cannot bypass mount-point validation.
        let mut root = root_spec("/srv/root");
        root.mount_point = PosixPath::new("/proc/root").unwrap();
        assert!(matches!(
            RootPrepPlan::new(&root),
            Err(RunnerError::InvalidMountPoint(_))
        ));
    }

    #[test]
    fn container_executor_refuses_host_step() {
        // A host step runs on the engine host; the
        // container executor refuses it instead of
        // substituting the container, and no invocation
        // is constructed.
        let invocations = std::sync::Arc::new(AtomicUsize::new(0));
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            Box::new(CountingExecutor {
                invocations: invocations.clone(),
            }),
        )
        .unwrap();
        let step = Step::build("sbom", command()).with_host(true);
        let error = executor.run_step(&step, None).unwrap_err();
        assert_eq!(error.kind, crate::install::ExecutorErrorKind::Unsupported);
        assert!(error.message.contains("host"), "{error}");
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn container_executor_refuses_declared_stdin() {
        // A container invocation carries no stdin: a
        // step declaring it refuses by name instead of
        // running without its input, and no invocation
        // is constructed.
        let invocations = std::sync::Arc::new(AtomicUsize::new(0));
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            Box::new(CountingExecutor {
                invocations: invocations.clone(),
            }),
        )
        .unwrap();
        let step = Step::build("shell", command()).with_stdin("echo hi\n");
        let error = executor.run_step(&step, None).unwrap_err();
        assert_eq!(error.kind, crate::install::ExecutorErrorKind::Unsupported);
        assert!(error.message.contains("stdin"), "{error}");
        assert!(error.message.contains("container executor"), "{error}");
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn execute_spooled_spools_captured_stdout_not_combined() {
        // The default spool carries stdout whole: a
        // captured empty stdout spools empty, never the
        // combined output beside it; no separate capture
        // spools the combined output a fake captured.
        let root = TempRoot::new("spooled");
        let invocation = Invocation {
            program: "tool".to_owned(),
            args: Vec::new(),
        };
        for (streams, output, spooled) in [
            (
                Some(crate::install::SeparateStreams::new(
                    String::new(),
                    "err\n".to_owned(),
                )),
                "err\n",
                "",
            ),
            (None, "combined\n", "combined\n"),
            (
                Some(crate::install::SeparateStreams::new(
                    "out\n".to_owned(),
                    "err\n".to_owned(),
                )),
                "out\nerr\n",
                "out\n",
            ),
        ] {
            let path = root.0.join("spool");
            let spool =
                std::sync::Arc::new(std::sync::Mutex::new(std::fs::File::create(&path).unwrap()));
            let mut executor = RecordingExecutor {
                invocations: Vec::new(),
                outcome: Ok(ProcessOutcome {
                    output: output.to_owned(),
                    streams,
                    ..ProcessOutcome::exited(0)
                }),
            };
            let outcome = executor.execute_spooled(&invocation, None, spool).unwrap();
            assert_eq!(outcome.spool_error, None);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), spooled);
        }
    }

    #[cfg(unix)]
    #[test]
    fn container_executor_embedder_names_the_helper_program() {
        // An embedding caller whose own executable is
        // not the helper: the build-user image operation
        // must launch the named helper, never
        // `current_exe` (this test binary), and the
        // install-helper op must install that same
        // named program into the root.
        let root = TempRoot::new("container-helper");
        std::fs::write(root.0.join("image.tar"), "archive").unwrap();
        let log = root.0.join("helper.log");
        let helper = crate::test_helper::install_fake_helper(
            "buildcrab-core-fake-exec-helper",
            &root.0,
            "named-helper",
        );
        let sbom_tool = crate::test_helper::install_fake_helper(
            "buildcrab-core-fake-exec-helper",
            &root.0,
            "generate_sbom",
        );
        let tool_marker = root.0.join("sbom-tool-ran");
        let foreign_uid = rustix::process::geteuid().as_raw() + 4242;
        // A root engine's own gid is not a build-user
        // identity the spec accepts.
        let foreign_gid = match rustix::process::getegid().as_raw() {
            0 => 4242,
            gid => gid,
        };
        let spec_root = RootSpec::new(
            root.0.clone(),
            "buildhost",
            BuildUser::abuild(foreign_uid, foreign_gid).unwrap(),
        )
        .unwrap();
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            spec_root,
            Box::new(RecordingExecutor {
                invocations: Vec::new(),
                outcome: Ok(ProcessOutcome::exited(0)),
            }),
        )
        .unwrap()
        .with_helper_program(helper.clone());
        let step = Step::build("sbom", command())
            .with_run_as(RunAs::BuildUser)
            .with_env(BTreeMap::from([(
                "BUILDCRAB_GENERATE_SBOM".to_owned(),
                StepText::literal(sbom_tool.to_string_lossy().into_owned()),
            )]))
            .with_image_operation(crate::image_operation::ImageOperation::SbomGenerate {
                target: crate::image_operation::SbomTarget::Archive {
                    archive: PosixPath::new("/image.tar").unwrap(),
                    archive_flag: "--container-docker-archive".into(),
                    outputs: vec![("spdx".into(), PosixPath::new("/image.spdx.json").unwrap())],
                },
                spec: crate::image_operation::SbomSpec {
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
            });
        // Publishing the sidecar to the foreign identity
        // is denied under a non-root engine; the helper
        // launch is the judgement here, not the publish.
        let outcome = executor.run_step(&step, None).unwrap();
        let recorded = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(
            lines.first().copied(),
            Some(crate::image_operation::EXEC_AS_TOKEN),
            "{recorded}"
        );
        assert_eq!(
            lines.get(1).copied(),
            Some(foreign_uid.to_string().as_str()),
            "{recorded}"
        );
        assert!(
            lines.contains(&sbom_tool.to_string_lossy().as_ref()),
            "named helper launched the tool: {recorded}"
        );
        // The tool itself ran, judged by its own marker
        // independently of sidecar publication.
        assert_eq!(
            std::fs::read_to_string(&tool_marker).unwrap_or_default(),
            "ran",
            "named helper execed the tool program: exit {:?} output {}",
            outcome.exit_code,
            outcome.output
        );
        // The install-helper op copies the named
        // program, not the embedding executable.
        let install = Step::op(
            "install-helper",
            crate::install::StepOp::InstallHelper {
                destination: PosixPath::new("/bwrap-no-userns").unwrap(),
            },
        );
        let outcome = executor.run_step(&install, None).unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            std::fs::read(root.0.join("bwrap-no-userns")).unwrap(),
            std::fs::read(&helper).unwrap(),
            "installed helper is the named program"
        );
    }

    #[cfg(unix)]
    #[test]
    fn container_run_if_program_absent_probe_judges_the_fallback() {
        use crate::install::OutputCapture;

        // Scripted fake runtime: one queued outcome per
        // invocation, every invocation recorded, so the
        // probe's judgement — present skips, absent
        // runs, failure or timeout never runs the
        // fallback — is pinned without a container.
        struct Scripted {
            recorded: std::rc::Rc<std::cell::RefCell<Vec<Invocation>>>,
            outcomes: std::collections::VecDeque<Result<ProcessOutcome, ProcessError>>,
        }
        impl ProcessExecutor for Scripted {
            fn execute(
                &mut self,
                invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.recorded.borrow_mut().push(invocation.clone());
                self.outcomes
                    .pop_front()
                    .expect("scripted outcome per invocation")
            }
        }
        let root = TempRoot::new("container-fallback-probe");
        let other = root.0.join("OTHER");
        std::fs::create_dir_all(&other).unwrap();
        let step = Step::build(
            "rpmlint-fallback",
            BuildCommand::new("/usr/bin/rpmlint", Vec::new()).unwrap(),
        )
        .with_output_capture(
            OutputCapture::new(PosixPath::new("/OTHER/rpmlint.log").unwrap())
                .with_rpmlint_record(PosixPath::new("/OTHER/rpmcrab.json").unwrap()),
        )
        .with_run_if_program_absent("/usr/bin/rpmcrab");
        let run = |outcomes: Vec<Result<ProcessOutcome, ProcessError>>| {
            std::fs::write(other.join("rpmlint.log"), "primary report\n").unwrap();
            std::fs::write(other.join("rpmcrab.json"), "primary record\n").unwrap();
            let recorded = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let mut executor = ContainerExecutor::new(
                ContainerEngine::Podman,
                "example.invalid/build:latest",
                root_spec(root.0.to_str().unwrap()),
                Box::new(Scripted {
                    recorded: recorded.clone(),
                    outcomes: outcomes.into(),
                }),
            )
            .unwrap();
            let outcome = executor.run_step(&step, None);
            let invocations = recorded.borrow().clone();
            (outcome, invocations)
        };
        let primary_untouched = |other: &std::path::Path| {
            assert_eq!(
                std::fs::read_to_string(other.join("rpmlint.log")).unwrap(),
                "primary report\n"
            );
            assert_eq!(
                std::fs::read_to_string(other.join("rpmcrab.json")).unwrap(),
                "primary record\n"
            );
        };
        // Present (probe exit 0): skipped whole, the
        // fallback never invoked, capture untouched.
        let (outcome, invocations) = run(vec![Ok(ProcessOutcome::exited(0))]);
        let outcome = outcome.unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert!(outcome.output.contains("skipped"), "{}", outcome.output);
        assert_eq!(invocations.len(), 1, "{invocations:?}");
        // The probe shape itself: `-e <program> -o -L
        // <program>`, so a dangling-symlink primary
        // counts present in the container too.
        assert!(
            invocations[0]
                .args
                .windows(5)
                .any(|window| window == ["-e", "/usr/bin/rpmcrab", "-o", "-L", "/usr/bin/rpmcrab"]),
            "{:?}",
            invocations[0].args
        );
        primary_untouched(&other);
        // Absent (probe exit 1): the fallback runs and
        // publishes its report and machine record over
        // the primary note.
        let (outcome, invocations) = run(vec![
            Ok(ProcessOutcome::exited(1)),
            Ok(ProcessOutcome {
                output: "demo.noarch: W: no-url-tag\n\
                         1 packages and 0 specfiles checked; 0 errors, 1 warnings.\n"
                    .to_owned(),
                ..ProcessOutcome::exited(0)
            }),
        ]);
        let outcome = outcome.unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(invocations.len(), 2, "{invocations:?}");
        assert!(
            std::fs::read_to_string(other.join("rpmlint.log"))
                .unwrap()
                .contains("no-url-tag")
        );
        let record = std::fs::read_to_string(other.join("rpmcrab.json")).unwrap();
        assert!(record.contains("\"program\":\"rpmlint\""), "{record}");
        assert!(record.contains("\"validator\":\"rpmlint\""), "{record}");
        assert!(record.contains("\"status\":\"pass\""), "{record}");
        assert!(record.contains("\"exit_code\":0"), "{record}");
        assert!(record.contains("\"log\":\"rpmlint.log\""), "{record}");
        assert!(!record.contains("findings"), "{record}");
        assert!(!record.contains("summary"), "{record}");
        // Probe failure, timeout, and spawn failure
        // alike: an error, never a fallback run, and
        // the primary capture stands.
        for probe in [
            Ok(ProcessOutcome::exited(2)),
            Ok(ProcessOutcome {
                exit_code: None,
                timed_out: true,
                ..ProcessOutcome::default()
            }),
            Err(ProcessError {
                kind: std::io::ErrorKind::NotFound,
                message: "podman not found".to_owned(),
            }),
        ] {
            let (outcome, invocations) = run(vec![probe]);
            assert!(outcome.is_err(), "{outcome:?}");
            assert_eq!(invocations.len(), 1, "{invocations:?}");
            primary_untouched(&other);
        }
    }

    // Bind-mount host roots are POSIX paths; the
    // container executor refuses a Windows host root.
    #[cfg(unix)]
    #[test]
    fn container_probes_and_invocation_share_one_deadline() {
        use crate::install::OutputCapture;

        struct Slow {
            timeouts: std::rc::Rc<std::cell::RefCell<Vec<Option<std::time::Duration>>>>,
            fail: bool,
        }
        impl ProcessExecutor for Slow {
            fn execute(
                &mut self,
                _invocation: &Invocation,
                timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.timeouts.borrow_mut().push(timeout);
                if self.fail {
                    return Err(ProcessError {
                        kind: std::io::ErrorKind::NotFound,
                        message: "spawn failed".to_owned(),
                    });
                }
                std::thread::sleep(std::time::Duration::from_millis(60));
                Ok(ProcessOutcome::exited(0))
            }
        }
        let root = TempRoot::new("container-deadline");
        std::fs::create_dir_all(root.0.join("OTHER")).unwrap();
        let timeouts = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec(root.0.to_str().unwrap()),
            Box::new(Slow {
                timeouts: timeouts.clone(),
                fail: false,
            }),
        )
        .unwrap();
        let step = Step::build(
            "rpmlint",
            BuildCommand::new("/usr/bin/rpmcrab", Vec::new()).unwrap(),
        )
        .with_output_capture(
            OutputCapture::new(PosixPath::new("/OTHER/rpmlint.log").unwrap())
                .with_missing_program_note("absent\n"),
        );
        let bound = std::time::Duration::from_secs(1);
        executor.run_step(&step, Some(bound)).unwrap();
        let recorded = timeouts.borrow();
        assert_eq!(recorded.len(), 3, "{recorded:?}");
        let budgets: Vec<std::time::Duration> =
            recorded.iter().map(|timeout| timeout.unwrap()).collect();
        assert!(budgets[0] <= bound, "{budgets:?}");
        assert!(budgets[1] < budgets[0], "{budgets:?}");
        assert!(budgets[2] < budgets[1], "{budgets:?}");
        drop(recorded);
        // Spawn failure after the spool exists, no
        // missing-program policy: capture aborted, stale
        // declared output cleared, no spool left.
        std::fs::write(root.0.join("OTHER/rpmlint.log"), "stale\n").unwrap();
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec(root.0.to_str().unwrap()),
            Box::new(Slow {
                timeouts: timeouts.clone(),
                fail: true,
            }),
        )
        .unwrap();
        let step = Step::build(
            "rpmlint",
            BuildCommand::new("/usr/bin/rpmcrab", Vec::new()).unwrap(),
        )
        .with_output_capture(OutputCapture::new(
            PosixPath::new("/OTHER/rpmlint.log").unwrap(),
        ));
        assert!(executor.run_step(&step, None).is_err());
        assert!(!root.0.join("OTHER/rpmlint.log").exists());
        let leftovers: Vec<String> = std::fs::read_dir(root.0.join("OTHER"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn container_executor_preparation_settles_the_relabel() {
        // Podman applies the relabel at container start,
        // moving inode change times where the label
        // changes. Preparation runs one no-op invocation
        // with the step binds and relabel, so that touch
        // lands before the engine's freshness snapshot
        // instead of inside the first build step over a
        // reused root. No relabel, no invocation; a failed
        // no-op fails preparation instead of letting the
        // first step relabel silently after the snapshot.
        struct Shared {
            recorded: std::rc::Rc<std::cell::RefCell<Vec<Invocation>>>,
            outcome: ProcessOutcome,
        }
        impl ProcessExecutor for Shared {
            fn execute(
                &mut self,
                invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.recorded.borrow_mut().push(invocation.clone());
                Ok(self.outcome.clone())
            }
        }
        let recorded = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            Box::new(Shared {
                recorded: recorded.clone(),
                outcome: ProcessOutcome::exited(0),
            }),
        )
        .unwrap()
        .with_extra_binds(vec![
            BindMount::new("/srv/cache", PosixPath::new("/cache").unwrap(), false).unwrap(),
        ]);
        executor.prepare_build_steps().unwrap();
        {
            let invocations = recorded.borrow();
            assert_eq!(invocations.len(), 1);
            assert_eq!(invocations[0].program, "podman");
            assert!(
                invocations[0].args.contains(
                    &"--mount=type=bind,source=/srv/root,target=/buildroot,relabel=shared"
                        .to_owned()
                ),
                "{:?}",
                invocations[0].args
            );
            assert!(
                invocations[0].args.contains(
                    &"--mount=type=bind,source=/srv/cache,target=/cache,relabel=shared".to_owned()
                ),
                "{:?}",
                invocations[0].args
            );
            assert_eq!(
                invocations[0].args.last().map(String::as_str),
                Some("/bin/true")
            );
        }

        // Relabel::None touches nothing: no invocation.
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            Box::new(Shared {
                recorded: recorded.clone(),
                outcome: ProcessOutcome::exited(0),
            }),
        )
        .unwrap()
        .with_relabel(Relabel::None);
        executor.prepare_build_steps().unwrap();
        assert_eq!(recorded.borrow().len(), 1);

        // A private relabel rides the preparation
        // invocation in its own spelling.
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            Box::new(Shared {
                recorded: recorded.clone(),
                outcome: ProcessOutcome::exited(0),
            }),
        )
        .unwrap()
        .with_relabel(Relabel::Private);
        executor.prepare_build_steps().unwrap();
        assert!(
            recorded.borrow()[1]
                .args
                .iter()
                .any(|arg| arg.contains("relabel=private")),
            "{:?}",
            recorded.borrow()[1].args
        );

        // A failed no-op is a preparation failure, never a
        // silent pass into a first step that relabels
        // after the snapshot.
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            Box::new(Shared {
                recorded: recorded.clone(),
                outcome: ProcessOutcome {
                    exit_code: Some(125),
                    output: "relabel failed\n".into(),
                    ..ProcessOutcome::default()
                },
            }),
        )
        .unwrap();
        let error = executor.prepare_build_steps().unwrap_err();
        assert_eq!(error.kind, crate::install::ExecutorErrorKind::Invocation);
        assert!(error.message.contains("relabel"), "{error}");
        assert!(error.message.contains("125"), "{error}");

        // Docker has no relabel form: preparation refuses
        // naming it, before any invocation runs, exactly
        // as the first step would.
        let before = recorded.borrow().len();
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Docker,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            Box::new(Shared {
                recorded: recorded.clone(),
                outcome: ProcessOutcome::exited(0),
            }),
        )
        .unwrap()
        .with_allow_image_volumes(true);
        let error = executor.prepare_build_steps().unwrap_err();
        assert!(error.message.contains("relabel"), "{error}");
        assert_eq!(recorded.borrow().len(), before);
    }

    #[test]
    fn container_executor_refuses_tar_xattr_ordering_shadowed_by_a_bind() {
        // A bind over the declared archive's ancestor
        // means the container step writes a different
        // file than the host path sorted afterwards; the
        // declaration refuses before the step runs. The
        // root's own device/tmpfs binds shadow the same
        // way when the archive sits under one.
        struct Counting {
            runs: std::sync::Arc<AtomicUsize>,
        }
        impl ProcessExecutor for Counting {
            fn execute(
                &mut self,
                _invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.runs.fetch_add(1, Ordering::SeqCst);
                Ok(ProcessOutcome::exited(0))
            }
        }
        // The judgement is over container paths only; the
        // host root is a POSIX engine path, never a native
        // temporary directory (a drive-letter root refuses
        // as a bind source before any step runs, below).
        let root = root_spec("/srv/root");
        let runs = std::sync::Arc::new(AtomicUsize::new(0));
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root.clone(),
            Box::new(Counting { runs: runs.clone() }),
        )
        .unwrap()
        .with_extra_binds(vec![
            BindMount::new(
                "/srv/other",
                PosixPath::new("/buildroot/OTHER").unwrap(),
                false,
            )
            .unwrap(),
        ]);
        let step = Step::build("tar", command())
            .with_normalize_tar_xattrs(PosixPath::new("/OTHER/preinstallimage.tar").unwrap());
        let error = executor.run_step(&step, None).unwrap_err();
        assert!(error.message.contains("shadow"), "{error}");
        assert_eq!(runs.load(Ordering::SeqCst), 0, "step never ran");

        // No extra bind: the root tmpfs at /dev/shm still
        // shadows an archive declared under it.
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root.clone(),
            Box::new(Counting { runs: runs.clone() }),
        )
        .unwrap();
        let step = Step::build("tar", command())
            .with_normalize_tar_xattrs(PosixPath::new("/dev/shm/preinstallimage.tar").unwrap());
        let error = executor.run_step(&step, None).unwrap_err();
        assert!(error.message.contains("shadow"), "{error}");
        assert_eq!(runs.load(Ordering::SeqCst), 0, "step never ran");

        // Allowed image volumes mount at image-chosen
        // paths the executor cannot judge against the
        // archive, so the declaration refuses there too.
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root,
            Box::new(Counting { runs: runs.clone() }),
        )
        .unwrap()
        .with_allow_image_volumes(true);
        let step = Step::build("tar", command())
            .with_normalize_tar_xattrs(PosixPath::new("/OTHER/preinstallimage.tar").unwrap());
        let error = executor.run_step(&step, None).unwrap_err();
        assert!(error.message.contains("shadow"), "{error}");
        assert_eq!(runs.load(Ordering::SeqCst), 0, "step never ran");

        // A native Windows host root is not a POSIX engine
        // path, so a declared ordering refuses at
        // invocation construction and the step never runs:
        // the archive is neither written nor sorted under
        // a root the engine cannot bind.
        let root = RootSpec::new(
            PathBuf::from(r"C:\Users\runner\AppData\Local\Temp\root"),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root,
            Box::new(Counting { runs: runs.clone() }),
        )
        .unwrap();
        let step = Step::build("tar", command())
            .with_normalize_tar_xattrs(PosixPath::new("/OTHER/preinstallimage.tar").unwrap());
        let error = executor.run_step(&step, None).unwrap_err();
        assert_eq!(error.kind, crate::install::ExecutorErrorKind::Invocation);
        assert!(error.message.contains("invalid bind source"), "{error}");
        assert_eq!(runs.load(Ordering::SeqCst), 0, "step never ran");
    }

    // The archive sorted after the step is the plain file
    // below the host root, and the root bind source must
    // be a POSIX engine path: a native Windows temporary
    // root refuses at invocation construction (pinned
    // above), so the ordering leg through this executor
    // is reachable only where the host root is a real
    // POSIX path.
    #[cfg(unix)]
    #[test]
    fn container_executor_orders_declared_tar_xattrs_on_the_host_root() {
        // The archive the container step writes under
        // the mount point is the plain file below the
        // host root; a declared xattr ordering sorts
        // its pax attribute records there after the
        // command succeeds, and a failed command leaves
        // the archive as written.
        use crate::tar_xattr::tests::{archive, member, record};
        let temp = TempRoot::new("tar-xattr");
        std::fs::create_dir_all(temp.0.join("OTHER")).unwrap();
        let unsorted = archive(&[
            member(
                "PaxHeaders/a",
                b'x',
                &[
                    record("SCHILY.xattr.user.b", b"2"),
                    record("SCHILY.xattr.user.a", b"1"),
                ]
                .concat(),
            ),
            member("a", b'0', b"a"),
        ]);
        struct Writer {
            archive: std::path::PathBuf,
            bytes: Vec<u8>,
            exit_code: i32,
        }
        impl ProcessExecutor for Writer {
            fn execute(
                &mut self,
                _invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                std::fs::write(&self.archive, &self.bytes).unwrap();
                Ok(ProcessOutcome::exited(self.exit_code))
            }
        }
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let step = Step::build("tar", command())
            .with_normalize_tar_xattrs(PosixPath::new("/OTHER/preinstallimage.tar").unwrap());
        let path = temp.0.join("OTHER/preinstallimage.tar");
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root.clone(),
            Box::new(Writer {
                archive: path.clone(),
                bytes: unsorted.clone(),
                exit_code: 1,
            }),
        )
        .unwrap();
        let outcome = executor.run_step(&step, None).unwrap();
        assert_eq!(outcome.exit_code, Some(1));
        assert_eq!(std::fs::read(&path).unwrap(), unsorted);
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root,
            Box::new(Writer {
                archive: path.clone(),
                bytes: unsorted.clone(),
                exit_code: 0,
            }),
        )
        .unwrap();
        let outcome = executor.run_step(&step, None).unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        let sorted = std::fs::read(&path).unwrap();
        assert_ne!(sorted, unsorted);
        let position = |needle: &[u8]| {
            sorted
                .windows(needle.len())
                .position(|window| window == needle)
                .unwrap()
        };
        assert!(
            position(b"SCHILY.xattr.user.a=") < position(b"SCHILY.xattr.user.b="),
            "xattr records sort by keyword"
        );
    }

    #[test]
    fn container_executor_runs_install_steps_with_step_env_and_user() {
        let plan = InstallPlan::new(vec![
            Step::install(
                "bulk",
                InstallPhase::Bulk,
                BuildCommand::new("install-tool", vec!["--bulk".to_owned()]).unwrap(),
            )
            .with_env(BTreeMap::from([("STEP".to_owned(), "bulk".into())]))
            .with_workdir(PosixPath::new("/").unwrap()),
            Step::install(
                "scriptlets",
                InstallPhase::Scriptlet,
                BuildCommand::new("install-tool", vec!["--scriptlets".to_owned()]).unwrap(),
            )
            .with_run_as(RunAs::BuildUser),
        ])
        .unwrap();
        // The recording executor is shared through the box; recover
        // its invocations by running the plan against a wrapper.
        struct Shared(std::rc::Rc<std::cell::RefCell<Vec<Invocation>>>);
        impl ProcessExecutor for Shared {
            fn execute(
                &mut self,
                invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.0.borrow_mut().push(invocation.clone());
                Ok(ProcessOutcome::exited(0))
            }
        }
        let recorded = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            Box::new(Shared(recorded.clone())),
        )
        .unwrap()
        .with_base_env(BTreeMap::from([
            ("BASE".to_owned(), "1".to_owned()),
            ("STEP".to_owned(), "base".to_owned()),
        ]));
        let report = execute_plan(&plan, &mut executor, &Metrics::new()).unwrap();
        assert_eq!(report.steps.len(), 2);
        let invocations = recorded.borrow();
        assert_eq!(invocations.len(), 2);
        assert!(invocations[0].args.contains(&"--user=0:0".to_owned()));
        assert!(invocations[0].args.contains(&"--env=BASE=1".to_owned()));
        // Step env wins over base env.
        assert!(invocations[0].args.contains(&"--env=STEP=bulk".to_owned()));
        assert!(
            invocations[0]
                .args
                .contains(&"--workdir=/buildroot".to_owned())
        );
        assert!(invocations[1].args.contains(&"--user=1000:1000".to_owned()));
        assert!(
            invocations[1]
                .args
                .contains(&"--userns=keep-id:uid=1000,gid=1000".to_owned())
        );
        // No step workdir is the root itself, not the build
        // user's home: root-relative argv resolves there.
        assert!(
            invocations[1]
                .args
                .contains(&"--workdir=/buildroot".to_owned()),
            "{:?}",
            invocations[1].args
        );
    }

    #[test]
    fn container_spec_without_workdir_defaults_to_root() {
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_run_as(RunAs::BuildUser);
        let invocation = build_invocation(&spec).unwrap();
        assert!(
            invocation.args.contains(&"--workdir=/buildroot".to_owned()),
            "{:?}",
            invocation.args
        );
    }

    #[test]
    fn declared_umask_reaches_podman_and_refuses_on_docker() {
        // The typed umask declaration: podman spells it,
        // docker spells no equivalent and refuses instead
        // of dropping it, and an undeclared spec carries
        // no umask option.
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_umask(Some(0o022));
        let invocation = build_invocation(&spec).unwrap();
        assert!(
            invocation.args.contains(&"--umask=0022".to_owned()),
            "{:?}",
            invocation.args
        );
        let docker = ContainerSpec::new(
            ContainerEngine::Docker,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_allow_image_volumes(true)
        .with_umask(Some(0o022));
        let error = build_invocation(&docker).unwrap_err();
        assert!(error.to_string().contains("umask"), "{error}");
        let plain = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap();
        let invocation = build_invocation(&plain).unwrap();
        assert!(
            !invocation.args.iter().any(|arg| arg.starts_with("--umask")),
            "{:?}",
            invocation.args
        );
    }

    #[test]
    fn local_prep_does_not_construct_runtime_binds() {
        // A comma cannot be represented in a --mount bind source, but
        // local preparation creates directories only.
        let temp = TempRoot::new("comma");
        let host_root = temp.0.join("review,root");
        let root = RootSpec::new(
            host_root.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let report = prepare_root(&root, &Metrics::new()).unwrap();
        assert_eq!(report.user, AccountOutcome::Created);
        assert!(host_root.join("etc/passwd").is_file());
        // The runtime bind guard is not relaxed.
        assert!(matches!(
            RootPrepPlan::new(&root),
            Err(RunnerError::InvalidBindSource(_))
        ));

        // A native Windows temporary root plans local layout without
        // satisfying the POSIX bind-source guard.
        let root = RootSpec::new(
            PathBuf::from(r"C:\Users\runner\AppData\Local\Temp\root"),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let layout = RootLayoutPlan::new(&root).unwrap();
        assert!(layout.dirs.iter().any(|dir| dir.relative == "etc"));
        assert!(matches!(
            RootPrepPlan::new(&root),
            Err(RunnerError::InvalidBindSource(_))
        ));
        // Public fields cannot bypass the empty-host-root check.
        let mut root = root;
        root.host_root = PathBuf::new();
        assert!(matches!(
            RootLayoutPlan::new(&root),
            Err(RunnerError::InvalidRootPath(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn bind_source_preserves_literal_backslash_on_unix() {
        let plan = RootPrepPlan::new(&root_spec("/srv/review\\root")).unwrap();
        assert_eq!(plan.binds[0].source, "/srv/review\\root");
    }

    #[test]
    fn prepare_root_rejects_malformed_account_ids_and_field_counts() {
        for (name, passwd, group) in [
            (
                "bad-gid",
                "abuild:x:1000:bad::/home/abuild:/bin/sh\n",
                "abuild:x:1000:\n",
            ),
            ("missing-gid", "abuild:x:1000\n", "abuild:x:1000:\n"),
            (
                "other-bad-gid",
                "other:x:1001:bad::/home/other:/bin/sh\n",
                "abuild:x:1000:\n",
            ),
            (
                "extra-passwd-field",
                "abuild:x:1000:1000::/home/abuild:/bin/demo:foo\n",
                "abuild:x:1000:\n",
            ),
            (
                "truncated-group",
                "abuild:x:1000:1000::/home/abuild:/bin/sh\n",
                "abuild:x:1000\n",
            ),
            (
                "bad-group-gid",
                "abuild:x:1000:1000::/home/abuild:/bin/sh\n",
                "abuild:x:bad:\n",
            ),
        ] {
            let temp = TempRoot::new(name);
            std::fs::create_dir_all(temp.0.join("etc")).unwrap();
            std::fs::write(temp.0.join("etc/passwd"), passwd).unwrap();
            std::fs::write(temp.0.join("etc/group"), group).unwrap();
            let root = RootSpec::new(
                temp.0.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap();
            assert!(
                matches!(
                    prepare_root(&root, &Metrics::new()),
                    Err(PrepError::MalformedAccountFile { .. })
                ),
                "case {name}"
            );
        }
    }

    #[test]
    fn build_user_rejects_account_field_separators_in_home_and_shell() {
        for (home, shell) in [
            ("/home/abuild", "/bin/demo:foo"),
            ("/home/a:b", "/bin/sh"),
            ("/home/a\nb", "/bin/sh"),
            ("/home/abuild", "/bin/sh\nroot:x:0:0::/root:/bin/sh"),
            ("/home/abuild", "/bin/sh\rbad"),
        ] {
            assert!(
                BuildUser::new(
                    "abuild",
                    1000,
                    1000,
                    PosixPath::new(home).unwrap_or_else(|_| PosixPath(home.to_owned())),
                    PosixPath::new(shell).unwrap_or_else(|_| PosixPath(shell.to_owned())),
                )
                .is_err(),
                "home {home:?} shell {shell:?}"
            );
        }
    }
    fn prepare_with_accounts(
        name: &str,
        passwd: &str,
        group: &str,
    ) -> Result<PrepReport, PrepError> {
        let temp = TempRoot::new(name);
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(temp.0.join("etc/passwd"), passwd).unwrap();
        std::fs::write(temp.0.join("etc/group"), group).unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        prepare_root(&root, &Metrics::new())
    }

    #[test]
    fn account_validation_covers_lines_after_the_match() {
        let passwd = "abuild:x:1000:1000::/home/abuild:/bin/sh\n";
        let group = "abuild:x:1000:\n";
        for (name, passwd_case, group_case, malformed) in [
            (
                "after-bad-gid",
                format!("{passwd}other:x:1001:bad::/home/other:/bin/sh\n"),
                group.to_owned(),
                true,
            ),
            (
                "after-garbage",
                format!("{passwd}garbage\n"),
                group.to_owned(),
                true,
            ),
            (
                "after-duplicate-abuild",
                format!("{passwd}abuild:x:0:0::/root:/bin/sh\n"),
                group.to_owned(),
                false,
            ),
            (
                "after-uid-taken",
                format!("{passwd}other:x:1000:1000::/home/other:/bin/sh\n"),
                group.to_owned(),
                false,
            ),
            (
                "after-duplicate-other",
                format!(
                    "{passwd}other:x:1001:1001::/home/other:/bin/sh\n\
                     other:x:1002:1002::/home/other:/bin/sh\n"
                ),
                group.to_owned(),
                false,
            ),
            (
                "group-after-bad-gid",
                passwd.to_owned(),
                format!("{group}other:x:bad:\n"),
                true,
            ),
            (
                "group-after-garbage",
                passwd.to_owned(),
                format!("{group}garbage\n"),
                true,
            ),
            (
                "group-after-duplicate-abuild",
                passwd.to_owned(),
                format!("{group}abuild:x:0:\n"),
                false,
            ),
            (
                "group-after-gid-taken",
                passwd.to_owned(),
                format!("{group}other:x:1000:\n"),
                false,
            ),
            (
                "group-after-duplicate-other",
                passwd.to_owned(),
                format!("{group}other:x:1001:\nother:x:1002:\n"),
                false,
            ),
        ] {
            let error = prepare_with_accounts(name, &passwd_case, &group_case).unwrap_err();
            if malformed {
                assert!(
                    matches!(error, PrepError::MalformedAccountFile { .. }),
                    "case {name}: {error:?}"
                );
            } else {
                assert!(
                    matches!(error, PrepError::AccountConflict { .. }),
                    "case {name}: {error:?}"
                );
            }
        }
    }

    #[test]
    fn existing_user_home_and_shell_must_match_the_spec() {
        for (name, passwd) in [
            ("proc-home", "abuild:x:1000:1000::/proc:/bin/false\n"),
            ("empty-home-shell", "abuild:x:1000:1000:::\n"),
            ("other-home", "abuild:x:1000:1000::/home/other:/bin/sh\n"),
            (
                "other-shell",
                "abuild:x:1000:1000::/home/abuild:/bin/false\n",
            ),
        ] {
            let error = prepare_with_accounts(name, passwd, "abuild:x:1000:\n").unwrap_err();
            assert!(
                matches!(error, PrepError::AccountConflict { .. }),
                "case {name}: {error:?}"
            );
        }
    }

    #[test]
    fn account_ids_are_strict_decimal() {
        let passwd = "abuild:x:1000:1000::/home/abuild:/bin/sh\n";
        let group = "abuild:x:1000:\n";
        for (name, passwd_case, group_case) in [
            (
                "plus-uid",
                "abuild:x:+1000:1000::/home/abuild:/bin/sh\n",
                group,
            ),
            (
                "leading-zero-gid",
                "abuild:x:1000:01000::/home/abuild:/bin/sh\n",
                group,
            ),
            ("plus-group-gid", passwd, "abuild:x:+1000:\n"),
            ("leading-zero-group-gid", passwd, "abuild:x:01000:\n"),
        ] {
            let error = prepare_with_accounts(name, passwd_case, group_case).unwrap_err();
            assert!(
                matches!(error, PrepError::MalformedAccountFile { .. }),
                "case {name}: {error:?}"
            );
        }
        // Zero itself stays valid for the root entries.
        let report = prepare_with_accounts(
            "zero-ids",
            "root:x:0:0:root:/root:/bin/sh\nabuild:x:1000:1000::/home/abuild:/bin/sh\n",
            "root:x:0:\nabuild:x:1000:\n",
        )
        .unwrap();
        assert_eq!(report.user, AccountOutcome::Existing);
        assert_eq!(report.group, AccountOutcome::Existing);
    }

    #[test]
    fn empty_password_field_is_malformed() {
        for (name, passwd, group) in [
            (
                "empty-passwd-password",
                "abuild::1000:1000::/home/abuild:/bin/sh\n",
                "abuild:x:1000:\n",
            ),
            (
                "empty-group-password",
                "abuild:x:1000:1000::/home/abuild:/bin/sh\n",
                "abuild::1000:\n",
            ),
            (
                "empty-other-passwd-password",
                "other::1001:1001::/home/other:/bin/sh\n\
                 abuild:x:1000:1000::/home/abuild:/bin/sh\n",
                "abuild:x:1000:\n",
            ),
            (
                "empty-other-group-password",
                "abuild:x:1000:1000::/home/abuild:/bin/sh\n",
                "other::1001:\nabuild:x:1000:\n",
            ),
        ] {
            let error = prepare_with_accounts(name, passwd, group).unwrap_err();
            assert!(
                matches!(error, PrepError::MalformedAccountFile { .. }),
                "case {name}: {error:?}"
            );
        }
        // Non-empty password placeholders stay accepted, as do an
        // empty gecos field and empty or populated group members.
        for (name, passwd, group) in [
            (
                "star-password",
                "abuild:*:1000:1000::/home/abuild:/bin/sh\n",
                "abuild:*:1000:abuild\n",
            ),
            (
                "bang-password",
                "abuild:!:1000:1000:build user:/home/abuild:/bin/sh\n",
                "abuild:!:1000:\n",
            ),
        ] {
            let report = prepare_with_accounts(name, passwd, group).unwrap();
            assert_eq!(report.user, AccountOutcome::Existing, "case {name}");
            assert_eq!(report.group, AccountOutcome::Existing, "case {name}");
        }
    }

    #[test]
    fn non_regular_account_files_are_refused() {
        // etc/passwd as a directory.
        let temp = TempRoot::new("passwd-dir");
        std::fs::create_dir_all(temp.0.join("etc/passwd")).unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::NotRegularFile { .. })
        ));

        // etc/group as a directory.
        let temp = TempRoot::new("group-dir");
        std::fs::create_dir_all(temp.0.join("etc/group")).unwrap();
        std::fs::write(
            temp.0.join("etc/passwd"),
            "abuild:x:1000:1000::/home/abuild:/bin/sh\n",
        )
        .unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::NotRegularFile { .. })
        ));

        // Non-UTF-8 account file is malformed, not a raw I/O error.
        let temp = TempRoot::new("passwd-non-utf8");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(temp.0.join("etc/passwd"), [0xff, 0xfe, b'\n']).unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::MalformedAccountFile { .. })
        ));

        // A non-UTF-8 engine file is overwritten with the spec contents.
        let temp = TempRoot::new("hostname-non-utf8");
        std::fs::create_dir_all(temp.0.join("etc")).unwrap();
        std::fs::write(temp.0.join("etc/hostname"), [0xff, 0xfe]).unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        prepare_root(&root, &Metrics::new()).unwrap();
        assert_eq!(
            std::fs::read_to_string(temp.0.join("etc/hostname")).unwrap(),
            "buildhost\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fifo_account_files_are_refused_without_blocking() {
        for (name, fifo, passwd) in [
            ("passwd-fifo", "etc/passwd", None),
            (
                "group-fifo",
                "etc/group",
                Some("abuild:x:1000:1000::/home/abuild:/bin/sh\n"),
            ),
        ] {
            let temp = TempRoot::new(name);
            std::fs::create_dir_all(temp.0.join("etc")).unwrap();
            if let Some(passwd) = passwd {
                std::fs::write(temp.0.join("etc/passwd"), passwd).unwrap();
            }
            let status = std::process::Command::new("mkfifo")
                .arg(temp.0.join(fifo))
                .status()
                .unwrap();
            assert!(status.success());
            let root = RootSpec::new(
                temp.0.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap();
            assert!(
                matches!(
                    prepare_root(&root, &Metrics::new()),
                    Err(PrepError::NotRegularFile { .. })
                ),
                "case {name}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn hardlinked_engine_and_account_files_are_refused() {
        for (name, relative, outside_contents, passwd) in [
            ("hostname-hardlink", "etc/hostname", "outside\n", None),
            ("hosts-hardlink", "etc/hosts", "outside\n", None),
            (
                "passwd-hardlink-append",
                "etc/passwd",
                "root:x:0:0:root:/root:/bin/sh\n",
                None,
            ),
            (
                "passwd-hardlink-existing",
                "etc/passwd",
                "abuild:x:1000:1000::/home/abuild:/bin/sh\n",
                None,
            ),
            (
                "group-hardlink",
                "etc/group",
                "root:x:0:\n",
                Some("abuild:x:1000:1000::/home/abuild:/bin/sh\n"),
            ),
        ] {
            let temp = TempRoot::new(name);
            let outside = TempRoot::new(&format!("{name}-outside"));
            std::fs::create_dir_all(temp.0.join("etc")).unwrap();
            if let Some(passwd) = passwd {
                std::fs::write(temp.0.join("etc/passwd"), passwd).unwrap();
            }
            let outside_file = outside.0.join("file");
            std::fs::write(&outside_file, outside_contents).unwrap();
            std::fs::hard_link(&outside_file, temp.0.join(relative)).unwrap();
            let root = RootSpec::new(
                temp.0.clone(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap();
            assert!(
                matches!(
                    prepare_root(&root, &Metrics::new()),
                    Err(PrepError::HardlinkedFile { .. })
                ),
                "case {name}"
            );
            assert_eq!(
                std::fs::read_to_string(&outside_file).unwrap(),
                outside_contents,
                "case {name}"
            );
        }
    }

    #[test]
    fn reserved_shm_locations_are_rejected_in_the_plan() {
        for shm in [
            "/dev/pts",
            "/dev/null",
            "/dev/zero",
            "/dev/full",
            "/dev/random",
            "/dev/urandom",
            "/dev/tty",
            "/dev/pts/sub",
            "/dev/null/sub",
        ] {
            let layout = RootLayout {
                merged_usr: true,
                runtime_dir: Some(PosixPath::new("/run").unwrap()),
                shm_dir: PosixPath::new(shm).unwrap(),
            };
            let root = root_spec("/srv/root").with_layout(layout);
            assert!(RootLayoutPlan::new(&root).is_err(), "shm {shm}");
            assert!(RootPrepPlan::new(&root).is_err(), "shm {shm}");
        }
        for shm in ["/dev/shm", "/run/shm"] {
            let layout = RootLayout {
                merged_usr: true,
                runtime_dir: Some(PosixPath::new("/run").unwrap()),
                shm_dir: PosixPath::new(shm).unwrap(),
            };
            let root = root_spec("/srv/root").with_layout(layout);
            assert!(RootPrepPlan::new(&root).is_ok(), "shm {shm}");
        }
    }

    #[test]
    fn windows_unc_and_rooted_roots_are_rejected_as_bind_sources() {
        for host_root in [
            r"\\server\share\root",
            r"\srv\root",
            r"\\?\C:\root",
            "//server/share/root",
        ] {
            assert!(
                matches!(
                    RootPrepPlan::new(&root_spec(host_root)),
                    Err(RunnerError::InvalidBindSource(_))
                ),
                "host root {host_root:?}"
            );
        }
        assert!(matches!(
            BindMount::new("//server/share", PosixPath::new("/sources").unwrap(), false,),
            Err(RunnerError::InvalidBindSource(_))
        ));
    }

    #[test]
    fn build_user_shell_rejects_backslash_like_home() {
        assert!(
            BuildUser::new(
                "abuild",
                1000,
                1000,
                PosixPath::new("/home/abuild").unwrap(),
                PosixPath::new("/bin\\sh").unwrap(),
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn system_executor_timeout_kills_background_grandchildren() {
        let started = std::time::Instant::now();
        let outcome = SystemExecutor
            .execute(
                &Invocation {
                    program: "sh".into(),
                    args: vec!["-c".into(), "sleep 30 & echo started; wait".into()],
                },
                Some(std::time::Duration::from_secs(2)),
            )
            .unwrap();
        assert!(outcome.timed_out);
        assert!(outcome.output.contains("started"), "{outcome:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "executor hung on background grandchild pipes"
        );
    }

    #[cfg(unix)]
    #[test]
    fn system_executor_timeout_does_not_fire_before_deadline() {
        // A step still running at the first poll but finishing
        // well inside its timeout completes normally; only
        // reaching the deadline times it out.
        let outcome = SystemExecutor
            .execute(
                &Invocation {
                    program: "sh".into(),
                    args: vec!["-c".into(), "sleep 0.2; echo done".into()],
                },
                Some(std::time::Duration::from_secs(5)),
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{outcome:?}");
        assert!(!outcome.timed_out, "{outcome:?}");
        assert!(outcome.output.contains("done"), "{outcome:?}");
    }

    #[cfg(unix)]
    #[test]
    fn system_executor_spew_output_is_bounded_head_and_tail() {
        // A step spewing past the retained-output cap keeps
        // draining (never blocks on a full pipe), retains
        // head and tail with a truncation marker naming the
        // dropped bytes, and still reports its exit code.
        let outcome = SystemExecutor
            .execute(
                &Invocation {
                    program: "sh".into(),
                    args: vec![
                        "-c".into(),
                        "printf HEAD-MARKER; head -c 3000000 /dev/zero | tr '\\0' x; \
                         printf TAIL-MARKER; exit 3"
                            .into(),
                    ],
                },
                None,
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(3), "{outcome:?}");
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

    #[cfg(unix)]
    #[test]
    fn system_executor_timeout_kills_chatty_process() {
        // A process spewing on both pipes without pause must
        // still die at its deadline: queued output chunks
        // must not starve the deadline check, and retained
        // output stays bounded.
        let started = std::time::Instant::now();
        let outcome = SystemExecutor
            .execute(
                &Invocation {
                    program: "sh".into(),
                    args: vec![
                        "-c".into(),
                        "yes chatty-output-line & yes chatty-output-line >&2 & wait".into(),
                    ],
                },
                Some(std::time::Duration::from_millis(500)),
            )
            .unwrap();
        assert!(outcome.timed_out, "{outcome:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "chatty process outran its timeout: {:?}",
            started.elapsed()
        );
        assert!(outcome.output.contains("chatty-output-line"));
        assert!(
            outcome.output.len() < 1_100_000,
            "retained output unbounded: {} bytes",
            outcome.output.len()
        );
    }

    #[test]
    fn collect_chunks_returns_at_deadline_despite_queued_output() {
        // Queued chunks must not extend the drain past its
        // deadline: a chatty process filling the channel
        // faster than the collector drains it would otherwise
        // starve the timeout check behind the queue.
        let (sender, receiver) = std::sync::mpsc::channel::<OutputChunk>();
        for _ in 0..1_000_000 {
            sender
                .send(OutputChunk::Data {
                    stdout: true,
                    bytes: vec![b'x'; 64],
                })
                .unwrap();
        }
        let mut output = BoundedStepOutput::new();
        let mut stdout = BoundedStepOutput::new();
        let mut stderr = BoundedStepOutput::new();
        let mut readers_done = 0usize;
        let started = std::time::Instant::now();
        let finished = collect_chunks(
            &receiver,
            &mut output,
            &mut stdout,
            &mut stderr,
            &mut readers_done,
            1,
            std::time::Duration::from_millis(10),
            &mut None,
            false,
        );
        assert!(!finished, "queued output reported as drained");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(100),
            "collect drained the queue past its deadline: {:?}",
            started.elapsed()
        );
        drop(sender);
        // A stdout read error carries its stream: it
        // records the capture error and never lands in
        // stderr; a stderr read error does the reverse.
        let (sender, receiver) = std::sync::mpsc::channel::<OutputChunk>();
        sender
            .send(OutputChunk::ReadError {
                stdout: true,
                message: "\n[buildcrab: reading step stdout failed: boom]\n".into(),
            })
            .unwrap();
        sender
            .send(OutputChunk::ReadError {
                stdout: false,
                message: "\n[buildcrab: reading step stderr failed: bang]\n".into(),
            })
            .unwrap();
        let mut output = BoundedStepOutput::new();
        let mut stdout = BoundedStepOutput::new();
        let mut stderr = BoundedStepOutput::new();
        let mut readers_done = 0usize;
        let mut read_error = None;
        assert!(collect_chunks(
            &receiver,
            &mut output,
            &mut stdout,
            &mut stderr,
            &mut readers_done,
            2,
            std::time::Duration::from_secs(1),
            &mut read_error,
            true,
        ));
        assert!(
            read_error
                .as_deref()
                .is_some_and(|error| error.contains("stdout")),
            "{read_error:?}"
        );
        let stderr_text = String::from_utf8_lossy(&stderr.finish()).into_owned();
        assert!(stderr_text.contains("stderr"), "{stderr_text}");
        assert!(!stderr_text.contains("stdout"), "{stderr_text}");
        // Without a spool, stdout chunks and a stdout
        // read error land in the combined and stdout
        // retentions, with no capture error.
        let (sender, receiver) = std::sync::mpsc::channel::<OutputChunk>();
        sender
            .send(OutputChunk::Data {
                stdout: true,
                bytes: b"plain-out\n".to_vec(),
            })
            .unwrap();
        sender
            .send(OutputChunk::ReadError {
                stdout: true,
                message: "\n[buildcrab: reading step stdout failed: boom]\n".into(),
            })
            .unwrap();
        let mut output = BoundedStepOutput::new();
        let mut stdout = BoundedStepOutput::new();
        let mut stderr = BoundedStepOutput::new();
        let mut readers_done = 0usize;
        let mut read_error = None;
        assert!(collect_chunks(
            &receiver,
            &mut output,
            &mut stdout,
            &mut stderr,
            &mut readers_done,
            1,
            std::time::Duration::from_secs(1),
            &mut read_error,
            false,
        ));
        assert!(read_error.is_none(), "{read_error:?}");
        let combined = String::from_utf8_lossy(&output.finish()).into_owned();
        assert!(combined.contains("plain-out"), "{combined}");
        assert!(combined.contains("stdout failed"), "{combined}");
    }

    #[test]
    fn client_env_allowlist_scrubs_ambient_client_variables() {
        // Only PATH/HOME/XDG_RUNTIME_DIR reach the container
        // client; ambient daemon, config, and proxy
        // variables never redirect it.
        let ambient = |name: &str| match name {
            "PATH" => Some("/usr/bin".into()),
            "HOME" => Some("/home/builder".into()),
            "XDG_RUNTIME_DIR" => Some("/run/user/1000".into()),
            "DOCKER_HOST" | "CONTAINERS_CONF" | "HTTPS_PROXY" | "XDG_CONFIG_HOME" => {
                Some("ambient".into())
            }
            _ => None,
        };
        assert_eq!(
            client_env(ambient),
            [
                ("PATH", std::ffi::OsString::from("/usr/bin")),
                ("HOME", std::ffi::OsString::from("/home/builder")),
                (
                    "XDG_RUNTIME_DIR",
                    std::ffi::OsString::from("/run/user/1000")
                ),
            ]
        );
        assert!(client_env(|_| None).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn system_executor_client_environment_is_scrubbed() {
        let outcome = SystemExecutor
            .execute(
                &Invocation {
                    program: "sh".into(),
                    args: vec![
                        "-c".into(),
                        "printf '%s|%s' \"${DOCKER_HOST:-unset}\" \"${PATH:+path-set}\"".into(),
                    ],
                },
                None,
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{outcome:?}");
        assert_eq!(outcome.output, "unset|path-set");
    }

    #[cfg(unix)]
    #[test]
    fn system_executor_step_exit_leaving_background_process_does_not_hang() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("grandchild-ran");
        let pidfile = dir.path().join("grandchild-pid");
        // The step waits for the grandchild to record its pid
        // before exiting, so the kill assertion synchronises
        // on the pid instead of racing the grandchild's sleep
        // against the drain grace.
        let script = format!(
            "sh -c 'echo $$ > {pid}; sleep 30; touch {marker}' & \
             n=0; while [ ! -s {pid} ] && [ $n -lt 3000 ]; do \
             sleep 0.01; n=$((n+1)); done; echo hi",
            pid = pidfile.display(),
            marker = marker.display()
        );
        let started = std::time::Instant::now();
        let outcome = SystemExecutor
            .execute(
                &Invocation {
                    program: "sh".into(),
                    args: vec!["-c".into(), script],
                },
                None,
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.output.contains("hi"), "{outcome:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "executor hung on background grandchild pipes"
        );
        // The process group was killed, so the grandchild is
        // gone long before its sleep could reach the touch.
        let pid = std::fs::read_to_string(&pidfile).unwrap();
        let pid = pid.trim();
        assert!(!pid.is_empty(), "grandchild never recorded its pid");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            // A zombie orphan not yet reaped still answers
            // kill -0; its ps state gives it away.
            let alive = std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", pid])
                .output()
                .is_ok_and(|output| {
                    output.status.success()
                        && !String::from_utf8_lossy(&output.stdout)
                            .trim()
                            .starts_with('Z')
                });
            if !alive {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "background grandchild {pid} survived"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!marker.exists(), "background grandchild survived");
    }

    /// Fake podman: logs argv, writes its container id to the
    /// last `--cidfile=` it is given (last wins, like the real
    /// runtime), records the ownership label token so its
    /// `inspect` can verify like the real runtime, then hangs
    /// so the executor times out.
    #[cfg(unix)]
    fn fake_podman_timeout_log(args: &[&str]) -> String {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("podman.log");
        let label = dir.path().join("label-token");
        let script = dir.path().join("podman");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$@\" >> {log}\nif [ \"$1\" = run ]; then sleep 0.3; for arg in \"$@\"; do case \"$arg\" in --cidfile=*) printf real-id > \"${{arg#--cidfile=}}\" ;; --label=buildcrab.cleanup.*) printf %s \"${{arg##*=}}\" > {label} ;; esac; done; sleep 30; fi\nif [ \"$1\" = inspect ]; then echo \"real-id $(cat {label})\"; fi\n",
                log = log.display(),
                label = label.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Wide cleanup bound: the cidfile lands after the
        // timeout, and host scheduling delay must not eat
        // the margin before cleanup reads it or the rm
        // child logs.
        let outcome = SystemExecutor
            .execute_within(
                &Invocation {
                    program: script.display().to_string(),
                    args: args.iter().map(|arg| (*arg).to_owned()).collect(),
                },
                Some(std::time::Duration::from_millis(200)),
                ExecutorBounds {
                    spawn_wait: std::time::Duration::from_secs(30),
                    remove_wait: std::time::Duration::from_secs(30),
                    ..ExecutorBounds::default()
                },
                None,
            )
            .unwrap();
        assert!(outcome.timed_out);
        std::fs::read_to_string(&log).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn system_executor_timeout_removes_container_by_cidfile() {
        // -q is not in the scanner's tables and --name=mine sits
        // behind it: cleanup must still target the real
        // container, by the id the runtime wrote to the
        // injected cidfile, never a guessed name.
        for args in [
            vec!["run", "-q", "--name=mine", "image", "true"],
            vec!["run", "--quiet", "--name=mine", "image", "true"],
            vec!["run", "--frobnicate", "--name=mine", "image", "true"],
            vec!["run", "--rm", "image", "true"],
        ] {
            let log = fake_podman_timeout_log(&args);
            let run_line = log.lines().next().unwrap_or_default();
            assert!(run_line.contains("--cidfile="), "{args:?}: {log}");
            assert!(
                run_line.contains("--label=buildcrab.cleanup."),
                "{args:?}: no ownership label: {log}"
            );
            assert!(
                log.lines().any(|line| line == "rm -f real-id"),
                "{args:?}: container not removed by cidfile id: {log}"
            );
            assert!(
                !log.lines().any(|line| line == "rm -f mine"),
                "{args:?}: cleanup targeted the caller name over the cidfile id: {log}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn system_executor_timeout_never_removes_unverified_container() {
        // Cleanup removes only a container this run created:
        // a stale caller cidfile naming somebody else's
        // container, and a caller --name with no cidfile at
        // all, must never reach `rm -f`.
        use std::os::unix::fs::PermissionsExt;
        for stale_cidfile in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let log = dir.path().join("podman.log");
            let script = dir.path().join("podman");
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\necho \"$@\" >> {log}\nif [ \"$1\" = run ]; then sleep 30; fi\nif [ \"$1\" = inspect ]; then echo \"stale-id not-our-token\"; fi\n",
                    log = log.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut args = vec!["run".to_owned(), "--name=victim".to_owned()];
            if stale_cidfile {
                let cidfile = dir.path().join("caller.cid");
                std::fs::write(&cidfile, "stale-id\n").unwrap();
                args.push(format!("--cidfile={}", cidfile.display()));
            }
            args.extend(["image".to_owned(), "true".to_owned()]);
            let outcome = SystemExecutor
                .execute_within(
                    &Invocation {
                        program: script.display().to_string(),
                        args,
                    },
                    Some(std::time::Duration::from_millis(200)),
                    ExecutorBounds {
                        spawn_wait: std::time::Duration::from_secs(30),
                        remove_wait: std::time::Duration::from_millis(400),
                        ..ExecutorBounds::default()
                    },
                    None,
                )
                .unwrap();
            assert!(outcome.timed_out, "stale_cidfile={stale_cidfile}");
            let log = std::fs::read_to_string(&log).unwrap();
            assert!(
                !log.lines().any(|line| line.starts_with("rm ")),
                "stale_cidfile={stale_cidfile}: cleanup removed an unverified container: {log}"
            );
        }
    }

    #[test]
    fn container_injected_cidfile_lives_in_private_dir_with_ownership_label() {
        // The injected cidfile sits in a fresh private
        // directory only this run owns (never a predictable
        // path in the shared temp dir another process can
        // pre-plant), does not exist yet for the runtime to
        // create, and the run carries an ownership label
        // cleanup verifies before removing anything.
        let invocation = Invocation {
            program: "podman".into(),
            args: vec!["run".into(), "--rm".into(), "image".into(), "true".into()],
        };
        let (container, rewritten) = container_run(&invocation).unwrap().unwrap();
        let cidfile = rewritten
            .args
            .iter()
            .find_map(|arg| arg.strip_prefix("--cidfile="))
            .unwrap_or_else(|| panic!("no injected cidfile: {rewritten:?}"))
            .to_owned();
        let parent = Path::new(&cidfile).parent().unwrap().to_path_buf();
        assert_ne!(parent, std::env::temp_dir(), "{cidfile}");
        assert!(!Path::new(&cidfile).exists(), "{cidfile}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&parent).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{parent:?} mode {mode:o}");
        }
        assert!(
            rewritten
                .args
                .iter()
                .any(|arg| arg.starts_with("--label=buildcrab.cleanup.")),
            "no ownership label injected: {rewritten:?}"
        );
        drop(container);
        assert!(!parent.exists(), "private dir left behind: {parent:?}");
    }

    #[test]
    fn container_identity_after_image_is_ignored() {
        // A step argument naming another container must not
        // hijack timeout cleanup: the executor injects its own
        // cidfile and removes by the id written there.
        for args in [
            vec!["run", "--rm", "image", "tool", "--name=other"],
            vec!["run", "--rm", "image", "tool", "--cidfile=/tmp/other"],
            vec!["run", "--rm", "--", "image", "--name=other"],
            vec!["run", "--env", "--name=other", "image", "true"],
            vec!["run", "-e", "--name=other", "image", "true"],
        ] {
            let invocation = Invocation {
                program: "podman".into(),
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            };
            let (container, rewritten) = container_run(&invocation).unwrap().unwrap();
            assert_ne!(container.cidfile, "/tmp/other", "{args:?}");
            assert!(container.private_dir.is_some(), "{args:?}");
            assert!(
                rewritten
                    .args
                    .iter()
                    .any(|arg| arg == &format!("--cidfile={}", container.cidfile)),
                "{args:?}: {rewritten:?}"
            );
        }
    }

    #[test]
    fn container_caller_name_and_cidfile_are_honoured() {
        // Caller name before the image: preserved in argv,
        // never cleanup identity; the injected private
        // cidfile and ownership label are.
        for args in [
            vec!["run", "--name=mine", "image", "--name=other"],
            vec!["run", "--name", "mine", "image", "true"],
            vec!["run", "--env=K=V", "--name=mine", "image", "true"],
        ] {
            let invocation = Invocation {
                program: "docker".into(),
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            };
            let (container, rewritten) = container_run(&invocation).unwrap().unwrap();
            assert!(container.private_dir.is_some(), "{args:?}");
            assert_eq!(rewritten.args[0], "run", "{args:?}");
            assert_eq!(
                rewritten.args[1],
                format!("--cidfile={}", container.cidfile),
                "{args:?}"
            );
            assert_eq!(
                rewritten.args[2],
                format!("--label={}", ownership_label(&container.ownership_token)),
                "{args:?}"
            );
            assert_eq!(rewritten.args[3..], invocation.args[1..], "{args:?}");
        }
        // Caller cidfile before the image: honoured as the
        // file the runtime writes, never deleted here; only
        // the ownership label is injected.
        let invocation = Invocation {
            program: "podman".into(),
            args: vec![
                "run".into(),
                "--name=mine".into(),
                "--cidfile=/tmp/mine.cid".into(),
                "image".into(),
                "--name=other".into(),
            ],
        };
        let (container, rewritten) = container_run(&invocation).unwrap().unwrap();
        assert_eq!(container.cidfile, "/tmp/mine.cid");
        assert!(container.private_dir.is_none());
        assert_eq!(rewritten.args[0], "run");
        assert_eq!(
            rewritten.args[1],
            format!("--label={}", ownership_label(&container.ownership_token))
        );
        assert_eq!(rewritten.args[2..], invocation.args[1..]);
    }

    #[test]
    fn container_cidfile_after_unknown_option_refuses() {
        // A --cidfile the scan cannot reach might override the
        // injected one; refuse naming it instead of leaking.
        for (args, unknown) in [
            (
                vec!["run", "-q", "--cidfile=/tmp/mine.cid", "image", "true"],
                "-q",
            ),
            (
                vec!["run", "--frobnicate", "--cidfile", "/tmp/mine.cid", "image"],
                "--frobnicate",
            ),
            (
                vec![
                    "run",
                    "--cidfile=/tmp/first.cid",
                    "--frobnicate",
                    "--cidfile=/tmp/second.cid",
                    "image",
                ],
                "--frobnicate",
            ),
        ] {
            let invocation = Invocation {
                program: "podman".into(),
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            };
            let Err(error) = container_run(&invocation) else {
                panic!("{args:?}: must refuse");
            };
            assert_eq!(error.kind, std::io::ErrorKind::Unsupported, "{args:?}");
            // The refusal names the unclassifiable option the
            // scan stopped at, not the cidfile after it.
            assert!(
                error.message.contains(&format!("option {unknown:?}")),
                "{args:?}: {error}"
            );
        }
    }

    #[test]
    fn container_run_requires_engine_program_and_run_subcommand() {
        // Each half of the gate refuses on its own: an engine
        // program without `run`, and `run` under any other
        // program, are not container runs and get no injected
        // cidfile.
        for (program, args) in [
            ("podman", vec!["ps", "--all"]),
            ("docker", vec!["images"]),
            ("build-tool", vec!["run", "image", "true"]),
            ("/usr/bin/build-tool", vec!["run", "image", "true"]),
        ] {
            let invocation = Invocation {
                program: program.into(),
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            };
            assert!(
                container_run(&invocation).unwrap().is_none(),
                "{program} {args:?}"
            );
        }
    }

    #[test]
    fn container_short_option_inline_value_keeps_next_option() {
        // A short value option carrying its value inline
        // (`-eFOO`, `-e=FOO`) consumes no following token, so
        // the caller options after it stay in argv untouched
        // behind the injected cidfile and label.
        for short in ["-eFOO", "-e=FOO"] {
            let invocation = Invocation {
                program: "podman".into(),
                args: vec![
                    "run".into(),
                    short.into(),
                    "--name=mine".into(),
                    "image".into(),
                    "true".into(),
                ],
            };
            let (container, rewritten) = container_run(&invocation).unwrap().unwrap();
            assert!(container.private_dir.is_some(), "{short}");
            assert_eq!(rewritten.args[3..], invocation.args[1..], "{short}");
        }
    }

    #[test]
    fn runtime_scan_ends_at_argv_end() {
        // Options running to the end of argv with no image
        // positional end the scan there, keeping what was
        // scanned and reporting no unknown stop.
        for (args, cidfile) in [
            (vec!["run"], None),
            (vec!["run", "--rm"], None),
            (vec!["run", "-dit"], None),
            (vec!["run", "--name=mine"], None),
            (
                vec!["run", "--cidfile=/tmp/mine.cid"],
                Some("/tmp/mine.cid"),
            ),
            (
                vec!["run", "--cidfile", "/tmp/mine.cid"],
                Some("/tmp/mine.cid"),
            ),
        ] {
            let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            let scan = runtime_scan(&args);
            assert_eq!(scan.cidfile.as_deref(), cidfile, "{args:?}");
            assert_eq!(scan.unknown_stop, None, "{args:?}");
        }
    }

    #[test]
    fn runner_validation_boundaries_are_exact() {
        // PosixPath::join refuses each invalid component shape
        // on its own, not only in combination.
        let root = PosixPath::root();
        for component in ["", "a/b", ".", "..", "a:b", "a\u{7}b"] {
            assert!(root.join(component).is_err(), "{component:?}");
        }
        assert_eq!(root.join("etc").unwrap().as_str(), "/etc");
        // Colon/control components refuse at the join boundary
        // with the component named, not as a joined path.
        for component in ["a:b", "a\u{7}b"] {
            assert_eq!(
                root.join(component).unwrap_err(),
                RunnerError::InvalidPosixPath {
                    path: component.to_owned(),
                    reason: "join component must be a single name".to_owned(),
                },
                "{component:?}"
            );
        }

        // StepText root-path presence and string equality.
        assert!(!StepText::literal("plain").has_root_path());
        assert!(StepText::root_path(PosixPath::root()).has_root_path());
        assert!(StepText::literal("plain") == *"plain");
        assert!(StepText::literal("plain") != *"other");

        // User-name and hostname validators refuse each bad
        // shape alone.
        assert!(valid_user_name("_abuild-1"));
        for name in ["", "1abuild", "Abuild", "a build", "a.b"] {
            assert!(!valid_user_name(name), "{name:?}");
        }
        assert!(!valid_user_name(&"a".repeat(33)));
        assert!(valid_hostname("build-host.example"));
        assert!(!valid_hostname(""));
        assert!(!valid_hostname("-build.example"));
        assert!(!valid_hostname("build-.example"));
        assert!(!valid_hostname("build_host.example"));
        let long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert_eq!(long.len(), 254);
        assert!(!valid_hostname(&long));

        // Bind sources refuse relative, UNC-form, comma-,
        // and control-carrying shapes each on their own.
        let target = PosixPath::new("/mnt").unwrap();
        for source in [
            "relative/path",
            "//host/path",
            "/host,path",
            "/host/\u{7}path",
        ] {
            assert!(
                BindMount::new(source, target.clone(), false).is_err(),
                "{source:?}"
            );
        }
        assert!(BindMount::new("/host/path", target, false).is_ok());

        // Image names refuse empty, option-like, and
        // whitespace-carrying shapes each on their own.
        for image in ["", "-image", "im age"] {
            assert!(validate_image(image).is_err(), "{image:?}");
        }
        assert!(validate_image("example.invalid/build:latest").is_ok());

        // ProcessError rendering names kind and message.
        let error = ProcessError {
            kind: std::io::ErrorKind::NotFound,
            message: "no such program".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "process error (NotFound): no such program"
        );
    }

    #[test]
    fn extra_tmpfs_mount_defaults_to_64_mib_bound() {
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap()
        .with_extra_binds(vec![BindMount::tmpfs(PosixPath::new("/scratch").unwrap())]);
        let invocation = build_invocation(&spec).unwrap();
        assert!(
            invocation.args.iter().any(|arg| arg
                == "--mount=type=tmpfs,target=/scratch,tmpfs-mode=1777,tmpfs-size=67108864,nosuid,noexec,nodev"),
            "{:?}",
            invocation.args
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_mode_reads_permission_bits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mode");
        std::fs::write(&file, "x").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let metadata = std::fs::metadata(&file).unwrap();
        assert_eq!(file_mode(&metadata), Some(0o640));
    }

    #[cfg(not(unix))]
    #[test]
    fn file_mode_is_none_without_unix_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mode");
        std::fs::write(&file, "x").unwrap();
        let metadata = std::fs::metadata(&file).unwrap();
        assert_eq!(file_mode(&metadata), None);
    }

    #[test]
    fn join_dot_components_refuse_at_join_boundary() {
        // Dot components refuse at the join boundary itself,
        // with the component named, not via the joined-path
        // validation behind it.
        let root = PosixPath::root();
        for component in [".", ".."] {
            assert_eq!(
                root.join(component).unwrap_err(),
                RunnerError::InvalidPosixPath {
                    path: component.to_owned(),
                    reason: "join component must be a single name".to_owned(),
                },
                "{component:?}"
            );
        }
    }

    #[test]
    fn step_text_contains_and_str_equality_read_rendering() {
        assert!(StepText::literal("plain text").contains("text"));
        assert!(!StepText::literal("plain text").contains("other"));
        assert!(StepText::root_path(PosixPath::new("/etc").unwrap()).contains("/etc"));
        assert!(<StepText as PartialEq<&str>>::eq(
            &StepText::literal("plain"),
            &"plain"
        ));
        assert!(!<StepText as PartialEq<&str>>::eq(
            &StepText::literal("plain"),
            &"other"
        ));
    }

    #[test]
    fn process_outcome_success_is_exit_zero_without_timeout() {
        assert!(ProcessOutcome::exited(0).success());
        assert!(!ProcessOutcome::exited(1).success());
        assert!(!ProcessOutcome::default().success());
        let timed_out = ProcessOutcome {
            exit_code: Some(0),
            timed_out: true,
            ..Default::default()
        };
        assert!(!timed_out.success());
    }

    #[test]
    fn prepare_root_counts_written_files_and_refuses_file_root() {
        let temp = TempRoot::new("prep-count");
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let planned = RootLayoutPlan::new(&root).unwrap().files.len();
        assert!(planned > 0);
        let report = prepare_root(&root, &Metrics::new()).unwrap();
        assert_eq!(report.written_files, planned);

        // A regular file as host root refuses NotDirectory.
        let file_root = temp.0.join("file-root");
        std::fs::write(&file_root, "x").unwrap();
        let root = RootSpec::new(
            file_root.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::NotDirectory { path }) if path == file_root
        ));
    }

    #[cfg(unix)]
    #[test]
    fn named_tree_match_alone_is_sensitive() {
        // Protected tree spelled through a symlinked working
        // directory: the named stack touches it while the
        // resolved stack diverges, and the absent tree has no
        // target spelling covering the resolved side. The
        // named match alone must refuse.
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let protected = vec![link.join("child")];
        assert!(resolved_sensitive_against(Path::new("child"), &link, &protected, false).unwrap());
        assert!(!resolved_sensitive_against(Path::new("other"), &link, &protected, false).unwrap());
    }

    #[test]
    fn walk_resolved_depth_bound_is_exact() {
        let dir = tempfile::tempdir().unwrap();
        let mut resolved = dir.path().to_path_buf();
        let mut failure = None;
        let mut budget = WALK_BUDGET;
        walk_resolved(
            &mut resolved,
            Path::new("child"),
            &mut failure,
            40,
            &mut budget,
        );
        assert!(failure.is_none());
        assert_eq!(resolved, dir.path().join("child"));

        let mut resolved = dir.path().to_path_buf();
        let mut failure = None;
        let mut budget = WALK_BUDGET;
        walk_resolved(
            &mut resolved,
            Path::new("child"),
            &mut failure,
            41,
            &mut budget,
        );
        assert_eq!(failure.unwrap().kind, std::io::ErrorKind::InvalidInput);
        assert_eq!(resolved, dir.path());
    }

    #[test]
    fn container_run_drop_removes_only_private_cidfile_dir() {
        // Drop removes the private dir and the cidfile in it;
        // a caller cidfile is never deleted here.
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("private");
        std::fs::create_dir(&private).unwrap();
        let owned = private.join("cidfile");
        std::fs::write(&owned, "id").unwrap();
        drop(ContainerRun {
            program: "podman".to_owned(),
            cidfile: owned.display().to_string(),
            private_dir: Some(private.clone()),
            ownership_token: "test-token".to_owned(),
        });
        assert!(!owned.exists());
        assert!(!private.exists());

        let caller = dir.path().join("caller-cidfile");
        std::fs::write(&caller, "id").unwrap();
        drop(ContainerRun {
            program: "podman".to_owned(),
            cidfile: caller.display().to_string(),
            private_dir: None,
            ownership_token: "test-token".to_owned(),
        });
        assert!(caller.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn spawn_retry_busy_retries_only_busy_until_bound() {
        // Holding a write fd on a script makes exec refuse
        // with ExecutableFileBusy deterministically.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("busy");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .unwrap();

        // Busy first, writer releases inside the bound: the
        // spawn is retried and succeeds.
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(held);
        });
        let mut command = std::process::Command::new(&script);
        let mut child = spawn_retry_busy(&mut command, std::time::Duration::from_secs(30)).unwrap();
        assert!(child.wait().unwrap().success());
        releaser.join().unwrap();

        // Busy past the bound: the busy error surfaces after
        // the bound, not at once.
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .unwrap();
        let started = std::time::Instant::now();
        let mut command = std::process::Command::new(&script);
        let error =
            spawn_retry_busy(&mut command, std::time::Duration::from_millis(600)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ExecutableFileBusy);
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(500),
            "busy spawn returned before its bound: {:?}",
            started.elapsed()
        );
        drop(held);

        // A non-busy spawn error returns at once, well inside
        // the bound a retry would consume.
        let started = std::time::Instant::now();
        let mut command = std::process::Command::new(dir.path().join("missing"));
        let error = spawn_retry_busy(&mut command, std::time::Duration::from_secs(30)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "non-busy spawn error was retried: {:?}",
            started.elapsed()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn system_executor_busy_spawn_retry_is_clamped_to_step_timeout() {
        // The spawn retry runs in-process before the wait
        // loop, so nothing else enforces the step deadline
        // while it retries: a busy program under a timeout
        // shorter than the spawn bound must surface at the
        // timeout, not after the full bound.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("busy-step");
        let marker = dir.path().join("ran");
        std::fs::write(&script, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .unwrap();
        let started = std::time::Instant::now();
        // The step deadline ends the busy retry, so the
        // report is a timeout, not a spawn failure.
        let outcome = SystemExecutor
            .execute(
                &Invocation {
                    program: script.display().to_string(),
                    args: Vec::new(),
                },
                Some(std::time::Duration::from_millis(200)),
            )
            .unwrap();
        assert!(outcome.timed_out, "{outcome:?}");
        assert_eq!(outcome.exit_code, None);
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(100),
            "busy spawn was not retried up to the step timeout: {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < std::time::Duration::from_millis(1500),
            "busy spawn retry overran the step timeout toward the spawn bound: {:?}",
            started.elapsed()
        );
        assert!(!marker.exists(), "busy program started after its deadline");
        // The busy bound expiring alone, well inside the
        // step timeout, stays a spawn failure.
        let started = std::time::Instant::now();
        let error = SystemExecutor
            .execute_within(
                &Invocation {
                    program: script.display().to_string(),
                    args: Vec::new(),
                },
                Some(std::time::Duration::from_secs(30)),
                ExecutorBounds {
                    spawn_wait: std::time::Duration::from_millis(200),
                    ..ExecutorBounds::default()
                },
                None,
            )
            .unwrap_err();
        assert_eq!(error.kind, std::io::ErrorKind::ExecutableFileBusy);
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(100),
            "busy spawn returned before its bound: {:?}",
            started.elapsed()
        );
        assert!(!marker.exists(), "busy program started after its bound");
        drop(held);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn busy_container_spawn_timeout_removes_nothing() {
        // The engine binary stays busy past the step
        // deadline, so it never runs and no container is
        // created: the timeout report must not wait out
        // the cidfile bound or remove the caller-named
        // container this run never created.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("podman.log");
        let script = dir.path().join("podman");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho \"$@\" >> {}\n", log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .unwrap();
        // Release after the deadline so a wrongly issued
        // removal could actually spawn and log.
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(600));
            drop(held);
        });
        let started = std::time::Instant::now();
        let outcome = SystemExecutor
            .execute_within(
                &Invocation {
                    program: script.display().to_string(),
                    args: ["run", "--name=victim", "image", "true"]
                        .iter()
                        .map(|arg| (*arg).to_owned())
                        .collect(),
                },
                Some(std::time::Duration::from_millis(200)),
                ExecutorBounds {
                    spawn_wait: std::time::Duration::from_secs(2),
                    remove_wait: std::time::Duration::from_millis(300),
                    ..ExecutorBounds::default()
                },
                None,
            )
            .unwrap();
        assert!(outcome.timed_out, "{outcome:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(450),
            "busy spawn timeout waited past the deadline: {:?}",
            started.elapsed()
        );
        releaser.join().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let log = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(log.is_empty(), "never-spawned engine was invoked: {log}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn spawn_retry_busy_until_refuses_expired_deadline_without_starting() {
        // A deadline already reached refuses at once and the
        // program never starts, busy or not.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("expired");
        let marker = dir.path().join("ran");
        std::fs::write(&script, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut command = std::process::Command::new(&script);
        let error = spawn_retry_busy_until(
            &mut command,
            Some(std::time::Instant::now() - std::time::Duration::from_secs(1)),
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ExecutableFileBusy);
        assert!(!marker.exists(), "program started past its deadline");
    }

    #[test]
    fn spawn_retry_busy_huge_bound_does_not_overflow() {
        // A bound too large to represent as an instant must
        // not panic on deadline arithmetic; a non-busy error
        // still returns at once.
        let dir = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new(dir.path().join("missing"));
        let error = spawn_retry_busy(&mut command, std::time::Duration::MAX).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn container_remove_waits_for_slow_rm_child() {
        // An rm child slower than one drain grace but well
        // inside the bounded wait must finish, not be killed
        // at the first grace expiry. The test bound is wide
        // so host scheduling delay cannot eat the margin;
        // the production bound is pinned by value.
        assert_eq!(PIPE_DRAIN_GRACE, std::time::Duration::from_millis(500));
        assert_eq!(CONTAINER_REMOVE_WAIT, std::time::Duration::from_secs(2));
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("rm-done");
        let script = dir.path().join("podman");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ \"$1\" = inspect ]; then echo \"real-id test-token\"; exit 0; fi\nsleep 0.6\ntouch {}\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cidfile = dir.path().join("cidfile");
        std::fs::write(&cidfile, "real-id").unwrap();
        let run = ContainerRun {
            program: script.display().to_string(),
            cidfile: cidfile.display().to_string(),
            private_dir: None,
            ownership_token: "test-token".to_owned(),
        };
        run.remove(false, std::time::Duration::from_secs(30));
        assert!(marker.exists(), "rm child killed before finishing");
    }

    #[test]
    fn plan_shm_leaf_mode_is_sticky_and_parents_are_plain() {
        // Only the leaf of a synthesized parent chain carries
        // the requested mode; the parents are plain 0o755.
        fn mode_of(plan: &RootLayoutPlan, relative: &str) -> u32 {
            plan.dirs
                .iter()
                .find(|dir| dir.relative == relative)
                .unwrap_or_else(|| panic!("{relative} not planned in {:?}", plan.dirs))
                .mode
        }
        let layout = RootLayout {
            merged_usr: false,
            runtime_dir: None,
            shm_dir: PosixPath::new("/run/shm").unwrap(),
        };
        let root = root_spec("/srv/root").with_layout(layout);
        let plan = RootLayoutPlan::new(&root).unwrap();
        assert_eq!(mode_of(&plan, "run"), 0o755);
        assert_eq!(mode_of(&plan, "run/shm"), 0o1777);
        // The default shm leaf under the pre-planned dev parent
        // is sticky; dev itself stays plain.
        let plan = RootLayoutPlan::new(&root_spec("/srv/root")).unwrap();
        assert_eq!(mode_of(&plan, "dev"), 0o755);
        assert_eq!(mode_of(&plan, "dev/shm"), 0o1777);
    }

    #[test]
    fn prepare_root_refuses_file_at_planned_directory() {
        // A regular file where a planned directory belongs
        // refuses NotDirectory naming that path; it is never
        // counted as an existing directory or chmodded.
        let temp = TempRoot::new("file-dir");
        let tmp = temp.0.join("tmp");
        std::fs::write(&tmp, "x").unwrap();
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::NotDirectory { path }) if path == tmp
        ));
    }

    #[cfg(unix)]
    #[test]
    fn prepare_root_accepts_symlinked_root_directory() {
        // A host root symlink to a directory is the intended
        // root container and prepares through the link; a
        // symlink to a file refuses NotDirectory.
        let temp = TempRoot::new("link-root");
        let target = temp.0.join("real-root");
        std::fs::create_dir(&target).unwrap();
        let link = temp.0.join("root-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let root =
            RootSpec::new(link, "buildhost", BuildUser::abuild(1000, 1000).unwrap()).unwrap();
        prepare_root(&root, &Metrics::new()).unwrap();
        assert!(target.join("etc/hostname").is_file());

        let file = temp.0.join("file");
        std::fs::write(&file, "x").unwrap();
        let file_link = temp.0.join("file-link");
        std::os::unix::fs::symlink(&file, &file_link).unwrap();
        let root = RootSpec::new(
            file_link.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::NotDirectory { path }) if path == file_link
        ));
    }

    #[test]
    fn run_container_nonzero_exit_records_failed_not_ok() {
        // A non-zero engine exit is an outcome, recorded as
        // failed; only a successful exit records ok.
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            "example.invalid/build:latest",
            root_spec("/srv/root"),
            command(),
        )
        .unwrap();
        let metrics = Metrics::new();
        let mut executor = RecordingExecutor {
            invocations: Vec::new(),
            outcome: Ok(ProcessOutcome::exited(1)),
        };
        let outcome = run_container(&spec, Stage::Build, &mut executor, &metrics).unwrap();
        assert!(!outcome.success());
        let snapshot = metrics.snapshot();
        assert!(
            snapshot
                .iter()
                .any(|metric| metric.name == "runner.podman.failed" && metric.counter.count == 1),
            "{snapshot:?}"
        );
        assert!(
            !snapshot
                .iter()
                .any(|metric| metric.name == "runner.podman.ok" && metric.counter.count > 0),
            "{snapshot:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn container_remove_waits_for_stable_cidfile_id() {
        // A cidfile still being written must not supply an
        // identity until it settles: cleanup waiting on it
        // requires a stable repeat read of a plausible id
        // and removes by the final id, never a partial read.
        // The writer keeps changing the contents well past
        // several cleanup polls, then settles on the final
        // id; partial contents are not plausible ids, so no
        // scheduling delay can make one look stable.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("rm.log");
        let script = dir.path().join("podman");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$@\" >> {log}\nif [ \"$1\" = inspect ]; then echo \"final-id test-token\"; fi\n",
                log = log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cidfile = dir.path().join("cidfile");
        let writer = {
            let cidfile = cidfile.clone();
            std::thread::spawn(move || {
                for partial in 0..60 {
                    std::fs::write(&cidfile, format!("partial id {partial}")).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                std::fs::write(&cidfile, "final-id").unwrap();
            })
        };
        let run = ContainerRun {
            program: script.display().to_string(),
            cidfile: cidfile.display().to_string(),
            private_dir: None,
            ownership_token: "test-token".to_owned(),
        };
        run.remove(true, std::time::Duration::from_secs(30));
        writer.join().unwrap();
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(
            log.lines().any(|line| line == "rm -f final-id"),
            "final id not removed: {log}"
        );
        assert!(
            !log.lines()
                .any(|line| line.starts_with("rm ") && line != "rm -f final-id"),
            "partial id removed: {log}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn container_remove_never_reads_non_regular_cidfile() {
        // A FIFO planted at a caller cidfile path must not
        // block cleanup past its bound or supply an identity:
        // only a regular file is read.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("cidfile");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let log = dir.path().join("rm.log");
        let script = dir.path().join("podman");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho \"$@\" >> {}\n", log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = ContainerRun {
            program: script.display().to_string(),
            cidfile: fifo.display().to_string(),
            private_dir: None,
            ownership_token: "test-token".to_owned(),
        };
        let started = std::time::Instant::now();
        run.remove(true, std::time::Duration::from_millis(300));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "FIFO cidfile blocked cleanup: {:?}",
            started.elapsed()
        );
        assert!(!log.exists(), "FIFO cidfile supplied an identity");
        // Implausible contents are not identities either.
        for contents in ["", "  \n", "-f", "two words", "id;rm"] {
            let cidfile = dir.path().join("bad-cidfile");
            std::fs::write(&cidfile, contents).unwrap();
            assert_eq!(
                read_cidfile_id(&cidfile.display().to_string()),
                None,
                "{contents:?}"
            );
        }
    }
    #[test]
    fn prepare_root_counts_existing_directories_on_reprepare() {
        // A second prepare over a prepared root counts every
        // planned directory as existing and creates none.
        let temp = TempRoot::new("prep-existing");
        let root = RootSpec::new(
            temp.0.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let planned = RootLayoutPlan::new(&root).unwrap().dirs.len();
        assert!(planned > 0);
        prepare_root(&root, &Metrics::new()).unwrap();
        let report = prepare_root(&root, &Metrics::new()).unwrap();
        assert_eq!(report.existing_dirs, planned);
        assert_eq!(report.created_dirs, 0);
    }

    #[cfg(unix)]
    #[test]
    fn account_apply_open_refuses_non_notfound_metadata_error() {
        // Only a missing account file counts as not existing; a
        // metadata error of any other kind (here a regular file
        // where the etc directory belongs) refuses as I/O.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("etc"), "x").unwrap();
        let plan = AccountPlan {
            file: "etc/passwd",
            existing: String::new(),
            addition: None,
            original_mode: None,
        };
        assert!(matches!(
            AccountApply::open(dir.path(), &plan),
            Err(PrepError::Io { path, kind, .. })
                if path == dir.path().join("etc/passwd")
                    && kind == std::io::ErrorKind::NotADirectory
        ));
    }

    #[test]
    fn sensitive_tree_touches_strictly_under_and_above() {
        // Touching a protected tree is strict containment in
        // either direction: a child under it and an ancestor
        // above it are both sensitive, a sibling is not.
        let dir = tempfile::tempdir().unwrap();
        let protected = vec![dir.path().join("tree")];
        assert!(
            resolved_sensitive_against(
                &dir.path().join("tree/child"),
                dir.path(),
                &protected,
                false,
            )
            .unwrap()
        );
        assert!(resolved_sensitive_against(dir.path(), dir.path(), &protected, false).unwrap());
        assert!(
            !resolved_sensitive_against(&dir.path().join("other"), dir.path(), &protected, false,)
                .unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn walk_resolved_symlink_chain_hits_depth_bound() {
        // A chain of dangling symlinks deeper than the walk
        // depth bound records the resolution failure instead
        // of following the chain to its absent target.
        let dir = tempfile::tempdir().unwrap();
        for index in 0..45 {
            let target = if index == 44 {
                "absent-target".to_owned()
            } else {
                format!("link{}", index + 1)
            };
            std::os::unix::fs::symlink(target, dir.path().join(format!("link{index}"))).unwrap();
        }
        let mut resolved = dir.path().to_path_buf();
        let mut failure = None;
        let mut budget = WALK_BUDGET;
        walk_resolved(
            &mut resolved,
            Path::new("link0"),
            &mut failure,
            0,
            &mut budget,
        );
        assert!(failure.is_some());
        assert_eq!(resolved, dir.path());
    }

    #[cfg(unix)]
    #[test]
    fn container_remove_waits_for_late_cidfile() {
        // Cleanup waiting on the cidfile outlasts a runtime
        // that writes it well after one drain grace, and
        // removes by the id it eventually writes.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("rm.log");
        let script = dir.path().join("podman");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$@\" >> {log}\nif [ \"$1\" = inspect ]; then echo \"late-id test-token\"; fi\n",
                log = log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cidfile = dir.path().join("cidfile");
        let writer = {
            let cidfile = cidfile.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(600));
                std::fs::write(&cidfile, "late-id\n").unwrap();
            })
        };
        let run = ContainerRun {
            program: script.display().to_string(),
            cidfile: cidfile.display().to_string(),
            private_dir: None,
            ownership_token: "test-token".to_owned(),
        };
        run.remove(true, std::time::Duration::from_secs(30));
        writer.join().unwrap();
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(
            log.lines().any(|line| line == "rm -f late-id"),
            "late id not removed: {log}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn container_remove_kills_rm_child_past_bounded_wait() {
        // An rm child still running at the bounded-wait
        // deadline is killed there, not waited out to its
        // own completion.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("rm-done");
        let script = dir.path().join("podman");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ \"$1\" = inspect ]; then echo \"real-id test-token\"; exit 0; fi\nsleep 30\ntouch {}\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cidfile = dir.path().join("cidfile");
        std::fs::write(&cidfile, "real-id").unwrap();
        let run = ContainerRun {
            program: script.display().to_string(),
            cidfile: cidfile.display().to_string(),
            private_dir: None,
            ownership_token: "test-token".to_owned(),
        };
        let started = std::time::Instant::now();
        run.remove(false, std::time::Duration::from_millis(600));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "rm child waited out past the bounded wait"
        );
        assert!(!marker.exists(), "rm child ran to completion");
    }

    #[cfg(unix)]
    #[test]
    fn system_executor_collects_late_pipe_output_within_grace() {
        // Output a background process writes to the step pipes
        // inside the drain grace is collected, not cut off at
        // the step's own exit.
        // Wide drain grace so host scheduling delay cannot
        // push the late write past it; the production grace
        // is pinned by value in the slow-rm test.
        let outcome = SystemExecutor
            .execute_within(
                &Invocation {
                    program: "sh".into(),
                    args: vec!["-c".into(), "(sleep 0.15; echo late) & echo early".into()],
                },
                None,
                ExecutorBounds {
                    drain_grace: std::time::Duration::from_secs(30),
                    ..ExecutorBounds::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.output.contains("early"), "{outcome:?}");
        assert!(outcome.output.contains("late"), "{outcome:?}");
    }

    #[cfg(unix)]
    #[test]
    fn system_executor_drained_pipes_do_not_kill_background() {
        // When both step pipes reach EOF the drain is done:
        // a background process that detached from the pipes
        // is left running, not killed with the process group.
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("background-ran");
        let script = format!(
            "(sleep 0.8; touch {}) >/dev/null 2>&1 & echo hi",
            marker.display()
        );
        let outcome = SystemExecutor
            .execute(
                &Invocation {
                    program: "sh".into(),
                    args: vec!["-c".into(), script],
                },
                None,
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.output.contains("hi"), "{outcome:?}");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(marker.exists(), "background process was killed");
    }
    #[cfg(unix)]
    #[test]
    fn prepare_root_refuses_root_under_regular_file_as_io() {
        // A host root under a regular file fails metadata with
        // NotADirectory; only a missing root is created, so
        // the refusal carries that I/O kind, not a creation
        // attempt's AlreadyExists.
        let temp = TempRoot::new("root-under-file");
        std::fs::write(temp.0.join("blocker"), "x").unwrap();
        let host_root = temp.0.join("blocker/root");
        let root = RootSpec::new(
            host_root.clone(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_root(&root, &Metrics::new()),
            Err(PrepError::Io { path, kind, .. })
                if path == host_root && kind == std::io::ErrorKind::NotADirectory
        ));
    }

    #[cfg(unix)]
    #[test]
    fn resolved_filesystem_root_alone_is_sensitive() {
        // A working directory symlink to the filesystem root
        // resolves to the root while its named spelling does
        // not; the resolved root alone is sensitive when the
        // root is protected.
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("root-link");
        std::os::unix::fs::symlink("/", &link).unwrap();
        assert!(resolved_sensitive_against(Path::new("."), &link, &[], true).unwrap());
        assert!(!resolved_sensitive_against(Path::new("."), &link, &[], false).unwrap());
    }

    #[test]
    fn step_text_display_renders_root_relative_form() {
        // Display renders the root-relative form: literal text
        // as itself, a root path under the filesystem root,
        // and an embedded path after its literal prefix.
        assert_eq!(StepText::literal("-j8").to_string(), "-j8");
        assert_eq!(
            StepText::root_path(PosixPath::new("/OTHER").unwrap()).to_string(),
            "/OTHER"
        );
        assert_eq!(
            StepText::literal_then_root_path(
                "apk --keys-dir ",
                PosixPath::new("/home/.config/abuild").unwrap(),
            )
            .to_string(),
            "apk --keys-dir /home/.config/abuild"
        );
    }

    #[test]
    fn container_error_display_names_invocation_and_process() {
        // Each variant renders under its own prefix with the
        // inner error carried through.
        assert_eq!(
            ContainerError::Invocation(RunnerError::Unsupported("no engine".to_owned()))
                .to_string(),
            "container invocation: unsupported: no engine"
        );
        assert_eq!(
            ContainerError::Process(ProcessError {
                kind: std::io::ErrorKind::NotFound,
                message: "no such program".to_owned(),
            })
            .to_string(),
            "container process: process error (NotFound): no such program"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_account_file_refuses_non_notfound_metadata_error() {
        // Only a missing account file reads as empty; a
        // metadata error of any other kind (here a regular
        // file where the etc directory belongs) refuses as
        // I/O instead of planning against empty contents.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("etc"), "x").unwrap();
        assert!(matches!(
            read_account_file(dir.path(), "etc/passwd"),
            Err(PrepError::Io { path, kind, .. })
                if path == dir.path().join("etc/passwd")
                    && kind == std::io::ErrorKind::NotADirectory
        ));
    }

    #[test]
    fn read_account_file_refuses_past_the_size_bound() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("etc")).unwrap();
        std::fs::write(
            dir.path().join("etc/passwd"),
            "x".repeat(16 * 1024 * 1024 + 1),
        )
        .unwrap();
        let error = read_account_file(dir.path(), "etc/passwd").unwrap_err();
        assert!(error.to_string().contains("etc/passwd"), "{error}");
        assert!(error.to_string().contains("16777216"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn prepare_dir_refuses_non_notfound_metadata_error() {
        // Only a missing planned directory is created. The
        // empty relative path under a regular file fails
        // metadata with NotADirectory while a creation
        // attempt there reports AlreadyExists, so the kind
        // proves the error refused as itself.
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let mut report = PrepReport {
            created_dirs: 0,
            existing_dirs: 0,
            symlinked_dirs: 0,
            written_files: 0,
            user: AccountOutcome::Existing,
            group: AccountOutcome::Existing,
        };
        let spec = DirSpec {
            relative: String::new(),
            mode: 0o755,
        };
        assert!(matches!(
            prepare_dir(&blocker, &spec, &mut report),
            Err(PrepError::Io { path, kind, .. })
                if path == blocker && kind == std::io::ErrorKind::NotADirectory
        ));
        assert_eq!(report.created_dirs, 0);
    }

    #[cfg(unix)]
    #[test]
    fn write_engine_file_refuses_non_notfound_metadata_error() {
        // Only a missing engine file is created. The empty
        // relative path under a regular file fails metadata
        // with NotADirectory while a write attempt there
        // reports IsADirectory, so the kind proves the error
        // refused as itself instead of falling through to a
        // creation attempt.
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let spec = FileSpec {
            relative: String::new(),
            contents: "contents".to_owned(),
            mode: 0o644,
        };
        assert!(matches!(
            write_engine_file(&blocker, &spec),
            Err(PrepError::Io { path, kind, .. })
                if path == blocker.join("")
                    && kind == std::io::ErrorKind::NotADirectory
        ));
    }

    #[test]
    fn rollback_accounts_truncates_removes_and_restores_modes() {
        // Rollback undoes every opened apply: an addition to
        // an existing file truncates back to the prior
        // length, a file the attempt created is removed,
        // and prior modes return even where nothing was
        // added.
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        std::fs::create_dir(&etc).unwrap();
        let existing_path = etc.join("passwd");
        std::fs::write(&existing_path, "root:x:0:0::/root:/bin/sh\n").unwrap();
        let created_path = etc.join("group");
        let untouched_path = etc.join("shadow");
        std::fs::write(&untouched_path, "root:*:1:::\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&existing_path, &untouched_path] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        let plans = [
            AccountPlan {
                file: "etc/passwd",
                existing: "root:x:0:0::/root:/bin/sh\n".to_owned(),
                addition: Some("abuild:x:1000:1000::/home/abuild:/bin/sh".to_owned()),
                original_mode: Some(0o640),
            },
            AccountPlan {
                file: "etc/group",
                existing: String::new(),
                addition: Some("abuild:x:1000:".to_owned()),
                original_mode: None,
            },
            AccountPlan {
                file: "etc/shadow",
                existing: "root:*:1:::\n".to_owned(),
                addition: None,
                original_mode: Some(0o600),
            },
        ];
        let mut applies: Vec<AccountApply<'_>> = plans
            .iter()
            .map(|plan| AccountApply::open(dir.path(), plan).unwrap())
            .collect();
        for apply in &mut applies {
            apply.write_addition().unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&existing_path).unwrap(),
            "root:x:0:0::/root:/bin/sh\nabuild:x:1000:1000::/home/abuild:/bin/sh\n"
        );
        assert!(created_path.exists());
        rollback_accounts(&mut applies);
        drop(applies);
        assert_eq!(
            std::fs::read_to_string(&existing_path).unwrap(),
            "root:x:0:0::/root:/bin/sh\n"
        );
        assert!(!created_path.exists(), "created account file left behind");
        assert_eq!(
            std::fs::read_to_string(&untouched_path).unwrap(),
            "root:*:1:::\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode(&existing_path), 0o640);
            assert_eq!(mode(&untouched_path), 0o600);
        }
    }
}
