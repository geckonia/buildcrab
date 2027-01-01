//! Typed Rust bubblewrap wrapper for flatpak-builder in a
//! chroot root, installed into the root as the engine
//! helper binary under the name `bwrap-no-userns` (argv0
//! dispatch) in the rpm-closure shape.
//!
//! The kernel refuses user namespace creation to a
//! chrooted process, so the module sandbox dies in bwrap
//! before running anything. The builder runs as root in
//! the worker mount namespace, where a mount namespace
//! needs no user namespace: drop `--unshare-user` (and
//! `--uid`/`--gid`/`--disable-userns`, which only apply
//! inside it), expand `--unshare-all` to its non-user
//! namespaces, and exec the real bwrap with every other
//! argument unchanged. Mount/network/pid isolation stays;
//! only the uid mapping goes, in a throwaway build root.
//!
//! flatpak passes bwrap arguments through `--args FD`
//! (NUL-separated). bwrap closes inherited descriptors it
//! does not recognise from argv before processing the
//! stream's fd-referencing options, so `--file`,
//! `--bind-data`, `--ro-bind-data`, and `--ro-bind-fd`
//! payloads materialise to files in an exclusive private
//! directory and bind by path instead. Stream options
//! whose descriptor semantics cannot be copied
//! (`--bind-fd`, `--seccomp`, `--add-seccomp-fd`,
//! `--block-fd`, `--sync-fd`, `--info-fd`,
//! `--json-status-fd`, `--pidns`) hoist into argv ahead
//! of `--args`, where bwrap recognises and keeps their
//! descriptors; left in the stream they would reach
//! bwrap already closed. An
//! option outside the arity table is recorded on stderr
//! as a JSON record and its remainder still filters:
//! every user-namespace option anywhere before `--` is
//! dropped (with its argument), `--unshare-all` expands,
//! and a nested `--args` stream is dropped, because an
//! unknown option's arity must never smuggle a user
//! namespace past the shim. The rest runs as found.
//!
//! Known limits against a supervisor design: when
//! payloads materialise the shim spawns bwrap and waits,
//! cleaning up after; a termination signal to the shim
//! itself is not forwarded (no signal handlers in safe
//! Rust here), so payloads can leak into the private
//! temp directory on that path, and `--die-with-parent`
//! watches the shim, not the builder that invoked it.

use std::ffi::{OsStr, OsString};

/// Hidden first token selecting the shim when argv0 does
/// not name it.
pub(crate) const SHIM_TOKEN: &str = "--buildcrab-bwrap-shim";

/// Run the shim when argv0 names it or the hidden token
/// leads; `None` is an ordinary invocation.
pub(crate) fn run_if_shim(program: &OsStr, args: &[OsString]) -> Option<i32> {
    let base = std::path::Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default();
    if base == "bwrap-no-userns" {
        return Some(run(args));
    }
    if args.first().is_some_and(|arg| arg == SHIM_TOKEN) {
        return Some(run(&args[1..]));
    }
    None
}

#[cfg(not(unix))]
fn run(_args: &[OsString]) -> i32 {
    eprintln!(
        "{}",
        serde_json::json!({
            "record": "bwrap-shim",
            "status": "failed",
            "error": "bwrap shim is unix-only",
        })
    );
    127
}

#[cfg(unix)]
fn run(args: &[OsString]) -> i32 {
    use std::os::unix::ffi::OsStrExt as _;
    let argv: Vec<Vec<u8>> = args
        .iter()
        .map(|arg| arg.as_os_str().as_bytes().to_vec())
        .collect();
    match unix::main(argv) {
        Ok(code) => code,
        Err(message) => {
            eprintln!(
                "{}",
                serde_json::json!({
                    "record": "bwrap-shim",
                    "status": "failed",
                    "error": message,
                })
            );
            1
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::ffi::OsString;
    use std::io::{Read as _, Seek as _, Write as _};
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::io::AsRawFd as _;
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
    use std::path::PathBuf;

    const DROP: &[&[u8]] = &[
        b"--unshare-user",
        b"--unshare-user-try",
        b"--disable-userns",
        b"--assert-userns-disabled",
    ];
    // Every option that only applies inside (or joins) a
    // user namespace, with its argument.
    const DROP_WITH_ARG: &[&[u8]] = &[b"--uid", b"--gid", b"--userns", b"--userns2"];
    const UNSHARE_ALL: &[&[u8]] = &[
        b"--unshare-ipc",
        b"--unshare-pid",
        b"--unshare-net",
        b"--unshare-uts",
        b"--unshare-cgroup-try",
    ];
    const FD_OPTIONS: &[&[u8]] = &[
        b"--ro-bind-data",
        b"--bind-data",
        b"--ro-bind-fd",
        b"--file",
    ];
    /// Stream options carrying a live descriptor whose
    /// semantics a copied file cannot reproduce. They
    /// hoist to argv (see module docs); `--bind-fd`
    /// carries a destination, the rest one descriptor.
    const HOIST_FD_OPTIONS: &[&[u8]] = &[
        b"--seccomp",
        b"--add-seccomp-fd",
        b"--block-fd",
        b"--sync-fd",
        b"--info-fd",
        b"--json-status-fd",
        b"--pidns",
    ];
    /// Next-operation modifiers: each applies to the
    /// operation that follows it (`--perms` and
    /// `--size` to a file-creating mount, `--overlay-src`
    /// to an overlay), so a rewrite that moves the
    /// following operation ahead of the modifier, or
    /// replaces it with a bind, detaches the modifier
    /// from what it modifies.
    const MODIFIER_OPTIONS: &[&[u8]] = &[b"--perms", b"--size", b"--overlay-src"];

    fn is_hoisted(arg: &[u8]) -> bool {
        arg == b"--bind-fd" || HOIST_FD_OPTIONS.contains(&arg)
    }

    /// Bounded preview of a caller-supplied token for
    /// diagnostics: the first 32 chars, never the
    /// whole token, however long it arrived. Chars,
    /// not bytes, so a multibyte char at the cut is
    /// kept whole instead of slicing inside it.
    fn bounded_preview(value: &[u8]) -> String {
        String::from_utf8_lossy(value).chars().take(32).collect()
    }

    /// Mount/file operations: an intervening one
    /// ends the pending state for this guard, so a
    /// hoisted or materialised option after it no
    /// longer detaches the modifier (the operation
    /// itself stays in position, and bwrap judges a
    /// modifier before an operation that does not
    /// take it). Settings and
    /// flags (`--die-with-parent`, `--setenv`,
    /// `--chdir`, the unshare family, ...) are not
    /// operations: bwrap keeps the modifier pending
    /// across them for the next operation, however
    /// many intervene. An unmodelled option is not
    /// known to consume it either, so pending sticks
    /// across it and the guard refuses rather than
    /// guessing.
    const OPERATION_OPTIONS: &[&[u8]] = &[
        b"--ro-bind",
        b"--bind",
        b"--dev-bind",
        b"--ro-bind-try",
        b"--bind-try",
        b"--dev-bind-try",
        b"--symlink",
        b"--remount-ro",
        b"--proc",
        b"--dev",
        b"--tmpfs",
        b"--mqueue",
        b"--dir",
        b"--overlay",
        b"--tmp-overlay",
        b"--ro-overlay",
        b"--chmod",
        b"--lock-file",
    ];

    /// Next-operation modifiers still pending their
    /// operation, tracked across the argv before
    /// `--args` and the stream as one sequence: the
    /// stream follows that argv in bwrap's parse, so
    /// a modifier there modifies the stream's next
    /// operation, not only its first token.
    #[derive(Default)]
    struct PendingModifiers {
        pending: Vec<Vec<u8>>,
        /// The previous option was an in-stream
        /// `--perms` with nothing since: the one shape
        /// materialisation carries the mode for, by
        /// applying it to the copied file.
        stream_perms_adjacent: bool,
    }

    impl PendingModifiers {
        /// Judge one option in option position. Only
        /// stream options rewrite: a hoisted or
        /// materialised shape in the argv before
        /// `--args` stays in position and simply
        /// consumes the modifier, while in the stream
        /// hoisting emits it ahead of the modifier
        /// and materialisation replaces it with a
        /// bind that cannot carry a `--perms` mode.
        fn note(&mut self, arg: &[u8], in_stream: bool) -> Result<(), String> {
            if MODIFIER_OPTIONS.contains(&arg) {
                self.pending.push(arg.to_vec());
                self.stream_perms_adjacent = in_stream && arg == b"--perms";
                return Ok(());
            }
            if in_stream && is_hoisted(arg) {
                if let Some(modifier) = self.pending.last() {
                    return Err(format!(
                        "{} before a hoisted descriptor option is unsupported, refusing",
                        String::from_utf8_lossy(modifier)
                    ));
                }
            } else if in_stream && FD_OPTIONS.contains(&arg) {
                // Adjacency carries only the adjacent
                // --perms pair, which materialisation
                // truncates; an earlier modifier still
                // pending beside it would be left
                // before the bind, so it refuses too.
                if self.pending.iter().any(|modifier| modifier == b"--perms")
                    && (!self.stream_perms_adjacent || self.pending.len() > 1)
                {
                    return Err(
                        "--perms before a materialised descriptor option is unsupported, refusing"
                            .to_owned(),
                    );
                }
                self.pending.clear();
            } else if is_hoisted(arg)
                || FD_OPTIONS.contains(&arg)
                || OPERATION_OPTIONS.contains(&arg)
            {
                self.pending.clear();
            }
            self.stream_perms_adjacent = false;
            Ok(())
        }

        /// Scan the argv before `--args`, leaving any
        /// modifier still pending for the stream. A
        /// value spelling an option is consumed by
        /// its option's arity, never mistaken for an
        /// option; scanning stops at `--`, keeping
        /// whatever is pending (the stream still
        /// rewrites, so the guard stays closed).
        fn scan_before(&mut self, tokens: &[Vec<u8>]) {
            let mut index = 0;
            while index < tokens.len() {
                let arg = &tokens[index];
                if arg == b"--" {
                    break;
                }
                // Before-side options never refuse.
                let _ = self.note(arg, false);
                index += 1 + arity(arg).unwrap_or(0);
            }
        }
    }

    fn arity(arg: &[u8]) -> Option<usize> {
        if DROP.contains(&arg) {
            return Some(0);
        }
        if DROP_WITH_ARG.contains(&arg) {
            return Some(1);
        }
        let table: &[(&[u8], usize)] = &[
            (b"--unshare-net", 0),
            (b"--unshare-pid", 0),
            (b"--unshare-ipc", 0),
            (b"--unshare-uts", 0),
            (b"--unshare-cgroup", 0),
            (b"--unshare-cgroup-try", 0),
            (b"--unshare-all", 0),
            (b"--share-net", 0),
            (b"--die-with-parent", 0),
            (b"--new-session", 0),
            (b"--clearenv", 0),
            (b"--as-pid-1", 0),
            (b"--level-prefix", 0),
            (b"--ro-bind", 2),
            (b"--bind", 2),
            (b"--dev-bind", 2),
            (b"--ro-bind-try", 2),
            (b"--bind-try", 2),
            (b"--dev-bind-try", 2),
            (b"--symlink", 2),
            (b"--setenv", 2),
            (b"--file", 2),
            (b"--bind-data", 2),
            (b"--ro-bind-data", 2),
            (b"--ro-bind-fd", 2),
            (b"--bind-fd", 2),
            (b"--remount-ro", 1),
            (b"--proc", 1),
            (b"--dev", 1),
            (b"--tmpfs", 1),
            (b"--mqueue", 1),
            (b"--dir", 1),
            (b"--chdir", 1),
            (b"--unsetenv", 1),
            (b"--hostname", 1),
            (b"--cap-add", 1),
            (b"--cap-drop", 1),
            (b"--perms", 1),
            (b"--size", 1),
            (b"--seccomp", 1),
            (b"--block-fd", 1),
            (b"--sync-fd", 1),
            (b"--info-fd", 1),
            (b"--json-status-fd", 1),
            (b"--lock-file", 1),
            (b"--pidns", 1),
            (b"--exec-label", 1),
            (b"--file-label", 1),
            (b"--argv0", 1),
            (b"--overlay", 3),
            (b"--tmp-overlay", 1),
            (b"--ro-overlay", 1),
            (b"--overlay-src", 1),
            (b"--chmod", 2),
            (b"--add-seccomp-fd", 1),
            (b"--help", 0),
            (b"--version", 0),
        ];
        table
            .iter()
            .find(|(name, _)| *name == arg)
            .map(|(_, arity)| *arity)
    }

    fn note(message: String) {
        eprintln!(
            "{}",
            serde_json::json!({
                "record": "bwrap-shim",
                "note": message,
            })
        );
    }

    /// Drop/expand the user-namespace options anywhere
    /// before `--`. An unknown option (or a bare argument
    /// before `--`) is recorded and scanning continues
    /// token by token: its unknown arity must not smuggle
    /// a later `--unshare-user`/`--uid`/`--userns` (or a
    /// nested `--args` stream carrying them) past the
    /// shim, so those tokens drop wherever they appear,
    /// with their argument, and `--unshare-all` expands
    /// wherever it appears.
    pub(super) fn filtered(args: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut kept = Vec::new();
        let mut index = 0;
        let mut unknown = false;
        while index < args.len() {
            let arg = &args[index];
            if arg == b"--" {
                kept.extend_from_slice(&args[index..]);
                break;
            }
            if DROP.contains(&arg.as_slice()) {
                index += 1;
                continue;
            }
            if DROP_WITH_ARG.contains(&arg.as_slice()) || arg == b"--args" {
                if arg == b"--args" {
                    note("nested --args stream dropped".to_owned());
                }
                // Drop the option and its argument; a
                // following `--` is the command separator,
                // not an argument.
                index += 1;
                if index < args.len() && args[index] != b"--" {
                    index += 1;
                }
                continue;
            }
            if arg == b"--unshare-all" {
                kept.extend(UNSHARE_ALL.iter().map(|name| name.to_vec()));
                index += 1;
                continue;
            }
            if unknown {
                kept.push(arg.clone());
                index += 1;
                continue;
            }
            let Some(arity) = arity(arg) else {
                note(format!(
                    "unmodelled bwrap option {:?} passed through as found; remainder still filtered",
                    bounded_preview(arg)
                ));
                unknown = true;
                kept.push(arg.clone());
                index += 1;
                continue;
            };
            if arity > 0 && index + arity >= args.len() {
                note(format!(
                    "{} without argument passed through as found",
                    String::from_utf8_lossy(arg)
                ));
                kept.extend_from_slice(&args[index..]);
                break;
            }
            kept.extend_from_slice(&args[index..index + 1 + arity]);
            index += 1 + arity;
        }
        kept
    }

    fn has_option(args: &[Vec<u8>], name: &[u8]) -> bool {
        let mut index = 0;
        while index < args.len() {
            let arg = &args[index];
            if arg == b"--" {
                break;
            }
            if arg == name {
                return true;
            }
            match arity(arg) {
                Some(arity) => index += 1 + arity,
                // Unknown arity: keep scanning token by
                // token instead of stopping blind.
                None => index += 1,
            }
        }
        false
    }

    fn parse_int(value: &[u8], what: &str, radix: u32, maximum: u32) -> Result<u32, String> {
        let text = std::str::from_utf8(value).map_err(|_| format!("{what} is not an integer"))?;
        if text.is_empty() || text.len() > 16 {
            let preview = bounded_preview(value);
            return Err(format!(
                "{what} is out of range: {} bytes, starting {preview:?}",
                text.len()
            ));
        }
        let number = u32::from_str_radix(text, radix)
            .map_err(|_| format!("{what} is not an integer: {text:?}"))?;
        if number > maximum {
            return Err(format!("{what} is out of range: {text:?}"));
        }
        Ok(number)
    }

    /// Inherited descriptors past the standard three,
    /// snapshotted at shim entry before the shim opens
    /// anything of its own: the fd-carrying options
    /// bwrap was handed (`--info-fd`, `--block-fd`,
    /// the args stream, payload descriptors) and
    /// anything else the caller left open. A snapshot
    /// taken later would also collect Rust-owned
    /// descriptors the shim created (the rewritten
    /// args file, payload copies), and releasing one
    /// of those by raw number leaves its owner's drop
    /// to close whatever reused the number.
    fn inherited_fds() -> Vec<i32> {
        let Ok(file) = std::fs::File::open("/proc/self/fd") else {
            return Vec::new();
        };
        inherited_fds_from(file, &[])
    }

    /// The inherited descriptors listed by the open
    /// `/proc/self/fd` directory `file`, excluding the
    /// directory descriptor itself and every descriptor
    /// in `exclude`: those close with their Rust
    /// owners, and releasing one again would close
    /// whatever reused its number in between.
    fn inherited_fds_from(file: std::fs::File, exclude: &[i32]) -> Vec<i32> {
        use std::os::fd::AsRawFd as _;
        let dir_fd = file.as_raw_fd();
        let Ok(dir) = rustix::fs::Dir::new(file) else {
            return Vec::new();
        };
        let mut fds: Vec<i32> = Vec::new();
        for entry in dir {
            let Ok(entry) = entry else {
                continue;
            };
            if let Ok(name) = entry.file_name().to_str()
                && let Ok(fd) = name.parse::<i32>()
                && fd > 2
                && fd != dir_fd
                && !exclude.contains(&fd)
            {
                fds.push(fd);
            }
        }
        fds.sort_unstable();
        fds
    }

    /// Release the supervisor copies of `fds`. The
    /// child keeps its copies; holding ours until wait
    /// blocks EOF on a pipe bwrap closed its writer
    /// of, deadlocking a caller that reads the startup
    /// record to EOF before releasing `--block-fd`.
    /// The supervisor needs none of them to wait or to
    /// unlink the payloads.
    fn release_fds(fds: &[i32]) {
        #[cfg(target_os = "linux")]
        for fd in fds {
            if *fd > 2 {
                let _ = nix::unistd::close(*fd);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = fds;
    }

    fn wait_releasing(
        child: &mut std::process::Child,
        fds: &[i32],
    ) -> std::io::Result<std::process::ExitStatus> {
        release_fds(fds);
        child.wait()
    }

    fn exec_real(
        argv: &[Vec<u8>],
        created: &[PathBuf],
        private_dir: Option<&PathBuf>,
        inherited: &[i32],
    ) -> Result<i32, String> {
        let args: Vec<OsString> = argv
            .iter()
            .map(|arg| OsString::from_vec(arg.clone()))
            .collect();
        if created.is_empty() {
            let error = std::process::Command::new("/usr/bin/bwrap")
                .args(&args)
                .exec();
            return Err(format!("cannot exec /usr/bin/bwrap: {error}"));
        }
        let mut child = std::process::Command::new("/usr/bin/bwrap")
            .args(&args)
            .spawn()
            .map_err(|error| format!("cannot exec /usr/bin/bwrap: {error}"))?;
        let status = wait_releasing(&mut child, inherited)
            .map_err(|error| format!("cannot wait for bwrap: {error}"))?;
        for path in created {
            let _ = std::fs::remove_file(path);
        }
        if let Some(dir) = private_dir {
            let _ = std::fs::remove_dir(dir);
        }
        Ok(match status.code() {
            Some(code) => code,
            None => 128 + status.signal().unwrap_or(0),
        })
    }

    /// Lexical destination normalisation for the
    /// mount-collision check: trailing slashes and
    /// `.` components do not make a different mount
    /// point. `..` stays: resolving it lexically
    /// would guess at symlinks.
    fn normalise_dest(dest: &[u8]) -> Vec<u8> {
        let text = String::from_utf8_lossy(dest);
        let parts: Vec<&str> = text
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect();
        let mut out = if text.starts_with('/') {
            "/".to_owned()
        } else {
            String::new()
        };
        out.push_str(&parts.join("/"));
        if out.is_empty() {
            out.push('.');
        }
        out.into_bytes()
    }

    /// Hoisted descriptor options, the descriptors they
    /// name parsed once here, and the remaining stream,
    /// all in stream order. Validation consumes the
    /// parsed descriptors instead of reconstructing the
    /// option boundaries from the hoisted tokens.
    #[derive(Debug)]
    struct StreamSplit {
        hoisted: Vec<Vec<u8>>,
        descriptors: Vec<(Vec<u8>, i32)>,
        rest: Vec<Vec<u8>>,
    }

    /// Mount destinations named in `tokens`, normalised:
    /// the bind shapes carry the destination second, the
    /// arity-1 mounts only, `--overlay` third. Scanning
    /// stops at `--`; unknown options copy one by one.
    fn mount_dests(tokens: &[Vec<u8>]) -> Vec<Vec<u8>> {
        const BIND_DEST_SECOND: &[&[u8]] = &[
            b"--bind",
            b"--bind-try",
            b"--ro-bind",
            b"--ro-bind-try",
            b"--dev-bind",
            b"--dev-bind-try",
            b"--bind-data",
            b"--ro-bind-data",
            b"--ro-bind-fd",
            b"--bind-fd",
            b"--file",
            b"--symlink",
        ];
        const BIND_DEST_ONLY: &[&[u8]] = &[
            b"--dir",
            b"--tmpfs",
            b"--mqueue",
            b"--proc",
            b"--dev",
            b"--tmp-overlay",
            b"--ro-overlay",
            b"--remount-ro",
        ];
        let mut dests = Vec::new();
        let mut index = 0;
        while index < tokens.len() {
            let arg = &tokens[index];
            if arg == b"--" {
                break;
            }
            let dest_at = if BIND_DEST_SECOND.contains(&arg.as_slice()) {
                Some(2)
            } else if BIND_DEST_ONLY.contains(&arg.as_slice()) {
                Some(1)
            } else if arg == b"--overlay" {
                Some(3)
            } else {
                None
            };
            if let Some(offset) = dest_at
                && index + offset < tokens.len()
            {
                dests.push(normalise_dest(&tokens[index + offset]));
            }
            index += 1 + arity(arg).unwrap_or(0);
        }
        dests
    }

    /// Split live-descriptor options out of the args
    /// stream for hoisting into argv: `--bind-fd` with
    /// its destination and each [`HOIST_FD_OPTIONS`]
    /// entry with its descriptor, in stream order.
    /// Everything else stays in order; scanning stops
    /// at `--`, and an unknown option's tokens copy
    /// through one by one so a later descriptor option
    /// still hoists. A malformed descriptor number
    /// refuses instead of reaching bwrap as a closed
    /// or unrelated descriptor. A bind over a hoisted
    /// `--bind-fd` destination anywhere else in the
    /// stream or either argv side is a destination collision
    /// and refuses in every ordering: hoisting moves
    /// the descriptor bind ahead of the stream, so the
    /// shim does not model stacking over it, whether
    /// or not that ordering would have changed.
    /// Ancestor/descendant destinations overlap the same
    /// way, and a next-operation modifier
    /// ([`MODIFIER_OPTIONS`]) still pending when a
    /// hoisted option arrives refuses instead of
    /// detaching from the operation it modifies,
    /// whether the modifier sits in the stream or in
    /// the argv before `--args`, and however many
    /// non-operation options intervene: hoisting emits
    /// the descriptor option ahead of both. A pending
    /// `--perms` before a materialised stream option
    /// refuses the same way, because the materialised
    /// bind cannot carry the mode; only an in-stream
    /// `--perms` immediately before it is carried, by
    /// applying the mode to the copied file.
    fn hoist_stream_fd_options(
        stream: &[Vec<u8>],
        argv_before: &[Vec<u8>],
        argv_after: &[Vec<u8>],
    ) -> Result<StreamSplit, String> {
        let mut modifiers = PendingModifiers::default();
        modifiers.scan_before(argv_before);
        let mut hoisted = Vec::new();
        let mut descriptors = Vec::new();
        let mut hoisted_bind_dests: Vec<Vec<u8>> = Vec::new();
        let mut rest = Vec::new();
        let mut index = 0;
        while index < stream.len() {
            let arg = &stream[index];
            if arg == b"--" {
                rest.extend_from_slice(&stream[index..]);
                break;
            }
            let width = if arg == b"--bind-fd" && index + 2 < stream.len() {
                Some(3)
            } else if HOIST_FD_OPTIONS.contains(&arg.as_slice()) && index + 1 < stream.len() {
                Some(2)
            } else {
                None
            };
            modifiers.note(arg, true)?;
            if let Some(width) = width {
                let fd = parse_int(
                    &stream[index + 1],
                    &format!("{} descriptor", String::from_utf8_lossy(arg)),
                    10,
                    i32::MAX as u32,
                )? as i32;
                descriptors.push((arg.clone(), fd));
                if arg == b"--bind-fd" {
                    hoisted_bind_dests.push(normalise_dest(&stream[index + 2]));
                }
                hoisted.extend_from_slice(&stream[index..index + width]);
                index += width;
                continue;
            }
            match arity(arg) {
                Some(arity) => {
                    let end = (index + 1 + arity).min(stream.len());
                    rest.extend_from_slice(&stream[index..end]);
                    index += 1 + arity;
                }
                None => {
                    rest.push(arg.clone());
                    index += 1;
                }
            }
        }
        // Every destination collision with a hoisted
        // --bind-fd refuses, in the rewritten stream
        // and either argv side alike and in either
        // ordering (see the function doc).
        let bound_dests: Vec<Vec<u8>> = mount_dests(&rest)
            .into_iter()
            .chain(mount_dests(argv_before))
            .chain(mount_dests(argv_after))
            .collect();
        // Overlap is component-wise: an ancestor or
        // descendant destination stacks over the hoisted
        // bind in one ordering and under it in the
        // other, so exact equality is not the only
        // collision hoisting would invert.
        fn overlaps(left: &[u8], right: &[u8]) -> bool {
            fn is_prefix(prefix: &[u8], path: &[u8]) -> bool {
                path == prefix
                    || (path.len() > prefix.len()
                        && path.starts_with(prefix)
                        && (prefix.ends_with(b"/") || path[prefix.len()] == b'/'))
            }
            is_prefix(left, right) || is_prefix(right, left)
        }
        for dest in &hoisted_bind_dests {
            if bound_dests.iter().any(|bound| overlaps(dest, bound)) {
                return Err(format!(
                    "--bind-fd destination {:?} ({} bytes) collides with another bind in the argument stream or argv; destination collisions with a hoisted --bind-fd are unsupported, refusing",
                    bounded_preview(dest),
                    dest.len()
                ));
            }
        }
        Ok(StreamSplit {
            hoisted,
            descriptors,
            rest,
        })
    }

    /// The final bwrap argv: hoisted descriptor
    /// options first (bwrap must recognise their
    /// descriptors in argv), then the argv before
    /// `--args` in its original position ahead of the
    /// rewritten stream, then the argv after it.
    fn assemble_argv(
        hoisted: Vec<Vec<u8>>,
        before: Vec<Vec<u8>>,
        args_handle: i32,
        after: Vec<Vec<u8>>,
    ) -> Vec<Vec<u8>> {
        let mut argv = hoisted;
        argv.extend(before);
        argv.push(b"--args".to_vec());
        argv.push(args_handle.to_string().into_bytes());
        argv.extend(after);
        argv
    }

    pub(super) fn main(argv: Vec<Vec<u8>>) -> Result<i32, String> {
        // Snapshot before opening anything: only these
        // caller descriptors are the supervisor's to
        // release after spawn.
        let inherited = inherited_fds();
        let mut args_fd: Option<i32> = None;
        // Argv either side of `--args`, kept apart so
        // the stream keeps its position between them:
        // options before `--args` precede the stream
        // (modifier adjacency, mount stacking and
        // share/unshare order all read that way), and
        // only the hoisted descriptor options jump
        // ahead of both.
        let mut before: Vec<Vec<u8>> = Vec::new();
        let mut after: Vec<Vec<u8>> = Vec::new();
        let mut index = 0;
        while index < argv.len() {
            let arg = &argv[index];
            if arg == b"--args" {
                if args_fd.is_some() {
                    return Err("multiple --args descriptors".to_owned());
                }
                let Some(value) = argv.get(index + 1) else {
                    return Err("--args needs a descriptor".to_owned());
                };
                args_fd = Some(parse_int(value, "--args descriptor", 10, i32::MAX as u32)? as i32);
                index += 2;
                continue;
            }
            let rest = if args_fd.is_some() {
                &mut after
            } else {
                &mut before
            };
            if arg == b"--" {
                rest.extend_from_slice(&argv[index..]);
                break;
            }
            let Some(arity) = arity(arg) else {
                // Unknown shape: pass everything as found,
                // unless a top-level `--args` follows
                // before `--`: the unknown option's arity
                // is unmodelled, so the pair could be its
                // argument or the command stream, and
                // filtering it as a nested stream would
                // silently drop the supplied command.
                // Refuse the ambiguous invocation naming
                // the option instead.
                if argv[index + 1..]
                    .iter()
                    .take_while(|token| token.as_slice() != b"--")
                    .any(|token| token.as_slice() == b"--args")
                {
                    return Err(format!(
                        "unmodelled bwrap option {:?} before --args; \
                         refusing an ambiguous invocation",
                        bounded_preview(arg)
                    ));
                }
                note(format!(
                    "unmodelled bwrap option {:?} passed through as found",
                    bounded_preview(arg)
                ));
                rest.extend_from_slice(&argv[index..]);
                break;
            };
            if arity > 0 && index + arity >= argv.len() {
                rest.extend_from_slice(&argv[index..]);
                break;
            }
            rest.extend_from_slice(&argv[index..index + 1 + arity]);
            index += 1 + arity;
        }
        let before = filtered(&before);
        let after = filtered(&after);
        let Some(args_fd) = args_fd else {
            return exec_real(&before, &[], None, &inherited);
        };
        // Read the NUL-separated args stream.
        let mut data = Vec::new();
        {
            let mut file = std::fs::File::open(format!("/proc/self/fd/{args_fd}"))
                .map_err(|error| format!("--args descriptor cannot be read: {error}"))?;
            file.read_to_end(&mut data)
                .map_err(|error| format!("--args descriptor cannot be read: {error}"))?;
        }
        let stream_args: Vec<Vec<u8>> = if data.is_empty() {
            Vec::new()
        } else if data.ends_with(&[0]) {
            data[..data.len() - 1]
                .split(|byte| *byte == 0)
                .map(<[u8]>::to_vec)
                .collect()
        } else {
            data.split(|byte| *byte == 0).map(<[u8]>::to_vec).collect()
        };
        let stream = filtered(&stream_args);
        let StreamSplit {
            hoisted,
            descriptors,
            rest: stream,
        } = hoist_stream_fd_options(&stream, &before, &after)?;
        // A hoisted descriptor must be open now: a closed
        // number could be reused by the rewritten --args
        // duplicate below, binding the args stream itself
        // instead of refusing.
        for (option, fd) in &descriptors {
            if std::fs::metadata(format!("/proc/self/fd/{fd}")).is_err() {
                return Err(format!(
                    "{} descriptor {fd} is not open; refusing",
                    String::from_utf8_lossy(option)
                ));
            }
        }
        let _die_with_parent = has_option(&before, b"--die-with-parent")
            || has_option(&after, b"--die-with-parent")
            || has_option(&stream, b"--die-with-parent");

        // Materialise fd payloads in a private directory.
        let mut private_dir: Option<PathBuf> = None;
        let mut created: Vec<PathBuf> = Vec::new();
        let mut materialised: Vec<Vec<u8>> = Vec::new();
        let mut previous_option: Option<Vec<u8>> = None;
        let mut index = 0;
        let result = (|| -> Result<Vec<Vec<u8>>, String> {
            while index < stream.len() {
                let arg = &stream[index];
                if arg == b"--" {
                    materialised.extend_from_slice(&stream[index..]);
                    break;
                }
                if FD_OPTIONS.contains(&arg.as_slice()) && index + 2 < stream.len() {
                    let fd = parse_int(
                        &stream[index + 1],
                        &format!("{} descriptor", String::from_utf8_lossy(arg)),
                        10,
                        i32::MAX as u32,
                    )? as i32;
                    let dest = stream[index + 2].clone();
                    let info =
                        std::fs::metadata(format!("/proc/self/fd/{fd}")).map_err(|error| {
                            format!(
                                "{} descriptor cannot be read: {error}",
                                String::from_utf8_lossy(arg)
                            )
                        })?;
                    if !info.is_file() {
                        return Err(format!(
                            "{} descriptor is not a regular file",
                            String::from_utf8_lossy(arg)
                        ));
                    }
                    let mut mode: Option<u32> = None;
                    if previous_option.as_deref() == Some(b"--perms".as_slice())
                        && materialised.len() >= 2
                        && materialised[materialised.len() - 2] == b"--perms"
                    {
                        mode = Some(parse_int(
                            &materialised[materialised.len() - 1],
                            "--perms mode",
                            8,
                            0o7777,
                        )?);
                    }
                    if private_dir.is_none() {
                        // Exclusive private directory: a
                        // planted symlink at a guessed name
                        // is never followed or reused.
                        let dir = buildcrab_core::exclusive_temp_dir(
                            &std::env::temp_dir(),
                            "bwrap-private",
                        )
                        .map_err(|error| format!("cannot materialise arguments: {error}"))?;
                        private_dir = Some(dir);
                    }
                    let dir = private_dir.clone().expect("created above");
                    // Exclusive private payload file at
                    // mode 0600, widened only where the
                    // bind shape below declares it.
                    let (path, mut target) =
                        buildcrab_core::exclusive_temp_file(&dir, "bwrap-data")
                            .map_err(|error| format!("cannot materialise arguments: {error}"))?;
                    created.push(path.clone());
                    {
                        let mut source = std::fs::File::open(format!("/proc/self/fd/{fd}"))
                            .map_err(|error| {
                                format!(
                                    "{} descriptor cannot be read: {error}",
                                    String::from_utf8_lossy(arg)
                                )
                            })?;
                        std::io::copy(&mut source, &mut target).map_err(|error| {
                            format!(
                                "{} descriptor cannot be read: {error}",
                                String::from_utf8_lossy(arg)
                            )
                        })?;
                    }
                    drop(target);
                    let bind: &[u8] = if arg.starts_with(b"--ro-") || arg == b"--file" {
                        b"--ro-bind"
                    } else {
                        b"--bind"
                    };
                    if let Some(mode) = mode {
                        let mode = if arg == b"--file" {
                            mode & !0o222
                        } else {
                            mode
                        };
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                            .map_err(|error| format!("cannot materialise arguments: {error}"))?;
                        materialised.truncate(materialised.len() - 2);
                    } else if arg == b"--ro-bind-fd" {
                        std::fs::set_permissions(
                            &path,
                            std::fs::Permissions::from_mode(info.permissions().mode() & 0o7777),
                        )
                        .map_err(|error| format!("cannot materialise arguments: {error}"))?;
                    } else if arg != b"--bind-data" {
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
                            .map_err(|error| format!("cannot materialise arguments: {error}"))?;
                    }
                    materialised.push(bind.to_vec());
                    materialised.push(path.as_os_str().as_encoded_bytes().to_vec());
                    materialised.push(dest);
                    previous_option = Some(arg.clone());
                    index += 3;
                    continue;
                }
                previous_option = Some(arg.clone());
                let Some(arity) = arity(arg) else {
                    // Unknown arity: copy one token and
                    // keep scanning, so a later fd payload
                    // option still materialises instead of
                    // reaching bwrap with a closed fd.
                    materialised.push(arg.clone());
                    index += 1;
                    continue;
                };
                let end = (index + 1 + arity).min(stream.len());
                materialised.extend_from_slice(&stream[index..end]);
                index += 1 + arity;
            }
            Ok(materialised)
        })();
        // Scope guard from materialisation to exec
        // handoff: every error creating, writing,
        // seeking, or duplicating the args file removes
        // the payloads, the private directory, and the
        // named args file.
        struct MaterialisedGuard {
            created: Vec<std::path::PathBuf>,
            private_dir: Option<std::path::PathBuf>,
            args_path: Option<std::path::PathBuf>,
        }
        impl Drop for MaterialisedGuard {
            fn drop(&mut self) {
                for path in &self.created {
                    let _ = std::fs::remove_file(path);
                }
                if let Some(path) = &self.args_path {
                    let _ = std::fs::remove_file(path);
                }
                if let Some(dir) = &self.private_dir {
                    let _ = std::fs::remove_dir(dir);
                }
            }
        }
        let mut guard = MaterialisedGuard {
            created,
            private_dir,
            args_path: None,
        };
        let stream = result?;
        // Rewrite the args stream on a fresh exclusive
        // private descriptor; the name unlinks before
        // exec so no other process can open it by path.
        let (args_path, mut args_file) =
            buildcrab_core::exclusive_temp_file(&std::env::temp_dir(), "bwrap-args")
                .map_err(|error| format!("cannot materialise arguments: {error}"))?;
        guard.args_path = Some(args_path.clone());
        if !stream.is_empty() {
            let mut bytes = Vec::new();
            for arg in &stream {
                bytes.extend_from_slice(arg);
                bytes.push(0);
            }
            args_file
                .write_all(&bytes)
                .map_err(|error| format!("cannot materialise arguments: {error}"))?;
        }
        args_file
            .seek(std::io::SeekFrom::Start(0))
            .map_err(|error| format!("cannot materialise arguments: {error}"))?;
        let _ = std::fs::remove_file(&args_path);
        // rustix dup does not set close-on-exec, so the
        // descriptor survives into the real bwrap; the
        // original file handle closes here.
        let dup = rustix::io::dup(&args_file)
            .map_err(|error| format!("cannot materialise arguments: {error}"))?;
        let handle = dup.as_raw_fd();
        std::mem::forget(dup);
        // The original closes here: the inherited
        // snapshot predates `args_file`, so the
        // supervisor never collects this handle for
        // raw release; only the duplicate above needs
        // to survive into bwrap.
        drop(args_file);
        let argv = assemble_argv(hoisted, before, handle, after);
        exec_real(
            &argv,
            &guard.created,
            guard.private_dir.as_ref(),
            &inherited,
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn args(list: &[&str]) -> Vec<Vec<u8>> {
            list.iter().map(|arg| arg.as_bytes().to_vec()).collect()
        }

        #[test]
        fn filter_drops_userns_and_expands_unshare_all() {
            assert_eq!(
                filtered(&args(&[
                    "--unshare-user",
                    "--uid",
                    "1000",
                    "--gid",
                    "1000",
                    "--disable-userns",
                    "--unshare-all",
                    "--share-net",
                    "--ro-bind",
                    "/a",
                    "/b",
                    "--setenv",
                    "NAME",
                    "--unshare-user",
                    "--",
                    "cmd",
                    "--unshare-user",
                ])),
                args(&[
                    "--unshare-ipc",
                    "--unshare-pid",
                    "--unshare-net",
                    "--unshare-uts",
                    "--unshare-cgroup-try",
                    "--share-net",
                    "--ro-bind",
                    "/a",
                    "/b",
                    "--setenv",
                    "NAME",
                    "--unshare-user",
                    "--",
                    "cmd",
                    "--unshare-user",
                ])
            );
        }

        #[test]
        fn filter_overlay_arities_keep_following_option() {
            // bwrap --help: --overlay takes three
            // arguments, --tmp-overlay/--ro-overlay one
            // each; the option immediately following each
            // must stay in option position (a dropped
            // user-namespace option proves the scan
            // reached it as an option, not an argument).
            for (option, operands) in [
                ("--overlay", vec!["rwsrc", "workdir", "dest"]),
                ("--tmp-overlay", vec!["dest"]),
                ("--ro-overlay", vec!["dest"]),
            ] {
                let mut input = vec![option];
                input.extend(operands.iter().copied());
                input.extend(["--unshare-user", "--ro-bind", "/a", "/b"]);
                let mut expected = vec![option];
                expected.extend(operands.iter().copied());
                expected.extend(["--ro-bind", "/a", "/b"]);
                assert_eq!(filtered(&args(&input)), args(&expected), "{option}");
            }
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn supervisor_release_delivers_eof_while_child_runs() {
            use std::io::Read as _;
            use std::os::unix::io::AsRawFd as _;
            let (mut reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
            let writer_fd = writer.as_raw_fd();
            std::mem::forget(writer);
            let mut child = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let (sender, receiver) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut byte = [0u8; 1];
                let _ = sender.send(reader.read(&mut byte));
            });
            // Release exactly as the supervisor does
            // after spawn, without waiting first.
            release_fds(&[writer_fd]);
            let read = receiver
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("EOF arrives while the child is still running")
                .unwrap();
            assert_eq!(read, 0, "EOF, not data");
            assert!(
                child.try_wait().unwrap().is_none(),
                "child still running at EOF"
            );
            child.kill().unwrap();
            let _ = child.wait();
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn inherited_fds_exclude_the_enumeration_descriptor() {
            use std::os::unix::io::AsRawFd as _;
            let known = std::fs::File::open("/dev/null").unwrap();
            let known_fd = known.as_raw_fd();
            let dir = std::fs::File::open("/proc/self/fd").unwrap();
            let dir_fd = dir.as_raw_fd();
            let fds = inherited_fds_from(dir, &[]);
            assert!(fds.contains(&known_fd), "known fd listed: {fds:?}");
            assert!(!fds.contains(&dir_fd), "enumeration fd excluded: {fds:?}");
            // A Rust-owned descriptor named in the
            // exclusion list never reaches the release
            // list, so its owner's drop is the only
            // close.
            let dir = std::fs::File::open("/proc/self/fd").unwrap();
            let fds = inherited_fds_from(dir, &[known_fd]);
            assert!(!fds.contains(&known_fd), "owned fd excluded: {fds:?}");
            // A descriptor the shim itself opens never
            // reaches the release list: named in the
            // exclusion list it is absent from the
            // snapshot while both are live, so the
            // supervisor can never raw-close it. The
            // entry snapshot in `main` predates every
            // shim-created descriptor by call order;
            // that half is not asserted by number here,
            // because this test process is shared with
            // parallel tests whose closing descriptor
            // frees its number for the next open to
            // reuse, and a reused number in an earlier
            // snapshot proves nothing about the new
            // descriptor.
            let created = std::fs::File::open("/dev/null").unwrap();
            let created_fd = created.as_raw_fd();
            let dir = std::fs::File::open("/proc/self/fd").unwrap();
            let snapshot = inherited_fds_from(dir, &[created_fd]);
            assert!(
                !snapshot.contains(&created_fd),
                "shim-created fd in snapshot: {snapshot:?}"
            );
            assert!(
                snapshot.contains(&known_fd),
                "known fd still listed beside the exclusion: {snapshot:?}"
            );
            drop(created);
            drop(known);
        }

        #[test]
        fn unknown_option_before_args_refuses_ambiguous() {
            // The unmodelled option's arity is unknown, so
            // the following --args pair could be its
            // argument or the command stream: refuse
            // instead of dropping the stream as nested.
            let error = main(args(&["--frobnicate", "x", "--args", "5", "--", "cmd"])).unwrap_err();
            assert!(error.contains("--frobnicate"), "{error}");
            assert!(error.contains("ambiguous"), "{error}");
        }

        #[test]
        fn parse_int_diagnostic_bounds_the_token() {
            let long = vec![b'9'; 4096];
            let error = parse_int(&long, "--args descriptor", 10, i32::MAX as u32).unwrap_err();
            assert!(error.contains("4096 bytes"), "{error}");
            assert!(error.len() < 128, "diagnostic unbounded: {}", error.len());
        }

        #[test]
        fn parse_int_diagnostic_preview_is_char_boundary_safe() {
            // Byte 32 falls inside the 3-byte euro sign:
            // a byte-slice preview panics instead of
            // returning the named out-of-range error.
            let token = format!("{}\u{20ac}", "9".repeat(31));
            assert_eq!(token.len(), 34);
            let error =
                parse_int(token.as_bytes(), "--args descriptor", 10, i32::MAX as u32).unwrap_err();
            assert!(error.contains("34 bytes"), "{error}");
            assert!(error.len() < 128, "diagnostic unbounded: {}", error.len());
        }

        #[test]
        fn hoist_moves_live_descriptor_options_out_of_stream() {
            let StreamSplit {
                hoisted,
                descriptors,
                rest,
            } = hoist_stream_fd_options(
                &args(&[
                    "--ro-bind",
                    "/a",
                    "/b",
                    "--sync-fd",
                    "7",
                    "--bind-fd",
                    "8",
                    "/dest",
                    "--seccomp",
                    "9",
                    "--info-fd",
                    "10",
                    "--json-status-fd",
                    "11",
                    "--block-fd",
                    "12",
                    "--pidns",
                    "13",
                    "--add-seccomp-fd",
                    "14",
                    "--",
                    "cmd",
                    "--sync-fd",
                    "99",
                ]),
                &[],
                &[],
            )
            .unwrap();
            assert_eq!(
                hoisted,
                args(&[
                    "--sync-fd",
                    "7",
                    "--bind-fd",
                    "8",
                    "/dest",
                    "--seccomp",
                    "9",
                    "--info-fd",
                    "10",
                    "--json-status-fd",
                    "11",
                    "--block-fd",
                    "12",
                    "--pidns",
                    "13",
                    "--add-seccomp-fd",
                    "14",
                ])
            );
            assert_eq!(
                rest,
                args(&["--ro-bind", "/a", "/b", "--", "cmd", "--sync-fd", "99"])
            );
            // The parsed descriptors ride along, in order,
            // so validation never re-parses the tokens.
            assert_eq!(
                descriptors,
                vec![
                    (b"--sync-fd".to_vec(), 7),
                    (b"--bind-fd".to_vec(), 8),
                    (b"--seccomp".to_vec(), 9),
                    (b"--info-fd".to_vec(), 10),
                    (b"--json-status-fd".to_vec(), 11),
                    (b"--block-fd".to_vec(), 12),
                    (b"--pidns".to_vec(), 13),
                    (b"--add-seccomp-fd".to_vec(), 14),
                ]
            );
            // A malformed descriptor refuses.
            assert!(hoist_stream_fd_options(&args(&["--sync-fd", "x"]), &[], &[]).is_err());
            // A stream bind over a hoisted --bind-fd
            // destination refuses as a collision.
            assert!(
                hoist_stream_fd_options(
                    &args(&["--ro-bind", "/a", "/dest", "--bind-fd", "8", "/dest",]),
                    &[],
                    &[]
                )
                .is_err()
            );
            assert!(
                hoist_stream_fd_options(
                    &args(&["--bind-fd", "8", "/dest", "--ro-bind", "/a", "/other",]),
                    &[],
                    &[]
                )
                .is_ok()
            );
            // A stream bind after the --bind-fd over the
            // same destination keeps its relative order
            // after hoisting, yet still refuses: every
            // destination collision is unsupported, and
            // the refusal reports the collision, never a
            // claimed order inversion.
            let error = hoist_stream_fd_options(
                &args(&["--bind-fd", "8", "/dest", "--ro-bind", "/a", "/dest"]),
                &[],
                &[],
            )
            .unwrap_err();
            assert!(error.contains("collid"), "{error}");
            assert!(!error.contains("invert"), "{error}");
            // Arity-1 mounts and --overlay carry the
            // destination elsewhere; spelling variants
            // of one destination still collide.
            for stream in [
                vec!["--tmpfs", "/dest", "--bind-fd", "8", "/dest"],
                vec!["--dir", "/dest/", "--bind-fd", "8", "/dest"],
                vec!["--proc", "/./dest", "--bind-fd", "8", "/dest"],
                vec![
                    "--overlay",
                    "upper",
                    "work",
                    "/dest",
                    "--bind-fd",
                    "8",
                    "/dest",
                ],
            ] {
                assert!(
                    hoist_stream_fd_options(&args(&stream), &[], &[]).is_err(),
                    "{stream:?}"
                );
            }
            // A bind in the argv after --args over a
            // hoisted --bind-fd destination refuses too:
            // it emits after the hoisted options.
            assert!(
                hoist_stream_fd_options(
                    &args(&["--bind-fd", "8", "/dest"]),
                    &[],
                    &args(&["--ro-bind", "/a", "/dest"]),
                )
                .is_err()
            );
            assert!(
                hoist_stream_fd_options(
                    &args(&["--bind-fd", "8", "/dest"]),
                    &[],
                    &args(&["--ro-bind", "/a", "/other"]),
                )
                .is_ok()
            );
            // An argv --bind-fd over the same
            // destination collides the same way.
            assert!(
                hoist_stream_fd_options(
                    &args(&["--bind-fd", "8", "/dest"]),
                    &[],
                    &args(&["--bind-fd", "9", "/dest"]),
                )
                .is_err()
            );
            // An option argument that spells a descriptor
            // option is an argument, not an option.
            let StreamSplit { hoisted, rest, .. } =
                hoist_stream_fd_options(&args(&["--setenv", "NAME", "--sync-fd"]), &[], &[])
                    .unwrap();
            assert!(hoisted.is_empty());
            assert_eq!(rest, args(&["--setenv", "NAME", "--sync-fd"]));
        }

        #[test]
        fn hoisted_bind_fd_overlapping_destinations_refuse() {
            // Ancestor and descendant destinations stack
            // over the hoisted bind in stream order;
            // hoisting would invert that, so both refuse,
            // as does a modifier detached from its
            // hoisted bind.
            for stream in [
                args(&["--ro-bind", "/host", "/dest", "--bind-fd", "8", "/dest/sub"]),
                args(&["--ro-bind", "/host", "/dest/sub", "--bind-fd", "8", "/dest"]),
                args(&["--perms", "0700", "--bind-fd", "8", "/dest"]),
            ] {
                assert!(
                    hoist_stream_fd_options(&stream, &[], &[]).is_err(),
                    "{stream:?}"
                );
            }
            // A sibling destination does not overlap.
            assert!(
                hoist_stream_fd_options(
                    &args(&["--ro-bind", "/host", "/dest2", "--bind-fd", "8", "/dest"]),
                    &[],
                    &[],
                )
                .is_ok()
            );
        }

        #[test]
        fn modifier_before_args_refuses_hoisted_stream_head() {
            // The split form of the in-stream guard:
            // `--perms 0700 --args N` with a stream
            // starting `--bind-fd 8 /dest` detaches the
            // modifier exactly as the in-stream sequence
            // does, because the bind hoists ahead of the
            // argv the modifier sits in. The other
            // next-operation modifiers (`--size`,
            // `--overlay-src`) detach the same way, in
            // the stream and across the boundary alike.
            for (before, stream) in [
                (
                    args(&["--perms", "0700"]),
                    args(&["--bind-fd", "8", "/dest"]),
                ),
                (args(&["--perms", "0700"]), args(&["--sync-fd", "8"])),
                (
                    args(&["--size", "1048576"]),
                    args(&["--bind-fd", "8", "/dest"]),
                ),
                (
                    args(&["--overlay-src", "/lower"]),
                    args(&["--bind-fd", "8", "/dest"]),
                ),
                // A modifier chain split across the
                // boundary still ends in a modifier.
                (
                    args(&["--perms", "0700", "--size", "1048576"]),
                    args(&["--bind-fd", "8", "/dest"]),
                ),
                (
                    args(&["--size", "1048576"]),
                    args(&["--perms", "0700", "--bind-fd", "8", "/dest"]),
                ),
            ] {
                let error = hoist_stream_fd_options(&stream, &before, &[]).unwrap_err();
                assert!(error.contains("hoisted"), "{error}");
            }
            // In-stream, the same modifiers before a
            // hoisted option refuse, not only --perms.
            for stream in [
                args(&["--size", "1048576", "--bind-fd", "8", "/dest"]),
                args(&["--overlay-src", "/lower", "--sync-fd", "8"]),
                args(&[
                    "--perms",
                    "0700",
                    "--size",
                    "1048576",
                    "--bind-fd",
                    "8",
                    "/dest",
                ]),
            ] {
                assert!(
                    hoist_stream_fd_options(&stream, &[], &[]).is_err(),
                    "{stream:?}"
                );
            }
            // A modifier whose operation stays in place
            // is untouched: --perms before --args with a
            // plain stream mount keeps its position
            // ahead of the stream, and a value spelling
            // a modifier is not the modifier.
            assert!(
                hoist_stream_fd_options(
                    &args(&["--dir", "/dest"]),
                    &args(&["--perms", "0700"]),
                    &[],
                )
                .is_ok()
            );
            assert!(
                hoist_stream_fd_options(
                    &args(&["--bind-fd", "8", "/dest"]),
                    &args(&["--setenv", "NAME", "--perms"]),
                    &[],
                )
                .is_ok()
            );
            // --perms split from a materialised stream
            // option refuses instead of losing the mode:
            // the materialised bind cannot carry it.
            for stream in [
                args(&["--file", "8", "/dest"]),
                args(&["--bind-data", "8", "/dest"]),
                args(&["--ro-bind-data", "8", "/dest"]),
                args(&["--ro-bind-fd", "8", "/dest"]),
            ] {
                let error =
                    hoist_stream_fd_options(&stream, &args(&["--perms", "0700"]), &[]).unwrap_err();
                assert!(error.contains("materialised"), "{error}");
            }
        }

        #[test]
        fn pending_modifier_sticks_across_non_operation_options() {
            // bwrap keeps a next-operation modifier
            // pending across flags and settings until
            // the next operation, so a non-operation
            // option between the modifier and a hoisted
            // or materialised stream option detaches
            // it exactly as adjacency does: in the argv
            // before --args, across the boundary, and
            // in the stream alike. --unshare-all counts
            // as the flags it expands to.
            for (before, stream) in [
                (
                    args(&["--perms", "0700", "--die-with-parent"]),
                    args(&["--bind-fd", "8", "/dest"]),
                ),
                (
                    filtered(&args(&["--perms", "0700", "--unshare-all"])),
                    args(&["--bind-fd", "8", "/dest"]),
                ),
                (
                    args(&["--perms", "0700"]),
                    args(&["--die-with-parent", "--bind-fd", "8", "/dest"]),
                ),
                (
                    args(&[]),
                    args(&[
                        "--perms",
                        "0700",
                        "--die-with-parent",
                        "--bind-fd",
                        "8",
                        "/dest",
                    ]),
                ),
                (
                    args(&["--size", "1048576", "--new-session"]),
                    args(&["--bind-fd", "8", "/dest"]),
                ),
                (
                    args(&[]),
                    args(&["--overlay-src", "/lower", "--clearenv", "--sync-fd", "8"]),
                ),
                (
                    args(&[]),
                    args(&[
                        "--perms",
                        "0700",
                        "--setenv",
                        "NAME",
                        "VALUE",
                        "--bind-fd",
                        "8",
                        "/dest",
                    ]),
                ),
                // A modifier chain with a flag after it
                // is still pending at the hoisted option.
                (
                    args(&["--perms", "0700", "--size", "1048576", "--die-with-parent"]),
                    args(&["--bind-fd", "8", "/dest"]),
                ),
                // An unmodelled option is not known to
                // consume the modifier: pending sticks
                // across it rather than guessing.
                (
                    args(&[]),
                    args(&["--perms", "0700", "--frobnicate", "--bind-fd", "8", "/dest"]),
                ),
            ] {
                let error = hoist_stream_fd_options(&stream, &before, &[]).unwrap_err();
                assert!(error.contains("hoisted"), "{error}");
            }
            // The same shapes split --perms from a
            // materialised option, whose bind cannot
            // carry the mode.
            for (before, stream) in [
                (
                    args(&["--perms", "0700", "--die-with-parent"]),
                    args(&["--file", "8", "/dest"]),
                ),
                (
                    filtered(&args(&["--perms", "0700", "--unshare-all"])),
                    args(&["--bind-data", "8", "/dest"]),
                ),
                (
                    args(&["--perms", "0700"]),
                    args(&["--die-with-parent", "--file", "8", "/dest"]),
                ),
                (
                    args(&[]),
                    args(&[
                        "--perms",
                        "0700",
                        "--die-with-parent",
                        "--file",
                        "8",
                        "/dest",
                    ]),
                ),
                // An earlier modifier still pending
                // beside an adjacent in-stream --perms
                // would be left before the bind when
                // materialisation truncates only the
                // adjacent pair.
                (
                    args(&["--perms", "0700"]),
                    args(&["--perms", "0600", "--file", "8", "/dest"]),
                ),
                (
                    args(&[]),
                    args(&[
                        "--size", "1048576", "--perms", "0600", "--file", "8", "/dest",
                    ]),
                ),
                (
                    args(&[]),
                    args(&["--perms", "0700", "--perms", "0600", "--file", "8", "/dest"]),
                ),
            ] {
                let error = hoist_stream_fd_options(&stream, &before, &[]).unwrap_err();
                assert!(error.contains("materialised"), "{error}");
            }
            // An intervening operation consumes the
            // modifier and stays allowed, on either
            // side of the boundary and in the stream;
            // a flag before that operation changes
            // nothing. An in-stream --perms immediately
            // before a materialised option is carried
            // on the copied file, as before.
            for (before, stream) in [
                (
                    args(&["--perms", "0700"]),
                    args(&["--ro-bind", "/a", "/b", "--bind-fd", "8", "/dest"]),
                ),
                (
                    args(&["--perms", "0700", "--dir", "/x"]),
                    args(&["--bind-fd", "8", "/dest"]),
                ),
                (
                    args(&[]),
                    args(&["--perms", "0700", "--dir", "/x", "--bind-fd", "8", "/dest"]),
                ),
                (
                    args(&["--perms", "0700"]),
                    args(&["--die-with-parent", "--dir", "/dest"]),
                ),
                (
                    args(&[]),
                    args(&["--perms", "0700", "--file", "8", "/dest"]),
                ),
                (
                    args(&["--perms", "0700"]),
                    args(&["--ro-bind", "/a", "/b", "--file", "8", "/dest"]),
                ),
            ] {
                assert!(
                    hoist_stream_fd_options(&stream, &before, &[]).is_ok(),
                    "before={before:?} stream={stream:?}"
                );
            }
        }

        #[test]
        fn final_argv_keeps_before_args_position() {
            // An accepted --perms before --args with a
            // non-hoisted stream reaches bwrap ahead of
            // --args, modifying the stream's first
            // operation; only hoisted options jump
            // ahead of it.
            let split = hoist_stream_fd_options(
                &args(&["--dir", "/dest"]),
                &args(&["--perms", "0700"]),
                &args(&["--", "cmd"]),
            )
            .unwrap();
            assert_eq!(split.rest, args(&["--dir", "/dest"]));
            assert_eq!(
                assemble_argv(
                    split.hoisted,
                    args(&["--perms", "0700"]),
                    9,
                    args(&["--", "cmd"]),
                ),
                args(&["--perms", "0700", "--args", "9", "--", "cmd"])
            );
            let split = hoist_stream_fd_options(
                &args(&["--bind-fd", "8", "/dest"]),
                &args(&["--perms", "0700", "--dir", "/x"]),
                &args(&["--", "cmd"]),
            )
            .unwrap();
            assert_eq!(
                assemble_argv(
                    split.hoisted,
                    args(&["--perms", "0700", "--dir", "/x"]),
                    9,
                    args(&["--", "cmd"]),
                ),
                args(&[
                    "--bind-fd",
                    "8",
                    "/dest",
                    "--perms",
                    "0700",
                    "--dir",
                    "/x",
                    "--args",
                    "9",
                    "--",
                    "cmd",
                ])
            );
        }

        #[test]
        fn collision_diagnostic_bounds_the_destination() {
            // A long colliding destination produces a
            // bounded refusal naming its start and size,
            // never the whole path on stderr.
            let dest = format!("/{}", "a".repeat(4096));
            let error = hoist_stream_fd_options(
                &args(&["--bind-fd", "8", &dest, "--ro-bind", "/host", &dest]),
                &[],
                &[],
            )
            .unwrap_err();
            assert!(error.contains("collid"), "{error}");
            assert!(error.contains("4097 bytes"), "{error}");
            assert!(!error.contains(&"a".repeat(64)), "{error}");
            assert!(error.len() < 256, "diagnostic unbounded: {}", error.len());
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn closed_hoisted_descriptor_refuses_before_exec() {
            // A well-formed but closed descriptor number
            // refuses at validation, before the rewritten
            // --args duplicate could reuse the number.
            use std::io::{Seek, Write};
            use std::os::unix::io::AsRawFd;
            let mut stream_file = tempfile::tempfile().unwrap();
            stream_file
                .write_all(b"--sync-fd\09999\0--\0cmd\0")
                .unwrap();
            stream_file.seek(std::io::SeekFrom::Start(0)).unwrap();
            let error = main(args(&[
                "--args",
                &stream_file.as_raw_fd().to_string(),
                "--",
                "cmd",
            ]))
            .unwrap_err();
            assert!(
                error.contains("--sync-fd descriptor 9999 is not open"),
                "{error}"
            );
        }

        #[test]
        fn filter_passes_unknown_option_through() {
            assert_eq!(
                filtered(&args(&[
                    "--unshare-user",
                    "--frobnicate",
                    "x",
                    "--unshare-pid"
                ])),
                args(&["--frobnicate", "x", "--unshare-pid"])
            );
        }

        #[test]
        fn filter_drops_userns_anywhere_after_unknown() {
            assert_eq!(
                filtered(&args(&[
                    "--frobnicate",
                    "x",
                    "--unshare-user",
                    "--uid",
                    "1000",
                    "--userns",
                    "3",
                    "--userns2",
                    "4",
                    "--disable-userns",
                    "--args",
                    "5",
                    "--unshare-all",
                    "--",
                    "cmd",
                    "--unshare-user",
                ])),
                args(&[
                    "--frobnicate",
                    "x",
                    "--unshare-ipc",
                    "--unshare-pid",
                    "--unshare-net",
                    "--unshare-uts",
                    "--unshare-cgroup-try",
                    "--",
                    "cmd",
                    "--unshare-user",
                ])
            );
        }

        #[test]
        fn filter_drops_userns_fd_options_in_known_shape() {
            assert_eq!(
                filtered(&args(&["--userns", "3", "--unshare-pid", "--", "cmd"])),
                args(&["--unshare-pid", "--", "cmd"])
            );
        }
    }
}
