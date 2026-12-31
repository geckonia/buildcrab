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
//! directory and bind by path instead; `--bind-fd`
//! passes through as found (write-through/directory
//! semantics cannot be copied) and bwrap decides. An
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
        b"--bind-fd",
        b"--file",
    ];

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
            (b"--overlay", 2),
            (b"--tmp-overlay", 2),
            (b"--ro-overlay", 2),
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
                    String::from_utf8_lossy(&arg[..arg.len().min(32)])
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
            // Preview by chars, never a byte slice: byte
            // 32 can fall inside a multibyte char in a
            // caller-supplied token, and slicing there
            // panics instead of returning this error.
            let preview: String = text.chars().take(32).collect();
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

    fn exec_real(
        argv: &[Vec<u8>],
        created: &[PathBuf],
        private_dir: Option<&PathBuf>,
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
        let status = child
            .wait()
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

    pub(super) fn main(argv: Vec<Vec<u8>>) -> Result<i32, String> {
        let mut args_fd: Option<i32> = None;
        let mut rest: Vec<Vec<u8>> = Vec::new();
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
                        String::from_utf8_lossy(&arg[..arg.len().min(32)])
                    ));
                }
                note(format!(
                    "unmodelled bwrap option {:?} passed through as found",
                    String::from_utf8_lossy(&arg[..arg.len().min(32)])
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
        let rest = filtered(&rest);
        let Some(args_fd) = args_fd else {
            return exec_real(&rest, &[], None);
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
        let _die_with_parent =
            has_option(&rest, b"--die-with-parent") || has_option(&stream, b"--die-with-parent");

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
                    if arg == b"--bind-fd" {
                        note("--bind-fd passed through as found; bwrap decides".to_owned());
                        materialised.extend_from_slice(&stream[index..index + 3]);
                        previous_option = Some(arg.clone());
                        index += 3;
                        continue;
                    }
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
        let mut argv: Vec<Vec<u8>> = vec![b"--args".to_vec(), handle.to_string().into_bytes()];
        argv.extend(rest);
        exec_real(&argv, &guard.created, guard.private_dir.as_ref())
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
