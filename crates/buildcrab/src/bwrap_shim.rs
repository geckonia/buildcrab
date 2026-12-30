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
//! payloads materialise to files in a private directory
//! and bind by path instead; `--bind-fd` passes through
//! as found (write-through/directory semantics cannot be
//! copied) and bwrap decides. An option outside the arity
//! table passes the remainder through verbatim, recorded
//! on stderr as a JSON record, rather than refusing:
//! validation is recorded, the sandbox runs as found.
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
    ];
    const DROP_WITH_ARG: &[&[u8]] = &[b"--uid", b"--gid"];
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
            (b"--userns", 1),
            (b"--userns2", 1),
            (b"--pidns", 1),
            (b"--exec-label", 1),
            (b"--file-label", 1),
            (b"--argv0", 1),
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

    /// Drop/expand the user-namespace options. An unknown
    /// option (or a bare argument before `--`) passes the
    /// remainder through verbatim, recorded.
    pub(super) fn filtered(args: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut kept = Vec::new();
        let mut index = 0;
        while index < args.len() {
            let arg = &args[index];
            if arg == b"--" {
                kept.extend_from_slice(&args[index..]);
                break;
            }
            let Some(arity) = arity(arg) else {
                note(format!(
                    "unmodelled bwrap option {:?} passed through as found",
                    String::from_utf8_lossy(&arg[..arg.len().min(32)])
                ));
                kept.extend_from_slice(&args[index..]);
                break;
            };
            if arity > 0 && index + arity >= args.len() {
                note(format!(
                    "{} without argument passed through as found",
                    String::from_utf8_lossy(arg)
                ));
                kept.extend_from_slice(&args[index..]);
                break;
            }
            if arg == b"--unshare-all" {
                kept.extend(UNSHARE_ALL.iter().map(|name| name.to_vec()));
            } else if !DROP.contains(&arg.as_slice()) && !DROP_WITH_ARG.contains(&arg.as_slice()) {
                kept.extend_from_slice(&args[index..index + 1 + arity]);
            }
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
                None => break,
            }
        }
        false
    }

    fn parse_int(value: &[u8], what: &str, radix: u32, maximum: u32) -> Result<u32, String> {
        let text = std::str::from_utf8(value).map_err(|_| format!("{what} is not an integer"))?;
        if text.is_empty() || text.len() > 16 {
            return Err(format!("{what} is out of range: {text:?}"));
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
                // Unknown shape: pass everything as found.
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
                        let dir = std::env::temp_dir()
                            .join(format!("bwrap-private-{}", std::process::id()));
                        std::fs::create_dir_all(&dir)
                            .map_err(|error| format!("cannot materialise arguments: {error}"))?;
                        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                            .map_err(|error| format!("cannot materialise arguments: {error}"))?;
                        private_dir = Some(dir);
                    }
                    let dir = private_dir.clone().expect("created above");
                    let path = dir.join(format!("bwrap-data-{}", created.len()));
                    {
                        let mut source = std::fs::File::open(format!("/proc/self/fd/{fd}"))
                            .map_err(|error| {
                                format!(
                                    "{} descriptor cannot be read: {error}",
                                    String::from_utf8_lossy(arg)
                                )
                            })?;
                        let mut target = std::fs::File::create(&path)
                            .map_err(|error| format!("cannot materialise arguments: {error}"))?;
                        created.push(path.clone());
                        std::io::copy(&mut source, &mut target).map_err(|error| {
                            format!(
                                "{} descriptor cannot be read: {error}",
                                String::from_utf8_lossy(arg)
                            )
                        })?;
                    }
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
                    materialised.extend_from_slice(&stream[index..]);
                    break;
                };
                let end = (index + 1 + arity).min(stream.len());
                materialised.extend_from_slice(&stream[index..end]);
                index += 1 + arity;
            }
            Ok(materialised)
        })();
        let stream = match result {
            Ok(stream) => stream,
            Err(error) => {
                for path in &created {
                    let _ = std::fs::remove_file(path);
                }
                if let Some(dir) = &private_dir {
                    let _ = std::fs::remove_dir(dir);
                }
                return Err(error);
            }
        };
        // Rewrite the args stream on a fresh descriptor.
        let args_path = std::env::temp_dir().join(format!("bwrap-args-{}", std::process::id()));
        let mut args_file = std::fs::File::create(&args_path)
            .map_err(|error| format!("cannot materialise arguments: {error}"))?;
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
        exec_real(&argv, &created, private_dir.as_ref())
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
    }
}
