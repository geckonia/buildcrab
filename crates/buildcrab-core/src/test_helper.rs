//! Fake identity-drop helper for tests, built as a
//! feature-gated helper binary (`test-helper`, never a default)
//! so the helper protocol is exercised by a Rust program
//! instead of a shell stub: descriptor numbers past 9,
//! NUL-carried environment entries, and refusal reports
//! are all shapes a shell script mangles or cannot spell.
//!
//! The caller launches the helper exactly as production
//! launches the real one:
//! `<token> <uid> <gid> <report-fd> <env-fd> -- <program>`,
//! with a cleared process environment. The mode is the
//! installed file name, since neither argv nor the
//! environment is free to carry it:
//!
//! - a name containing `denial` writes an oversized
//!   refusal report and exits 125;
//! - a name containing `refuse` records argv, process
//!   environment, and carried environment beside itself
//!   (`helper-argv.txt`, `helper-env.txt`,
//!   `helper-carried-env.txt`), writes a refusal report,
//!   and exits 125;
//! - a name containing `launcher` opens the report and
//!   environment files named in argv without close-on-exec
//!   and execs the named helper with the descriptor
//!   protocol; `setgroups-launcher` first takes
//!   supplementary groups 0 and 1234 (rustix has no setter);
//! - a name containing `umask-probe` prints its umask and
//!   creates the file named in argv;
//! - a name containing `probe` prints pid, uid, gid, the
//!   `Groups:` status line, `LD_PRELOAD` and its open
//!   descriptors (`fds:` line);
//! - a name containing `shell-record` prints its argv
//!   and stdin, writes `fake-err` to stderr, and exits
//!   7, for the shell contract's helper handoff;
//! - a name containing `shell-sleep` sleeps, for the
//!   shell timeout kill;
//! - a name containing `shell-exec-refuse` writes a
//!   spawn-kind refusal report and exits 125, for the
//!   shell refusal-kind mapping;
//! - a name containing `sbom` is a stand-in SBOM tool:
//!   marker beside itself, JSON on stdout;
//! - any other name appends its argv and the `MARKER`
//!   value visible in its own environment to
//!   `helper.log` beside itself, applies the carried
//!   environment, and runs the program.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Copy the feature-gated fake helper binary
/// `bin_name` into `dir` under `name`, whose spelling
/// selects the mode. Returns the installed path.
///
/// The source is the fresh artifact a runner built for
/// this test binary and passed through
/// `BUILDCRAB_E2E_FAKE_HELPER_BINARY` (the live e2e
/// runner builds it for the same target and release
/// profile as the test binary, so a clean target
/// cannot miss it or pick up a stale one), else the
/// binary `cargo test` built beside the test binary.
pub fn install_fake_helper(bin_name: &str, dir: &Path, name: &str) -> PathBuf {
    if let Some(passed) = std::env::var_os("BUILDCRAB_E2E_FAKE_HELPER_BINARY") {
        let passed = PathBuf::from(passed);
        if passed.file_stem().is_some_and(|stem| stem == bin_name) {
            assert!(
                passed.is_file(),
                "passed fake helper {} is not a file",
                passed.display()
            );
            return install_fake_helper_from(&passed, dir, name);
        }
    }
    let exe = std::env::current_exe().expect("test binary path");
    // The plain helper binary lands in the profile
    // directory; the test binary's depth below it varies
    // with the Cargo build layout, so search ancestors.
    // Only the profile directory and its examples/
    // subdirectory are searched: a stale same-named
    // binary in deps/, out/ or higher up must not be
    // installed in place of the freshly built helper.
    let profile_dir = exe
        .ancestors()
        .find(|ancestor| {
            matches!(
                ancestor.file_name().and_then(|name| name.to_str()),
                Some("debug" | "release")
            )
        })
        .unwrap_or_else(|| {
            panic!(
                "test binary {} is not under a debug/ or release/ profile directory",
                exe.display()
            )
        });
    let source = [
        profile_dir.join(bin_name),
        profile_dir.join("examples").join(bin_name),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
    .unwrap_or_else(|| {
        // The self dev-dependency enables the feature, but
        // a targeted run (`cargo test -p buildcrab-core
        // --lib`) selects the library tests without
        // building the helper target beside them.
        // The helper is searched in this test binary's
        // own profile directory, so the build command
        // must name that profile: a debug build leaves a
        // release test binary still without its helper.
        let release = if profile_dir
            .file_name()
            .is_some_and(|name| name == "release")
        {
            " --release"
        } else {
            ""
        };
        let build_command = match bin_name {
            "buildcrab-core-fake-exec-helper" => format!(
                "cargo build -p buildcrab-core \
                 --example buildcrab-core-fake-exec-helper \
                 --features test-helper{release}"
            ),
            "buildcrab-fake-exec-helper" => format!(
                "cargo build -p buildcrab \
                 --bin buildcrab-fake-exec-helper \
                 --features test-helper{release}"
            ),
            _ => format!("cargo build --features test-helper{release}"),
        };
        panic!(
            "fake helper {bin_name} not built in {}; \
             build it first: {build_command}",
            profile_dir.display()
        )
    });
    install_fake_helper_from(&source, dir, name)
}

fn install_fake_helper_from(source: &Path, dir: &Path, name: &str) -> PathBuf {
    let installed = dir.join(name);
    std::fs::copy(source, &installed).expect("install fake helper");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755))
        .expect("make fake helper executable");
    installed
}

/// Entry point of the fake helper binaries.
pub fn fake_exec_helper_main() -> i32 {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("fake-exec-helper: {error}");
            125
        }
    }
}

fn fd_path(fd: &str) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        PathBuf::from(format!("/proc/self/fd/{fd}"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        PathBuf::from(format!("/dev/fd/{fd}"))
    }
}

fn read_carried_env(env_fd: &str) -> std::io::Result<Vec<(OsString, OsString)>> {
    let mut bytes = Vec::new();
    std::fs::File::open(fd_path(env_fd))?.read_to_end(&mut bytes)?;
    let mut entries = Vec::new();
    for entry in bytes.split(|byte| *byte == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(eq) = entry.iter().position(|byte| *byte == b'=') else {
            continue;
        };
        use std::os::unix::ffi::OsStringExt;
        entries.push((
            OsString::from_vec(entry[..eq].to_vec()),
            OsString::from_vec(entry[eq + 1..].to_vec()),
        ));
    }
    Ok(entries)
}

fn append_report(report_fd: &str, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .append(true)
        .open(fd_path(report_fd))?
        .write_all(bytes)
}

fn run() -> std::io::Result<i32> {
    let args: Vec<OsString> = std::env::args_os().collect();
    let exe = std::env::current_exe()?;
    let mode = exe
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let beside = exe.parent().unwrap_or(Path::new(".")).to_owned();
    // The setgroups launcher first takes supplementary
    // groups 0 and 1234, which needs the `nix` setter
    // rustix does not expose; it lives here so every fake
    // helper binary shares the one implementation.
    #[cfg(target_os = "linux")]
    if mode.contains("setgroups") {
        nix::unistd::setgroups(&[
            nix::unistd::Gid::from_raw(0),
            nix::unistd::Gid::from_raw(1234),
        ])
        .expect("take supplementary groups for the drop probe");
    }
    if mode.contains("shell-record") {
        let mut stdin = String::new();
        std::io::stdin().read_to_string(&mut stdin)?;
        print!("argv:");
        for arg in &args[1..] {
            print!(" [{}]", arg.to_string_lossy());
        }
        println!();
        print!("stdin:{stdin}");
        eprintln!("fake-err");
        return Ok(7);
    }
    if mode.contains("shell-sleep") {
        std::thread::sleep(std::time::Duration::from_secs(30));
        return Ok(0);
    }
    if mode.contains("launcher") {
        // <report> <env> <helper> <uid> <gid> -- <program>
        let arg = |index: usize| {
            args.get(index)
                .cloned()
                .ok_or_else(|| std::io::Error::other("missing launcher argument"))
        };
        // Opened without close-on-exec: the descriptors
        // survive the exec into the helper, as production
        // callers arrange.
        let report = rustix::fs::open(
            arg(1)?,
            rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::APPEND,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        let env = rustix::fs::open(
            arg(2)?,
            rustix::fs::OFlags::RDONLY,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        if args.get(6).map(|arg| arg.as_os_str()) != Some(std::ffi::OsStr::new("--"))
            || args.len() < 8
        {
            return Err(std::io::Error::other(
                "launcher requires -- before the program",
            ));
        }
        use std::os::unix::io::AsRawFd;
        let mut command = std::process::Command::new(arg(3)?);
        // Production callers clear the helper
        // environment; the launcher matches, so the
        // probe cannot pass on an inherited variable
        // production would never carry.
        command
            .env_clear()
            .arg(crate::image_operation::EXEC_AS_TOKEN)
            .arg(arg(4)?)
            .arg(arg(5)?)
            .arg(report.as_raw_fd().to_string())
            .arg(env.as_raw_fd().to_string())
            .arg("--")
            .args(&args[7..]);
        use std::os::unix::process::CommandExt;
        return Err(command.exec());
    }
    if mode.contains("umask-probe") {
        // Reading the mask clears it; restore before
        // creating so the file carries the declared
        // mask, not the probe's own.
        let mask = rustix::process::umask(rustix::fs::Mode::empty());
        rustix::process::umask(mask);
        println!("{:04o}", mask.bits() & 0o7777);
        if let Some(path) = args.get(1) {
            std::fs::File::create(path)?;
        }
        return Ok(0);
    }
    if mode.contains("probe") {
        println!("{}", std::process::id());
        println!("{}", rustix::process::getuid().as_raw());
        println!("{}", rustix::process::getgid().as_raw());
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        for line in status.lines() {
            if line.starts_with("Groups:") {
                println!("{line}");
            }
        }
        println!(
            "LD_PRELOAD={}",
            std::env::var("LD_PRELOAD").unwrap_or_else(|_| "unset".into())
        );
        // Open descriptors, so a caller can judge the
        // step inherited no handoff files. Enumerate
        // through an opened directory handle and exclude
        // that handle's own number: the listing handle
        // takes the lowest free number, which can be a
        // handoff number the helper closed before
        // launching the step, and counting it would read
        // as inheritance where there is none. No fixed
        // count of sacrificial opens can reserve the
        // closed slots instead, since free gaps below
        // the inherited duplicates take those opens
        // first.
        use std::os::fd::AsRawFd;
        // Enumeration failure propagates: an empty list
        // printed instead would let a caller's negative
        // assertions pass without observing anything.
        let listing = std::fs::File::open(fd_path(""))?;
        let listing_fd = listing.as_raw_fd();
        let dir = rustix::fs::Dir::new(listing).map_err(std::io::Error::from)?;
        let mut fds: Vec<i32> = Vec::new();
        for entry in dir {
            let entry = entry.map_err(std::io::Error::from)?;
            let name = entry.file_name().to_str().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "descriptor directory entry is not UTF-8",
                )
            })?;
            if name == "." || name == ".." {
                continue;
            }
            let fd: i32 = name.parse().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("descriptor directory entry {name:?} is not a descriptor number"),
                )
            })?;
            if fd != listing_fd {
                fds.push(fd);
            }
        }
        fds.sort_unstable();
        println!(
            "fds:{}",
            fds.iter().map(i32::to_string).collect::<Vec<_>>().join(",")
        );
        return Ok(0);
    }
    if mode.contains("sbom") {
        // Stand-in SBOM tool: marker beside itself so the
        // caller can judge it ran, JSON on stdout. This
        // mode is a plain tool, not a helper invocation,
        // so it precedes the descriptor protocol parse.
        std::fs::write(beside.join("sbom-tool-ran"), "ran")?;
        println!("{{\"ok\":true}}");
        return Ok(0);
    }
    // <token> <uid> <gid> <report-fd> <env-fd> -- <program>
    let report_fd = args
        .get(4)
        .and_then(|arg| arg.to_str())
        .ok_or_else(|| std::io::Error::other("missing report descriptor"))?;
    let env_fd = args
        .get(5)
        .and_then(|arg| arg.to_str())
        .ok_or_else(|| std::io::Error::other("missing environment descriptor"))?;

    if mode.contains("shell-exec-refuse") {
        append_report(report_fd, b"spawn\tcannot exec the root shell: probe\n")?;
        return Ok(125);
    }
    if mode.contains("denial") {
        append_report(report_fd, &vec![b'x'; 200_000])?;
        return Ok(125);
    }
    if mode.contains("refuse") {
        let mut argv = String::new();
        for arg in &args[1..] {
            argv.push_str(&arg.to_string_lossy());
            argv.push('\n');
        }
        std::fs::write(beside.join("helper-argv.txt"), argv)?;
        let mut env = String::new();
        for (key, value) in std::env::vars_os() {
            env.push_str(&key.to_string_lossy());
            env.push('=');
            env.push_str(&value.to_string_lossy());
            env.push('\n');
        }
        std::fs::write(beside.join("helper-env.txt"), env)?;
        let mut carried = Vec::new();
        std::fs::File::open(fd_path(env_fd))?.read_to_end(&mut carried)?;
        for byte in &mut carried {
            if *byte == 0 {
                *byte = b'\n';
            }
        }
        std::fs::write(beside.join("helper-carried-env.txt"), carried)?;
        append_report(
            report_fd,
            b"unsupported\tunsupported: setgroups([]) denied probe \xff\n",
        )?;
        return Ok(125);
    }

    // Record-and-run: argv and the environment this
    // process itself sees, then the carried environment
    // applied to the program alone.
    let mut log = String::new();
    for arg in &args[1..] {
        log.push_str(&arg.to_string_lossy());
        log.push('\n');
    }
    log.push_str(&format!(
        "helper-env:{}\n",
        std::env::var("MARKER").unwrap_or_else(|_| "unset".to_owned())
    ));
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(beside.join("helper.log"))?
        .write_all(log.as_bytes())?;
    let separator = args
        .iter()
        .position(|arg| arg == "--")
        .ok_or_else(|| std::io::Error::other("missing -- separator"))?;
    let program = args
        .get(separator + 1)
        .ok_or_else(|| std::io::Error::other("missing program"))?;
    let carried = read_carried_env(env_fd)?;
    // Production closes both inherited handoff
    // descriptors before executing the step, so the
    // step cannot forge a refusal report or read the
    // carried environment; the fake helper matches.
    // The reopened environment handle already dropped
    // inside read_carried_env; these are the original
    // inherited numbers.
    for fd in [report_fd, env_fd] {
        let fd: i32 = fd
            .parse()
            .map_err(|_| std::io::Error::other("malformed handoff descriptor"))?;
        let _ = nix::unistd::close(fd);
    }
    let status = std::process::Command::new(program)
        .args(&args[separator + 2..])
        .env_clear()
        .envs(carried)
        .status()?;
    Ok(status.code().unwrap_or(125))
}
