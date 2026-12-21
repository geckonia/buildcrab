//! In-root step executor for the standalone binary.
//!
//! The caller owns isolation: the engine already runs inside the
//! per-build container or Pod, and the prepared root is a directory
//! in it. Steps run as direct processes with the root as working
//! directory; no shell, no nested container. A step that must run
//! as root or as the build user is refused when the engine process
//! cannot assume that identity, never silently downgraded.
//!
//! Each step runs in its own process group. A timeout kills the
//! whole group, and output readers are joined with a deadline, so
//! a grandchild holding the pipes cannot hang the engine or
//! survive the step unnoticed: reader failures and truncation are
//! recorded in the step output, never discarded silently.
//!
//! Identity: the engine owns the drop, never the container
//! runtime. A step whose identity differs from the engine's
//! (real and effective uid/gid) runs through this binary
//! re-executed as a helper (`--buildcrab-exec-as`), which runs
//! `setgroups([])`, `setgid`, `setuid` through the `nix`
//! library, verifies `getgroups` is empty and real/effective
//! uid/gid are the target, then execs the step program. The
//! standard library's `groups` setter is unstable and
//! `unsafe_code` is forbidden in this workspace, so the helper
//! process is the safe sequence point: step environment reaches
//! it as argv data, applied only after the drop, so no step
//! environment (loader variables included) is ever live in a
//! root helper. Any denied step of the sequence — including a
//! rootless user namespace whose gid_map setup denies
//! `setgroups` — refuses as
//! [`buildcrab_core::install::ExecutorErrorKind::Unsupported`] naming the construct;
//! the step never runs with inherited supplementary groups or
//! a downgraded identity. A step already at the engine's exact
//! identity runs directly and keeps that identity's groups,
//! which are the correct groups for it. Identity switching is
//! Linux-only: on other Unix platforms a differing identity
//! refuses as Unsupported, and on non-Unix platforms every
//! step refuses as Unsupported.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use buildcrab_core::install::{ExecutorError, Step, StepExecutor, StepOutcome};
use buildcrab_core::runner::RunAs;

/// Default build user identity inside the root.
pub const DEFAULT_BUILD_UID: u32 = 399;
/// Default build group identity inside the root.
pub const DEFAULT_BUILD_GID: u32 = 399;

/// Grace for output readers to reach EOF after the step process
/// exits before the process group is killed to release the pipes.
const READER_GRACE: Duration = Duration::from_millis(500);
/// Bound on joining output readers after a kill.
const READER_JOIN_BOUND: Duration = Duration::from_secs(2);

/// Hidden first argv token selecting the identity-drop helper
/// in this binary. Not a caller surface: the OBS-compat parser
/// refuses it as an unknown option in every other position.
pub(crate) const EXEC_AS_TOKEN: &str = "--buildcrab-exec-as";

/// Runs plan steps as processes inside the prepared root.
#[derive(Debug)]
pub struct RootExecutor {
    root: PathBuf,
    home: PathBuf,
    build_uid: u32,
    build_gid: u32,
    /// Engine marker (root-relative path and content) to
    /// replant before the first step when absent: engine
    /// Clean deletes it with the old root content, and the
    /// lifecycle verbs need a marked root during the build.
    /// `None` on surfaces that do not mark roots.
    engine_marker: Option<(PathBuf, String)>,
    /// This binary, re-executed as the identity-drop helper.
    /// Linux-only, like the identity drop itself.
    #[cfg(target_os = "linux")]
    helper: Option<PathBuf>,
}

impl RootExecutor {
    /// Executor over `root`, with `home` as the build user's home
    /// directory and `build_uid`/`build_gid` as its identity.
    pub fn new(root: PathBuf, home: PathBuf, build_uid: u32, build_gid: u32) -> Self {
        RootExecutor {
            root,
            home,
            build_uid,
            build_gid,
            engine_marker: None,
            #[cfg(target_os = "linux")]
            helper: std::env::current_exe().ok(),
        }
    }

    /// Replant the engine marker at `relative` with `content`
    /// before the first step when it is absent.
    pub fn with_engine_marker(mut self, relative: PathBuf, content: String) -> Self {
        self.engine_marker = Some((relative, content));
        self
    }

    /// Best-effort marker replant: a failure leaves the root
    /// unmarked for the lifecycle verbs, exactly as without
    /// the replant, and never fails the build step itself.
    fn replant_engine_marker(&mut self) {
        let Some((relative, content)) = self.engine_marker.take() else {
            return;
        };
        let marker = self.root.join(&relative);
        if marker.exists() {
            return;
        }
        if let Some(parent) = marker.parent() {
            match std::fs::symlink_metadata(parent) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
                Ok(_) => return,
                Err(_) => {
                    if std::fs::create_dir_all(parent).is_err() {
                        return;
                    }
                }
            }
        }
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
            .and_then(|mut file| {
                use std::io::Write;
                file.write_all(content.as_bytes())
            });
    }

    /// Point the identity-drop helper at `helper` instead of
    /// the current executable. Crate-private: production
    /// surfaces always re-execute this binary; tests name the
    /// built binary explicitly.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn with_helper_program(mut self, helper: PathBuf) -> Self {
        self.helper = Some(helper);
        self
    }
}

/// One output reader's result: bytes read, or the read error.
type ReaderResult = Result<Vec<u8>, String>;

fn spawn_reader(pipe: Option<impl Read + Send + 'static>) -> mpsc::Receiver<ReaderResult> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let result = match pipe {
            Some(mut pipe) => {
                let mut buf = Vec::new();
                pipe.read_to_end(&mut buf)
                    .map(|_| buf)
                    .map_err(|error| error.to_string())
            }
            None => Ok(Vec::new()),
        };
        // A dropped receiver means the join bound expired and the
        // truncation was already recorded; nothing else to do.
        let _ = sender.send(result);
    });
    receiver
}

/// Kill the step's whole process group (Unix), falling back to
/// killing the direct child when the group kill is unavailable.
fn kill_step(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        if let Some(pid) = i32::try_from(child.id())
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
    let _ = child.kill();
}

/// Collect one reader's output by `deadline`; a read error or an
/// expired deadline is recorded in the output text.
fn collect_reader(
    receiver: &mpsc::Receiver<ReaderResult>,
    name: &str,
    deadline: Instant,
    output: &mut String,
) -> bool {
    let wait = deadline.saturating_duration_since(Instant::now());
    match receiver.recv_timeout(wait) {
        Ok(Ok(bytes)) => {
            output.push_str(&String::from_utf8_lossy(&bytes));
            true
        }
        Ok(Err(error)) => {
            output.push_str(&format!(
                "\n[buildcrab: reading step {name} failed: {error}]\n"
            ));
            true
        }
        Err(_) => {
            output.push_str(&format!(
                "\n[buildcrab: step {name} output truncated: a process in the \
                 step's group held the pipe past the join bound]\n"
            ));
            false
        }
    }
}

impl StepExecutor for RootExecutor {
    // Non-unix refuses every step below; the execution body is
    // unreachable there by construction.
    #[cfg_attr(not(unix), allow(unreachable_code, unused_variables))]
    fn run_step(
        &mut self,
        step: &Step,
        timeout: Option<Duration>,
    ) -> Result<StepOutcome, ExecutorError> {
        self.replant_engine_marker();
        // The step identity is set unconditionally: assuming an
        // identity the engine cannot take fails the spawn, never
        // silently downgrades the step to the engine identity.
        // The platform refusal comes first, so every step on a
        // platform without identity switching refuses as
        // Unsupported, root-relative or literal.
        let (uid, gid) = match step.run_as {
            RunAs::Root => (0, 0),
            RunAs::BuildUser => (self.build_uid, self.build_gid),
        };
        #[cfg(not(unix))]
        {
            let _ = (uid, gid);
            return Err(ExecutorError::unsupported(format!(
                "unsupported: step {:?} runs as {}; identity switching is not \
                 supported on this platform",
                step.id,
                match step.run_as {
                    RunAs::Root => "root",
                    RunAs::BuildUser => "the build user",
                }
            )));
        }
        // `None` is the root itself, per the core definition
        // every executor shares.
        let workdir = self.root.join(step.effective_workdir().relative());
        // Root-relative argv and environment paths resolve
        // against the prepared root directory: the root as
        // this executor sees it, matching the container
        // executor resolving against its mount point. A root
        // directory that is not expansion-safe, or not
        // absolute, refuses before the step runs, the same
        // refusal an expansion-unsafe mount point gets in the
        // container executor.
        // A non-UTF-8 root directory cannot be rendered into
        // step text; refuse a root-relative step instead of
        // lossy-rewriting the prefix onto a different tree.
        // Literal steps carry no prefix and run unchanged.
        let root_prefix = match self.root.to_str() {
            Some(root) => root.strip_suffix('/').unwrap_or(root),
            None => {
                let carries_root_path = step
                    .command
                    .args()
                    .iter()
                    .chain(step.env.values())
                    .any(|text| text.has_root_path());
                if carries_root_path {
                    return Err(ExecutorError::invocation(format!(
                        "step {:?}: root directory is not valid UTF-8 and \
                         cannot be carried in step text",
                        step.id
                    )));
                }
                ""
            }
        };
        let args = step
            .command
            .resolved_args(root_prefix)
            .map_err(|error| ExecutorError::invocation(format!("step {:?}: {error}", step.id)))?;
        let mut resolved_env = Vec::new();
        for (key, value) in &step.env {
            let resolved = value.resolve_checked(root_prefix).map_err(|error| {
                ExecutorError::invocation(format!("step {:?}: {error}", step.id))
            })?;
            resolved_env.push((key.clone(), resolved));
        }
        // Step environment, applied to the step program only.
        // On the helper path it travels as argv data and is set
        // after the identity drop, never in the helper process.
        let mut env: BTreeMap<OsString, OsString> = BTreeMap::new();
        env.insert(
            "PATH".into(),
            std::env::var_os("PATH").unwrap_or_else(|| {
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
            }),
        );
        // HOME is the build user's home; root steps do not
        // inherit it. A step may still set HOME explicitly.
        if step.run_as == RunAs::BuildUser {
            env.insert("HOME".into(), self.home.clone().into_os_string());
        }
        for (key, value) in resolved_env {
            env.insert(key.into(), value.into());
        }
        // Exact identity (real and effective) runs directly;
        // anything else goes through the drop helper, which
        // clears supplementary groups before assuming it.
        #[cfg(unix)]
        let same_identity = rustix::process::getuid().as_raw() == uid
            && rustix::process::geteuid().as_raw() == uid
            && rustix::process::getgid().as_raw() == gid
            && rustix::process::getegid().as_raw() == gid;
        #[cfg(not(unix))]
        let same_identity = true;
        #[cfg(target_os = "linux")]
        let mut denial_file: Option<tempfile::NamedTempFile> = None;
        let mut command;
        if same_identity {
            command = Command::new(step.command.program());
            command.args(&args).env_clear().envs(&env);
        } else {
            #[cfg(not(target_os = "linux"))]
            {
                return Err(ExecutorError::unsupported(format!(
                    "unsupported: step {:?} runs as {}; identity \
                     switching (setgroups/setgid/setuid) is not supported \
                     on this platform, refusing instead of inheriting \
                     supplementary groups or a downgraded identity",
                    step.id,
                    match step.run_as {
                        RunAs::Root => "root",
                        RunAs::BuildUser => "the build user",
                    }
                )));
            }
            #[cfg(target_os = "linux")]
            {
                let Some(helper) = &self.helper else {
                    return Err(ExecutorError::unsupported(format!(
                        "unsupported: step {:?} runs as {}; the engine \
                         cannot locate its own binary for the setgroups \
                         identity drop, refusing instead of inheriting \
                         supplementary groups",
                        step.id,
                        match step.run_as {
                            RunAs::Root => "root",
                            RunAs::BuildUser => "the build user",
                        }
                    )));
                };
                let denial = tempfile::NamedTempFile::new().map_err(|error| {
                    ExecutorError::other(format!(
                        "cannot create identity-drop report file for step {:?}: {error}",
                        step.id
                    ))
                })?;
                command = Command::new(helper);
                command
                    .arg(EXEC_AS_TOKEN)
                    .arg(uid.to_string())
                    .arg(gid.to_string())
                    .arg(denial.path())
                    .arg(env.len().to_string());
                for (key, value) in &env {
                    let mut entry = key.clone();
                    entry.push("=");
                    entry.push(value);
                    command.arg(entry);
                }
                command.arg("--").arg(step.command.program());
                command.args(&args);
                // No step environment in the helper: it applies the
                // argv-carried environment after dropping identity.
                command.env_clear();
                denial_file = Some(denial);
            }
        }
        command
            .current_dir(&workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = command.spawn().map_err(|error| {
            ExecutorError::spawn(format!(
                "cannot run {:?} in {}: {error}",
                step.command.program(),
                workdir.display()
            ))
        })?;
        let out_reader = spawn_reader(child.stdout.take());
        let err_reader = spawn_reader(child.stderr.take());
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                        timed_out = true;
                        kill_step(&mut child);
                        break child.wait().map_err(|error| {
                            ExecutorError::other(format!(
                                "cannot wait for step {:?}: {error}",
                                step.id
                            ))
                        })?;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => {
                    // Reap and release the pipes before reporting;
                    // never abandon a running step.
                    kill_step(&mut child);
                    let _ = child.wait();
                    let mut output = String::new();
                    let bound = Instant::now() + READER_JOIN_BOUND;
                    collect_reader(&out_reader, "stdout", bound, &mut output);
                    collect_reader(&err_reader, "stderr", bound, &mut output);
                    return Err(ExecutorError::other(format!(
                        "cannot wait for step {:?}: {error}{output}",
                        step.id
                    )));
                }
            }
        };
        // The step process exited; readers normally reach EOF at
        // once. A grandchild holding a pipe gets a short grace,
        // then the group is killed and the join stays bounded.
        let mut output = String::new();
        let grace = Instant::now() + READER_GRACE;
        let out_done = collect_reader(&out_reader, "stdout", grace, &mut output);
        let err_done = if out_done {
            collect_reader(&err_reader, "stderr", grace, &mut output)
        } else {
            false
        };
        if !out_done || !err_done {
            // The truncation note from the grace expiry is already
            // recorded; kill the group so the pipes close and any
            // late output still lands within the bound. Remove the
            // premature note if the reader then completes.
            kill_step(&mut child);
            let bound = Instant::now() + READER_JOIN_BOUND;
            if !out_done {
                collect_late(&out_reader, "stdout", bound, &mut output);
            }
            if !err_done {
                collect_late(&err_reader, "stderr", bound, &mut output);
            }
        }
        // The drop helper reports a denied identity sequence or
        // a failed exec through its report file, opened before
        // the drop so the dropped identity needs no write
        // permission on it. That is an executor refusal, never
        // a step outcome with the helper's exit code.
        #[cfg(target_os = "linux")]
        if let Some(denial) = &denial_file {
            let report = std::fs::read_to_string(denial.path()).unwrap_or_default();
            if let Some((kind, message)) = report.split_once('\t') {
                let message = message.trim_end().to_owned();
                return Err(match kind {
                    "unsupported" => ExecutorError::unsupported(message),
                    _ => ExecutorError::spawn(message),
                });
            }
        }
        #[cfg(unix)]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            status.signal()
        };
        #[cfg(not(unix))]
        let signal = None;
        Ok(StepOutcome {
            exit_code: status.code(),
            signal,
            output,
            timed_out,
        })
    }
}

/// After a group kill, collect a reader that missed the grace
/// deadline. `output` already carries the truncation note for
/// this reader; replace it with the real bytes when they arrive.
fn collect_late(
    receiver: &mpsc::Receiver<ReaderResult>,
    name: &str,
    deadline: Instant,
    output: &mut String,
) {
    let note = format!(
        "\n[buildcrab: step {name} output truncated: a process in the \
         step's group held the pipe past the join bound]\n"
    );
    let wait = deadline.saturating_duration_since(Instant::now());
    match receiver.recv_timeout(wait) {
        Ok(Ok(bytes)) => {
            if let Some(position) = output.rfind(&note) {
                output.replace_range(
                    position..position + note.len(),
                    &String::from_utf8_lossy(&bytes),
                );
            } else {
                output.push_str(&String::from_utf8_lossy(&bytes));
            }
        }
        Ok(Err(error)) => {
            output.push_str(&format!(
                "[buildcrab: reading step {name} failed: {error}]\n"
            ));
        }
        Err(_) => {}
    }
}

/// Identity-drop helper entry: this binary re-executed by
/// [`RootExecutor`] as `--buildcrab-exec-as <uid> <gid>
/// <report-file> <env-count> <KEY=VALUE>... -- <program>
/// [args...]`. Runs the drop sequence, applies the carried
/// environment, and execs the program; it never returns on
/// success. A denied sequence or failed exec is written to the
/// report file (opened before the drop) as
/// `<kind>\t<message>` and exits 125, so the executor reports
/// a refusal instead of a step outcome. Returns `None` when
/// `args` does not select the helper. The drop is Linux-only;
/// elsewhere the token refuses with exit 125.
pub(crate) fn run_exec_helper(args: &[OsString]) -> Option<i32> {
    if args.first().map(OsString::as_os_str) != Some(std::ffi::OsStr::new(EXEC_AS_TOKEN)) {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        Some(exec_helper(&args[1..]))
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!(
            "unsupported: identity switching (setgroups/setgid/setuid) \
             is not supported on this platform"
        );
        Some(125)
    }
}

#[cfg(target_os = "linux")]
fn exec_helper(args: &[OsString]) -> i32 {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;

    let parse_id = |arg: Option<&OsString>| {
        arg.and_then(|arg| arg.to_str())
            .and_then(|arg| arg.parse::<u32>().ok())
    };
    let (Some(uid), Some(gid), Some(report_path), Some(env_count)) = (
        parse_id(args.first()),
        parse_id(args.get(1)),
        args.get(2),
        parse_id(args.get(3)).map(|count| count as usize),
    ) else {
        eprintln!("unsupported: malformed {EXEC_AS_TOKEN} invocation");
        return 125;
    };
    let Some(env_entries) = args.get(4..4 + env_count) else {
        eprintln!("unsupported: malformed {EXEC_AS_TOKEN} environment");
        return 125;
    };
    let Some(rest) = args.get(4 + env_count..) else {
        eprintln!("unsupported: malformed {EXEC_AS_TOKEN} program");
        return 125;
    };
    let (Some(separator), Some(program)) = (rest.first(), rest.get(1)) else {
        eprintln!("unsupported: malformed {EXEC_AS_TOKEN} program");
        return 125;
    };
    if separator != "--" || program.is_empty() {
        eprintln!("unsupported: malformed {EXEC_AS_TOKEN} program");
        return 125;
    }
    // Open the report before dropping: the descriptor stays
    // writable after the drop and closes on exec
    // (`O_CLOEXEC`), so the step program cannot forge a report.
    let mut report = match std::fs::OpenOptions::new().append(true).open(report_path) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("cannot open identity-drop report file: {error}");
            return 125;
        }
    };
    if let Err(message) = drop_identity(uid, gid) {
        let _ = writeln!(report, "unsupported\t{message}");
        return 125;
    }
    let mut command = Command::new(program);
    command.args(&rest[2..]).env_clear();
    for entry in env_entries {
        let bytes = entry.as_os_str().as_bytes();
        let Some(split) = bytes.iter().position(|byte| *byte == b'=') else {
            let _ = writeln!(
                report,
                "unsupported\tunsupported: malformed step environment entry"
            );
            return 125;
        };
        command.env(
            std::ffi::OsStr::from_bytes(&bytes[..split]),
            std::ffi::OsStr::from_bytes(&bytes[split + 1..]),
        );
    }
    let error = command.exec();
    let _ = writeln!(report, "spawn\tcannot run {program:?}: {error}");
    125
}

/// The engine-owned identity drop: `setgroups([])`, then
/// `setgid`, then `setuid`, then verify supplementary groups
/// are empty and real/effective uid/gid are the target. Every
/// denial names its construct; nothing is inherited silently.
#[cfg(target_os = "linux")]
fn drop_identity(uid: u32, gid: u32) -> Result<(), String> {
    use nix::unistd::{Gid, Uid};
    nix::unistd::setgroups(&[]).map_err(|error| {
        format!(
            "unsupported: setgroups([]) denied before dropping to {uid}:{gid}: \
             {error}; refusing instead of inheriting supplementary groups \
             (a rootless user namespace gid_map setup or a missing \
             CAP_SETGID denies this)"
        )
    })?;
    nix::unistd::setgid(Gid::from_raw(gid)).map_err(|error| {
        format!(
            "unsupported: setgid({gid}) denied dropping to {uid}:{gid}: {error}; \
             refusing instead of running with the engine group"
        )
    })?;
    nix::unistd::setuid(Uid::from_raw(uid)).map_err(|error| {
        format!(
            "unsupported: setuid({uid}) denied dropping to {uid}:{gid}: {error}; \
             refusing instead of running with the engine user"
        )
    })?;
    let groups = nix::unistd::getgroups().map_err(|error| {
        format!(
            "unsupported: getgroups() verification failed after dropping to \
             {uid}:{gid}: {error}; refusing unverified identity"
        )
    })?;
    let actual = (
        nix::unistd::getuid().as_raw(),
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getgid().as_raw(),
        nix::unistd::getegid().as_raw(),
    );
    if !groups.is_empty() || actual != (uid, uid, gid, gid) {
        return Err(format!(
            "unsupported: identity verification after setgroups/setgid/setuid \
             to {uid}:{gid} found uid/euid/gid/egid {actual:?} and \
             supplementary groups {:?}; refusing",
            groups
                .iter()
                .map(|group| group.as_raw())
                .collect::<Vec<_>>()
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use buildcrab_core::backend::BuildCommand;
    use buildcrab_core::install::ExecutorErrorKind;

    fn current_id(flag: &str) -> u32 {
        let output = std::process::Command::new("id").arg(flag).output().unwrap();
        String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn executor(root: &std::path::Path) -> RootExecutor {
        RootExecutor::new(
            root.to_owned(),
            root.join("home/abuild"),
            current_id("-u"),
            current_id("-g"),
        )
    }

    fn step(program: &str, args: &[&str]) -> Step {
        // Build steps run as the build user; the test executor maps
        // that identity to the test process uid.
        Step::build(
            "probe",
            BuildCommand::new(program, args.iter().map(|arg| (*arg).to_owned()).collect()).unwrap(),
        )
    }

    #[test]
    fn runs_step_in_root_and_captures_output() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(&step("sh", &["-c", "pwd; echo out; echo err >&2"]), None)
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.output.contains("out"));
        assert!(outcome.output.contains("err"));
        assert!(
            outcome
                .output
                .contains(&dir.path().canonicalize().unwrap().display().to_string())
        );
    }

    #[test]
    fn runs_step_in_explicit_workdir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("home/abuild/src")).unwrap();
        let mut executor = executor(dir.path());
        let step = step("sh", &["-c", "pwd"])
            .with_workdir(buildcrab_core::runner::PosixPath::new("/home/abuild/src").unwrap());
        let outcome = executor.run_step(&step, None).unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(
            outcome.output.contains(
                &dir.path()
                    .join("home/abuild/src")
                    .canonicalize()
                    .unwrap()
                    .display()
                    .to_string()
            ),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn nonzero_exit_is_an_outcome_not_an_executor_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(&step("sh", &["-c", "exit 7"]), None)
            .unwrap();
        assert_eq!(outcome.exit_code, Some(7));
        assert!(!outcome.timed_out);
    }

    #[test]
    fn timeout_kills_the_step() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "sleep 30"]),
                Some(Duration::from_millis(100)),
            )
            .unwrap();
        assert!(outcome.timed_out);
    }

    #[test]
    fn timeout_kills_grandchildren_holding_pipes() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let started = Instant::now();
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "sleep 30 & echo started; wait"]),
                Some(Duration::from_millis(200)),
            )
            .unwrap();
        assert!(outcome.timed_out);
        assert!(outcome.output.contains("started"), "{}", outcome.output);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "grandchild held the pipes for {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn background_grandchild_does_not_hang_the_step() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let started = Instant::now();
        let outcome = executor
            .run_step(
                &step("sh", &["-c", "sleep 30 & echo done"]),
                Some(Duration::from_secs(20)),
            )
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.output.contains("done"), "{}", outcome.output);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "background grandchild hung the join for {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn home_is_set_for_build_user_steps() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let outcome = executor
            .run_step(&step("sh", &["-c", "echo HOME=$HOME"]), None)
            .unwrap();
        assert!(
            outcome.output.contains(&format!(
                "HOME={}",
                dir.path().join("home/abuild").display()
            )),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn missing_program_is_a_spawn_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let error = executor
            .run_step(&step("buildcrab-no-such-program", &[]), None)
            .unwrap_err();
        assert_eq!(
            error.kind,
            buildcrab_core::install::ExecutorErrorKind::Spawn
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identity_change_refusal_is_unsupported_and_step_env_stays_argv() {
        // The executor side of the identity drop: a differing
        // identity runs through the helper with step env as
        // argv data (never live in the helper process), and a
        // helper refusal report maps to Unsupported naming the
        // construct. The real binary's drop itself is proven
        // in tests/executor_helper.rs, where Cargo builds the
        // matching binary for the test.
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let helper = dir.path().join("fake-helper.sh");
        std::fs::write(
            &helper,
            "#!/bin/sh\n\
             printf '%s\\n' \"$@\" > helper-argv.txt\n\
             env > helper-env.txt\n\
             printf 'unsupported\\tunsupported: setgroups([]) denied probe\\n' > \"$4\"\n\
             exit 125\n",
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        // An identity differing from the test process, so the
        // helper path is taken on every runner.
        let (uid, gid) = (current_id("-u") + 1, current_id("-g") + 1);
        let mut executor = RootExecutor::new(
            dir.path().to_owned(),
            dir.path().join("home/abuild"),
            uid,
            gid,
        )
        .with_helper_program(helper);
        let build_step =
            step("sh", &["-c", "echo step-ran"]).with_env(std::collections::BTreeMap::from([(
                "LD_PRELOAD".to_owned(),
                "/nonexistent/buildcrab-probe.so".into(),
            )]));
        let error = executor.run_step(&build_step, None).unwrap_err();
        assert_eq!(error.kind, ExecutorErrorKind::Unsupported, "{error}");
        assert!(error.message.contains("setgroups"), "{}", error.message);
        let argv = std::fs::read_to_string(dir.path().join("helper-argv.txt")).unwrap();
        let lines: Vec<&str> = argv.lines().collect();
        assert_eq!(lines[0], EXEC_AS_TOKEN);
        assert_eq!(lines[1], uid.to_string());
        assert_eq!(lines[2], gid.to_string());
        // lines[3] is the report file, lines[4] the env count.
        let env_count: usize = lines[4].parse().unwrap();
        let env_entries = &lines[5..5 + env_count];
        assert!(
            env_entries.contains(&"LD_PRELOAD=/nonexistent/buildcrab-probe.so"),
            "{argv}"
        );
        assert_eq!(&lines[5 + env_count..], ["--", "sh", "-c", "echo step-ran"]);
        let helper_env = std::fs::read_to_string(dir.path().join("helper-env.txt")).unwrap();
        assert!(
            !helper_env.contains("LD_PRELOAD"),
            "step env was live in the helper: {helper_env}"
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn identity_change_refuses_unsupported_off_linux() {
        let dir = tempfile::tempdir().unwrap();
        let (uid, gid) = (current_id("-u") + 1, current_id("-g") + 1);
        let mut executor = RootExecutor::new(
            dir.path().to_owned(),
            dir.path().join("home/abuild"),
            uid,
            gid,
        );
        let error = executor
            .run_step(&step("sh", &["-c", "echo step-ran"]), None)
            .unwrap_err();
        assert_eq!(error.kind, ExecutorErrorKind::Unsupported, "{error}");
        assert!(
            error.message.contains("identity switching")
                && error.message.contains("not supported on this platform"),
            "{}",
            error.message
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn exec_helper_token_refuses_off_linux() {
        assert_eq!(run_exec_helper(&[OsString::from(EXEC_AS_TOKEN)]), Some(125));
        assert_eq!(run_exec_helper(&[OsString::from("run")]), None);
    }

    #[test]
    fn root_relative_env_and_argv_resolve_against_root() {
        use std::collections::BTreeMap;

        use buildcrab_core::runner::{PosixPath, StepText};

        let dir = tempfile::tempdir().unwrap();
        let mut executor = executor(dir.path());
        let step = Step::build(
            "probe",
            BuildCommand::new_typed(
                "sh",
                vec![
                    "-c".into(),
                    StepText::literal_then_root_path(
                        "echo DEST=$DEST; echo ",
                        PosixPath::new("/OTHER").unwrap(),
                    ),
                ],
            )
            .unwrap(),
        )
        .with_env(BTreeMap::from([(
            "DEST".to_owned(),
            StepText::root_path(PosixPath::new("/OTHER").unwrap()),
        )]));
        let outcome = executor.run_step(&step, None).unwrap();
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        let expected = format!("DEST={}/OTHER", dir.path().display());
        assert!(outcome.output.contains(&expected), "{}", outcome.output);
        assert!(
            outcome
                .output
                .contains(&format!("{}/OTHER", dir.path().display())),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn expansion_unsafe_root_refuses_root_relative_step_before_spawn() {
        use std::collections::BTreeMap;

        use buildcrab_core::runner::{PosixPath, StepText};

        // The in-root counterpart of an expansion-unsafe
        // mount point: the prepared root directory is the
        // substituted prefix, so a root-relative step refuses
        // before spawn instead of shell-splitting or
        // macro-expanding the resolved path.
        let dir = tempfile::tempdir().unwrap();
        for segment in ["my root", "root%nil", "root:~root"] {
            let root = dir.path().join(segment);
            std::fs::create_dir_all(&root).unwrap();
            let mut executor = executor(&root);
            let root_step = Step::build(
                "probe",
                BuildCommand::new("sh", vec!["-c".into(), "echo ran".into()]).unwrap(),
            )
            .with_env(BTreeMap::from([(
                "DEST".to_owned(),
                StepText::root_path(PosixPath::new("/OTHER").unwrap()),
            )]));
            let error = executor.run_step(&root_step, None).unwrap_err();
            assert_eq!(
                error.kind,
                buildcrab_core::install::ExecutorErrorKind::Invocation,
                "{segment}"
            );
            assert!(
                error.message.contains("expansion-safe"),
                "{segment}: {}",
                error.message
            );
            // A step carrying no root-relative path is typed
            // argv and runs under the same root.
            let outcome = executor
                .run_step(&step("sh", &["-c", "echo ran"]), None)
                .unwrap();
            assert_eq!(outcome.exit_code, Some(0), "{segment}: {}", outcome.output);
        }
    }

    #[test]
    fn non_utf8_root_refuses_root_relative_step_before_spawn() {
        use std::collections::BTreeMap;
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        use buildcrab_core::runner::{PosixPath, StepText};

        // The refusal is on the root path value, before spawn;
        // the directory is not created (APFS rejects non-UTF-8
        // names outright).
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(OsStr::from_bytes(b"root-\xff"));
        let mut executor = executor(&root);
        let step = Step::build(
            "probe",
            BuildCommand::new("sh", vec!["-c".into(), "echo ran".into()]).unwrap(),
        )
        .with_env(BTreeMap::from([(
            "DEST".to_owned(),
            StepText::root_path(PosixPath::new("/OTHER").unwrap()),
        )]));
        let error = executor.run_step(&step, None).unwrap_err();
        assert_eq!(
            error.kind,
            buildcrab_core::install::ExecutorErrorKind::Invocation
        );
        assert!(error.message.contains("UTF-8"), "{}", error.message);
    }

    #[test]
    fn relative_or_empty_root_refuses_root_relative_step_before_spawn() {
        use std::collections::BTreeMap;

        use buildcrab_core::runner::{PosixPath, StepText};

        // A relative root prefix resolves against the step
        // workdir (`root/SOURCES/root/OTHER`) and an empty one
        // at the filesystem root (`/OTHER`); neither names the
        // prepared root, so the step refuses before spawn.
        for root in ["root", ""] {
            let mut executor = RootExecutor::new(
                PathBuf::from(root),
                PathBuf::from("home/abuild"),
                current_id("-u"),
                current_id("-g"),
            );
            let step = Step::build(
                "probe",
                BuildCommand::new("sh", vec!["-c".into(), "echo ran".into()]).unwrap(),
            )
            .with_workdir(PosixPath::new("/SOURCES").unwrap())
            .with_env(BTreeMap::from([(
                "DEST".to_owned(),
                StepText::root_path(PosixPath::new("/OTHER").unwrap()),
            )]));
            let error = executor.run_step(&step, None).unwrap_err();
            assert_eq!(
                error.kind,
                buildcrab_core::install::ExecutorErrorKind::Invocation,
                "{root:?}"
            );
            assert!(
                error.message.contains("not absolute"),
                "{root:?}: {}",
                error.message
            );
        }
    }
}
