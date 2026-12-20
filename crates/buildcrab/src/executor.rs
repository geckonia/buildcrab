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
//! Supplementary groups: the standard library's `groups` setter
//! is unstable and `unsafe_code` is forbidden in this workspace,
//! so there is no safe way to clear supplementary groups before
//! dropping from root to the build user. A root engine therefore
//! refuses build-user steps naming that limitation instead of
//! running them with root's supplementary groups retained. Root
//! steps and same-identity steps keep the caller's groups, which
//! are the correct groups for that identity.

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

/// Runs plan steps as processes inside the prepared root.
#[derive(Debug)]
pub struct RootExecutor {
    root: PathBuf,
    home: PathBuf,
    build_uid: u32,
    build_gid: u32,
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
        }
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
        // `None` is the root itself, per the core definition
        // every executor shares.
        let workdir = self.root.join(step.effective_workdir().relative());
        // The step identity is set unconditionally: assuming an
        // identity the engine cannot take fails the spawn, never
        // silently downgrades the step to the engine identity.
        let (uid, gid) = match step.run_as {
            RunAs::Root => (0, 0),
            RunAs::BuildUser => (self.build_uid, self.build_gid),
        };
        #[cfg(not(unix))]
        {
            let _ = (uid, gid);
            return Err(ExecutorError::invocation(format!(
                "step {:?} runs as {}; identity switching is not supported \
                 on this platform",
                step.id,
                match step.run_as {
                    RunAs::Root => "root",
                    RunAs::BuildUser => "the build user",
                }
            )));
        }
        #[cfg(unix)]
        {
            // Dropping from root to the build user without clearing
            // supplementary groups would retain group 0; with no
            // safe setgroups available, refuse naming the limit.
            if rustix::process::geteuid().as_raw() == 0 && uid != 0 {
                return Err(ExecutorError::invocation(format!(
                    "step {:?} runs as the build user; clearing \
                     supplementary groups before dropping from root is not \
                     available to this executor, refusing instead of \
                     retaining root's groups",
                    step.id
                )));
            }
        }
        let mut command = Command::new(step.command.program());
        command
            .args(step.command.args())
            .current_dir(&workdir)
            .env_clear()
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| {
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
                }),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // HOME is the build user's home; root steps do not inherit
        // it. A step may still set HOME explicitly in its env.
        if step.run_as == RunAs::BuildUser {
            command.env("HOME", &self.home);
        }
        for (key, value) in &step.env {
            command.env(key, value);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.uid(uid).gid(gid).process_group(0);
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use buildcrab_core::backend::BuildCommand;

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

    #[test]
    fn identity_downgrade_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut executor = RootExecutor::new(
            dir.path().to_owned(),
            dir.path().join("home/abuild"),
            DEFAULT_BUILD_UID,
            DEFAULT_BUILD_GID,
        );
        let build_step = Step::build("probe", BuildCommand::new("true", Vec::new()).unwrap());
        let error = executor.run_step(&build_step, None).unwrap_err();
        if current_id("-u") == 0 {
            // As root the refusal names the supplementary-groups
            // limitation; the step never runs with group 0 retained.
            assert!(
                error.message.contains("supplementary groups"),
                "{}",
                error.message
            );
        } else {
            assert_eq!(
                error.kind,
                buildcrab_core::install::ExecutorErrorKind::Spawn
            );
        }
    }
}
