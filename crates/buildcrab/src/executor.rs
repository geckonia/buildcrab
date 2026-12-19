//! In-root step executor for the standalone binary.
//!
//! The caller owns isolation: the engine already runs inside the
//! per-build container or Pod, and the prepared root is a directory
//! in it. Steps run as direct processes with the root as working
//! directory; no shell, no nested container. A step that must run
//! as root or as the build user is refused when the engine process
//! cannot assume that identity, never silently downgraded.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use buildcrab_core::install::{ExecutorError, Step, StepExecutor, StepOutcome};
use buildcrab_core::runner::RunAs;

/// Default build user identity inside the root.
pub const DEFAULT_BUILD_UID: u32 = 399;
/// Default build group identity inside the root.
pub const DEFAULT_BUILD_GID: u32 = 399;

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

impl StepExecutor for RootExecutor {
    fn run_step(
        &mut self,
        step: &Step,
        timeout: Option<Duration>,
    ) -> Result<StepOutcome, ExecutorError> {
        let workdir = match &step.workdir {
            Some(workdir) => self.root.join(workdir.relative()),
            None => self.root.clone(),
        };
        let mut command = Command::new(step.command.program());
        command
            .args(step.command.args())
            .current_dir(&workdir)
            .env_clear()
            .env(
                "PATH",
                std::env::var("PATH").unwrap_or_else(|_| {
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned()
                }),
            )
            .env("HOME", &self.home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in &step.env {
            command.env(key, value);
        }
        // The step identity is set unconditionally: assuming an
        // identity the engine cannot take fails the spawn, never
        // silently downgrades the step to the engine identity.
        let (uid, gid) = match step.run_as {
            RunAs::Root => (0, 0),
            RunAs::BuildUser => (self.build_uid, self.build_gid),
        };
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.uid(uid).gid(gid);
        }
        #[cfg(not(unix))]
        {
            let _ = (uid, gid);
            if step.run_as == RunAs::BuildUser {
                return Err(ExecutorError::invocation(format!(
                    "step {:?} runs as the build user; identity switching is not \
                     supported on this platform",
                    step.id
                )));
            }
        }
        let mut child = command.spawn().map_err(|error| {
            ExecutorError::spawn(format!(
                "cannot run {:?} in {}: {error}",
                step.command.program(),
                workdir.display()
            ))
        })?;
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let out_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(pipe) = stdout.as_mut() {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });
        let err_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(pipe) = stderr.as_mut() {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                        timed_out = true;
                        let _ = child.kill();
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
                    return Err(ExecutorError::other(format!(
                        "cannot wait for step {:?}: {error}",
                        step.id
                    )));
                }
            }
        };
        let mut output =
            String::from_utf8_lossy(&out_thread.join().unwrap_or_default()).into_owned();
        output.push_str(&String::from_utf8_lossy(
            &err_thread.join().unwrap_or_default(),
        ));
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
    #[test]
    fn identity_downgrade_is_refused() {
        if current_id("-u") == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut executor = RootExecutor::new(
            dir.path().to_owned(),
            dir.path().join("home/abuild"),
            DEFAULT_BUILD_UID,
            DEFAULT_BUILD_GID,
        );
        let build_step = Step::build("probe", BuildCommand::new("true", Vec::new()).unwrap());
        let error = executor.run_step(&build_step, None).unwrap_err();
        assert_eq!(
            error.kind,
            buildcrab_core::install::ExecutorErrorKind::Spawn
        );
    }
}
