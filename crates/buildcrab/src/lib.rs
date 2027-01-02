//! buildcrab binary surfaces, shared by the binary and the asset
//! generator so man pages and completions cannot drift from the CLI.
//!
//! Dispatch: a first argv token of `info`, `run`, or `shell` selects
//! the JSON surface, the hidden `--buildcrab-exec-as` token is the
//! executor's identity-drop helper re-executing this binary, and
//! the flatpak bwrap shim dispatches on argv0 — all three live in
//! [`buildcrab_backends::dispatch`], so an embedder binary linking
//! the backends (geectl) self-executes the identical engine.
//! Anything else is the OBS-compat surface (obs-build argv
//! verbatim, no subcommand token), which stays in this crate. A
//! recipe literally named `info`, `run`, or `shell` builds after
//! a bare `--` (`buildcrab -- run`): the OBS parser treats `--`
//! as end of options, so the reserved token reaches it as a
//! positional recipe. The clap definition in the dispatch module
//! covers the JSON surface for man pages and completions;
//! OBS-compat argv is parsed by the quarantined parser in
//! [`obs`], never by clap. `info`/`run`/`shell` accept
//! `-h`/`--help` and a `--` separator before their path
//! arguments, matching the generated man pages.

pub(crate) mod obs;

use std::ffi::{OsStr, OsString};

use buildcrab_backends::dispatch;
use buildcrab_core::contract::ErrorKind;

/// Registry with every implemented recipe backend.
pub use dispatch::registry;
/// The JSON-surface CLI definition, for the asset generator:
/// the same definition the dispatch help renders.
pub use dispatch::{Cli, Command};

/// The deployment executor: the binary runs as root inside
/// the per-build container or Pod and `RootExecutor` runs plan
/// steps against the prepared root in it. The executor and its
/// identity-drop helper live in `buildcrab-core`, so an
/// embedder binary linking the engine self-executes them
/// instead of delivering a separate engine binary; a supplied
/// binary is only the macOS/cross-arch delivery shape. An
/// embedder driving the engine from another process on Linux
/// names the helper program with
/// `RootExecutor::with_helper_program` when the helper is not
/// its own binary carrying the dispatch.
pub use buildcrab_core::executor::{PayloadDirOrder, RootExecutor};

/// Run the binary with the full argv including the
/// program name; returns the process exit code. Paths
/// on the JSON surface may be non-UTF-8. The flatpak
/// bwrap shim is installed under its own name and
/// dispatches on argv0.
pub fn run_cli_program_os(argv: &[OsString]) -> i32 {
    let (program, args) = match argv.split_first() {
        Some((program, args)) => (program.as_os_str(), args),
        None => (OsStr::new("buildcrab"), &[][..]),
    };
    if let Some(code) = dispatch::run_dispatch_os(program, args) {
        return code;
    }
    run_obs(args)
}

/// Run the binary with argv tokens after the program
/// name; returns the process exit code.
pub fn run_cli_os(args: &[OsString]) -> i32 {
    if let Some(code) = dispatch::run_dispatch_os(OsStr::new("buildcrab"), args) {
        return code;
    }
    run_obs(args)
}

/// The OBS-compat surface: text argv verbatim. A non-UTF-8
/// token refuses before anything is touched, through the OBS
/// refusal writer, so a previous job success at the
/// worker-named verdict path never survives it. A panic
/// becomes a refusal verdict and exit 1, never exit 101.
fn run_obs(args: &[OsString]) -> i32 {
    if let Some(message) = obs_refusal(args) {
        obs::diagnostic(&format!("buildcrab: {message}"));
        obs::write_env_refusal(&message, ErrorKind::InvalidRequest);
        return 1;
    }
    let text: Vec<String> = args
        .iter()
        .map(|arg| arg.to_str().expect("checked UTF-8").to_owned())
        .collect();
    // The OBS surface builds its registry only for a parsed
    // build, so help never reaches a verdict write through
    // registry construction or a failed help write.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| obs::run(&text)));
    match result {
        Ok(code) => code,
        Err(_) => {
            obs::diagnostic("buildcrab: internal error; refusing");
            obs::write_env_refusal("internal error; refusing", ErrorKind::Engine);
            1
        }
    }
}

/// The non-UTF-8 refusal for OBS-surface argv, when a token is
/// not valid UTF-8.
fn obs_refusal(args: &[OsString]) -> Option<String> {
    args.iter()
        .find(|arg| arg.to_str().is_none())
        .map(|arg| format!("argument is not valid UTF-8: {arg:?}"))
}

/// Run the binary with text argv tokens after the program name;
/// returns the process exit code.
pub fn run_cli(args: &[String]) -> i32 {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    run_cli_os(&args)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::path::PathBuf;

    #[test]
    fn json_surface_arity_is_exact() {
        assert_eq!(run_cli(&["info".to_owned()]), 1);
        assert_eq!(
            run_cli(&["info".to_owned(), "a".to_owned(), "b".to_owned()]),
            1
        );
        assert_eq!(run_cli(&["run".to_owned(), "a".to_owned()]), 1);
        assert_eq!(
            run_cli(&[
                "run".to_owned(),
                "a".to_owned(),
                "b".to_owned(),
                "c".to_owned()
            ]),
            1
        );
        assert_eq!(run_cli(&["shell".to_owned(), "a".to_owned()]), 1);
    }

    #[test]
    fn json_surface_help_exits_zero_without_writing_files() {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["info", "run", "shell"] {
            for flag in ["-h", "--help"] {
                assert_eq!(run_cli(&[sub.to_owned(), flag.to_owned()]), 0);
            }
        }
        // `info --help` must not write a file named `--help`.
        assert!(!dir.path().join("--help").exists());
        assert!(!std::path::Path::new("--help").exists());
    }

    #[test]
    fn json_surface_double_dash_escapes_path_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("--help");
        assert_eq!(
            run_cli(&[
                "info".to_owned(),
                "--".to_owned(),
                path.to_str().unwrap().to_owned(),
            ]),
            0
        );
        assert!(path.is_file());
    }

    // APFS rejects non-UTF-8 names outright; see obs tests.
    #[cfg(target_os = "linux")]
    #[test]
    fn json_surface_accepts_non_utf8_paths_and_writes_verdict() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().unwrap();
        let mut verdict = dir.path().as_os_str().to_owned().into_vec();
        verdict.extend_from_slice(b"/verdict-\xff.json");
        let verdict = OsString::from_vec(verdict);
        let code = run_cli_os(&[
            OsString::from("run"),
            OsString::from(dir.path().join("absent-request.json")),
            verdict.clone(),
        ]);
        assert_eq!(code, 1);
        let text = std::fs::read_to_string(PathBuf::from(&verdict)).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["outcome"], "failure");
    }

    #[test]
    fn obs_surface_refuses_non_utf8_argv() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let arg = OsString::from_vec(vec![b'-', 0xff]);
            // The refusal carries its message to the
            // verdict writer: a stale BUILDCRAB_VERDICT
            // success must not survive it.
            assert!(obs_refusal(std::slice::from_ref(&arg)).is_some());
            if std::env::var_os("BUILDCRAB_NON_UTF8_ARGV_CHILD").is_some() {
                // Child: BUILDCRAB_VERDICT is set in this
                // process environment by the parent, so the
                // refusal verdict lands where it names.
                assert_eq!(run_cli_os(&[arg]), 1);
                return;
            }
            // The CLI itself runs only in the isolated
            // child below: in this parent process it would
            // read the ambient BUILDCRAB_VERDICT and could
            // replace a developer's existing verdict. The
            // dispatch assertion above is the parent-side
            // pin. Child-process cases: the verdict path is
            // read from the process environment, so only
            // a child can carry it without racing the
            // parallel suite.
            let dir = tempfile::tempdir().unwrap();
            let verdict_path = dir.path().join("verdict.json");
            let stale = "{\"outcome\":\"success\"}\n";
            let run_child = |path: &std::path::Path| {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("tests::obs_surface_refuses_non_utf8_argv")
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("BUILDCRAB_NON_UTF8_ARGV_CHILD", "1")
                    .env("BUILDCRAB_VERDICT", path)
                    .env_remove("BUILDCRAB_MANIFEST")
                    .env_remove("BUILDCRAB_RPMCRAB_JSON")
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "child failed: {}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                // libtest exits 0 when `--exact` selects
                // zero tests, so the exit status alone
                // would let a rename silently skip the
                // child assertions: the summary must
                // report the one selected test ran.
                assert!(
                    String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
                    "child selected no test: {}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            };
            std::fs::write(&verdict_path, stale).unwrap();
            run_child(&verdict_path);
            let verdict: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&verdict_path).unwrap()).unwrap();
            assert_eq!(verdict["outcome"], "failure", "{verdict}");
            // An OBS parse refusal is an invalid request,
            // not an engine failure.
            assert_eq!(verdict["error_kind"], "invalid", "{verdict}");
            // The diagnostic carries no `buildcrab:`
            // prefix: that belongs to the stderr line.
            let diagnostic = verdict["diagnostic"].as_str().unwrap_or_default();
            assert!(
                diagnostic.starts_with("argument is not valid UTF-8"),
                "{verdict}"
            );
            // A symlinked verdict name refuses like the
            // OBS typed writer: the link and its target
            // stay untouched, never replaced.
            let target = dir.path().join("target.json");
            std::fs::write(&target, stale).unwrap();
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            run_child(&link);
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(std::fs::read_to_string(&target).unwrap(), stale);
        }
    }
}
