//! buildcrab binary surfaces, shared by the binary and the asset
//! generator so man pages and completions cannot drift from the CLI.
//!
//! Dispatch: a first argv token of `info` or `run` selects the JSON
//! surface; the hidden `--buildcrab-exec-as` token is the
//! executor's identity-drop helper re-executing this binary;
//! anything else is the OBS-compat surface (obs-build argv
//! verbatim, no subcommand token). A recipe literally named
//! `info` or `run` builds after a bare `--` (`buildcrab -- run`):
//! the OBS parser treats `--` as end of options, so the reserved
//! token reaches it as a positional recipe. The clap definition below covers
//! the JSON surface for man pages and completions; OBS-compat argv
//! is parsed by the quarantined parser in [`obs`], never by clap.
//! `info`/`run` accept `-h`/`--help` and a `--` separator before
//! their path arguments, matching the generated man pages.
//!
//! The JSON surface always writes a verdict when the verdict path
//! is writable, including registry construction failure and a
//! caught panic at the dispatch boundary; it never exits 101.

pub(crate) mod bwrap_shim;
pub(crate) mod changes;
pub(crate) mod executor;
pub(crate) mod fsutil;
pub(crate) mod json;
pub(crate) mod obs;

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use buildcrab_backends::{
    ApkBackend, ArchBackend, DebBackend, DockerBackend, FlatpakBackend, KiwiBackend,
    PreinstallImageBackend, ProductComposeBackend, RpmBackend,
};
use buildcrab_core::backend::{BackendError, Registry};
use buildcrab_core::contract::ErrorKind;
use clap::{CommandFactory, Parser, Subcommand};

/// The deployment executor: the binary runs as root inside
/// the per-build container or Pod and `RootExecutor` runs plan
/// steps against the prepared root in it. This re-export is
/// the whole public executor surface; the identity-drop
/// helper token, the default build identity, and the engine
/// marker are binary-internal. An embedder driving the engine
/// from another process on Linux must name the buildcrab
/// binary with `RootExecutor::with_helper_program`: the
/// default re-executes the embedder's own binary with the
/// helper token and fails closed when it does not implement
/// it.
pub use executor::{PayloadDirOrder, RootExecutor};

/// Rust build engine replacing obs-build: minimal container, add deps,
/// build software, return artifacts.
///
/// With no `info`/`run` subcommand, argv is the obs-build worker
/// surface: build flags and one recipe, exit codes 0-4 and 9 for generated build-requires, TOPDIR root
/// layout. See `buildcrab --help` for that surface. A recipe
/// literally named `info` or `run` builds after a bare `--`
/// (`buildcrab -- run`).
#[derive(Debug, Parser)]
#[command(
    name = "buildcrab",
    version,
    about,
    disable_help_subcommand = true,
    disable_version_flag = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Write engine discovery JSON (version, contract range,
    /// backends, claimed entries) to a file.
    Info {
        /// Path of the info JSON file to write.
        path: PathBuf,
    },
    /// Run one build from a JSON request file and write the verdict
    /// JSON file. Exits 0 only on a success verdict.
    Run {
        /// Path of the request JSON file to read.
        request: PathBuf,
        /// Path of the verdict JSON file to write.
        verdict: PathBuf,
    },
}

/// Registry with every implemented recipe backend.
pub fn registry() -> Result<Registry, BackendError> {
    let mut registry = Registry::new();
    registry.register(Box::new(RpmBackend::new()))?;
    registry.register(Box::new(DebBackend::new()))?;
    registry.register(Box::new(ArchBackend::new()))?;
    registry.register(Box::new(ApkBackend::new()))?;
    registry.register(Box::new(FlatpakBackend::default()))?;
    registry.register(Box::new(KiwiBackend::new()))?;
    registry.register(Box::new(DockerBackend::new()))?;
    registry.register(Box::new(PreinstallImageBackend::new()))?;
    registry.register(Box::new(ProductComposeBackend::new()))?;
    Ok(registry)
}

/// One dispatched invocation, resolved before it runs so a failure
/// or panic can still write the verdict the surface promises.
enum Surface {
    Info(PathBuf),
    Run {
        request: PathBuf,
        verdict: PathBuf,
    },
    Obs(Vec<String>),
    /// OBS-surface refusal before parsing (non-UTF-8
    /// argv): carries the message for the refusal
    /// verdict, so a previous job success at the
    /// worker-named verdict path never survives it.
    ObsRefusal(String),
    /// Already handled (help, usage error); carries the exit code.
    Done(i32),
}

fn is_help(arg: &OsStr) -> bool {
    arg == "-h" || arg == "--help"
}

/// Path arguments after the subcommand token: an optional `--`
/// separator, then exactly `count` paths taken verbatim (a path
/// may itself be `--help` after the separator).
fn path_args(args: &[OsString], count: usize) -> Option<Vec<PathBuf>> {
    let rest = match args.first() {
        Some(first) if first == "--" => &args[1..],
        _ => args,
    };
    if rest.len() != count {
        return None;
    }
    Some(rest.iter().map(PathBuf::from).collect())
}

fn subcommand_help(name: &str) -> i32 {
    let mut cli = Cli::command();
    if let Some(sub) = cli.find_subcommand_mut(name) {
        let _ = sub.write_long_help(&mut std::io::stdout());
        println!();
    }
    0
}

fn usage(shape: &str) -> Surface {
    eprintln!("usage: buildcrab {shape}");
    Surface::Done(1)
}

fn dispatch(args: &[OsString]) -> Surface {
    match args.first().map(OsString::as_os_str) {
        Some(first) if first == "info" => {
            if args.len() == 2 && is_help(&args[1]) {
                return Surface::Done(subcommand_help("info"));
            }
            match path_args(&args[1..], 1) {
                Some(paths) => Surface::Info(paths.into_iter().next().expect("count checked")),
                None => usage("info <info.json>"),
            }
        }
        Some(first) if first == "run" => {
            if args.len() == 2 && is_help(&args[1]) {
                return Surface::Done(subcommand_help("run"));
            }
            match path_args(&args[1..], 2) {
                Some(paths) => {
                    let mut paths = paths.into_iter();
                    Surface::Run {
                        request: paths.next().expect("count checked"),
                        verdict: paths.next().expect("count checked"),
                    }
                }
                None => usage("run <request.json> <verdict.json>"),
            }
        }
        _ => {
            // The OBS-compat surface is text argv; a non-UTF-8 token
            // refuses before anything is touched.
            let mut text = Vec::with_capacity(args.len());
            for arg in args {
                match arg.to_str() {
                    Some(arg) => text.push(arg.to_owned()),
                    None => {
                        let message = format!("argument is not valid UTF-8: {arg:?}");
                        eprintln!("buildcrab: {message}");
                        return Surface::ObsRefusal(message);
                    }
                }
            }
            Surface::Obs(text)
        }
    }
}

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
    if let Some(code) = bwrap_shim::run_if_shim(program, args) {
        return code;
    }
    run_cli_os(args)
}

/// Run the binary with argv tokens after the program
/// name; returns the process exit code.
pub fn run_cli_os(args: &[OsString]) -> i32 {
    if let Some(code) = bwrap_shim::run_if_shim(OsStr::new("buildcrab"), args) {
        return code;
    }
    // The identity-drop helper re-executes this binary; it is
    // not a caller surface and never reaches the registry.
    if let Some(code) = executor::run_exec_helper(args) {
        return code;
    }
    // Resolve the verdict surface before dispatch so
    // even a panic inside dispatch can write the
    // promised verdict: `run` names it in argv, the OBS
    // surface in BUILDCRAB_VERDICT, and `info` promises
    // no verdict at all, so a panic there never
    // overwrites an unrelated BUILDCRAB_VERDICT. Help
    // likewise leaves any verdict untouched.
    enum VerdictSurface {
        Json(PathBuf),
        Obs,
        None,
    }
    let verdict_surface = match args.first().map(OsString::as_os_str) {
        Some(first) if first == "run" => {
            match path_args(&args[1..], 2).and_then(|paths| paths.into_iter().nth(1)) {
                Some(path) => VerdictSurface::Json(path),
                None => VerdictSurface::None,
            }
        }
        Some(first) if first == "info" || is_help(first) => VerdictSurface::None,
        _ => VerdictSurface::Obs,
    };
    // A panic anywhere in dispatch or execution becomes a refusal
    // verdict on the promised surface and exit 1, never exit 101.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(dispatch(args))));
    match result {
        Ok(code) => code,
        Err(_) => {
            eprintln!("buildcrab: internal error; refusing");
            match &verdict_surface {
                VerdictSurface::Json(path) => {
                    json::write_refusal_verdict(path, "internal error; refusing");
                }
                VerdictSurface::Obs => {
                    obs::write_env_refusal("internal error; refusing", ErrorKind::Engine);
                }
                VerdictSurface::None => {}
            }
            1
        }
    }
}

fn execute(surface: Surface) -> i32 {
    if let Surface::Done(code) = surface {
        return code;
    }
    if let Surface::ObsRefusal(message) = &surface {
        // An OBS parse refusal through the OBS refusal
        // writer: InvalidRequest, and a symlinked
        // verdict name refuses instead of being
        // replaced.
        obs::write_env_refusal(message, ErrorKind::InvalidRequest);
        return 1;
    }
    let registry = match registry() {
        Ok(registry) => registry,
        Err(error) => {
            eprintln!("buildcrab: cannot build backend registry: {error}");
            let message = format!("cannot build backend registry: {error}");
            match &surface {
                Surface::Run { verdict, .. } => {
                    json::write_refusal_verdict(verdict, &message);
                }
                Surface::Obs(_) => {
                    obs::write_env_refusal(&message, ErrorKind::Engine);
                }
                _ => {}
            }
            return 1;
        }
    };
    match surface {
        Surface::Info(path) => json::run_info(&path, &registry),
        Surface::Run { request, verdict } => json::run_run(&request, &verdict, &registry),
        Surface::Obs(args) => obs::run(&args, &registry),
        // Handled before the registry above.
        Surface::ObsRefusal(_) => unreachable!("refusal handled before registry"),
        Surface::Done(code) => code,
    }
}

/// Run the binary with text argv tokens after the program name;
/// returns the process exit code.
pub fn run_cli(args: &[String]) -> i32 {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    run_cli_os(&args)
}

/// Test-side registry of the engine-info entries, one
/// row per backend: `(backend, [(distro, release,
/// arches)])`. Surface tests read this table instead of
/// branching per backend. A backend absent from the
/// table reports no entries.
#[cfg(test)]
pub(crate) type ClaimedRow = (&'static str, Option<&'static str>, &'static [&'static str]);
#[cfg(test)]
pub(crate) const CLAIMED_ENTRIES: &[(&str, &[ClaimedRow])] = &[
    ("apk", &[("alpine", Some("3.20"), &["x86_64"])]),
    ("arch", &[("archlinux", None, &["x86_64"])]),
    ("deb", &[("debian", Some("13"), &["x86_64"])]),
    (
        "flatpak",
        &[("org.freedesktop.Platform", Some("24.08"), &["x86_64"])],
    ),
    (
        "kiwi",
        &[("openSUSE:Factory", None, &["x86_64", "aarch64"])],
    ),
    (
        "rpm",
        &[
            ("openSUSE:Factory", None, &["x86_64"]),
            ("openSUSE:Leap", Some("16.0"), &["x86_64"]),
            ("openSUSE:Factory", None, &["aarch64"]),
            ("openSUSE:Factory", None, &["ppc64le"]),
            ("openSUSE:Factory", None, &["s390x"]),
            ("openSUSE:Factory", None, &["riscv64"]),
            ("openSUSE:Factory", None, &["i586"]),
        ],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use buildcrab_core::engine;

    #[test]
    fn registry_info_lists_claimed_entries() {
        let registry = registry().unwrap();
        let info = engine::info(&registry).unwrap();
        let ids: Vec<&str> = info.backends().iter().map(|backend| backend.id()).collect();
        assert_eq!(
            ids,
            [
                "apk",
                "arch",
                "deb",
                "docker",
                "flatpak",
                "kiwi",
                "preinstallimage",
                "productcompose",
                "rpm"
            ]
        );
        for backend in info.backends() {
            let expected: &[ClaimedRow] = CLAIMED_ENTRIES
                .iter()
                .find(|(id, _)| *id == backend.id())
                .map_or(&[], |(_, entries)| *entries);
            let actual: Vec<_> = backend
                .claimed()
                .iter()
                .map(|entry| {
                    (
                        entry.distro(),
                        entry.release(),
                        entry
                            .arches()
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>(),
                    )
                })
                .collect();
            let expected: Vec<_> = expected
                .iter()
                .map(|(distro, release, arches)| (*distro, *release, arches.to_vec()))
                .collect();
            assert_eq!(actual, expected, "{}", backend.id());
        }
        assert_eq!(info.contract_range().min(), 1);
        assert_eq!(info.contract_range().max(), 1);
    }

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
    }

    #[test]
    fn json_surface_help_exits_zero_without_writing_files() {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["info", "run"] {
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
            assert!(matches!(
                dispatch(std::slice::from_ref(&arg)),
                Surface::ObsRefusal(_)
            ));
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
