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
                        eprintln!("buildcrab: argument is not valid UTF-8: {arg:?}");
                        return Surface::Done(1);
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
    // Resolve the verdict path before dispatch so even a panic
    // inside dispatch can write the promised verdict.
    let verdict_path = match args.first().map(OsString::as_os_str) {
        Some(first) if first == "run" => {
            path_args(&args[1..], 2).and_then(|paths| paths.into_iter().nth(1))
        }
        _ => None,
    };
    // A panic anywhere in dispatch or execution becomes a refusal
    // verdict on the JSON surface and exit 1, never exit 101.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(dispatch(args))));
    match result {
        Ok(code) => code,
        Err(_) => {
            eprintln!("buildcrab: internal error; refusing");
            if let Some(path) = &verdict_path {
                json::write_refusal_verdict(path, "internal error; refusing");
            }
            1
        }
    }
}

fn execute(surface: Surface) -> i32 {
    if let Surface::Done(code) = surface {
        return code;
    }
    let registry = match registry() {
        Ok(registry) => registry,
        Err(error) => {
            eprintln!("buildcrab: cannot build backend registry: {error}");
            if let Surface::Run { verdict, .. } = &surface {
                json::write_refusal_verdict(
                    verdict,
                    &format!("cannot build backend registry: {error}"),
                );
            }
            return 1;
        }
    };
    match surface {
        Surface::Info(path) => json::run_info(&path, &registry),
        Surface::Run { request, verdict } => json::run_run(&request, &verdict, &registry),
        Surface::Obs(args) => obs::run(&args, &registry),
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
            assert_eq!(run_cli_os(&[arg]), 1);
        }
    }
}
