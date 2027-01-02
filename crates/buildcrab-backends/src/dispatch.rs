//! The engine dispatch an embedder binary self-executes:
//! `info`/`run` JSON surface, the identity-drop helper token,
//! and the flatpak bwrap shim, behind one entry.
//!
//! A consumer linking `buildcrab-backends` (geectl) carries the
//! whole engine in its own binary: copied into a Linux build
//! container of matching arch and invoked through its hidden
//! self-exec token, it answers `info`, runs one request with
//! `run`, and re-executes itself as the executor's
//! `--buildcrab-exec-as` helper and the `bwrap-no-userns` shim
//! exactly as the standalone buildcrab binary does. No separate
//! engine binary is fetched or delivered on that path; a host
//! that cannot self-execute into the container (macOS,
//! cross-arch) delivers a supplied engine binary instead, and
//! that binary speaks the same dispatch.
//!
//! [`run_dispatch_os`] returns `None` for argv it does not own,
//! so the embedder's own CLI (or the standalone binary's
//! OBS-compat surface) handles the rest. The JSON surface
//! always writes a verdict when the verdict path is writable,
//! including registry construction failure and a caught panic
//! at the dispatch boundary; it never exits 101.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use buildcrab_core::backend::{BackendError, Registry};
use buildcrab_core::executor;
use clap::{CommandFactory, Parser, Subcommand};

use crate::bwrap_shim;
use crate::json;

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
    about = "Rust build engine replacing obs-build",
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

/// Registry with every compiled-in recipe backend.
pub fn registry() -> Result<Registry, BackendError> {
    // With no backend feature compiled in, nothing registers
    // and the binding is never mutated.
    #[cfg_attr(
        not(any(
            feature = "rpm",
            feature = "deb",
            feature = "arch",
            feature = "apk",
            feature = "flatpak",
            feature = "docker",
            feature = "kiwi",
            feature = "productcompose",
            feature = "preinstallimage"
        )),
        allow(unused_mut)
    )]
    let mut registry = Registry::new();
    #[cfg(feature = "rpm")]
    registry.register(Box::new(crate::RpmBackend::new()))?;
    #[cfg(feature = "deb")]
    registry.register(Box::new(crate::DebBackend::new()))?;
    #[cfg(feature = "arch")]
    registry.register(Box::new(crate::ArchBackend::new()))?;
    #[cfg(feature = "apk")]
    registry.register(Box::new(crate::ApkBackend::new()))?;
    #[cfg(feature = "flatpak")]
    registry.register(Box::new(crate::FlatpakBackend::default()))?;
    #[cfg(feature = "kiwi")]
    registry.register(Box::new(crate::KiwiBackend::new()))?;
    #[cfg(feature = "docker")]
    registry.register(Box::new(crate::DockerBackend::new()))?;
    #[cfg(feature = "preinstallimage")]
    registry.register(Box::new(crate::PreinstallImageBackend::new()))?;
    #[cfg(feature = "productcompose")]
    registry.register(Box::new(crate::ProductComposeBackend::new()))?;
    Ok(registry)
}

/// One dispatched JSON invocation, resolved before it runs so a
/// failure or panic can still write the promised verdict.
enum Surface {
    Info(PathBuf),
    Run {
        request: PathBuf,
        verdict: PathBuf,
    },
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

fn dispatch(args: &[OsString]) -> Option<Surface> {
    match args.first().map(OsString::as_os_str) {
        Some(first) if first == "info" => {
            if args.len() == 2 && is_help(&args[1]) {
                return Some(Surface::Done(subcommand_help("info")));
            }
            Some(match path_args(&args[1..], 1) {
                Some(paths) => Surface::Info(paths.into_iter().next().expect("count checked")),
                None => usage("info <info.json>"),
            })
        }
        Some(first) if first == "run" => {
            if args.len() == 2 && is_help(&args[1]) {
                return Some(Surface::Done(subcommand_help("run")));
            }
            Some(match path_args(&args[1..], 2) {
                Some(paths) => {
                    let mut paths = paths.into_iter();
                    Surface::Run {
                        request: paths.next().expect("count checked"),
                        verdict: paths.next().expect("count checked"),
                    }
                }
                None => usage("run <request.json> <verdict.json>"),
            })
        }
        _ => None,
    }
}

/// Hidden first token an embedder binary uses to route its
/// own argv into the engine dispatch: the delivered copy is
/// invoked as `<binary> __buildcrab-engine info|run ...`.
/// The identity-drop helper and bwrap shim re-executions
/// carry no prefix; [`run_embedder_dispatch_os`] owns those
/// shapes directly.
pub const SELF_EXEC_TOKEN: &str = "__buildcrab-engine";

/// Embedder entry: own only the self-exec token, the
/// identity-drop helper token and the bwrap shim shape.
/// Bare `info`/`run` stays the embedder's own CLI surface,
/// unlike [`run_dispatch_os`] for the standalone binary.
pub fn run_embedder_dispatch_os(program: &OsStr, args: &[OsString]) -> Option<i32> {
    if args.first().is_some_and(|arg| arg == SELF_EXEC_TOKEN) {
        return run_dispatch_os(program, &args[1..]).or(Some(1));
    }
    if let Some(code) = bwrap_shim::run_if_shim(program, args) {
        return Some(code);
    }
    executor::run_exec_helper(args)
}

/// Run the engine dispatch when `args` (argv tokens after the
/// program name) select it: the bwrap shim by argv0 or hidden
/// token, the identity-drop helper token, or the `info`/`run`
/// JSON surface. `None` leaves argv to the embedder. Paths on
/// the JSON surface may be non-UTF-8.
pub fn run_dispatch_os(program: &OsStr, args: &[OsString]) -> Option<i32> {
    if let Some(code) = bwrap_shim::run_if_shim(program, args) {
        return Some(code);
    }
    // The identity-drop helper re-executes this binary; it is
    // not a caller surface and never reaches the registry.
    if let Some(code) = executor::run_exec_helper(args) {
        return Some(code);
    }
    let surface = dispatch(args)?;
    // Resolve the verdict path before execution so even a panic
    // can write the promised verdict: `run` names it in argv;
    // `info` and help promise no verdict at all.
    let verdict_path = match &surface {
        Surface::Run { verdict, .. } => Some(verdict.clone()),
        _ => None,
    };
    // A panic anywhere in execution becomes a refusal verdict
    // on the promised surface and exit 1, never exit 101.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(surface)));
    Some(match result {
        Ok(code) => code,
        Err(_) => {
            eprintln!("buildcrab: internal error; refusing");
            if let Some(path) = &verdict_path {
                json::write_refusal_verdict(path, "internal error; refusing");
            }
            1
        }
    })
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
        Surface::Done(code) => code,
    }
}
