//! The engine dispatch an embedder binary self-executes:
//! `info`/`run`/`shell` JSON surface, the identity-drop helper token,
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
use std::io::Write as _;
use std::path::PathBuf;

use buildcrab_core::backend::{BackendError, Registry};
use buildcrab_core::executor;
use clap::{CommandFactory, Parser, Subcommand};

use crate::bwrap_shim;
use crate::json;
use crate::shell_json;

/// Rust build engine replacing obs-build: minimal container, add deps,
/// build software, return artifacts.
///
/// With no `info`/`run`/`shell` subcommand, argv is the obs-build worker
/// surface: build flags and one recipe, exit codes 0-4 and 9 for generated build-requires, TOPDIR root
/// layout. See `buildcrab --help` for that surface. A recipe
/// literally named `info`, `run`, or `shell` builds after a bare `--`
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
    /// Enter a prepared root from a JSON shell request file
    /// and write the shell result JSON file. Exits 0 only
    /// when the shell ran; its exit code is result data.
    Shell {
        /// Path of the shell request JSON file to read.
        request: PathBuf,
        /// Path of the shell result JSON file to write.
        result: PathBuf,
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
    Shell {
        request: PathBuf,
        result: PathBuf,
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

/// A diagnostic on stderr that can never panic the public
/// entry point when stderr itself is unwritable.
fn diagnostic(message: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{message}");
}

/// Subcommand help to `out`: a failed write (a full disk, a
/// closed pipe) is a failure code, never a panic, and help
/// promises no verdict on either path.
fn subcommand_help<W: std::io::Write>(name: &str, out: &mut W) -> i32 {
    let mut cli = Cli::command();
    let Some(sub) = cli.find_subcommand_mut(name) else {
        return 1;
    };
    match sub
        .write_long_help(out)
        .and_then(|()| writeln!(out))
        .and_then(|()| out.flush())
    {
        Ok(()) => 0,
        Err(error) => {
            diagnostic(&format!("buildcrab: cannot write {name} help: {error}"));
            1
        }
    }
}

/// The executable name a usage line leads with: argv0's
/// file name, or a placeholder when argv0 names nothing.
fn program_name(program: &OsStr) -> String {
    let name = std::path::Path::new(program)
        .file_name()
        .unwrap_or(program)
        .to_string_lossy();
    if name.is_empty() {
        "<program>".to_owned()
    } else {
        name.into_owned()
    }
}

/// How the caller invoked this dispatch, as a usage line
/// must spell it: the standalone binary by its own name,
/// an embedder by its name plus the self-exec token it
/// actually consumes.
fn invocation(program: &OsStr, prefixed: bool) -> String {
    if prefixed {
        format!("{} {SELF_EXEC_TOKEN}", program_name(program))
    } else {
        program_name(program)
    }
}

fn usage(shape: &str, invocation: &str, out: &mut dyn std::io::Write) -> Surface {
    let _ = writeln!(out, "usage: {invocation} {shape}");
    Surface::Done(1)
}

fn dispatch(
    args: &[OsString],
    invocation: &str,
    usage_out: &mut dyn std::io::Write,
) -> Option<Surface> {
    match args.first().map(OsString::as_os_str) {
        Some(first) if first == "info" => {
            if args.len() == 2 && is_help(&args[1]) {
                return Some(Surface::Done(subcommand_help(
                    "info",
                    &mut std::io::stdout().lock(),
                )));
            }
            Some(match path_args(&args[1..], 1) {
                Some(paths) => Surface::Info(paths.into_iter().next().expect("count checked")),
                None => usage("info <info.json>", invocation, usage_out),
            })
        }
        Some(first) if first == "run" => {
            if args.len() == 2 && is_help(&args[1]) {
                return Some(Surface::Done(subcommand_help(
                    "run",
                    &mut std::io::stdout().lock(),
                )));
            }
            Some(match path_args(&args[1..], 2) {
                Some(paths) => {
                    let mut paths = paths.into_iter();
                    Surface::Run {
                        request: paths.next().expect("count checked"),
                        verdict: paths.next().expect("count checked"),
                    }
                }
                None => usage("run <request.json> <verdict.json>", invocation, usage_out),
            })
        }
        Some(first) if first == "shell" => {
            if args.len() == 2 && is_help(&args[1]) {
                return Some(Surface::Done(subcommand_help(
                    "shell",
                    &mut std::io::stdout().lock(),
                )));
            }
            Some(match path_args(&args[1..], 2) {
                Some(paths) => {
                    let mut paths = paths.into_iter();
                    Surface::Shell {
                        request: paths.next().expect("count checked"),
                        result: paths.next().expect("count checked"),
                    }
                }
                None => usage("shell <request.json> <result.json>", invocation, usage_out),
            })
        }
        _ => None,
    }
}

/// Hidden first token an embedder binary uses to route its
/// own argv into the engine dispatch: the delivered copy is
/// invoked as `<binary> __buildcrab-engine info|run|shell ...`.
/// The identity-drop helper and bwrap shim re-executions
/// carry no prefix; [`run_embedder_dispatch_os`] owns those
/// shapes directly.
pub const SELF_EXEC_TOKEN: &str = "__buildcrab-engine";

/// The engine surfaces a prefixed call may name, for the
/// diagnostic when it names none of them. The embedder's
/// own executable name leads both lines: the standalone
/// binary does not consume the self-exec token, so naming
/// it here would recommend an invocation that cannot work.
fn engine_usage(program: &OsStr) -> String {
    let invocation = invocation(program, true);
    format!(
        "usage: {invocation} info <info.json>\n       \
         {invocation} run <request.json> <verdict.json>\n       \
         {invocation} shell <request.json> <result.json>"
    )
}

/// Embedder entry: own only the self-exec token, the
/// identity-drop helper token and the bwrap shim shape.
/// Bare `info`/`run`/`shell` stays the embedder's own CLI surface,
/// unlike [`run_dispatch_os`] for the standalone binary.
pub fn run_embedder_dispatch_os(program: &OsStr, args: &[OsString]) -> Option<i32> {
    run_embedder_dispatch_os_to(program, args, &mut std::io::stderr())
}

fn run_embedder_dispatch_os_to<W: std::io::Write>(
    program: &OsStr,
    args: &[OsString],
    usage_out: &mut W,
) -> Option<i32> {
    if args.first().is_some_and(|arg| arg == SELF_EXEC_TOKEN) {
        return match run_dispatch_os_to(program, &args[1..], true, usage_out) {
            Some(code) => Some(code),
            None => {
                // The prefixed call named no engine surface:
                // say what it expects. Unprefixed argv stays
                // the embedder's and is never diagnosed here.
                let _ = writeln!(usage_out, "{}", engine_usage(program));
                Some(1)
            }
        };
    }
    if let Some(code) = bwrap_shim::run_if_shim(program, args) {
        return Some(code);
    }
    executor::run_exec_helper(args)
}

/// Run the engine dispatch when `args` (argv tokens after the
/// program name) select it: the bwrap shim by argv0 or hidden
/// token, the identity-drop helper token, or the
/// `info`/`run`/`shell` JSON surface. `None` leaves argv to
/// the embedder. Paths on
/// the JSON surface may be non-UTF-8.
pub fn run_dispatch_os(program: &OsStr, args: &[OsString]) -> Option<i32> {
    run_dispatch_os_to(program, args, false, &mut std::io::stderr())
}

fn run_dispatch_os_to(
    program: &OsStr,
    args: &[OsString],
    prefixed: bool,
    usage_out: &mut dyn std::io::Write,
) -> Option<i32> {
    if let Some(code) = bwrap_shim::run_if_shim(program, args) {
        return Some(code);
    }
    // The identity-drop helper re-executes this binary; it is
    // not a caller surface and never reaches the registry.
    if let Some(code) = executor::run_exec_helper(args) {
        return Some(code);
    }
    // Resolve the promised result path from the argv shape
    // before anything runs, so even a panic can write it:
    // `run` and `shell` name it in argv; `info` and help
    // promise no result at all.
    let verdict_path = match args.first().map(OsString::as_os_str) {
        Some(first) if first == "run" || first == "shell" => {
            path_args(&args[1..], 2).map(|paths| paths.into_iter().nth(1).expect("count checked"))
        }
        _ => None,
    };
    let shell_surface = args.first().is_some_and(|arg| arg == "shell");
    // Dispatch and execution share one panic boundary: a
    // panic anywhere in either becomes a refusal verdict on
    // the promised surface and exit 1, never exit 101.
    let invocation = invocation(program, prefixed);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch(args, &invocation, usage_out).map(execute)
    }));
    match result {
        Ok(code) => code,
        Err(_) => {
            diagnostic("buildcrab: internal error; refusing");
            if let Some(path) = &verdict_path {
                if shell_surface {
                    shell_json::write_shell_refusal(path, "internal error; refusing");
                } else {
                    json::write_refusal_verdict(path, "internal error; refusing");
                }
            }
            Some(1)
        }
    }
}

fn execute(surface: Surface) -> i32 {
    if let Surface::Done(code) = surface {
        return code;
    }
    // Shell enters a prepared root; no backend registry is
    // involved, so a registry failure cannot block debugging
    // a root a build already produced.
    if let Surface::Shell { request, result } = surface {
        return shell_json::run_shell(&request, &result);
    }
    let registry = match registry() {
        Ok(registry) => registry,
        Err(error) => {
            diagnostic(&format!(
                "buildcrab: cannot build backend registry: {error}"
            ));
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
        Surface::Shell { .. } => unreachable!("shell handled before registry"),
        Surface::Done(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingWriter;

    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(28))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(28))
        }
    }

    struct FlushFailingWriter;

    impl std::io::Write for FlushFailingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(28))
        }
    }

    #[test]
    fn subcommand_help_write_failure_is_a_code_not_a_panic() {
        for name in ["info", "run", "shell"] {
            assert_eq!(subcommand_help(name, &mut FailingWriter), 1, "{name}");
            assert_eq!(subcommand_help(name, &mut FlushFailingWriter), 1, "{name}");
            let mut out = Vec::new();
            assert_eq!(subcommand_help(name, &mut out), 0, "{name}");
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains(name), "{text}");
        }
    }

    #[test]
    fn prefixed_call_without_a_surface_refuses_with_usage() {
        let expected = engine_usage(OsStr::new("/usr/bin/geectl"));
        assert!(
            expected.contains("usage: geectl __buildcrab-engine info <info.json>"),
            "{expected}"
        );
        assert!(
            expected.contains("geectl __buildcrab-engine run <request.json> <verdict.json>"),
            "{expected}"
        );
        assert!(
            expected.contains("geectl __buildcrab-engine shell <request.json> <result.json>"),
            "{expected}"
        );
        for tokens in [vec![SELF_EXEC_TOKEN], vec![SELF_EXEC_TOKEN, "frobnicate"]] {
            let argv: Vec<OsString> = tokens.iter().map(OsString::from).collect();
            let mut usage = Vec::new();
            assert_eq!(
                run_embedder_dispatch_os_to(OsStr::new("geectl"), &argv, &mut usage),
                Some(1),
                "{tokens:?}"
            );
            let usage = String::from_utf8(usage).unwrap();
            assert!(
                usage.contains("usage: geectl __buildcrab-engine info <info.json>"),
                "{usage}"
            );
            assert!(
                usage.contains("geectl __buildcrab-engine run <request.json> <verdict.json>"),
                "{usage}"
            );
            assert!(!usage.contains("buildcrab __buildcrab-engine"), "{usage}");
        }
        // Wrong arity on a named surface names the same
        // embedder invocation, not the standalone binary.
        for (tokens, shape) in [
            (vec![SELF_EXEC_TOKEN, "info"], "info <info.json>"),
            (
                vec![SELF_EXEC_TOKEN, "run", "request.json"],
                "run <request.json> <verdict.json>",
            ),
            (
                vec![SELF_EXEC_TOKEN, "shell", "request.json"],
                "shell <request.json> <result.json>",
            ),
        ] {
            let argv: Vec<OsString> = tokens.iter().map(OsString::from).collect();
            let mut usage = Vec::new();
            assert_eq!(
                run_embedder_dispatch_os_to(OsStr::new("geectl"), &argv, &mut usage),
                Some(1),
                "{tokens:?}"
            );
            let usage = String::from_utf8(usage).unwrap();
            assert!(
                usage.contains(&format!("usage: geectl __buildcrab-engine {shape}")),
                "{usage}"
            );
            assert!(!usage.contains("buildcrab __buildcrab-engine"), "{usage}");
        }
        assert!(
            engine_usage(OsStr::new("")).contains("usage: <program> __buildcrab-engine"),
            "{}",
            engine_usage(OsStr::new(""))
        );
        // Unprefixed embedder argv is not the engine's to
        // diagnose: it falls through untouched and silent.
        let argv = vec![OsString::from("frobnicate")];
        let mut usage = Vec::new();
        assert_eq!(
            run_embedder_dispatch_os_to(OsStr::new("geectl"), &argv, &mut usage),
            None
        );
        assert!(usage.is_empty(), "{usage:?}");
    }
}
