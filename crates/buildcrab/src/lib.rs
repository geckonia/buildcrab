//! buildcrab binary surfaces, shared by the binary and the asset
//! generator so man pages and completions cannot drift from the CLI.
//!
//! Dispatch: a first argv token of `info` or `run` selects the JSON
//! surface; anything else is the OBS-compat surface (obs-build argv
//! verbatim, no subcommand token). The clap definition below covers
//! the JSON surface for man pages and completions; OBS-compat argv
//! is parsed by the quarantined parser in [`obs`], never by clap.

pub mod executor;
pub mod json;
pub mod obs;

use std::path::PathBuf;

use buildcrab_backends::{ApkBackend, ArchBackend, DebBackend, FlatpakBackend, RpmBackend};
use buildcrab_core::backend::{BackendError, Registry};
use clap::{Parser, Subcommand};

/// Rust build engine replacing obs-build: minimal container, add deps,
/// build software, return artifacts.
///
/// With no `info`/`run` subcommand, argv is the obs-build worker
/// surface: build flags and one recipe, exit codes 0-4, TOPDIR root
/// layout. See `buildcrab --help` for that surface.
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

/// Registry with every implemented recipe backend. Claimed entries
/// stay empty until a backend's dual-run corpus is clean, so the
/// engine refuses real builds fail-closed meanwhile.
pub fn registry() -> Result<Registry, BackendError> {
    let mut registry = Registry::new();
    registry.register(Box::new(RpmBackend::new()))?;
    registry.register(Box::new(DebBackend::new()))?;
    registry.register(Box::new(ArchBackend::new()))?;
    registry.register(Box::new(ApkBackend::new()))?;
    registry.register(Box::new(FlatpakBackend::default()))?;
    Ok(registry)
}

/// Run the binary with argv tokens after the program name; returns
/// the process exit code.
pub fn run_cli(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("info") => match args {
            [_, path] => with_registry(|registry| json::run_info(&PathBuf::from(path), registry)),
            _ => usage("info <info.json>"),
        },
        Some("run") => match args {
            [_, request, verdict] => with_registry(|registry| {
                json::run_run(&PathBuf::from(request), &PathBuf::from(verdict), registry)
            }),
            _ => usage("run <request.json> <verdict.json>"),
        },
        _ => with_registry(|registry| obs::run(args, registry)),
    }
}

fn usage(shape: &str) -> i32 {
    eprintln!("usage: buildcrab {shape}");
    1
}

fn with_registry(run: impl FnOnce(&Registry) -> i32) -> i32 {
    match registry() {
        Ok(registry) => run(&registry),
        Err(error) => {
            eprintln!("buildcrab: cannot build backend registry: {error}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use buildcrab_core::engine;

    #[test]
    fn registry_info_lists_all_backends_unclaimed() {
        let registry = registry().unwrap();
        let info = engine::info(&registry).unwrap();
        let ids: Vec<&str> = info.backends().iter().map(|backend| backend.id()).collect();
        assert_eq!(ids, ["apk", "arch", "deb", "flatpak", "rpm"]);
        assert!(
            info.backends()
                .iter()
                .all(|backend| backend.claimed().is_empty())
        );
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
    }
}
