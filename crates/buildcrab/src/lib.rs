//! buildcrab CLI definition, shared by the binary and the asset
//! generator so man pages and completions cannot drift from the CLI.

pub mod backends;

use clap::{Parser, Subcommand};

/// Rust build engine replacing obs-build: minimal container, add deps,
/// build software, return artifacts.
#[derive(Debug, Parser)]
#[command(name = "buildcrab", version, about, disable_help_subcommand = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print the engine version and supported recipe formats.
    Info,
}

/// Recipe formats the engine claims. A format is listed only when its
/// dual-run corpus is clean; unsupported formats fail loudly.
pub const SUPPORTED_FORMATS: &[&str] = &[];
