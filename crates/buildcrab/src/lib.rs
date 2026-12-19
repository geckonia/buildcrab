//! buildcrab CLI definition, shared by the binary and the asset
//! generator so man pages and completions cannot drift from the CLI.

pub mod backends;

use buildcrab_core::backend::{BackendError, Registry};
use buildcrab_flatpak::FlatpakBackend;
use buildcrab_rpm::RpmBackend;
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

/// Registry with every implemented recipe backend. Claimed entries
/// stay empty until a backend's dual-run corpus is clean, so the
/// engine refuses real builds fail-closed meanwhile.
pub fn registry() -> Result<Registry, BackendError> {
    let mut registry = Registry::new();
    registry.register(Box::new(RpmBackend::new()))?;
    registry.register(Box::new(backends::deb::DebBackend::new()))?;
    registry.register(Box::new(backends::arch::ArchBackend::new()))?;
    registry.register(Box::new(backends::apk::ApkBackend::new()))?;
    registry.register(Box::new(FlatpakBackend::default()))?;
    Ok(registry)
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
}
