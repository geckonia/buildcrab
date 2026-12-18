//! Core types for the buildcrab engine.
//!
//! The engine contract is one invocation: prepare a minimal container
//! root, install dependencies, run the recipe tool inside the prepared
//! root, and return artifacts. No VM or chroot options exist; see
//! `docs/design.md` for what is to be implemented and what is left behind.

pub mod artifacts;
pub mod backend;
pub mod metrics;

/// A build stage, reported structurally instead of scraped from logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Prepare the container root.
    Init,
    /// Install build dependencies into the root.
    Install,
    /// Run recipe scriptlets.
    Scriptlet,
    /// Run the recipe build tool.
    Build,
}

impl Stage {
    /// Stable lowercase name for machine-readable verdicts.
    pub fn name(self) -> &'static str {
        match self {
            Stage::Init => "init",
            Stage::Install => "install",
            Stage::Scriptlet => "scriptlet",
            Stage::Build => "build",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Stage;

    #[test]
    fn stage_names_are_stable() {
        assert_eq!(Stage::Init.name(), "init");
        assert_eq!(Stage::Install.name(), "install");
        assert_eq!(Stage::Scriptlet.name(), "scriptlet");
        assert_eq!(Stage::Build.name(), "build");
    }
}
