//! Core types for the buildcrab engine.
//!
//! The engine contract is one invocation: prepare a minimal container
//! root, install dependencies, run the recipe tool inside the prepared
//! root, and return artifacts. No VM or chroot options exist; see
//! `docs/design.md` for what is to be implemented and what is left behind.

pub mod artifacts;
pub mod backend;
pub mod contract;
pub mod engine;
pub mod install;
pub mod metrics;
pub(crate) mod paths;
pub mod runner;
pub mod sccache;

pub use contract::Stage;
pub use paths::{named_symlink_metadata, physical_path};
