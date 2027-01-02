//! Core types for the buildcrab engine.
//!
//! The engine contract is one invocation: prepare a minimal container
//! root, install dependencies, run the recipe tool inside the prepared
//! root, and return artifacts. A shell invocation enters a prepared
//! root for debugging (see [`shell`]). No VM options exist; see
//! `docs/design.md` for what is to be implemented and what is left behind.

pub(crate) mod archive_names;
pub mod artifacts;
pub mod backend;
pub mod contract;
pub mod declaration;
pub mod engine;
pub mod executor;
pub mod fsutil;
pub mod image_operation;
pub mod install;
pub mod metrics;
pub(crate) mod paths;
pub(crate) mod preinstall;
pub mod reproducible;
pub mod runner;
pub mod sccache;
pub mod shell;
pub mod step_op;
pub mod tar_xattr;
#[cfg(all(feature = "test-helper", unix))]
pub mod test_helper;

pub use archive_names::{ArchiveNameConflict, ArchiveNameIndex, MAX_ARCHIVE_NAME_COMPONENTS};
pub use contract::Stage;
pub use paths::{
    copy_contained_file_masked, copy_file_masked, create_dir_all_caller,
    create_dir_all_leaf_pinned, create_dir_all_pinned_created, create_dir_capped,
    ensure_root_component_mode, ensure_staged_dir, exclusive_temp_dir, exclusive_temp_file,
    hard_link_no_replace, has_special_bits, make_dir_private, masked_file_mode,
    named_symlink_metadata, physical_path, pin_dir_mode, sanitize_dir_mode,
    set_file_mode_no_follow,
};
