//! Fake identity-drop helper for tests; see
//! `buildcrab_core::test_helper` for the modes. The
//! helper protocol is Unix-only, so other platforms
//! build an empty example.

#[cfg(unix)]
fn main() {
    std::process::exit(buildcrab_core::test_helper::fake_exec_helper_main());
}

#[cfg(not(unix))]
fn main() {}
