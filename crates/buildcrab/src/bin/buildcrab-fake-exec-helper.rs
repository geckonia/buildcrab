//! Fake identity-drop helper for the executor tests; see
//! `buildcrab_core::test_helper` for the modes.

fn main() {
    #[cfg(unix)]
    std::process::exit(buildcrab_core::test_helper::fake_exec_helper_main());
}
