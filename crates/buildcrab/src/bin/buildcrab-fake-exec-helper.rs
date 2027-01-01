//! Fake identity-drop helper for the executor tests; see
//! `buildcrab_core::test_helper` for the modes. The
//! `setgroups-launcher` mode first takes supplementary
//! groups 0 and 1234, which needs the `nix` setter
//! rustix does not expose.

fn main() {
    #[cfg(target_os = "linux")]
    {
        let mode = std::env::current_exe()
            .ok()
            .and_then(|exe| {
                exe.file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
            })
            .unwrap_or_default();
        if mode.contains("setgroups") {
            nix::unistd::setgroups(&[
                nix::unistd::Gid::from_raw(0),
                nix::unistd::Gid::from_raw(1234),
            ])
            .expect("take supplementary groups for the drop probe");
        }
    }
    #[cfg(unix)]
    std::process::exit(buildcrab_core::test_helper::fake_exec_helper_main());
}
