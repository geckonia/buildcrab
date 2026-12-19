//! Spike: prove flatpak-builder's bubblewrap sandbox works in the
//! engine container before flatpak builds are claimed there.

use std::process::Command;

#[test]
#[ignore = "spike: requires flatpak-builder, bubblewrap, and nested user namespaces in the engine container"]
fn bubblewrap_sandbox_runs_rootless() {
    let bwrap = Command::new("bwrap")
        .args([
            "--unshare-user",
            "--ro-bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "true",
        ])
        .status()
        .expect("bwrap must be installed for the spike");
    assert!(bwrap.success(), "bwrap sandbox failed: {bwrap}");

    let builder = Command::new("flatpak-builder")
        .arg("--version")
        .status()
        .expect("flatpak-builder must be installed for the spike");
    assert!(builder.success(), "flatpak-builder failed: {builder}");
}
