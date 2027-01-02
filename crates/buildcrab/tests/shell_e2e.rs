//! Shell surface end to end through the binary dispatch:
//! `buildcrab shell <request.json> <result.json>` enters a
//! preserved root. The fake-root case proves the refusal
//! shape without privilege; the real-root case is ignored
//! like the live corpus because chroot and the proc/sys/dev
//! mounts need the deployment container shape
//! (SYS_ADMIN+MKNOD as container root).

use std::fs;
use std::path::Path;

fn write_request(dir: &Path, root: &Path, commands: &[&str]) -> std::path::PathBuf {
    let request = serde_json::json!({
        "contract_version": 1,
        "root_layout": {"root": root},
        "commands": commands,
        "timeout_secs": 30,
    });
    let path = dir.join("shell-request.json");
    fs::write(&path, serde_json::to_string(&request).unwrap()).unwrap();
    path
}

#[test]
fn shell_refuses_a_missing_root_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("preserved-root");
    let request = write_request(dir.path(), &root, &["echo hi"]);
    let result = dir.path().join("shell-result.json");
    let code = buildcrab::run_cli(&[
        "shell".to_owned(),
        request.to_str().unwrap().to_owned(),
        result.to_str().unwrap().to_owned(),
    ]);
    assert_eq!(code, 1);
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&result).unwrap()).unwrap();
    assert_eq!(value["outcome"], "refused", "{value}");
    // Off Linux the shell refuses as unsupported before
    // the root is judged; on Linux the missing root is
    // the refusal.
    #[cfg(target_os = "linux")]
    {
        assert_eq!(value["error_kind"], "invalid", "{value}");
        assert!(
            value["diagnostic"].as_str().unwrap().contains("root"),
            "{value}"
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(value["error_kind"], "unsupported", "{value}");
        assert!(
            value["diagnostic"].as_str().unwrap().contains("Linux"),
            "{value}"
        );
    }
    assert!(value.get("exit_code").is_none(), "{value}");
}

/// Real root: host `/bin/sh` and its libraries copied into a
/// preserved-root shape, entered through the dispatch. Run
/// inside the deployment container shape; the shell runs as
/// the build user in the layout build directory with proc
/// mounted, and stdout/stderr/exit stay separate.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "live e2e: needs the deployment container shape for chroot and mounts"]
fn shell_enters_a_real_root() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("preserved-root");
    for sub in [
        "bin",
        "BUILD",
        "SOURCES",
        "OTHER",
        "RPMS",
        "SRPMS",
        "home/abuild",
    ] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }
    // Copy /bin/sh and every library ldd names, at their
    // absolute paths below the root.
    let ldd = std::process::Command::new("ldd")
        .arg("/bin/sh")
        .output()
        .unwrap();
    assert!(ldd.status.success());
    let mut copied = vec!["/bin/sh".to_owned()];
    for line in String::from_utf8_lossy(&ldd.stdout).lines() {
        for token in line.split_whitespace() {
            if token.starts_with('/') {
                copied.push(token.to_owned());
            }
        }
    }
    for path in copied {
        let target = root.join(path.trim_start_matches('/'));
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(&path, &target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let request = write_request(
        dir.path(),
        &root,
        &[
            "echo shell-out $(pwd) uid=$(id -u 2>/dev/null || echo unknown)",
            "echo shell-err >&2",
            "test -d /proc/self",
            "exit 7",
        ],
    );
    // `id` is not in the root; the fragment tolerates that.
    // The joined fragments run with `&&`, so exit 7 is the
    // shell exit only when every earlier fragment succeeds.
    let result = dir.path().join("shell-result.json");
    // Through the real binary: the shell re-executes it as
    // the identity-drop helper, which an in-process call
    // cannot stand in for.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_buildcrab"))
        .arg("shell")
        .arg(&request)
        .arg(&result)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        fs::read_to_string(&result).unwrap()
    );
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&result).unwrap()).unwrap();
    assert_eq!(value["outcome"], "ran", "{value}");
    assert_eq!(value["exit_code"], 7, "{value}");
    assert!(
        value["stdout"]
            .as_str()
            .unwrap()
            .contains("shell-out /BUILD"),
        "{value}"
    );
    assert_eq!(value["stderr"], "shell-err\n", "{value}");
}
