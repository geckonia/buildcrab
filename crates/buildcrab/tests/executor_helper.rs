#![cfg(target_os = "linux")]

//! Linux identity-drop helper probes against the built binary.
//!
//! These live in an integration test so Cargo builds the
//! matching `buildcrab` binary and names it through
//! `CARGO_BIN_EXE_buildcrab`: a unit test would depend on an
//! already-built CLI beside the test binary, which a fresh
//! target directory does not have and a warm one may hold
//! stale. The executor side of the same path (helper argv,
//! step env carried as data, refusal report mapping) is
//! covered by the executor unit tests with a fake helper.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

/// Build user identity the helper drops to.
const BUILD_UID: &str = "399";
const BUILD_GID: &str = "399";

fn current_uid() -> u32 {
    let output = Command::new("id").arg("-u").output().unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// Per-test directory holding the helper report file.
struct ProbeDir {
    path: PathBuf,
    report: PathBuf,
}

impl ProbeDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "buildcrab-executor-helper-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        let report = path.join("report");
        fs::write(&report, "").unwrap();
        ProbeDir { path, report }
    }

    fn report_text(&self) -> String {
        fs::read_to_string(&self.report).unwrap()
    }
}

impl Drop for ProbeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Run the built binary as the identity-drop helper, exactly
/// as the executor spawns it: no step environment in the
/// helper process, env entries carried as argv data.
fn run_helper(dir: &ProbeDir, env_entries: &[&str], program: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_buildcrab"))
        .arg("--buildcrab-exec-as")
        .arg(BUILD_UID)
        .arg(BUILD_GID)
        .arg(&dir.report)
        .arg(env_entries.len().to_string())
        .args(env_entries)
        .arg("--")
        .args(program)
        .env_clear()
        .output()
        .unwrap()
}

#[test]
fn identity_change_drops_groups_or_refuses_unsupported() {
    let dir = ProbeDir::new("identity");
    // Supplementary groups are the Groups: line; `id -G`
    // would also print the primary gid.
    let output = run_helper(
        &dir,
        &["PATH=/usr/bin:/bin"],
        &[
            "sh",
            "-c",
            "id -u; id -g; grep '^Groups:' /proc/self/status",
        ],
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if current_uid() == 0 {
        // Root engine: the drop succeeds and the build user
        // runs with empty supplementary groups.
        assert!(output.status.success(), "{stdout}");
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines[0], BUILD_UID, "{stdout}");
        assert_eq!(lines[1], BUILD_GID, "{stdout}");
        assert_eq!(lines[2].trim_end(), "Groups:", "{stdout}");
        assert_eq!(dir.report_text(), "");
    } else {
        // Unprivileged engine cannot clear supplementary
        // groups: refusal naming setgroups, step never runs.
        assert_eq!(output.status.code(), Some(125), "{output:?}");
        assert!(stdout.is_empty(), "denied step ran: {stdout}");
        let report = dir.report_text();
        assert!(
            report.starts_with("unsupported\t") && report.contains("setgroups"),
            "{report}"
        );
    }
}

#[test]
fn step_env_is_not_live_in_the_drop_helper() {
    // A loader variable in step env must not reach the helper
    // process; on the denial path the refusal is still the
    // setgroups construct with no loader complaint, and as
    // root the step runs with the variable set only for
    // itself.
    let dir = ProbeDir::new("env");
    let output = run_helper(
        &dir,
        &[
            "PATH=/usr/bin:/bin",
            "LD_PRELOAD=/nonexistent/buildcrab-probe.so",
        ],
        &["sh", "-c", "echo LD_PRELOAD=$LD_PRELOAD"],
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !stderr.contains("LD_PRELOAD"),
        "loader variable was live in the helper: {stderr}"
    );
    if current_uid() == 0 {
        assert!(output.status.success(), "{stdout}{stderr}");
        assert!(
            stdout.contains("LD_PRELOAD=/nonexistent/buildcrab-probe.so"),
            "{stdout}"
        );
        assert_eq!(dir.report_text(), "");
    } else {
        assert_eq!(output.status.code(), Some(125), "{output:?}");
        assert!(stdout.is_empty(), "denied step ran: {stdout}");
        let report = dir.report_text();
        assert!(
            report.starts_with("unsupported\t") && report.contains("setgroups"),
            "{report}"
        );
    }
}
