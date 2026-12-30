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
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Build user identity the helper drops to.
const BUILD_UID: &str = "399";
const BUILD_GID: &str = "399";

fn current_uid() -> u32 {
    current_id("-u")
}

fn current_gid() -> u32 {
    current_id("-g")
}

fn current_id(flag: &str) -> u32 {
    let output = Command::new("id").arg(flag).output().unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// Per-test directory holding the helper report file: a
/// `tempfile` directory (random suffix, removed on drop), so
/// no pre-planted symlink at a predictable path is followed.
struct ProbeDir {
    _temp: tempfile::TempDir,
    report: PathBuf,
}

impl ProbeDir {
    fn new(name: &str) -> Self {
        let temp = tempfile::Builder::new()
            .prefix(&format!("buildcrab-executor-helper-{name}-"))
            .tempdir()
            .unwrap();
        let report = temp.path().join("report");
        fs::write(&report, "").unwrap();
        ProbeDir {
            _temp: temp,
            report,
        }
    }

    fn path(&self) -> &Path {
        self._temp.path()
    }

    fn report_text(&self) -> String {
        fs::read_to_string(&self.report).unwrap()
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
    if current_uid() == 0 {
        // The step itself runs with the loader variable
        // set, so ld.so may complain about the missing
        // preload on the step's stderr; that complaint is
        // the step's, not the helper's.
        assert!(output.status.success(), "{stdout}{stderr}");
        assert!(
            stdout.contains("LD_PRELOAD=/nonexistent/buildcrab-probe.so"),
            "{stdout}"
        );
        assert_eq!(dir.report_text(), "");
    } else {
        // Denial path: the step never runs, so any loader
        // complaint means the variable was live in the
        // helper process itself.
        assert!(
            !stderr.contains("LD_PRELOAD"),
            "loader variable was live in the helper: {stderr}"
        );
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
fn step_cgroup_placement_and_keep_identity() {
    // Fake step cgroup: placement is a pid write to
    // cgroup.procs before exec, so the step program sees
    // its own pid already recorded there. Keep-identity
    // keeps the engine identity and groups.
    let dir = ProbeDir::new("cgroup");
    let cgroup = dir.path().join("step-cgroup");
    fs::create_dir_all(&cgroup).unwrap();
    fs::write(cgroup.join("cgroup.procs"), "").unwrap();
    let uid = current_uid().to_string();
    let gid = current_gid().to_string();
    let output = Command::new(env!("CARGO_BIN_EXE_buildcrab"))
        .arg("--buildcrab-exec-as")
        .arg(&uid)
        .arg(&gid)
        .arg(&dir.report)
        .arg("1")
        .arg("PATH=/usr/bin:/bin")
        .arg("--step-cgroup")
        .arg(&cgroup)
        .arg("--keep-identity")
        .arg("--")
        .args(["sh", "-c", "echo $$; id -u"])
        .env_clear()
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        fs::read_to_string(cgroup.join("cgroup.procs")).unwrap(),
        lines[0],
        "helper placed itself before exec"
    );
    assert_eq!(lines[1], uid);
    assert_eq!(dir.report_text(), "");

    // Denied placement refuses instead of running
    // uncontained: no cgroup.procs to write.
    let missing = dir.path().join("no-such-cgroup");
    let output = Command::new(env!("CARGO_BIN_EXE_buildcrab"))
        .arg("--buildcrab-exec-as")
        .arg(&uid)
        .arg(&gid)
        .arg(&dir.report)
        .arg("0")
        .arg("--step-cgroup")
        .arg(&missing)
        .arg("--keep-identity")
        .arg("--")
        .args(["true"])
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(
        dir.report_text().contains("uncontained"),
        "{}",
        dir.report_text()
    );
}

#[test]
fn declared_umask_sets_the_step_mask() {
    // The typed umask declaration reaches the step
    // process through the helper: the step reports the
    // declared mask and a file it creates carries the
    // mode that mask leaves, whatever the ambient mask
    // of the test process is.
    use std::os::unix::fs::PermissionsExt;

    let dir = ProbeDir::new("umask");
    let uid = current_uid().to_string();
    let gid = current_gid().to_string();
    let created = dir.path().join("created");
    let output = Command::new(env!("CARGO_BIN_EXE_buildcrab"))
        .arg("--buildcrab-exec-as")
        .arg(&uid)
        .arg(&gid)
        .arg(&dir.report)
        .arg("1")
        .arg("PATH=/usr/bin:/bin")
        .arg("--keep-identity")
        .arg("--umask")
        .arg("0077")
        .arg("--")
        .args(["sh", "-c", &format!("umask; touch {}", created.display())])
        .env_clear()
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert_eq!(stdout.trim(), "0077", "{stdout}");
    let mode = fs::metadata(&created).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "created mode {mode:04o}");
    assert_eq!(dir.report_text(), "");
}
