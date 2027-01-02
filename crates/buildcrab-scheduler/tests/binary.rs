//! The service binary end to end over the directory
//! transport: serve dispatches, worker runs and reports,
//! serve intakes and completes, publish writes the set.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "buildcrab-scheduler-binary-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_buildcrab-scheduler"))
        .args(args)
        .output()
        .unwrap()
}

fn write_config(dir: &TempDir, max_steps: u64, stop_when_complete: bool) -> PathBuf {
    let config = serde_json::json!({
        "state_path": dir.join("state.json"),
        "transport_root": dir.join("transport"),
        "jobs_path": dir.join("jobs.json"),
        "interval_ms": 10,
        "max_steps": max_steps,
        "stop_when_complete": stop_when_complete,
        "workers": [{
            "id": "w1",
            "arch": "x86_64",
            "memory_mib": 4096,
            "disk_mib": 20480
        }],
        "publish_candidate_path": dir.join("candidate.json"),
        "publish_dir": dir.join("published")
    });
    let path = dir.join("config.json");
    fs::write(&path, serde_json::to_string(&config).unwrap()).unwrap();
    path
}

#[test]
fn serve_worker_serve_completes_and_publishes() {
    let dir = TempDir::new("roundtrip");
    fs::write(
        dir.join("jobs.json"),
        serde_json::json!([{"id": "hello", "arch": "x86_64"}]).to_string(),
    )
    .unwrap();
    fs::write(
        dir.join("candidate.json"),
        serde_json::json!({
            "project": "openSUSE:Factory",
            "repository": "standard",
            "arch": "x86_64",
            "artifacts": [{
                "file_name": "hello-1.0-1.x86_64.rpm",
                "kind": "rpm",
                "size_bytes": 42,
                "sha256": "a".repeat(64)
            }]
        })
        .to_string(),
    )
    .unwrap();

    // First serve: dispatch to the static worker, publish
    // the candidate, stop at the step bound.
    let config = write_config(&dir, 1, false);
    let output = run(&["serve", "--config", config.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "serve: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let assignments = fs::read_dir(dir.join("transport/assignments"))
        .unwrap()
        .count();
    assert_eq!(assignments, 1);
    let index =
        fs::read_to_string(dir.join("published/openSUSE:Factory/standard/x86_64/index.txt"))
            .unwrap();
    assert!(index.contains("hello-1.0-1.x86_64.rpm rpm 42"));

    // Worker: run a succeeding command for the assignment.
    let output = run(&[
        "worker",
        "--transport-root",
        dir.join("transport").to_str().unwrap(),
        "--worker",
        "w1",
        "--job",
        "hello",
        "--attempt",
        "1",
        "--",
        "/bin/true",
    ]);
    assert!(
        output.status.success(),
        "worker: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Second serve: intake the outcome, graph completes.
    let config = write_config(&dir, 5, true);
    let output = run(&["serve", "--config", config.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "serve again: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("state.json")).unwrap()).unwrap();
    assert_eq!(state["outcomes"]["hello"], "succeeded");
}

#[test]
fn worker_without_assignment_refuses() {
    let dir = TempDir::new("no-assignment");
    let output = run(&[
        "worker",
        "--transport-root",
        dir.join("transport").to_str().unwrap(),
        "--worker",
        "w1",
        "--",
        "/bin/true",
    ]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no assignment for worker w1"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn pools_without_kubernetes_refuse_at_config_load() {
    let dir = TempDir::new("bad-config");
    let config = serde_json::json!({
        "state_path": dir.join("state.json"),
        "transport_root": dir.join("transport"),
        "pools": [{
            "name": "x86-64",
            "arch": "x86_64",
            "concurrency": 1,
            "memory_mib": 4096,
            "disk_mib": 20480,
            "image": "example.invalid/buildcrab:latest",
            "command": ["buildcrab", "run", "request.json"]
        }]
    });
    let path = dir.join("config.json");
    fs::write(&path, config.to_string()).unwrap();
    let output = run(&["serve", "--config", path.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("pools require kubernetes"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn version_answers() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).starts_with("buildcrab-scheduler "),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}
