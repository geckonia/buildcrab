//! JSON request/verdict surface: `buildcrab info <info.json>` and
//! `buildcrab run <request.json> <verdict.json>`.
//!
//! Thin adapter: read one typed request, call the engine, write one
//! verdict. `run` always writes a verdict when the verdict path is
//! writable — including an unreadable, invalid, or
//! contract-mismatched request — and exits 0 only on a success
//! verdict. No other exit codes exist on this surface.

use std::fs;
use std::path::Path;

use buildcrab_core::backend::Registry;
use buildcrab_core::contract::{ErrorKind, Verdict, parse_request};
use buildcrab_core::engine;

use crate::executor::{DEFAULT_BUILD_GID, DEFAULT_BUILD_UID, RootExecutor};

fn write_json(path: &Path, value: &impl serde::Serialize) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| format!("cannot serialize {}: {error}", path.display()))?;
    text.push('\n');
    fs::write(path, text).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// `info <info.json>`: write discovery output, exit 0; an
/// unwritable path exits 1 with a stderr diagnostic.
pub fn run_info(path: &Path, registry: &Registry) -> i32 {
    let info = match engine::info(registry) {
        Ok(info) => info,
        Err(error) => {
            eprintln!("buildcrab: cannot build engine info: {error}");
            return 1;
        }
    };
    match write_json(path, &info) {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("buildcrab: {message}");
            1
        }
    }
}

/// `run <request.json> <verdict.json>`: always write a verdict when
/// the verdict path is writable; exit 0 iff the verdict outcome is
/// success.
pub fn run_run(request_path: &Path, verdict_path: &Path, registry: &Registry) -> i32 {
    let verdict = match fs::read_to_string(request_path) {
        Ok(text) => match parse_request(&text, engine::ENGINE_VERSION) {
            Ok(request) => {
                let layout = request.root_layout();
                let (uid, gid) = match request.build_user() {
                    Some(user) => (user.uid(), user.gid()),
                    None => (DEFAULT_BUILD_UID, DEFAULT_BUILD_GID),
                };
                let mut executor =
                    RootExecutor::new(layout.root().to_owned(), layout.home_dir(), uid, gid);
                engine::run(&request, registry, &mut executor)
            }
            Err(verdict) => *verdict,
        },
        Err(error) => Verdict::stable_refusal(
            engine::ENGINE_VERSION,
            ErrorKind::InvalidRequest,
            format!("cannot read request {}: {error}", request_path.display()),
        ),
    };
    let success = verdict.is_success();
    match write_json(verdict_path, &verdict) {
        Ok(()) => {
            if success {
                0
            } else {
                1
            }
        }
        Err(message) => {
            eprintln!("buildcrab: {message}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry;

    #[test]
    fn info_writes_discovery_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("info.json");
        assert_eq!(run_info(&path, &registry().unwrap()), 0);
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(value["contract_range"]["min"], 1);
        assert_eq!(value["contract_range"]["max"], 1);
        let ids: Vec<&str> = value["backends"]
            .as_array()
            .unwrap()
            .iter()
            .map(|backend| backend["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["apk", "arch", "deb", "flatpak", "rpm"]);
        assert!(value["backends"].as_array().unwrap().iter().all(|backend| {
            backend["claimed"]
                .as_array()
                .is_none_or(|claimed| claimed.is_empty())
        }));
    }

    #[test]
    fn info_unwritable_path_exits_1() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing/info.json");
        assert_eq!(run_info(&path, &registry().unwrap()), 1);
    }

    #[test]
    fn run_always_writes_a_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let registry = registry().unwrap();
        for (name, request) in [
            ("absent", None),
            ("garbage", Some("not json")),
            ("no-version", Some("{}")),
            ("mismatch", Some(r#"{"contract_version": 99}"#)),
        ] {
            let request_path = dir.path().join(format!("{name}-request.json"));
            if let Some(request) = request {
                fs::write(&request_path, request).unwrap();
            }
            let verdict_path = dir.path().join(format!("{name}-verdict.json"));
            assert_eq!(
                run_run(&request_path, &verdict_path, &registry),
                1,
                "{name}"
            );
            let value: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&verdict_path).unwrap()).unwrap();
            assert_eq!(value["outcome"], "failure", "{name}");
            assert_eq!(value["stage"], "init", "{name}");
        }
        let mismatch: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("mismatch-verdict.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(mismatch["error_kind"], "contract");
        let no_version: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("no-version-verdict.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(no_version["error_kind"], "invalid");
    }

    #[test]
    fn run_unclaimed_build_refuses_with_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        fs::write(sources.join("demo.spec"), "Name: demo\n").unwrap();
        let request = serde_json::json!({
            "contract_version": 1,
            "backend": "rpm",
            "recipe": "demo.spec",
            "sources": sources,
            "arch": "x86_64",
            "distro": {"id": "example"},
            "root_layout": {"root": dir.path().join("root")},
        });
        let request_path = dir.path().join("request.json");
        fs::write(&request_path, request.to_string()).unwrap();
        let verdict_path = dir.path().join("verdict.json");
        assert_eq!(
            run_run(&request_path, &verdict_path, &registry().unwrap()),
            1
        );
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&verdict_path).unwrap()).unwrap();
        assert_eq!(value["outcome"], "failure");
        assert_eq!(value["error_kind"], "unsupported");
        assert!(
            value["unchanged"]
                .as_bool()
                .is_none_or(|unchanged| !unchanged)
        );
    }
}
