//! The public engine dispatch an embedder binary (geectl)
//! self-executes: `info`/`run` JSON surface, the identity-drop
//! helper token, and the bwrap shim argv0, all behind one
//! entry that returns `None` for argv it does not own.

use std::ffi::{OsStr, OsString};

use buildcrab_backends::dispatch::{SELF_EXEC_TOKEN, run_dispatch_os, run_embedder_dispatch_os};

fn args(tokens: &[&str]) -> Vec<OsString> {
    tokens.iter().map(OsString::from).collect()
}

#[test]
fn dispatch_info_writes_discovery_json() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("info.json");
    let code = run_dispatch_os(
        OsStr::new("geectl"),
        &args(&["info", path.to_str().unwrap()]),
    );
    assert_eq!(code, Some(0));
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(value["engine_version"], buildcrab_backends::ENGINE_VERSION);
    assert_eq!(value["contract_range"]["min"], 1);
    assert_eq!(value["contract_range"]["max"], 1);
    let ids: Vec<&str> = value["backends"]
        .as_array()
        .unwrap()
        .iter()
        .map(|backend| backend["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"rpm"), "{ids:?}");
}

#[test]
fn dispatch_run_writes_a_verdict_for_a_missing_request() {
    let dir = tempfile::tempdir().unwrap();
    let verdict = dir.path().join("verdict.json");
    let code = run_dispatch_os(
        OsStr::new("geectl"),
        &args(&[
            "run",
            dir.path().join("absent.json").to_str().unwrap(),
            verdict.to_str().unwrap(),
        ]),
    );
    assert_eq!(code, Some(1));
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&verdict).unwrap()).unwrap();
    assert_eq!(value["outcome"], "failure");
    assert_eq!(value["engine_version"], buildcrab_backends::ENGINE_VERSION);
}

#[test]
fn dispatch_helper_token_is_owned_and_malformed_refuses() {
    // The identity-drop helper re-executes the embedder binary
    // with this token and no prefix: dispatch must own it, and
    // a malformed invocation refuses with the helper exit code
    // instead of falling through to the embedder CLI.
    assert_eq!(
        run_dispatch_os(OsStr::new("geectl"), &args(&["--buildcrab-exec-as"])),
        Some(125)
    );
}

#[test]
fn dispatch_leaves_foreign_argv_to_the_embedder() {
    assert_eq!(run_dispatch_os(OsStr::new("geectl"), &args(&[])), None);
    assert_eq!(
        run_dispatch_os(OsStr::new("geectl"), &args(&["local-build", "build"])),
        None
    );
    assert_eq!(
        run_dispatch_os(OsStr::new("geectl"), &args(&["--help"])),
        None
    );
}

#[test]
fn embedder_dispatch_owns_token_helper_and_shim_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("info.json");
    assert_eq!(
        run_embedder_dispatch_os(
            OsStr::new("geectl"),
            &args(&[SELF_EXEC_TOKEN, "info", path.to_str().unwrap()]),
        ),
        Some(0)
    );
    assert!(path.is_file());
    // Bare info/run is the embedder's surface, not the engine's.
    assert_eq!(
        run_embedder_dispatch_os(OsStr::new("geectl"), &args(&["info", "x.json"])),
        None
    );
    assert_eq!(
        run_embedder_dispatch_os(OsStr::new("geectl"), &args(&["--buildcrab-exec-as"])),
        Some(125)
    );
    assert_eq!(
        run_embedder_dispatch_os(OsStr::new("geectl"), &args(&["local-build"])),
        None
    );
    // Token with no engine surface refuses, never falls through.
    assert_eq!(
        run_embedder_dispatch_os(OsStr::new("geectl"), &args(&[SELF_EXEC_TOKEN])),
        Some(1)
    );
}
