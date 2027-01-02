//! JSON request/verdict surface: `buildcrab info <info.json>` and
//! `buildcrab run <request.json> <verdict.json>`.
//!
//! Thin adapter: read one typed request, call the engine, write one
//! verdict. `run` always writes a verdict when the verdict path is
//! writable — including an unreadable, invalid, or
//! contract-mismatched request — and exits 0 only on a success
//! verdict. No other exit codes exist on this surface.

#[cfg(test)]
use std::fs;
use std::path::Path;

use buildcrab_core::backend::Registry;
use buildcrab_core::contract::{ErrorKind, Verdict, parse_request};
use buildcrab_core::engine;

use buildcrab_core::executor::{DEFAULT_BUILD_GID, DEFAULT_BUILD_UID, RootExecutor};
use buildcrab_core::fsutil::read_text_capped;

/// Request read cap: contract bounds keep a real request far
/// below this; an oversized file refuses with a stable
/// verdict instead of materialising whole.
const MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;

/// Write JSON atomically: a temporary file in the same directory,
/// renamed over the target, so a reader never sees a truncated
/// verdict and a failed write leaves the previous file intact.
/// The rename replaces the target path itself; it never writes
/// through a symlink at the target.
fn write_json(path: &Path, value: &impl serde::Serialize) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| format!("cannot serialize {}: {error}", path.display()))?;
    text.push('\n');
    buildcrab_core::fsutil::atomic_write(
        path,
        text.as_bytes(),
        None,
        buildcrab_core::fsutil::AtomicTarget::ReplaceName,
        buildcrab_core::fsutil::AtomicParent::Resolve,
    )
}

/// Write a stable refusal verdict for failures before the engine
/// can run (registry construction, a caught panic). Best effort:
/// the caller reports the failure on stderr either way.
pub(crate) fn write_refusal_verdict(path: &Path, message: &str) {
    let verdict = Verdict::stable_refusal(
        engine::ENGINE_VERSION,
        ErrorKind::Engine,
        message.to_owned(),
    );
    if let Err(error) = write_json(path, &verdict) {
        eprintln!("buildcrab: {error}");
    }
}

/// `info <info.json>`: write discovery output, exit 0; an
/// unwritable path exits 1 with a stderr diagnostic.
pub(crate) fn run_info(path: &Path, registry: &Registry) -> i32 {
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
pub(crate) fn run_run(request_path: &Path, verdict_path: &Path, registry: &Registry) -> i32 {
    let verdict = match read_text_capped(request_path, MAX_REQUEST_BYTES, "request") {
        Ok(text) => match parse_request(&text, engine::ENGINE_VERSION) {
            Ok(request) => {
                // Pair declared URL inputs with the files the
                // source tree already carries, as the OBS
                // surface pairs its source view: a caller
                // source directory (an OBS checkout) holds the
                // fetched tarball under the name the URL or
                // its rename fragment declares, numbered
                // `Source0:` and unnumbered `Source:` alike.
                // A declaration refusal skips pairing; the
                // engine then reports it as before. A pairing
                // contract error (the materialized-input bound
                // above all) refuses here with its reason:
                // retaining the original request would lose
                // why pairing failed and misreport the URL as
                // merely unmaterialized.
                let declaration = match request.backend() {
                    Some(id) => registry.select(id),
                    None => request
                        .recipe()
                        .to_str()
                        .and_then(|recipe| registry.detect_selection(recipe).ok().flatten()),
                }
                .and_then(|selected| selected.backend().declare(&request).ok());
                let paired = match &declaration {
                    Some(declaration) => engine::pair_source_tree_url_inputs(
                        &request,
                        declaration,
                        request.sources(),
                    ),
                    None => Ok(None),
                };
                let request = match paired {
                    Ok(Some(paired)) => paired,
                    Ok(None) => request,
                    Err(error) => {
                        return finish_run(
                            verdict_path,
                            Verdict::stable_refusal(
                                engine::ENGINE_VERSION,
                                ErrorKind::InvalidRequest,
                                format!("pairing declared URL inputs failed: {error}"),
                            ),
                        );
                    }
                };
                let layout = request.root_layout();
                let (uid, gid) = match request.build_user() {
                    Some(user) => (user.uid(), user.gid()),
                    None => (DEFAULT_BUILD_UID, DEFAULT_BUILD_GID),
                };
                // Same prepared-root contract as the OBS
                // surface: build steps chroot into the root
                // (a login-shell step sources the root
                // profile, never the host's), install steps
                // stay on the host. The layout directories
                // are handed to the build user first.
                let mut executor =
                    RootExecutor::new(layout.root().to_owned(), layout.home_dir(), uid, gid)
                        .with_chroot_build_steps(vec![
                            layout.sources_dir(),
                            layout.build_dir(),
                            layout.other_dir(),
                            layout.rpms_dir(),
                            layout.srpms_dir(),
                        ]);
                engine::run(&request, registry, &mut executor)
            }
            Err(verdict) => *verdict,
        },
        Err(message) => {
            Verdict::stable_refusal(engine::ENGINE_VERSION, ErrorKind::InvalidRequest, message)
        }
    };
    finish_run(verdict_path, verdict)
}

/// Write the run verdict and map it to the surface exit
/// code: 0 iff the verdict outcome is success.
fn finish_run(verdict_path: &Path, verdict: Verdict) -> i32 {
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
    use crate::dispatch::registry;

    /// The request cap as a literal, deliberately not
    /// `MAX_REQUEST_BYTES`: fixtures derived from the
    /// production constant would shrink with it and stop
    /// pinning the cap value. Fixture size and expected
    /// column both derive from this one expression.
    const REQUEST_CAP: usize = 16 * 1024 * 1024;

    #[cfg(all(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    ))]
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
        assert_eq!(
            ids,
            [
                "apk",
                "arch",
                "deb",
                "docker",
                "flatpak",
                "kiwi",
                "preinstallimage",
                "productcompose",
                "rpm"
            ]
        );
        for backend in value["backends"].as_array().unwrap() {
            let empty = Vec::new();
            let claimed = match backend.get("claimed") {
                None => &empty,
                Some(claimed) => claimed
                    .as_array()
                    .expect("claimed present but not an array"),
            };
            let expected: &[crate::ClaimedRow] = crate::CLAIMED_ENTRIES
                .iter()
                .find(|(id, _)| Some(*id) == backend["id"].as_str())
                .map_or(&[], |(_, entries)| *entries);
            assert_eq!(claimed.len(), expected.len(), "{}", backend["id"]);
            for (entry, (distro, release, arches)) in claimed.iter().zip(expected) {
                assert_eq!(entry["distro"], *distro, "{}", backend["id"]);
                let actual_release = entry
                    .get("release")
                    .map(|release| release.as_str().expect("release present but not a string"));
                assert_eq!(actual_release, *release, "{}", backend["id"]);
                // ClaimedEntry omits arches for an empty
                // (architecture-wide) row; a present
                // non-array still fails.
                let actual: Vec<&str> = match entry.get("arches") {
                    None => Vec::new(),
                    Some(arches) => arches
                        .as_array()
                        .expect("arches present but not an array")
                        .iter()
                        .map(|arch| arch.as_str().unwrap())
                        .collect(),
                };
                assert_eq!(actual, *arches, "{}", backend["id"]);
                assert!(entry.get("reproducibility").is_none(), "{}", backend["id"]);
            }
        }
    }

    #[test]
    fn info_unwritable_path_exits_1() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing/info.json");
        assert_eq!(run_info(&path, &registry().unwrap()), 1);
    }

    #[test]
    fn oversized_request_refuses_naming_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let request = dir.path().join("request.json");
        let verdict = dir.path().join("verdict.json");
        fs::write(&request, " ".repeat(REQUEST_CAP + 1)).unwrap();
        assert_eq!(run_run(&request, &verdict, &registry().unwrap()), 1);
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&verdict).unwrap()).unwrap();
        let text = value.to_string();
        assert!(text.contains("byte cap"), "{text}");
    }

    #[test]
    fn request_at_the_cap_is_read_not_cap_refused() {
        let dir = tempfile::tempdir().unwrap();
        let request = dir.path().join("request.json");
        let verdict = dir.path().join("verdict.json");
        fs::write(&request, " ".repeat(REQUEST_CAP)).unwrap();
        assert_eq!(run_run(&request, &verdict, &registry().unwrap()), 1);
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&verdict).unwrap()).unwrap();
        let text = value.to_string();
        assert!(!text.contains("byte cap"), "{text}");
        // The parse refusal at the final column proves the
        // whole at-cap file was read, not merely that some
        // other failure lacked the cap phrase.
        assert_eq!(
            value["diagnostic"],
            format!("request is not a JSON object (line 1 column {REQUEST_CAP})"),
            "{text}"
        );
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
    fn write_json_replaces_atomically_without_following_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.json");
        fs::write(&target, "previous").unwrap();
        #[cfg(unix)]
        {
            let link = dir.path().join("verdict.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            write_json(&link, &serde_json::json!({"outcome": "failure"})).unwrap();
            // The link itself was replaced; its target is untouched.
            assert_eq!(fs::read_to_string(&target).unwrap(), "previous");
            assert!(
                !fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            let value: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&link).unwrap()).unwrap();
            assert_eq!(value["outcome"], "failure");
        }
        // No temporary files are left behind.
        let names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        // The symlink half above is unix-only.
        assert_eq!(names.len(), if cfg!(unix) { 2 } else { 1 }, "{names:?}");
    }

    #[cfg(feature = "rpm")]
    #[test]
    fn run_build_attempts_and_reports_verdict() {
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
        assert_eq!(value["error_kind"], "recipe");
        assert!(
            value["unchanged"]
                .as_bool()
                .is_none_or(|unchanged| !unchanged)
        );
    }

    #[cfg(feature = "rpm")]
    #[test]
    fn run_pairs_url_source_with_present_source_tree_file() {
        // The unnumbered Source with a rename fragment: the
        // checkout carries the tarball under the fragment
        // name, so the JSON surface pairs it instead of
        // refusing a URL input with no materialized file.
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        fs::write(
            sources.join("demo.spec"),
            "Name: demo\nVersion: 1.2\nRelease: 1\nSummary: demo\nLicense: MIT\nSource: https://example.invalid/v%{version}.tar.gz#/%{name}-%{version}.tar.gz\n\n%description\ndemo\n\n%files\n",
        )
        .unwrap();
        fs::write(sources.join("demo-1.2.tar.gz"), "tarball\n").unwrap();
        let request = serde_json::json!({
            "contract_version": 1,
            "backend": "rpm",
            "recipe": "demo.spec",
            "sources": sources,
            "arch": "x86_64",
            "distro": {"id": "openSUSE:Factory"},
            "root_layout": {"root": dir.path().join("root")},
        });
        let request_path = dir.path().join("request.json");
        fs::write(&request_path, request.to_string()).unwrap();
        let verdict_path = dir.path().join("verdict.json");
        let _ = run_run(&request_path, &verdict_path, &registry().unwrap());
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&verdict_path).unwrap()).unwrap();
        let text = value.to_string();
        assert!(
            !text.contains("no materialized file"),
            "URL source not paired with present file: {text}"
        );
        // Positive proof pairing ran: a declaration failure
        // skips pairing and its unrelated diagnostic would
        // pass the negative assertion above, so the verdict
        // must have reached the build stage, as the claimed
        // request below does.
        assert_eq!(value["stage"], "build", "{text}");
    }

    #[cfg(feature = "rpm")]
    #[test]
    fn run_pairing_at_materialized_input_bound_refuses_with_reason() {
        // 4096 explicit materialized inputs plus one
        // pairable declared URL: pairing would break the
        // contract bound, so the verdict carries that
        // reason instead of retaining the original request
        // and reporting the URL as merely unmaterialized.
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        fs::write(
            sources.join("demo.spec"),
            "Name: demo\nVersion: 1.2\nRelease: 1\nSummary: demo\nLicense: MIT\nSource: https://example.invalid/demo-1.2.tar.gz\n\n%description\ndemo\n\n%files\n",
        )
        .unwrap();
        fs::write(sources.join("demo-1.2.tar.gz"), "tarball\n").unwrap();
        let materialized_inputs: Vec<serde_json::Value> = (0..4096)
            .map(|index| {
                serde_json::json!({
                    "url": format!("https://example.invalid/input-{index}.tar.gz"),
                    "file": sources.join("demo-1.2.tar.gz"),
                })
            })
            .collect();
        let request = serde_json::json!({
            "contract_version": 1,
            "backend": "rpm",
            "recipe": "demo.spec",
            "sources": sources,
            "arch": "x86_64",
            "distro": {"id": "openSUSE:Factory"},
            "root_layout": {"root": dir.path().join("root")},
            "materialized_inputs": materialized_inputs,
        });
        let request_path = dir.path().join("request.json");
        fs::write(&request_path, request.to_string()).unwrap();
        let verdict_path = dir.path().join("verdict.json");
        assert_eq!(
            run_run(&request_path, &verdict_path, &registry().unwrap()),
            1
        );
        let text = fs::read_to_string(&verdict_path).unwrap();
        assert!(
            text.contains("pairing declared URL inputs failed"),
            "{text}"
        );
        assert!(
            text.contains("must carry at most 4096 materialized inputs"),
            "{text}"
        );
    }

    #[cfg(feature = "rpm")]
    #[test]
    fn run_claimed_request_reaches_build_step_execution() {
        // The claimed rpm plan's build step declares a login
        // shell; the JSON executor must carry it into the
        // prepared root (chroot), not refuse it for sourcing
        // the host profile. The unit root has no rpmbuild,
        // so execution fails at the chroot/identity stage —
        // never with the login-shell refusal.
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        fs::write(
            sources.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\n%description\ndemo\n\n%files\n",
        )
        .unwrap();
        let request = serde_json::json!({
            "contract_version": 1,
            "backend": "rpm",
            "recipe": "demo.spec",
            "sources": sources,
            "arch": "x86_64",
            "distro": {"id": "openSUSE:Factory"},
            "root_layout": {"root": dir.path().join("root")},
        });
        let request_path = dir.path().join("request.json");
        fs::write(&request_path, request.to_string()).unwrap();
        let verdict_path = dir.path().join("verdict.json");
        let _ = run_run(&request_path, &verdict_path, &registry().unwrap());
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&verdict_path).unwrap()).unwrap();
        let text = value.to_string();
        assert!(
            !text.contains("login shell"),
            "claimed JSON request refused at the login shell: {text}"
        );
        assert_eq!(value["stage"], "build", "{text}");
    }

    #[test]
    fn refusal_verdict_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("verdict.json");
        write_refusal_verdict(&path, "internal error; refusing");
        let text = fs::read_to_string(&path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["outcome"], "failure");
        assert_eq!(value["stage"], "init");
        assert_eq!(value["error_kind"], "engine");
        assert_eq!(value["diagnostic"], "internal error; refusing");
        assert_eq!(value["engine_version"], engine::ENGINE_VERSION);
        assert_eq!(value["contract_version"], 1);
        let unwritable = dir.path().join("missing/verdict.json");
        write_refusal_verdict(&unwritable, "internal error; refusing");
        assert!(!unwritable.exists());
    }
}
