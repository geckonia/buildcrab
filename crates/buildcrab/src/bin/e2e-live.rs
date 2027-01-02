//! Live e2e runner, feature-gated out of the shipped
//! binary like the asset generator and the host-side
//! gates: `cargo install buildcrab` never builds it.
//!
//! Usage:
//! `cargo run --locked -p buildcrab --features e2e-live
//! --bin e2e-live -- [exact-test-name...]`
//!
//! Each corpus case runs the engine with RootExecutor as
//! root inside a per-backend container, so the test binary
//! and the buildcrab helper binary execute inside backend
//! images (Alpine, Debian, Arch, openSUSE, Ubuntu) whose
//! libc differs from the host's. Both are built as
//! static-pie release binaries for
//! x86_64-unknown-linux-gnu and handed to the harness
//! through BUILDCRAB_E2E_TEST_BINARY and
//! BUILDCRAB_E2E_HELPER_BINARY. The feature-gated fake
//! identity-drop helper the corpus installs is built
//! for the same target and release profile and handed
//! over as BUILDCRAB_E2E_FAKE_HELPER_BINARY: neither
//! the helper build nor the test build selects it, so
//! on a clean target directory it would be missing
//! (or a stale copy picked up) without this build.
//!
//! Named cases are validated against the ignored test list
//! before anything runs: an unknown, partial or duplicated
//! name fails closed instead of silently dropping a backend
//! from the gate. Libtest filters match substrings, and a
//! filter matching nothing still exits 0, so the names are
//! checked exactly here and passed with --exact.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus, Stdio};

const TARGET: &str = "x86_64-unknown-linux-gnu";
const STATIC_CONFIG: &str =
    "target.x86_64-unknown-linux-gnu.rustflags=[\"-C\",\"target-feature=+crt-static\"]";

/// A refused or failed step: the process exit code plus
/// the diagnostic to print, when the failing child has
/// not already printed its own.
#[derive(Debug)]
struct Failure {
    code: u8,
    message: Option<String>,
}

impl Failure {
    fn message(code: u8, message: String) -> Self {
        Self {
            code,
            message: Some(message),
        }
    }

    fn status(status: ExitStatus) -> Self {
        Self {
            code: status_code(status),
            message: None,
        }
    }
}

struct Config {
    /// Workspace root the cargo and test-binary children
    /// run in.
    root: PathBuf,
    /// Cargo program, resolved through PATH by default.
    cargo: PathBuf,
    os: String,
    arch: String,
    /// BUILDCRAB_E2E_EXCLUDE value, when set.
    exclude: Option<String>,
    /// Extra environment for every child process.
    extra_env: Vec<(String, String)>,
    /// Environment removed from every child process
    /// before `extra_env` applies (test isolation from
    /// ambient variables the runner itself honours).
    env_remove: Vec<String>,
}

fn main() -> ExitCode {
    let names: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let config = Config {
        root: workspace_root(),
        cargo: PathBuf::from("cargo"),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        exclude: std::env::var_os("BUILDCRAB_E2E_EXCLUDE")
            .map(|value| value.to_string_lossy().into_owned()),
        extra_env: Vec::new(),
        env_remove: Vec::new(),
    };
    match run(&config, &names) {
        Ok(code) => ExitCode::from(code),
        Err(failure) => {
            if let Some(message) = failure.message {
                eprintln!("{message}");
            }
            ExitCode::from(failure.code)
        }
    }
}

/// The workspace root: two levels above this crate's
/// directory.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn check_host(os: &str, arch: &str) -> Result<(), Failure> {
    if os != "linux" || arch != "x86_64" {
        return Err(Failure::message(
            1,
            "e2e-live: requires an x86_64 Linux host \
             (static test/helper binaries run in x86_64 backend containers)"
                .to_owned(),
        ));
    }
    Ok(())
}

fn run(config: &Config, names: &[String]) -> Result<u8, Failure> {
    check_host(&config.os, &config.arch)?;

    // Both binaries are taken from cargo's JSON messages,
    // never from a hardcoded target path: cargo honours
    // CARGO_TARGET_DIR and config target-dir, and a
    // hardcoded path would miss the fresh helper or
    // silently run a stale one from an earlier build
    // beside the fresh test binary.
    let helper_binary = build_executable(
        config,
        &[
            "build",
            "--locked",
            "--release",
            "-p",
            "buildcrab",
            "--bin",
            "buildcrab",
            "--target",
            TARGET,
            "--config",
            STATIC_CONFIG,
            "--message-format=json",
        ],
        "buildcrab",
        false,
    )?;
    if !is_executable(&helper_binary) {
        return Err(Failure::message(
            1,
            format!(
                "e2e-live: helper binary missing after build: {}",
                helper_binary.display()
            ),
        ));
    }

    let test_binary = build_executable(
        config,
        &[
            "test",
            "--locked",
            "--release",
            "-p",
            "buildcrab",
            "--test",
            "live_e2e",
            "--no-run",
            "--target",
            TARGET,
            "--config",
            STATIC_CONFIG,
            "--message-format=json",
        ],
        "live_e2e",
        true,
    )?;
    if !is_executable(&test_binary) {
        return Err(Failure::message(
            1,
            format!(
                "e2e-live: test binary missing after build: {}",
                test_binary.display()
            ),
        ));
    }

    let fake_helper_binary = build_executable(
        config,
        &[
            "build",
            "--locked",
            "--release",
            "-p",
            "buildcrab",
            "--features",
            "test-helper",
            "--bin",
            "buildcrab-fake-exec-helper",
            "--target",
            TARGET,
            "--config",
            STATIC_CONFIG,
            "--message-format=json",
        ],
        "buildcrab-fake-exec-helper",
        false,
    )?;
    if !is_executable(&fake_helper_binary) {
        return Err(Failure::message(
            1,
            format!(
                "e2e-live: fake helper binary missing after build: {}",
                fake_helper_binary.display()
            ),
        ));
    }

    let listed = list_tests(config, &test_binary, &helper_binary, &fake_helper_binary)?;
    let tests = parse_listed(&listed);
    if tests.is_empty() {
        return Err(Failure::message(
            1,
            "e2e-live: no ignored live e2e tests listed".to_owned(),
        ));
    }
    validate_names(names, &tests)?;
    let selected = select_names(names, &tests, config.exclude.as_deref())?;

    let mut command = Command::new(&test_binary);
    command
        .args(["--ignored", "--nocapture", "--test-threads=1", "--exact"])
        .args(selected.filters())
        .current_dir(&config.root);
    apply_env(
        &mut command,
        config,
        Some((&test_binary, &helper_binary, &fake_helper_binary)),
    );
    let status = command
        .status()
        .map_err(|error| spawn_failure(&test_binary, &error))?;
    Ok(status_code(status))
}

/// Run one cargo build, inheriting stderr, and extract
/// the requested executable from its JSON messages.
fn build_executable(
    config: &Config,
    args: &[&str],
    name: &str,
    test_profile: bool,
) -> Result<PathBuf, Failure> {
    let mut command = Command::new(&config.cargo);
    command.args(args).current_dir(&config.root);
    apply_env(&mut command, config, None);
    let output = output_with_inherited_stderr(&mut command)
        .map_err(|error| spawn_failure(&config.cargo, &error))?;
    if !output.status.success() {
        return Err(Failure::status(output.status));
    }
    extract_executable(&String::from_utf8_lossy(&output.stdout), name, test_profile)
}

/// List the ignored cases, inheriting stderr like the
/// builds: a failing list keeps its diagnostic visible
/// instead of captured and dropped.
fn list_tests(
    config: &Config,
    test_binary: &Path,
    helper_binary: &Path,
    fake_helper_binary: &Path,
) -> Result<String, Failure> {
    let mut command = Command::new(test_binary);
    command
        .args(["--ignored", "--list"])
        .current_dir(&config.root);
    apply_env(
        &mut command,
        config,
        Some((test_binary, helper_binary, fake_helper_binary)),
    );
    let output = output_with_inherited_stderr(&mut command)
        .map_err(|error| spawn_failure(test_binary, &error))?;
    if !output.status.success() {
        return Err(Failure::status(output.status));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Run a child whose stdout is data for the runner
/// (cargo JSON messages, the test list) while its stderr
/// stays the operator's: `Command::output()` alone
/// captures stderr too, and dropping it would hide the
/// build or list diagnostic behind a bare exit status.
/// Inheriting also keeps cargo's progress and warnings
/// visible while the build runs, as the shell runner
/// did.
fn output_with_inherited_stderr(command: &mut Command) -> std::io::Result<std::process::Output> {
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
}

fn apply_env(command: &mut Command, config: &Config, binaries: Option<(&Path, &Path, &Path)>) {
    for key in &config.env_remove {
        command.env_remove(key);
    }
    for (key, value) in &config.extra_env {
        command.env(key, value);
    }
    if let Some((test_binary, helper_binary, fake_helper_binary)) = binaries {
        command
            .env("BUILDCRAB_E2E_TEST_BINARY", test_binary)
            .env("BUILDCRAB_E2E_HELPER_BINARY", helper_binary)
            .env("BUILDCRAB_E2E_FAKE_HELPER_BINARY", fake_helper_binary);
    }
}

/// The last matching compiler-artifact executable in
/// cargo's JSON messages. Non-JSON lines, other reasons,
/// other target names and the other profile are skipped;
/// a malformed JSON line or no match fails closed.
fn extract_executable(messages: &str, name: &str, test_profile: bool) -> Result<PathBuf, Failure> {
    let mut executable = None;
    for line in messages.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let record: serde_json::Value = serde_json::from_str(line).map_err(|error| {
            Failure::message(1, format!("e2e-live: invalid cargo JSON message: {error}"))
        })?;
        if record.get("reason").and_then(serde_json::Value::as_str) != Some("compiler-artifact") {
            continue;
        }
        if record
            .get("target")
            .and_then(|target| target.get("name"))
            .and_then(serde_json::Value::as_str)
            != Some(name)
        {
            continue;
        }
        let profile_test = record
            .get("profile")
            .and_then(|profile| profile.get("test"))
            .is_some_and(json_truthy);
        if profile_test != test_profile {
            continue;
        }
        if let Some(path) = record
            .get("executable")
            .and_then(serde_json::Value::as_str)
            .filter(|path| !path.is_empty())
        {
            executable = Some(PathBuf::from(path));
        }
    }
    executable.ok_or_else(|| {
        Failure::message(1, format!("e2e-live: no {name} executable in cargo output"))
    })
}

fn json_truthy(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(flag) => *flag,
        serde_json::Value::Number(number) => number.as_f64().is_some_and(|n| n != 0.0),
        serde_json::Value::String(text) => !text.is_empty(),
        serde_json::Value::Array(items) => !items.is_empty(),
        serde_json::Value::Object(fields) => !fields.is_empty(),
    }
}

/// Ignored test names from libtest `--list` output: the
/// lines ending in `: test`, with that suffix stripped.
/// Summary and benchmark lines drop out.
fn parse_listed(listed: &str) -> Vec<String> {
    listed
        .split('\n')
        .filter_map(|line| line.strip_suffix(": test"))
        .map(str::to_owned)
        .collect()
}

/// Every named case must be an exact listed test, once.
/// Test names are Rust paths; anything outside that
/// charset (a newline would name several tests at once,
/// a flag would reach libtest as an option) is unknown.
fn validate_names(names: &[String], tests: &[String]) -> Result<(), Failure> {
    let mut seen: Vec<&str> = Vec::new();
    for name in names {
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
        {
            return Err(Failure::message(
                1,
                format!("e2e-live: unknown live e2e test: {name}"),
            ));
        }
        if !tests.iter().any(|test| test == name) {
            return Err(Failure::message(
                1,
                format!(
                    "e2e-live: unknown live e2e test: {name}\n\
                     e2e-live: known tests:\n{}",
                    tests.join("\n")
                ),
            ));
        }
        if seen.contains(&name.as_str()) {
            return Err(Failure::message(
                1,
                format!("e2e-live: duplicate live e2e test: {name}"),
            ));
        }
        seen.push(name);
    }
    Ok(())
}

/// What libtest is asked to run. An unrestricted run
/// passes no filters and libtest runs the whole ignored
/// corpus; that is only ever the no-names, no-exclude
/// shape. An explicit selection always carries at least
/// one exact name: passing no filters for an explicitly
/// empty selection would invert it into the whole
/// corpus, including cases reserved for another venue.
#[derive(Debug, PartialEq, Eq)]
enum Selection {
    Unrestricted,
    Exact(Vec<String>),
}

impl Selection {
    fn filters(&self) -> &[String] {
        match self {
            Self::Unrestricted => &[],
            Self::Exact(names) => {
                debug_assert!(!names.is_empty(), "exact selection is never empty");
                names
            }
        }
    }
}

/// The selection to pass to libtest. Named cases run as
/// given. With no names, a non-empty
/// BUILDCRAB_E2E_EXCLUDE (comma-separated exact names)
/// selects every other listed case, for a venue step
/// that runs the excluded cases separately; an exclude
/// list covering every listed case selects nothing for
/// this venue and fails closed instead of launching
/// libtest unfiltered. Without names or an exclude list
/// the run is unrestricted.
fn select_names(
    names: &[String],
    tests: &[String],
    exclude: Option<&str>,
) -> Result<Selection, Failure> {
    if !names.is_empty() {
        return Ok(Selection::Exact(names.to_vec()));
    }
    match exclude {
        Some(exclude) if !exclude.is_empty() => {
            let selected: Vec<String> = tests
                .iter()
                .filter(|test| !exclude.split(',').any(|entry| entry == test.as_str()))
                .cloned()
                .collect();
            if selected.is_empty() {
                return Err(Failure::message(
                    1,
                    "e2e-live: BUILDCRAB_E2E_EXCLUDE excludes every listed live e2e test; \
                     nothing selected for this venue"
                        .to_owned(),
                ));
            }
            Ok(Selection::Exact(selected))
        }
        _ => Ok(Selection::Unrestricted),
    }
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

fn spawn_failure(program: &Path, error: &std::io::Error) -> Failure {
    let code = if error.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        1
    };
    Failure::message(
        code,
        format!("e2e-live: failed to run {}: {error}", program.display()),
    )
}

fn status_code(status: ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        return u8::try_from(code).unwrap_or(1);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return u8::try_from(128 + signal).unwrap_or(1);
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn host_check_requires_x86_64_linux() {
        assert!(check_host("linux", "x86_64").is_ok());
        for (os, arch) in [
            ("macos", "aarch64"),
            ("linux", "aarch64"),
            ("windows", "x86_64"),
        ] {
            let failure = check_host(os, arch).expect_err("non x86_64 Linux host refused");
            assert_eq!(failure.code, 1);
            assert!(
                failure
                    .message
                    .expect("diagnostic")
                    .contains("requires an x86_64 Linux host")
            );
        }
    }

    #[test]
    fn extract_takes_last_matching_executable() {
        let messages = concat!(
            "   Compiling buildcrab v0.1.1\n",
            "{\"reason\":\"compiler-message\",\"target\":{\"name\":\"buildcrab\"},\"profile\":{\"test\":false},\"executable\":\"/wrong/reason\"}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"other\"},\"profile\":{\"test\":false},\"executable\":\"/wrong/name\"}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"buildcrab\"},\"profile\":{\"test\":true},\"executable\":\"/wrong/profile\"}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"buildcrab\"},\"profile\":{\"test\":false},\"executable\":null}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"buildcrab\"},\"profile\":{\"test\":false},\"executable\":\"\"}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"buildcrab\"},\"executable\":\"/first\"}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"buildcrab\"},\"profile\":{\"test\":false},\"executable\":\"/last\"}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
        );
        assert_eq!(
            extract_executable(messages, "buildcrab", false).expect("helper extracted"),
            PathBuf::from("/last")
        );
        assert_eq!(
            extract_executable(messages, "buildcrab", true).expect("test profile extracted"),
            PathBuf::from("/wrong/profile")
        );
    }

    #[test]
    fn extract_without_match_fails_closed() {
        let failure = extract_executable(
            "{\"reason\":\"build-finished\",\"success\":true}\n",
            "live_e2e",
            true,
        )
        .expect_err("no artifact refused");
        assert_eq!(failure.code, 1);
        assert_eq!(
            failure.message.expect("diagnostic"),
            "e2e-live: no live_e2e executable in cargo output"
        );
    }

    #[test]
    fn extract_malformed_json_fails_closed() {
        let failure = extract_executable("{\"reason\":\n", "buildcrab", false)
            .expect_err("malformed JSON refused");
        assert_eq!(failure.code, 1);
        assert!(
            failure
                .message
                .expect("diagnostic")
                .contains("invalid cargo JSON message")
        );
    }

    #[test]
    fn parse_listed_keeps_only_test_lines() {
        let listed = "rpm_hello_builds: test\n\
                      live::deb_hello_builds: test\n\
                      bench_case: benchmark\n\
                      \n\
                      2 tests, 1 benchmarks\n";
        assert_eq!(
            parse_listed(listed),
            strings(&["rpm_hello_builds", "live::deb_hello_builds"])
        );
        assert!(parse_listed("\n0 tests, 0 benchmarks\n").is_empty());
    }

    #[test]
    fn validate_names_accepts_exact_namespaced_names() {
        let tests = strings(&["rpm_hello_builds", "live::deb_hello_builds"]);
        assert!(validate_names(&strings(&["live::deb_hello_builds"]), &tests).is_ok());
        assert!(validate_names(&[], &tests).is_ok());
    }

    #[test]
    fn validate_names_rejects_unknown_partial_and_duplicate() {
        let tests = strings(&["rpm_hello_builds", "deb_hello_builds"]);
        for names in [
            strings(&["rp_hello"]),
            strings(&["deb_hello"]),
            strings(&["deb_hello_builds", "missing_hello_builds"]),
        ] {
            let failure = validate_names(&names, &tests).expect_err("unknown refused");
            let message = failure.message.expect("diagnostic");
            assert!(message.contains("unknown live e2e test:"), "{message}");
            assert!(message.contains("known tests:"), "{message}");
            assert!(message.contains("rpm_hello_builds"), "{message}");
        }
        let failure = validate_names(&strings(&["deb_hello_builds", "deb_hello_builds"]), &tests)
            .expect_err("duplicate refused");
        assert_eq!(
            failure.message.expect("diagnostic"),
            "e2e-live: duplicate live e2e test: deb_hello_builds"
        );
    }

    #[test]
    fn validate_names_rejects_non_path_names() {
        let tests = strings(&["deb_hello_builds"]);
        for name in [
            "",
            "*",
            "--skip",
            "deb_hello_builds\nmissing_hello_builds",
            "deb_hello_builds\n",
            "deb-hello-builds",
            "deb.hello_builds",
            "deb hello builds",
            "deb/hello_builds",
        ] {
            let failure =
                validate_names(&strings(&[name]), &tests).expect_err("non-path name refused");
            assert!(
                failure
                    .message
                    .expect("diagnostic")
                    .contains("unknown live e2e test:"),
                "name {name:?}"
            );
        }
    }

    #[test]
    fn select_names_exclude_only_without_named_cases() {
        let tests = strings(&["rpm_hello_builds", "deb_hello_builds", "kiwi_hello_builds"]);
        assert_eq!(
            select_names(&[], &tests, Some("kiwi_hello_builds")).expect("selection"),
            Selection::Exact(strings(&["rpm_hello_builds", "deb_hello_builds"]))
        );
        assert_eq!(
            select_names(
                &strings(&["kiwi_hello_builds"]),
                &tests,
                Some("kiwi_hello_builds")
            )
            .expect("selection"),
            Selection::Exact(strings(&["kiwi_hello_builds"]))
        );
        // No names and no (or an empty) exclude list is
        // the unrestricted whole-corpus run.
        assert_eq!(
            select_names(&[], &tests, None).expect("selection"),
            Selection::Unrestricted
        );
        assert_eq!(
            select_names(&[], &tests, Some("")).expect("selection"),
            Selection::Unrestricted
        );
        assert!(Selection::Unrestricted.filters().is_empty());
        // An unknown excluded name excludes nothing.
        assert_eq!(
            select_names(&[], &tests, Some("missing_hello_builds")).expect("selection"),
            Selection::Exact(tests.clone())
        );
        // Excluding every case is an explicitly empty
        // selection: it fails closed rather than passing
        // no filters, which libtest would read as the
        // whole ignored corpus.
        let failure = select_names(
            &[],
            &tests,
            Some("rpm_hello_builds,deb_hello_builds,kiwi_hello_builds"),
        )
        .expect_err("empty selection refused");
        assert_eq!(failure.code, 1);
        assert!(
            failure
                .message
                .expect("diagnostic")
                .contains("excludes every listed live e2e test")
        );
    }

    /// Stub-cargo flow tests: a small Rust stub program,
    /// compiled with rustc by the harness, fakes the
    /// static helper/test binary builds; the fake test
    /// binary answers --list from E2E_STUB_TESTS and
    /// records any run invocation, so no container is
    /// built. The stub validates the exact cargo
    /// arguments, static-pie config included, so a
    /// dropped --config, --locked or --target fails here
    /// instead of silently building a dynamic binary the
    /// backend containers cannot run. It honours
    /// CARGO_TARGET_DIR like cargo does, so the runner
    /// taking the helper path from cargo JSON (never a
    /// hardcoded target path) is what the
    /// custom-target-dir case proves. Behaviour is
    /// selected by the invoked file name: the stub
    /// installs copies of itself as the helper and test
    /// binaries.
    #[cfg(unix)]
    mod stub {
        use super::super::*;
        use std::os::unix::fs::PermissionsExt;

        const STUB_SOURCE: &str = r##"
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

fn main() {
    std::process::exit(real_main());
}

fn real_main() -> i32 {
    let args: Vec<String> = std::env::args().collect();
    let program = args
        .first()
        .and_then(|arg| Path::new(arg).file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let rest = &args[1..];
    match program.as_str() {
        "cargo" => cargo_stub(rest),
        "live_e2e-stub" => test_stub(rest),
        _ => 0,
    }
}

fn cargo_stub(args: &[String]) -> i32 {
    let static_config =
        "target.x86_64-unknown-linux-gnu.rustflags=[\"-C\",\"target-feature=+crt-static\"]";
    let target_root = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        || std::env::current_dir().expect("cwd").join("target"),
        PathBuf::from,
    );
    let release = target_root.join("x86_64-unknown-linux-gnu/release");
    let (expected, name, test_profile, dest) = match args.first().map(String::as_str) {
        Some("build") if args.iter().any(|arg| arg == "test-helper") => (
            vec![
                "build", "--locked", "--release", "-p", "buildcrab", "--features",
                "test-helper", "--bin", "buildcrab-fake-exec-helper", "--target",
                "x86_64-unknown-linux-gnu", "--config", static_config,
                "--message-format=json",
            ],
            "buildcrab-fake-exec-helper",
            false,
            release.join("buildcrab-fake-exec-helper"),
        ),
        Some("build") => (
            vec![
                "build", "--locked", "--release", "-p", "buildcrab", "--bin",
                "buildcrab", "--target", "x86_64-unknown-linux-gnu", "--config",
                static_config, "--message-format=json",
            ],
            "buildcrab",
            false,
            release.join("buildcrab"),
        ),
        Some("test") => (
            vec![
                "test", "--locked", "--release", "-p", "buildcrab", "--test",
                "live_e2e", "--no-run", "--target", "x86_64-unknown-linux-gnu",
                "--config", static_config, "--message-format=json",
            ],
            "live_e2e",
            true,
            release.join("deps/live_e2e-stub"),
        ),
        _ => {
            eprintln!("stub: unexpected cargo invocation: {}", args.join(" "));
            return 9;
        }
    };
    if args != expected {
        eprintln!("stub: unexpected cargo arguments: {}", args.join(" "));
        return 9;
    }
    if std::env::var("E2E_STUB_CARGO_FAIL").as_deref() == Ok("1") {
        eprintln!("stub cargo failure");
        return 5;
    }
    install_self(&dest);
    println!(
        "{{\"reason\":\"compiler-artifact\",\"target\":{{\"name\":\"{name}\"}},\"profile\":{{\"test\":{test_profile}}},\"executable\":\"{}\"}}",
        dest.display().to_string().replace('\\', "\\\\").replace('"', "\\\"")
    );
    0
}

fn install_self(dest: &Path) {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).expect("stub target dir");
    }
    let _ = std::fs::remove_file(dest);
    std::fs::copy(std::env::current_exe().expect("stub exe"), dest).expect("stub copy");
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755))
        .expect("stub executable");
}

fn test_stub(args: &[String]) -> i32 {
    if args.iter().any(|arg| arg == "--list") {
        if args != ["--ignored", "--list"] {
            eprintln!("stub: unexpected list invocation: {}", args.join(" "));
            return 9;
        }
        if std::env::var("E2E_STUB_LIST_FAIL").as_deref() == Ok("1") {
            eprintln!("stub list failure");
            return 3;
        }
        let listed = std::env::var("E2E_STUB_TESTS").unwrap_or_default();
        let names: Vec<&str> = listed.split_whitespace().collect();
        for name in &names {
            println!("{name}: test");
        }
        println!("\n{} tests, 0 benchmarks", names.len());
        return 0;
    }
    append(
        &std::env::var("E2E_STUB_LOG").expect("E2E_STUB_LOG"),
        &format!("{}\n", args.join(" ")),
    );
    append(
        &std::env::var("E2E_STUB_ENV_LOG").expect("E2E_STUB_ENV_LOG"),
        &format!(
            "helper={}\ntest={}\nfake={}\n",
            std::env::var("BUILDCRAB_E2E_HELPER_BINARY").unwrap_or_default(),
            std::env::var("BUILDCRAB_E2E_TEST_BINARY").unwrap_or_default(),
            std::env::var("BUILDCRAB_E2E_FAKE_HELPER_BINARY").unwrap_or_default()
        ),
    );
    println!("stub run: {}", args.join(" "));
    std::env::var("E2E_STUB_RUN_EXIT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn append(path: &str, text: &str) {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("stub log");
    file.write_all(text.as_bytes()).expect("stub log write");
}
"##;

        const RUN_PREFIX: &str = "--ignored --nocapture --test-threads=1 --exact";
        const STUB_TESTS: &str = "rpm_hello_builds deb_hello_builds deb_broken_fails_closed";

        /// The rustc beside the cargo running these
        /// tests, else RUSTC, else PATH.
        fn rustc() -> PathBuf {
            if let Some(cargo) = std::env::var_os("CARGO") {
                let sibling = Path::new(&cargo).with_file_name("rustc");
                if sibling.is_file() {
                    return sibling;
                }
            }
            std::env::var_os("RUSTC").map_or_else(|| PathBuf::from("rustc"), PathBuf::from)
        }

        struct Harness {
            _tmp: tempfile::TempDir,
            root: PathBuf,
            cargo: PathBuf,
            log: PathBuf,
            env_log: PathBuf,
        }

        impl Harness {
            fn new() -> Self {
                let tmp = tempfile::tempdir().expect("tempdir");
                let root = tmp.path().join("repo");
                let bin = tmp.path().join("bin");
                std::fs::create_dir_all(&root).expect("root");
                // The stub reports paths under its working
                // directory, which the OS canonicalizes
                // (macOS /var is a symlink); compare
                // against the canonical root.
                let root = root.canonicalize().expect("canonical root");
                std::fs::create_dir_all(&bin).expect("bin");
                let cargo = bin.join("cargo");
                let source = bin.join("stub.rs");
                std::fs::write(&source, STUB_SOURCE).expect("stub source");
                let status = Command::new(rustc())
                    .args(["--edition=2021", "-C", "debuginfo=0", "-o"])
                    .arg(&cargo)
                    .arg(&source)
                    .status()
                    .expect("run rustc for the stub");
                assert!(status.success(), "stub compiles");
                Self {
                    log: tmp.path().join("run.log"),
                    env_log: tmp.path().join("env.log"),
                    _tmp: tmp,
                    root,
                    cargo,
                }
            }

            /// Run the runner against the stub. `env`
            /// overrides the stub defaults; returns the
            /// exit code and any diagnostic.
            fn run(
                &self,
                names: &[&str],
                exclude: Option<&str>,
                env: &[(&str, &str)],
            ) -> (u8, Option<String>) {
                let _ = std::fs::remove_file(&self.log);
                let _ = std::fs::remove_file(&self.env_log);
                let mut extra_env: Vec<(String, String)> = vec![
                    ("E2E_STUB_LOG".to_owned(), self.log.display().to_string()),
                    (
                        "E2E_STUB_ENV_LOG".to_owned(),
                        self.env_log.display().to_string(),
                    ),
                    ("E2E_STUB_TESTS".to_owned(), STUB_TESTS.to_owned()),
                    ("E2E_STUB_LIST_FAIL".to_owned(), "0".to_owned()),
                    ("E2E_STUB_CARGO_FAIL".to_owned(), "0".to_owned()),
                    ("E2E_STUB_RUN_EXIT".to_owned(), "0".to_owned()),
                ];
                extra_env.extend(
                    env.iter()
                        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
                );
                let config = Config {
                    root: self.root.clone(),
                    cargo: self.cargo.clone(),
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    exclude: exclude.map(str::to_owned),
                    extra_env,
                    // The stub honours CARGO_TARGET_DIR
                    // like cargo; an ambient value must
                    // not leak into cases that do not set
                    // it (extra_env re-adds it where a
                    // case names it).
                    env_remove: vec!["CARGO_TARGET_DIR".to_owned()],
                };
                let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
                match super::super::run(&config, &names) {
                    Ok(code) => (code, None),
                    Err(failure) => (failure.code, failure.message),
                }
            }

            fn run_log(&self) -> Option<String> {
                std::fs::read_to_string(&self.log)
                    .ok()
                    .map(|text| text.trim_end().to_owned())
            }

            fn env_log(&self) -> Option<String> {
                std::fs::read_to_string(&self.env_log)
                    .ok()
                    .map(|text| text.trim_end().to_owned())
            }
        }

        #[test]
        fn no_names_runs_the_whole_corpus() {
            let harness = Harness::new();
            let (code, _) = harness.run(&[], None, &[]);
            assert_eq!(code, 0);
            assert_eq!(harness.run_log().as_deref(), Some(RUN_PREFIX));
        }

        #[test]
        fn exact_names_run_in_order() {
            let harness = Harness::new();
            let (code, _) =
                harness.run(&["deb_hello_builds", "deb_broken_fails_closed"], None, &[]);
            assert_eq!(code, 0);
            assert_eq!(
                harness.run_log().as_deref(),
                Some(format!("{RUN_PREFIX} deb_hello_builds deb_broken_fails_closed").as_str())
            );
        }

        #[test]
        fn unknown_names_fail_closed_and_run_nothing() {
            let harness = Harness::new();
            for names in [
                vec!["rp_hello"],
                vec![
                    "deb_hello_builds",
                    "deb_broken_fails_closed",
                    "missing_hello_builds",
                ],
                vec!["deb_hello"],
                vec!["*"],
                vec!["--skip"],
                vec![""],
                vec!["deb_hello_builds\nmissing_hello_builds"],
                vec!["deb_hello_builds\n"],
            ] {
                let (code, message) = harness.run(&names, None, &[]);
                assert_ne!(code, 0, "names {names:?}");
                assert!(
                    message
                        .expect("diagnostic")
                        .contains("unknown live e2e test:"),
                    "names {names:?}"
                );
                assert_eq!(harness.run_log(), None, "names {names:?}");
            }
        }

        #[test]
        fn duplicate_name_fails_closed() {
            let harness = Harness::new();
            let (code, message) = harness.run(&["deb_hello_builds", "deb_hello_builds"], None, &[]);
            assert_ne!(code, 0);
            assert_eq!(
                message.as_deref(),
                Some("e2e-live: duplicate live e2e test: deb_hello_builds")
            );
            assert_eq!(harness.run_log(), None);
        }

        #[test]
        fn empty_test_list_fails_closed() {
            let harness = Harness::new();
            let (code, message) = harness.run(&[], None, &[("E2E_STUB_TESTS", "")]);
            assert_ne!(code, 0);
            assert_eq!(
                message.as_deref(),
                Some("e2e-live: no ignored live e2e tests listed")
            );
            assert_eq!(harness.run_log(), None);
        }

        /// A failing cargo build and a failing --list
        /// keep their exit status, and their stderr
        /// diagnostic reaches the runner's stderr instead
        /// of being captured and dropped. The scenarios
        /// run in a child test process so the parent can
        /// capture the inherited stderr and assert the
        /// diagnostics are in it.
        #[test]
        fn failing_build_and_list_keep_status_and_diagnostics() {
            if std::env::var("E2E_LIVE_STDERR_CHILD").as_deref() != Ok("1") {
                let output = Command::new(std::env::current_exe().expect("test exe"))
                    .arg(
                        "tests::stub::\
                         failing_build_and_list_keep_status_and_diagnostics",
                    )
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("E2E_LIVE_STDERR_CHILD", "1")
                    .output()
                    .expect("child test process");
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    output.status.success(),
                    "child failed: {}\n{stderr}",
                    String::from_utf8_lossy(&output.stdout)
                );
                // libtest exits 0 when `--exact` selects
                // zero tests, so the exit status alone
                // would let a rename silently skip the
                // child assertions: the summary must
                // report the one selected test ran.
                assert!(
                    String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
                    "child selected no test: {}\n{stderr}",
                    String::from_utf8_lossy(&output.stdout)
                );
                assert!(stderr.contains("stub cargo failure"), "{stderr}");
                assert!(stderr.contains("stub list failure"), "{stderr}");
                return;
            }
            let harness = Harness::new();
            let (code, _) =
                harness.run(&["deb_hello_builds"], None, &[("E2E_STUB_CARGO_FAIL", "1")]);
            assert_eq!(code, 5);
            assert_eq!(harness.run_log(), None);
            let (code, _) =
                harness.run(&["deb_hello_builds"], None, &[("E2E_STUB_LIST_FAIL", "1")]);
            assert_eq!(code, 3);
            assert_eq!(harness.run_log(), None);
        }

        #[test]
        fn failing_run_keeps_its_exit_status() {
            let harness = Harness::new();
            let (code, _) = harness.run(&["deb_hello_builds"], None, &[("E2E_STUB_RUN_EXIT", "7")]);
            assert_eq!(code, 7);
        }

        #[test]
        fn exclude_selects_every_other_case() {
            let harness = Harness::new();
            let (code, _) = harness.run(&[], Some("deb_hello_builds"), &[]);
            assert_eq!(code, 0);
            assert_eq!(
                harness.run_log().as_deref(),
                Some(format!("{RUN_PREFIX} rpm_hello_builds deb_broken_fails_closed").as_str())
            );

            // Named cases ignore the exclude list.
            let (code, _) = harness.run(&["deb_hello_builds"], Some("deb_hello_builds"), &[]);
            assert_eq!(code, 0);
            assert_eq!(
                harness.run_log().as_deref(),
                Some(format!("{RUN_PREFIX} deb_hello_builds").as_str())
            );

            // An empty exclude value selects the whole corpus.
            let (code, _) = harness.run(&[], Some(""), &[]);
            assert_eq!(code, 0);
            assert_eq!(harness.run_log().as_deref(), Some(RUN_PREFIX));
        }

        #[test]
        fn exclude_every_case_fails_closed_and_runs_nothing() {
            let harness = Harness::new();
            let (code, message) = harness.run(
                &[],
                Some("rpm_hello_builds,deb_hello_builds,deb_broken_fails_closed"),
                &[],
            );
            assert_ne!(code, 0);
            assert!(
                message
                    .expect("diagnostic")
                    .contains("excludes every listed live e2e test"),
            );
            assert_eq!(harness.run_log(), None);
        }

        #[test]
        fn helper_comes_from_cargo_json_not_a_hardcoded_path() {
            let harness = Harness::new();
            let release = "x86_64-unknown-linux-gnu/release";
            // A stale helper at the hardcoded path must not
            // be the one handed to the harness when cargo
            // builds into a custom target dir.
            let stale_dir = harness.root.join("target").join(release);
            std::fs::create_dir_all(&stale_dir).expect("stale dir");
            let stale = stale_dir.join("buildcrab");
            std::fs::write(&stale, "stale\n").expect("stale helper");
            std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o755))
                .expect("stale helper executable");
            let custom = harness.root.join("custom-target");
            let (code, _) = harness.run(
                &["deb_hello_builds"],
                None,
                &[("CARGO_TARGET_DIR", custom.to_str().expect("utf8 path"))],
            );
            assert_eq!(code, 0);
            assert_eq!(
                harness.env_log(),
                Some(format!(
                    "helper={}/{release}/buildcrab\ntest={}/{release}/deps/live_e2e-stub\n\
                     fake={}/{release}/buildcrab-fake-exec-helper",
                    custom.display(),
                    custom.display(),
                    custom.display()
                ))
            );

            let (code, _) = harness.run(&["deb_hello_builds"], None, &[]);
            assert_eq!(code, 0);
            assert_eq!(
                harness.env_log(),
                Some(format!(
                    "helper={}/target/{release}/buildcrab\n\
                     test={}/target/{release}/deps/live_e2e-stub\n\
                     fake={}/target/{release}/buildcrab-fake-exec-helper",
                    harness.root.display(),
                    harness.root.display(),
                    harness.root.display()
                ))
            );
        }
    }
}
