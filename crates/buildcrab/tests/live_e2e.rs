//! Opt-in live end-to-end harness: real recipes built by the official
//! builder for each format, inside a podman container over a root
//! prepared by `buildcrab-core`, with artifacts returned through
//! `buildcrab_core::artifacts::collect`.
//!
//! The suite is not part of the default gate. Every test is
//! `#[ignore]`d and additionally refuses to run unless
//! `BUILDCRAB_E2E_LIVE=1` is set, so an accidental `--ignored` run
//! fails loudly instead of reporting a green build that never ran.
//! `scripts/e2e-live.sh` is the entry point; see `docs/e2e.md`.
//!
//! Stage 1 drives the core path that exists on main today
//! (`prepare_root` + `run_container` + artifact collection) with the
//! builder argv declared per corpus case. It does not exercise a
//! backend's `declare`/`build_command`: no backend is merged yet, and
//! the harness must not copy backend code to pretend otherwise. When a
//! backend lands, its cases take the argv and declared outputs from
//! the backend instead of the corpus table.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use buildcrab_core::Stage;
use buildcrab_core::artifacts::{self, ArtifactSpec};
use buildcrab_core::backend::BuildCommand;
use buildcrab_core::metrics::Metrics;
use buildcrab_core::runner::{
    BuildUser, ContainerEngine, ContainerSpec, Invocation, PosixPath, ProcessError,
    ProcessExecutor, ProcessOutcome, RootSpec, RunAs, prepare_root, run_container,
};

/// One corpus case: a recipe fixture, the official builder argv run
/// inside the prepared root, and the declared result.
#[derive(Clone, Copy)]
struct Case {
    /// Backend id the case belongs to (`rpm`, `deb`, ...).
    backend: &'static str,
    /// Fixture directory under `tests/e2e-corpus/`.
    fixture: &'static str,
    /// Derived image tag; built from the backend's `Containerfile`
    /// when absent. `BUILDCRAB_E2E_IMAGE_<BACKEND>` overrides it.
    image: &'static str,
    /// Builder argv, run in order inside the root; the first failing
    /// step stops the case. Paths are inside the container: the
    /// prepared root is bind-mounted at `/buildroot`, sources are
    /// staged at `/buildroot/home/abuild/src`, and builders write to
    /// `/buildroot/home/abuild/out` unless the format's tool owns its
    /// output location.
    steps: &'static [&'static [&'static str]],
    /// Extra environment for the builder steps.
    env: &'static [(&'static str, &'static str)],
    /// Declared artifact glob, relative to the prepared root.
    artifact_glob: &'static str,
    /// Exact artifact file name the declaration promises.
    artifact_name: &'static str,
    /// Optional metadata query run inside the container against the
    /// collected artifact; `{artifact}` is replaced with the
    /// artifact's path inside the container. The log must then
    /// contain every string in `metadata_expect`.
    metadata: Option<&'static [&'static str]>,
    metadata_expect: &'static [&'static str],
    /// `true` when the recipe is deliberately broken: the builder
    /// must fail, the log must carry `log_marker`, and artifact
    /// collection must fail closed with no match.
    broken: bool,
    log_marker: &'static str,
}

const RPM_HELLO: Case = Case {
    backend: "rpm",
    fixture: "rpm/hello",
    image: "localhost/buildcrab-e2e-rpm:latest",
    steps: &[&[
        "rpmbuild",
        "-bb",
        "--define",
        "_topdir /buildroot/home/abuild/rpmbuild",
        "--define",
        "_sourcedir /buildroot/home/abuild/src",
        "--define",
        "_rpmdir /buildroot/home/abuild/out",
        "--define",
        "_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm",
        "/buildroot/home/abuild/src/buildcrab-e2e-hello.spec",
    ]],
    env: &[],
    artifact_glob: "home/abuild/out/*.rpm",
    artifact_name: "buildcrab-e2e-hello-1.2.3-1.noarch.rpm",
    metadata: Some(&[
        "rpm",
        "-qp",
        "--qf",
        "%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n",
        "{artifact}",
    ]),
    metadata_expect: &["buildcrab-e2e-hello 1.2.3-1 noarch"],
    broken: false,
    log_marker: "Wrote: /buildroot/home/abuild/out/buildcrab-e2e-hello-1.2.3-1.noarch.rpm",
};

const RPM_BROKEN: Case = Case {
    backend: "rpm",
    fixture: "rpm/broken",
    image: "localhost/buildcrab-e2e-rpm:latest",
    steps: RPM_HELLO.steps,
    env: &[],
    artifact_glob: "home/abuild/out/*.rpm",
    artifact_name: "buildcrab-e2e-hello-1.2.3-1.noarch.rpm",
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
};

const DEB_STEPS: &[&[&str]] = &[&["dpkg-buildpackage", "-b", "-us", "-uc"]];

const DEB_HELLO: Case = Case {
    backend: "deb",
    fixture: "deb/hello",
    image: "localhost/buildcrab-e2e-deb:latest",
    steps: DEB_STEPS,
    env: &[("HOME", "/buildroot/home/abuild")],
    // dpkg-buildpackage writes beside the source tree, not into out/.
    artifact_glob: "home/abuild/*.deb",
    artifact_name: "buildcrab-e2e-hello_1.2.3_all.deb",
    metadata: Some(&[
        "dpkg-deb",
        "--field",
        "{artifact}",
        "Package",
        "Version",
        "Architecture",
    ]),
    metadata_expect: &[
        "Package: buildcrab-e2e-hello",
        "Version: 1.2.3",
        "Architecture: all",
    ],
    broken: false,
    log_marker: "dpkg-deb: building package 'buildcrab-e2e-hello'",
};

const DEB_BROKEN: Case = Case {
    fixture: "deb/broken",
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..DEB_HELLO
};

const ARCH_STEPS: &[&[&str]] = &[&["makepkg", "--noconfirm"]];

const ARCH_HELLO: Case = Case {
    backend: "arch",
    fixture: "arch/hello",
    image: "localhost/buildcrab-e2e-arch:latest",
    steps: ARCH_STEPS,
    env: &[
        ("HOME", "/buildroot/home/abuild"),
        ("PKGDEST", "/buildroot/home/abuild/out"),
    ],
    artifact_glob: "home/abuild/out/*.pkg.tar.zst",
    artifact_name: "buildcrab-e2e-hello-1.2.3-1-any.pkg.tar.zst",
    metadata: Some(&["bsdtar", "-xOf", "{artifact}", ".PKGINFO"]),
    metadata_expect: &["pkgname = buildcrab-e2e-hello", "pkgver = 1.2.3-1"],
    broken: false,
    log_marker: "Finished making: buildcrab-e2e-hello 1.2.3-1",
};

const ARCH_BROKEN: Case = Case {
    fixture: "arch/broken",
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..ARCH_HELLO
};

const APK_STEPS: &[&[&str]] = &[&["abuild-keygen", "-a", "-n"], &["abuild"]];

const APK_HELLO: Case = Case {
    backend: "apk",
    fixture: "apk/hello",
    image: "localhost/buildcrab-e2e-apk:latest",
    steps: APK_STEPS,
    env: &[
        ("HOME", "/buildroot/home/abuild"),
        ("REPODEST", "/buildroot/home/abuild/out"),
        // The ephemeral signing key's public half lives beside the
        // private key; apk index must trust it to index the .apk.
        (
            "APK",
            "apk --keys-dir /buildroot/home/abuild/.config/abuild",
        ),
    ],
    // abuild writes $REPODEST/<repo>/<arch>/*.apk.
    artifact_glob: "home/abuild/out/**/*.apk",
    artifact_name: "buildcrab-e2e-hello-1.2.3-r0.apk",
    metadata: Some(&["tar", "-xzOf", "{artifact}", ".PKGINFO"]),
    metadata_expect: &["pkgname = buildcrab-e2e-hello", "pkgver = 1.2.3-r0"],
    broken: false,
    log_marker: "buildcrab-e2e-hello-1.2.3-r0.apk",
};

const APK_BROKEN: Case = Case {
    fixture: "apk/broken",
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..APK_HELLO
};

const FLATPAK_STEPS: &[&[&str]] = &[
    &[
        "flatpak-builder",
        "--disable-rofiles-fuse",
        "--repo=/buildroot/home/abuild/out/repo",
        "/buildroot/home/abuild/out/build-dir",
        "/buildroot/home/abuild/src/org.buildcrab.E2eHello.json",
    ],
    &[
        "flatpak",
        "build-bundle",
        "/buildroot/home/abuild/out/repo",
        "/buildroot/home/abuild/out/org.buildcrab.E2eHello.flatpak",
        "org.buildcrab.E2eHello",
        "master",
    ],
];

const FLATPAK_HELLO: Case = Case {
    backend: "flatpak",
    fixture: "flatpak/hello",
    image: "localhost/buildcrab-e2e-flatpak:latest",
    steps: FLATPAK_STEPS,
    env: &[("HOME", "/buildroot/home/abuild")],
    artifact_glob: "home/abuild/out/*.flatpak",
    artifact_name: "org.buildcrab.E2eHello.flatpak",
    metadata: None,
    metadata_expect: &[],
    broken: false,
    log_marker: "org.buildcrab.E2eHello",
};

const FLATPAK_BROKEN: Case = Case {
    fixture: "flatpak/broken",
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..FLATPAK_HELLO
};

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e2e-corpus")
}

/// The live gate: explicit opt-in, never a silent skip.
fn require_live() {
    assert_eq!(
        std::env::var("BUILDCRAB_E2E_LIVE").as_deref(),
        Ok("1"),
        "live e2e suite is opt-in: run scripts/e2e-live.sh (sets BUILDCRAB_E2E_LIVE=1)"
    );
    let podman = Command::new("podman").arg("--version").output();
    assert!(
        matches!(podman, Ok(output) if output.status.success()),
        "live e2e suite needs podman on PATH"
    );
}

/// Build the backend's derived image (official builder installed)
/// when it is not already present. Image preparation may use the
/// network; the build itself runs with `--network=none`.
fn ensure_image(case: &Case) -> String {
    let override_var = format!("BUILDCRAB_E2E_IMAGE_{}", case.backend.to_uppercase());
    if let Ok(image) = std::env::var(&override_var) {
        return image;
    }
    let exists = Command::new("podman")
        .args(["image", "exists", case.image])
        .status()
        .expect("run podman image exists");
    if exists.success() {
        return case.image.to_owned();
    }
    let context = corpus_dir().join(case.backend);
    let status = Command::new("podman")
        .args(["build", "-t", case.image, "-f"])
        .arg(context.join("Containerfile"))
        .arg(&context)
        .status()
        .expect("run podman build");
    assert!(
        status.success(),
        "building {} from {} failed",
        case.image,
        context.display()
    );
    case.image.to_owned()
}

/// Captures container output into the case log instead of inheriting
/// stdio, so the failure shape (exit + log) is assertable.
struct LogExecutor {
    log: String,
}

impl ProcessExecutor for LogExecutor {
    fn execute(&mut self, invocation: &Invocation) -> Result<ProcessOutcome, ProcessError> {
        let output = invocation
            .to_command()
            .output()
            .map_err(|error| ProcessError {
                kind: error.kind(),
                message: error.to_string(),
            })?;
        self.log.push_str(&String::from_utf8_lossy(&output.stdout));
        self.log.push_str(&String::from_utf8_lossy(&output.stderr));
        #[cfg(unix)]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            output.status.signal()
        };
        #[cfg(not(unix))]
        let signal = None;
        Ok(ProcessOutcome {
            exit_code: output.status.code(),
            signal,
        })
    }
}

static ROOT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A fresh prepared-root directory under the system temp dir. Kept
/// when `BUILDCRAB_E2E_KEEP=1`, removed on drop otherwise.
struct CaseRoot {
    path: PathBuf,
}

impl CaseRoot {
    fn new(case: &Case) -> Self {
        let unique = ROOT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "buildcrab-e2e-{}-{}-{}-{unique}",
            case.backend,
            case.fixture.replace('/', "-"),
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create case root");
        // The bind-mounted root must be absolute for the runner.
        let path = path.canonicalize().expect("canonicalize case root");
        Self { path }
    }
}

impl Drop for CaseRoot {
    fn drop(&mut self) {
        if std::env::var("BUILDCRAB_E2E_KEEP").as_deref() == Ok("1") {
            eprintln!("keeping case root {}", self.path.display());
        } else {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn copy_fixture(source: &Path, target: &Path) {
    fs::create_dir_all(target).expect("create staged source dir");
    for entry in fs::read_dir(source).expect("read fixture dir") {
        let entry = entry.expect("fixture entry");
        let target = target.join(entry.file_name());
        if entry.file_type().expect("fixture file type").is_dir() {
            copy_fixture(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy fixture file");
        }
    }
}

/// On an SELinux host the container cannot read a bind-mounted root
/// labelled for the host user; the prepared root must carry
/// `container_file_t`. The runner invocation has no relabel option,
/// so the harness relabels the staged root before the build and
/// fails closed when it cannot.
fn relabel_root(root: &Path) {
    if !Path::new("/sys/fs/selinux/enforce").exists() {
        return;
    }
    let status = Command::new("chcon")
        .args(["-R", "-t", "container_file_t"])
        .arg(root)
        .status()
        .expect("run chcon");
    assert!(
        status.success(),
        "relabel prepared root {} to container_file_t",
        root.display()
    );
}

fn run_step(
    image: &str,
    root: &RootSpec,
    argv: &[&str],
    env: &[(&str, &str)],
    executor: &mut LogExecutor,
    metrics: &std::sync::Arc<Metrics>,
) -> ProcessOutcome {
    let command = BuildCommand::new(
        argv[0],
        argv[1..].iter().map(|arg| (*arg).to_owned()).collect(),
    )
    .expect("builder argv names a program");
    let env: BTreeMap<String, String> = env
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    let spec = ContainerSpec::new(ContainerEngine::Podman, image, root.clone(), command)
        .expect("container spec")
        .with_run_as(RunAs::BuildUser)
        .with_env(env)
        .with_workdir(PosixPath::new("/home/abuild/src").expect("workdir"));
    run_container(&spec, Stage::Build, executor, metrics).expect("run container")
}

fn run_case(case: &Case) {
    require_live();
    if case.backend == "flatpak" && std::env::var("BUILDCRAB_E2E_FLATPAK").as_deref() != Ok("1") {
        eprintln!(
            "SKIPPED flatpak {}: runtime/SDK image is heavy; set BUILDCRAB_E2E_FLATPAK=1 to run",
            case.fixture
        );
        return;
    }
    let image = ensure_image(case);
    let case_root = CaseRoot::new(case);
    let metrics = Metrics::new();
    let user = BuildUser::abuild(1000, 1000).expect("build user");
    let root = RootSpec::new(case_root.path.clone(), "buildcrab-e2e", user).expect("root spec");
    prepare_root(&root, &metrics).expect("prepare root");

    let home = case_root.path.join("home/abuild");
    copy_fixture(&corpus_dir().join(case.fixture), &home.join("src"));
    fs::create_dir_all(home.join("out")).expect("create out dir");
    relabel_root(&case_root.path);

    let mut executor = LogExecutor { log: String::new() };
    let mut outcome = ProcessOutcome::exited(0);
    for step in case.steps {
        outcome = run_step(&image, &root, step, case.env, &mut executor, &metrics);
        if !outcome.success() {
            break;
        }
    }
    let log_path = home.join("out/build.log");
    fs::write(&log_path, &executor.log).expect("write build log");
    eprintln!(
        "case {} {}: exit {:?}, log {}",
        case.backend,
        case.fixture,
        outcome.exit_code,
        log_path.display()
    );

    assert!(
        executor.log.contains(case.log_marker),
        "build log must contain {:?}:\n{}",
        case.log_marker,
        executor.log
    );

    let specs = [ArtifactSpec::new(case.backend, case.artifact_glob).expect("artifact spec")];
    let collected = artifacts::collect(&case_root.path, case.backend, &specs, &metrics);

    if case.broken {
        assert!(
            !outcome.success(),
            "broken {} recipe must fail, log:\n{}",
            case.backend,
            executor.log
        );
        assert!(
            matches!(collected, Err(artifacts::ArtifactError::NoMatch { .. })),
            "broken {} recipe must collect no artifacts, got {collected:?}",
            case.backend
        );
        return;
    }

    assert!(
        outcome.success(),
        "{} build must succeed, log:\n{}",
        case.backend,
        executor.log
    );
    let manifest = collected.expect("collect artifacts");
    let names: Vec<&str> = manifest
        .artifacts
        .iter()
        .map(|artifact| {
            artifact
                .path
                .rsplit('/')
                .next()
                .expect("artifact path has a file name")
        })
        .collect();
    assert_eq!(
        names,
        [case.artifact_name],
        "collected artifacts must match the declaration"
    );
    assert!(manifest.artifacts[0].size > 0, "artifact must not be empty");
    eprintln!("manifest: {}", manifest.to_json());

    if let Some(metadata) = case.metadata {
        let artifact_in_container = format!("/buildroot/{}", manifest.artifacts[0].path);
        let argv: Vec<&str> = metadata
            .iter()
            .map(|arg| {
                if *arg == "{artifact}" {
                    artifact_in_container.as_str()
                } else {
                    arg
                }
            })
            .collect();
        let mut query = LogExecutor { log: String::new() };
        let outcome = run_step(&image, &root, &argv, &[], &mut query, &metrics);
        assert!(
            outcome.success(),
            "metadata query must succeed:\n{}",
            query.log
        );
        for expected in case.metadata_expect {
            assert!(
                query.log.contains(expected),
                "artifact metadata must contain {expected:?}:\n{}",
                query.log
            );
        }
    }
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn rpm_hello_builds() {
    run_case(&RPM_HELLO);
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn rpm_broken_fails_closed() {
    run_case(&RPM_BROKEN);
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn deb_hello_builds() {
    run_case(&DEB_HELLO);
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn deb_broken_fails_closed() {
    run_case(&DEB_BROKEN);
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn arch_hello_builds() {
    run_case(&ARCH_HELLO);
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn arch_broken_fails_closed() {
    run_case(&ARCH_BROKEN);
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn apk_hello_builds() {
    run_case(&APK_HELLO);
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn apk_broken_fails_closed() {
    run_case(&APK_BROKEN);
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn flatpak_hello_builds() {
    run_case(&FLATPAK_HELLO);
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn flatpak_broken_fails_closed() {
    run_case(&FLATPAK_BROKEN);
}
