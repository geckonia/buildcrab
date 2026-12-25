//! Live end-to-end harness: real recipes built by each
//! format's official builder, inside a podman container over a root
//! prepared by `buildcrab-core`, with artifacts returned through
//! `buildcrab_core::artifacts::collect`.
//!
//! Weekly CI and on demand; see `.github/workflows/e2e.yml`
//! and `docs/e2e.md`. Tests are `#[ignore]`d so the unit gate
//! does not build containers.
//!
//! Cases drive the real backends through the core registry:
//! detection by recipe name, `declare` for the declared outputs, and
//! the backend plan's build steps run inside the root, as declared.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use buildcrab_backends::rpm::RpmConfig;
use buildcrab_backends::{ApkBackend, ArchBackend, DebBackend, FlatpakBackend, RpmBackend};
use buildcrab_core::Stage;
use buildcrab_core::artifacts::{self, ArtifactSpec};
use buildcrab_core::backend::{
    BackendError, BuildCommand, InputSource, PlanContext, RecipeBackend, Registry, StagingSource,
};
use buildcrab_core::contract::{BuildRequest, DependencyRef, DistroConfig, RootLayout};
use buildcrab_core::metrics::Metrics;
use buildcrab_core::runner::{
    BuildUser, ContainerEngine, ContainerSpec, Invocation, PosixPath, ProcessError,
    ProcessExecutor, ProcessOutcome, ResourceLimits, RootSpec, RunAs, prepare_root, run_container,
};

/// One corpus case: a recipe fixture plus the declared result the
/// backend build must produce.
#[derive(Clone, Copy)]
struct Case {
    /// Backend id the case belongs to (`rpm`, `deb`, ...).
    backend: &'static str,
    /// Fixture directory under `tests/e2e-corpus/`.
    fixture: &'static str,
    /// Derived image tag; built from the backend's `Containerfile`
    /// when absent. `BUILDCRAB_E2E_IMAGE_<BACKEND>` overrides it.
    image: &'static str,
    /// Recipe path relative to the staged source tree, as the
    /// backend request carries it.
    recipe: &'static str,
    /// Target architecture and distro identifiers for the request.
    arch: &'static str,
    distro: &'static str,
    /// Distro release for the request, when the backend binds
    /// one (flatpak: the manifest runtime version).
    distro_release: Option<&'static str>,
    /// Scheduler release stamp for the request, when the case
    /// stamps one (deb: an OBS-DCH-RELEASE .dsc;
    /// arch: the pkgrel stamp).
    release: Option<&'static str>,
    /// Extra environment for the builder steps.
    env: &'static [(&'static str, &'static str)],
    /// Declared output name from `declare`, or `None` when the
    /// backend's declaration is unsupported (apk: `APKBUILD` has no
    /// static declaration form).
    declared_output: Option<&'static str>,
    /// Artifact specs (kind, glob relative to the prepared root)
    /// collected after the build.
    artifact_specs: &'static [(&'static str, &'static str)],
    /// Artifact file names the build must return. An entry with
    /// a `*` matches the variable part of a name (the ephemeral
    /// apk public key carries a generation timestamp).
    artifact_names: &'static [&'static str],
    /// Optional metadata query run inside the container against
    /// the primary package artifact (the first artifact spec's
    /// kind); `{artifact}` is replaced with the artifact's path
    /// inside the container. The log must then contain every
    /// string in `metadata_expect`.
    metadata: Option<&'static [&'static str]>,
    metadata_expect: &'static [&'static str],
    /// `true` when the recipe is broken: the builder
    /// must fail, the log must carry `log_marker`, and artifact
    /// collection must fail closed with no match.
    broken: bool,
    log_marker: &'static str,
}

const HOME_ENV: &[(&str, &str)] = &[("HOME", "/buildroot/home/abuild")];

const RPM_HELLO: Case = Case {
    backend: "rpm",
    fixture: "rpm/hello",
    image: "localhost/buildcrab-e2e-rpm:latest",
    recipe: "buildcrab-e2e-hello.spec",
    arch: "x86_64",
    distro: "opensuse-tumbleweed",
    distro_release: None,
    release: None,
    env: HOME_ENV,
    declared_output: Some("buildcrab-e2e-hello"),
    artifact_specs: &[
        ("rpm", "home/abuild/src/RPMS/**/*.rpm"),
        ("srpm", "home/abuild/src/SRPMS/*.src.rpm"),
    ],
    artifact_names: &[
        "buildcrab-e2e-hello-1.2.3-1.noarch.rpm",
        "buildcrab-e2e-hello-1.2.3-1.src.rpm",
    ],
    metadata: Some(&[
        "rpm",
        "-qp",
        "--qf",
        "%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n",
        "{artifact}",
    ]),
    metadata_expect: &["buildcrab-e2e-hello 1.2.3-1 noarch"],
    broken: false,
    log_marker: "buildcrab-e2e-hello-1.2.3-1.noarch.rpm",
};

const RPM_BROKEN: Case = Case {
    fixture: "rpm/broken",
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..RPM_HELLO
};

const DEB_HELLO: Case = Case {
    backend: "deb",
    fixture: "deb/hello",
    image: "localhost/buildcrab-e2e-deb:latest",
    recipe: "debian/control",
    arch: "amd64",
    distro: "ubuntu-24.04",
    distro_release: None,
    release: None,
    env: HOME_ENV,
    declared_output: Some("buildcrab-e2e-hello"),
    // dpkg-buildpackage runs in the staged source root and writes
    // beside it, not into out/.
    artifact_specs: &[("deb", "home/abuild/src/*.deb")],
    artifact_names: &["buildcrab-e2e-hello_1.2.3_all.deb"],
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

// The .dsc form: dpkg-source extracts the native tarball
// beside the .dsc into the layout build directory, then
// dpkg-buildpackage builds there; artifacts land beside the
// extracted tree.
const DEB_DSC_HELLO: Case = Case {
    fixture: "deb/dsc-hello",
    recipe: "buildcrab-e2e-hello_1.2.3.dsc",
    artifact_specs: &[("deb", "home/abuild/src/BUILD/*.deb")],
    ..DEB_HELLO
};

// The stamped .dsc form: OBS-DCH-RELEASE: 1 plus a scheduler
// release stamps the changelog version, rebuilds the source
// package, and lists the stamped .dsc and source tarball in
// .changes beside the .deb.
const DEB_DSC_STAMPED: Case = Case {
    fixture: "deb/dsc-stamped",
    recipe: "buildcrab-e2e-hello_1.2.3.dsc",
    release: Some("6.1"),
    artifact_specs: &[
        ("deb", "home/abuild/src/BUILD/*.deb"),
        ("changes", "home/abuild/src/BUILD/*.changes"),
        (
            "dsc",
            "home/abuild/src/BUILD/buildcrab-e2e-hello_1.2.3+6.1.dsc",
        ),
        (
            "source-tarball",
            "home/abuild/src/BUILD/buildcrab-e2e-hello_1.2.3+6.1.tar.*",
        ),
    ],
    artifact_names: &[
        "buildcrab-e2e-hello_1.2.3+6.1_all.deb",
        "buildcrab-e2e-hello_1.2.3+6.1_amd64.changes",
        "buildcrab-e2e-hello_1.2.3+6.1.dsc",
        "buildcrab-e2e-hello_1.2.3+6.1.tar.xz",
    ],
    metadata_expect: &[
        "Package: buildcrab-e2e-hello",
        "Version: 1.2.3+6.1",
        "Architecture: all",
    ],
    ..DEB_HELLO
};

const DEB_BROKEN: Case = Case {
    fixture: "deb/broken",
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..DEB_HELLO
};

const ARCH_HELLO: Case = Case {
    backend: "arch",
    fixture: "arch/hello",
    image: "localhost/buildcrab-e2e-arch:latest",
    recipe: "PKGBUILD",
    arch: "x86_64",
    distro: "archlinux",
    distro_release: None,
    release: None,
    env: &[
        ("HOME", "/buildroot/home/abuild"),
        ("PKGDEST", "/buildroot/home/abuild/out"),
    ],
    declared_output: Some("buildcrab-e2e-hello"),
    artifact_specs: &[("pkg.tar.zst", "home/abuild/out/*.pkg.tar.zst")],
    artifact_names: &["buildcrab-e2e-hello-1.2.3-1-any.pkg.tar.zst"],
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

// The scheduler release stamp rewrites the literal pkgrel in
// a staged recipe copy makepkg reads through `-p`: the
// artifact name, the .PKGINFO pkgver, and the makepkg log
// marker all carry the stamped pkgrel, not the recipe's.
const ARCH_HELLO_STAMPED: Case = Case {
    release: Some("6.1"),
    artifact_names: &["buildcrab-e2e-hello-1.2.3-6.1-any.pkg.tar.zst"],
    metadata_expect: &["pkgname = buildcrab-e2e-hello", "pkgver = 1.2.3-6.1"],
    log_marker: "Finished making: buildcrab-e2e-hello 1.2.3-6.1",
    ..ARCH_HELLO
};

// The backend plan is keygen then `abuild -m`, the obs-build
// shape: dependencies are installed by the engine as root from
// the caller-resolved closure, never by abuild through the
// setuid `abuild-sudo` helper (`-r`), so the plan runs as
// declared under the runner's `no-new-privileges` and empty
// supplementary groups. The corpus harness runs no install
// step for this case, so the image preinstalls the declared
// makedepends and abuild's dependency checking verifies them;
// `apk_install_plan_targets_prepared_root` executes the
// install plan against staged local makedepends instead.
const APK_HELLO: Case = Case {
    backend: "apk",
    fixture: "apk/hello",
    image: "localhost/buildcrab-e2e-apk:latest",
    recipe: "APKBUILD",
    arch: "x86_64",
    distro: "alpine-3.22",
    distro_release: None,
    release: None,
    env: HOME_ENV,
    declared_output: None,
    // The plan writes packages and index under OTHER/ and the
    // ephemeral public key under the layout home, all required.
    // Harness paths carry the staged source tree prefix.
    artifact_specs: &[
        ("apk", "home/abuild/src/OTHER/**/*.apk"),
        ("apk-index", "home/abuild/src/OTHER/**/APKINDEX.tar.gz"),
        (
            "apk-public-key",
            "home/abuild/src/home/.config/abuild/*.rsa.pub",
        ),
    ],
    artifact_names: &[
        "buildcrab-e2e-hello-1.2.3-r0.apk",
        "APKINDEX.tar.gz",
        "*.rsa.pub",
    ],
    metadata: Some(&["tar", "-xzOf", "{artifact}", ".PKGINFO"]),
    metadata_expect: &["pkgname = buildcrab-e2e-hello", "pkgver = 1.2.3-r0"],
    broken: false,
    log_marker: "buildcrab-e2e-hello-1.2.3-r0.apk",
};

const APK_BROKEN: Case = Case {
    fixture: "apk/broken",
    // The keygen step still produces the public key; the
    // zero-artifact assertion scopes to package and index.
    artifact_specs: &[
        ("apk", "home/abuild/src/OTHER/**/*.apk"),
        ("apk-index", "home/abuild/src/OTHER/**/APKINDEX.tar.gz"),
    ],
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..APK_HELLO
};

// flatpak-builder sandboxes modules with bubblewrap. The
// builder step declares nested user namespaces; the runner
// disables the SELinux label for that invocation alone, which
// an enforcing host requires for bwrap's devpts/proc mounts.
// No privileged container is involved.
const FLATPAK_HELLO: Case = Case {
    backend: "flatpak",
    fixture: "flatpak/hello",
    image: "localhost/buildcrab-e2e-flatpak:latest",
    recipe: "flatpak.yaml",
    arch: "x86_64",
    // The flatpak plan binds distro/release to the manifest
    // runtime and runtime version.
    distro: "org.freedesktop.Platform",
    distro_release: Some("24.08"),
    release: None,
    env: HOME_ENV,
    declared_output: Some("OTHER/org.buildcrab.E2eHello-1.2.3.flatpak"),
    // The backend declares the bundle under OTHER/ relative to the
    // source tree it runs in.
    artifact_specs: &[("flatpak-bundle", "home/abuild/src/OTHER/*.flatpak")],
    artifact_names: &["org.buildcrab.E2eHello-1.2.3.flatpak"],
    metadata: None,
    metadata_expect: &[],
    broken: false,
    log_marker: "Exporting org.buildcrab.E2eHello to ",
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

/// The suite needs podman; absence is a failure, never a skip.
fn require_podman() {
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
    // Image preparation fetches from distribution mirrors; one
    // retry absorbs a transient mirror failure. A second failure
    // is the result.
    let mut status = None;
    for _ in 0..2 {
        let attempt = Command::new("podman")
            .args(["build", "-t", case.image, "-f"])
            .arg(context.join("Containerfile"))
            .arg(&context)
            .status()
            .expect("run podman build");
        let success = attempt.success();
        status = Some(attempt);
        if success {
            break;
        }
    }
    assert!(
        status.expect("at least one build attempt").success(),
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
    fn execute(
        &mut self,
        invocation: &Invocation,
        _timeout: Option<std::time::Duration>,
    ) -> Result<ProcessOutcome, ProcessError> {
        let output = invocation
            .to_command()
            .output()
            .map_err(|error| ProcessError {
                kind: error.kind(),
                message: error.to_string(),
            })?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        self.log.push_str(&combined);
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
            output: combined,
            timed_out: false,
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

/// Every backend registered, as the engine would. The rpm backend
/// carries the engine topdir inside the prepared root.
fn registry() -> Registry {
    let mut registry = Registry::new();
    let rpm_config = RpmConfig::new("/buildroot/home/abuild/out").expect("rpm config");
    for backend in [
        Box::new(RpmBackend::with_config(rpm_config)) as Box<dyn RecipeBackend>,
        Box::new(DebBackend::new()),
        Box::new(ArchBackend::new()),
        Box::new(ApkBackend::new()),
        Box::new(FlatpakBackend::default()),
    ] {
        registry.register(backend).expect("register backend");
    }
    registry
}

/// Stage the rpm topdir from the backend's staging plan: layout
/// directories plus each declared input at its destination. Plan
/// paths are inside the container (`/buildroot/...`); the host root
/// is the same tree without the mount point.
fn stage_rpm_topdir(case_root: &Path, request: &BuildRequest) {
    let config = RpmConfig::new("/buildroot/home/abuild/out").expect("rpm config");
    let backend = RpmBackend::with_config(config);
    let summary = buildcrab_backends::rpm::parse_spec(
        &fs::read_to_string(request.sources().join(request.recipe())).expect("read spec"),
    )
    .expect("parse spec");
    let plan = backend
        .staging_plan(request, &summary)
        .expect("staging plan");
    assert!(
        plan.unresolved().is_empty(),
        "corpus spec inputs must stage resolved: {:?}",
        plan.unresolved()
    );
    let host = |container_path: &Path| {
        case_root.join(
            container_path
                .strip_prefix("/buildroot")
                .expect("plan path inside the root"),
        )
    };
    for dir in plan.layout.directories() {
        fs::create_dir_all(host(&dir)).expect("create topdir layout dir");
    }
    for entry in &plan.entries {
        let destination = host(entry.destination.as_ref().expect("resolved destination"));
        if let InputSource::File(origin) = &entry.origin {
            // Recipe origin is source-tree-relative; other inputs
            // carry the joined host path.
            let origin = if origin.is_absolute() {
                origin.clone()
            } else {
                request.sources().join(origin)
            };
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent).expect("create staging dir");
            }
            fs::copy(&origin, &destination).expect("stage input");
        }
    }
}

fn run_step(
    image: &str,
    root: &RootSpec,
    step: StepRun,
    executor: &mut LogExecutor,
    metrics: &std::sync::Arc<Metrics>,
) -> ProcessOutcome {
    run_step_as(image, root, step, RunAs::BuildUser, executor, metrics)
}

fn run_step_as(
    image: &str,
    root: &RootSpec,
    step: StepRun,
    run_as: RunAs,
    executor: &mut LogExecutor,
    metrics: &std::sync::Arc<Metrics>,
) -> ProcessOutcome {
    let env: BTreeMap<String, String> = step.env.into_iter().collect();
    let spec = ContainerSpec::new(ContainerEngine::Podman, image, root.clone(), step.command)
        .expect("container spec")
        .with_run_as(run_as)
        .with_env(env)
        .with_nested_userns(step.nested_userns)
        .with_sys_chroot(step.sys_chroot)
        .with_workdir(PosixPath::new(step.workdir).expect("workdir"));
    run_container(&spec, Stage::Build, executor, metrics).expect("run container")
}

impl StepRun {
    fn plain(command: BuildCommand, workdir: &str) -> Self {
        Self {
            command,
            env: Vec::new(),
            workdir: workdir.to_owned(),
            nested_userns: false,
            sys_chroot: false,
        }
    }
}

/// One command to run in the root, with its environment and
/// container workdir. Prep and override commands carry the case
/// environment at the staged source tree; plan steps carry the
/// case environment merged with the step environment, at the
/// step workdir under the staged source tree.
struct StepRun {
    command: BuildCommand,
    env: Vec<(String, String)>,
    workdir: String,
    nested_userns: bool,
    sys_chroot: bool,
}

fn case_env(case: &Case) -> Vec<(String, String)> {
    case.env
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn argv_command(argv: &[&str]) -> BuildCommand {
    BuildCommand::new(
        argv[0],
        argv[1..].iter().map(|arg| (*arg).to_owned()).collect(),
    )
    .expect("argv names a program")
}

/// Drive one case and assert its outcome. The driving half is a
/// temporary orchestrator stand-in: it wires detect/declare/stage/
/// build/collect itself instead of driving the engine pipeline,
/// and runs no install step. Assertions target outcomes only
/// (exit, log marker, collected artifact names, artifact
/// metadata), never argv or trait shape, so the stand-in swaps
/// for the engine pipeline and its verdict without rewriting
/// the corpus.
fn run_case(case: &Case) {
    require_podman();
    let image = ensure_image(case);
    let case_root = CaseRoot::new(case);
    let metrics = Metrics::new();
    let user = BuildUser::abuild(1000, 1000).expect("build user");
    let root = RootSpec::new(case_root.path.clone(), "buildcrab-e2e", user).expect("root spec");
    prepare_root(&root, &metrics).expect("prepare root");

    let home = case_root.path.join("home/abuild");
    let staged_src = home.join("src");
    copy_fixture(&corpus_dir().join(case.fixture), &staged_src);
    fs::create_dir_all(home.join("out")).expect("create out dir");

    let request = BuildRequest::new(
        None,
        case.recipe,
        staged_src.clone(),
        case.arch,
        match case.distro_release {
            Some(release) => DistroConfig::new(case.distro)
                .expect("distro config")
                .with_release(release)
                .expect("distro release"),
            None => DistroConfig::new(case.distro).expect("distro config"),
        },
        // The layout root is the host case root for every
        // backend: plan argv and environment paths are
        // root-relative and resolve at execution against the
        // root as the step sees it, never the host root.
        RootLayout::new(case_root.path.clone()).expect("root layout"),
    )
    .expect("build request");
    let request = match case.release {
        Some(release) => request.with_release(release).expect("release stamp"),
        None => request,
    };
    let registry = registry();
    let detected = registry
        .detect(case.recipe)
        .expect("detect recipe")
        .expect("a backend claims the recipe");
    assert_eq!(detected.id(), case.backend, "registry detection");
    let backend = registry.get(case.backend).expect("backend registered");

    match (backend.declare(&request), case.declared_output) {
        (Ok(declaration), Some(expected)) => {
            assert!(
                declaration
                    .outputs
                    .iter()
                    .any(|output| output.name == expected),
                "declared outputs {:?} must contain {expected:?}",
                declaration.outputs
            );
            eprintln!("declared: {declaration:?}");
        }
        (Err(BackendError::Unsupported(reason)), None) => {
            eprintln!("declaration unsupported as expected: {reason}");
        }
        (result, expected) => {
            panic!(
                "declare for {}: got {result:?}, expected output {expected:?}",
                case.backend
            )
        }
    }

    if case.backend == "rpm" {
        stage_rpm_topdir(&case_root.path, &request);
    }

    // Each backend plans in its default mode: apk is
    // declaration-less and refuses engine-root.
    let plan = backend
        .plan(&PlanContext::new(&request, backend.default_mode()))
        .expect("backend plan");
    // Stand in for engine root preparation: plan steps
    // address the staged layout (recipe under the layout
    // sources directory, staging destinations, plan
    // directories and config files), all relative to the
    // step workdir here.
    // The engine stages the whole source tree under the
    // layout sources directory; module/spec inputs are
    // addressed relative to it.
    let layout_sources = staged_src.join(request.root_layout().sources());
    let entries: Vec<PathBuf> = fs::read_dir(&staged_src)
        .expect("read staged sources")
        .map(|entry| entry.expect("staged entry").path())
        .filter(|path| *path != layout_sources)
        .collect();
    for entry in entries {
        let target = layout_sources.join(entry.file_name().expect("entry name"));
        if entry.is_dir() {
            copy_fixture(&entry, &target);
        } else {
            fs::create_dir_all(&layout_sources).expect("create layout sources");
            fs::copy(&entry, &target).expect("stage source tree entry");
        }
    }
    for directory in plan.directories() {
        if directory.is_relative() {
            fs::create_dir_all(staged_src.join(directory)).expect("create plan directory");
        }
    }
    for entry in plan.staging() {
        let destination = staged_src.join(&entry.destination);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).expect("create staging dir");
        }
        match &entry.source {
            StagingSource::File(source) => {
                let source = if source.is_absolute() {
                    source.clone()
                } else {
                    staged_src.join(source)
                };
                if source != destination {
                    fs::copy(&source, &destination).expect("stage plan entry");
                }
            }
            StagingSource::Materialized(url) => {
                let input = request
                    .materialized_inputs()
                    .iter()
                    .find(|input| input.url() == url)
                    .unwrap_or_else(|| panic!("no materialized input for staging {}", entry.label));
                fs::copy(input.file(), &destination).expect("stage materialized entry");
            }
        }
    }
    for file in plan.config_files() {
        if file.path.is_relative() {
            let destination = staged_src.join(&file.path);
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent).expect("create config dir");
            }
            fs::write(&destination, &file.contents).expect("write plan config file");
        }
    }
    let commands: Vec<StepRun> =
        plan.build_steps()
            .iter()
            .map(|step| {
                let mut env = case_env(case);
                // Root-relative step paths resolve against the
                // staged source tree, the harness root stand-in
                // inside the container.
                env.extend(step.env.iter().map(|(key, value)| {
                    (key.clone(), value.resolve("/buildroot/home/abuild/src"))
                }));
                let args = step
                    .command
                    .resolved_args("/buildroot/home/abuild/src")
                    .expect("expansion-safe root prefix");
                StepRun {
                    command: BuildCommand::new(step.command.program(), args)
                        .expect("plan step names a program"),
                    env,
                    // Plan workdirs are root-relative; the staged
                    // source tree is the harness root stand-in.
                    workdir: match &step.workdir {
                        Some(workdir) => format!("/home/abuild/src{}", workdir.as_str()),
                        None => "/home/abuild/src".into(),
                    },
                    nested_userns: step.nested_userns,
                    sys_chroot: step.sys_chroot,
                }
            })
            .collect();

    let mut executor = LogExecutor { log: String::new() };
    let mut outcome = ProcessOutcome::exited(0);
    for step in commands {
        eprintln!(
            "run: {} {:?} in {}",
            step.command.program(),
            step.command.args(),
            step.workdir
        );
        outcome = run_step(&image, &root, step, &mut executor, &metrics);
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

    let specs: Vec<ArtifactSpec> = case
        .artifact_specs
        .iter()
        .map(|(kind, glob)| ArtifactSpec::new(*kind, *glob).expect("artifact spec"))
        .collect();

    if case.broken {
        assert!(
            !outcome.success(),
            "broken {} recipe must fail, log:\n{}",
            case.backend,
            executor.log
        );
        // Optional specs: a required spec's NoMatch would also fire
        // when another spec did match, hiding a partial artifact
        // (rpm writes the srpm and the rpm under separate specs).
        // The broken case must prove zero artifacts, not one
        // unmatched spec.
        let optional: Vec<ArtifactSpec> = specs.into_iter().map(ArtifactSpec::optional).collect();
        let collected = artifacts::collect(&case_root.path, case.backend, &optional, &metrics)
            .expect("collect with optional specs");
        assert!(
            collected.artifacts.is_empty(),
            "broken {} recipe must collect no artifacts, got {:?}",
            case.backend,
            collected.artifacts
        );
        return;
    }

    let collected = artifacts::collect(&case_root.path, case.backend, &specs, &metrics);

    assert!(
        outcome.success(),
        "{} build must succeed, log:\n{}",
        case.backend,
        executor.log
    );
    let manifest = collected.expect("collect artifacts");
    let mut names: Vec<&str> = manifest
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
    names.sort_unstable();
    assert!(
        artifact_names_match(&names, case.artifact_names),
        "collected artifacts {names:?} must match {:?}",
        case.artifact_names
    );
    assert!(
        manifest.artifacts.iter().all(|artifact| artifact.size > 0),
        "artifacts must not be empty"
    );
    eprintln!("manifest: {}", manifest.to_json());

    if let Some(metadata) = case.metadata {
        // The metadata query reads the primary package artifact,
        // not whichever artifact sorts first by path.
        let primary = manifest
            .artifacts
            .iter()
            .find(|artifact| artifact.kind == case.artifact_specs[0].0)
            .expect("primary artifact collected");
        let artifact_in_container = format!("/buildroot/{}", primary.path);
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
        let outcome = run_step(
            &image,
            &root,
            StepRun::plain(argv_command(&argv), "/home/abuild/src"),
            &mut query,
            &metrics,
        );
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

/// Whether collected file names match the expected names, each
/// expected entry matching a distinct collected name. An entry
/// with a single `*` matches any middle part, for names carrying
/// a variable component such as a generation timestamp.
fn artifact_names_match(collected: &[&str], expected: &[&str]) -> bool {
    fn matches(name: &str, pattern: &str) -> bool {
        match pattern.split_once('*') {
            None => name == pattern,
            Some((prefix, suffix)) => {
                name.len() >= prefix.len() + suffix.len()
                    && name.starts_with(prefix)
                    && name.ends_with(suffix)
            }
        }
    }
    fn assign(collected: &[&str], expected: &[&str], used: &mut [bool]) -> bool {
        let Some((pattern, rest)) = expected.split_first() else {
            return used.iter().all(|taken| *taken);
        };
        for (index, name) in collected.iter().enumerate() {
            if !used[index] && matches(name, pattern) {
                used[index] = true;
                if assign(collected, rest, used) {
                    return true;
                }
                used[index] = false;
            }
        }
        false
    }
    collected.len() == expected.len()
        && assign(collected, expected, &mut vec![false; collected.len()])
}

#[test]
fn artifact_names_match_exact_and_wildcard() {
    assert!(artifact_names_match(
        &["a.apk", "APKINDEX.tar.gz", "x-1.rsa.pub"],
        &["a.apk", "APKINDEX.tar.gz", "*.rsa.pub"]
    ));
    assert!(!artifact_names_match(&["a.apk"], &["a.apk", "*.rsa.pub"]));
    assert!(!artifact_names_match(
        &["a.apk", "b.rsa"],
        &["a.apk", "*.rsa.pub"]
    ));
    assert!(!artifact_names_match(
        &["a.apk", "a.apk"],
        &["a.apk", "*.rsa.pub"]
    ));
    assert!(artifact_names_match(&[], &[]));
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
fn deb_dsc_hello_builds() {
    run_case(&DEB_DSC_HELLO);
}

#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn deb_dsc_stamped_builds() {
    run_case(&DEB_DSC_STAMPED);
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
fn arch_hello_stamped_builds() {
    run_case(&ARCH_HELLO_STAMPED);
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

/// Isolated apk install-plan case: staged local makedepends
/// absent from the initial root install into the prepared
/// root, never into the container/host root around it. The
/// hello corpus case cannot prove this: `build-base` is
/// already in the image's `alpine-sdk` and the harness runs
/// only build steps there. Here the install steps
/// (preinstall unpack, initdb, install transaction)
/// execute as root with the plan's
/// resolved argv, and each package is verified available
/// inside the build root (payload and apk database) and
/// absent outside it, in the same container invocation that
/// ran the install step. The recipe build step does not run:
/// `abuild` also requires the implicit `build-base` closure,
/// which an isolated root holding only the staged
/// makedepends does not carry.
#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn apk_install_plan_targets_prepared_root() {
    require_podman();
    let image = ensure_image(&APK_HELLO);
    let case_root = CaseRoot::new(&APK_HELLO);
    let metrics = Metrics::new();
    let user = BuildUser::abuild(1000, 1000).expect("build user");
    let root = RootSpec::new(case_root.path.clone(), "buildcrab-e2e", user).expect("root spec");
    prepare_root(&root, &metrics).expect("prepare root");

    let home = case_root.path.join("home/abuild");
    let staged_src = home.join("src");
    copy_fixture(&corpus_dir().join("apk/install"), &staged_src);
    let recipe = fs::read_to_string(staged_src.join("APKBUILD")).expect("read install recipe");
    // (package name, preinstall): one staged package per
    // install batch, neither present in the image.
    let packages = [
        ("buildcrab-e2e-preinstall", true),
        ("buildcrab-e2e-makedepend", false),
    ];
    for (name, _) in packages {
        assert!(
            recipe.contains(name),
            "install recipe must declare makedepend {name}:\n{recipe}"
        );
    }

    // Build the staged makedepend packages with abuild, the
    // shape a caller-resolved closure carries.
    let keys_dir = "/buildroot/home/abuild/.config/abuild";
    fs::create_dir_all(home.join(".config/abuild")).expect("create abuild keys dir");
    let prep_env: Vec<(String, String)> = [
        ("HOME", "/buildroot/home/abuild"),
        ("ABUILD_USERDIR", keys_dir),
        ("REPODEST", "/buildroot/home/abuild/makedepend-repo"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .chain([("APK".to_owned(), format!("apk --keys-dir {keys_dir}"))])
    .collect();
    let mut executor = LogExecutor { log: String::new() };
    let outcome = run_step(
        &image,
        &root,
        StepRun {
            command: argv_command(&["abuild-keygen", "-a", "-n"]),
            env: prep_env.clone(),
            workdir: "/home/abuild".into(),
            nested_userns: false,
            sys_chroot: false,
        },
        &mut executor,
        &metrics,
    );
    assert!(outcome.success(), "abuild-keygen failed:\n{}", executor.log);
    for (name, _) in packages {
        let src_dir = home.join("makedepend-src").join(name);
        copy_fixture(&corpus_dir().join("apk/makedepend"), &src_dir);
        let apkbuild = src_dir.join("APKBUILD");
        let text = fs::read_to_string(&apkbuild).expect("read makedepend recipe");
        fs::write(&apkbuild, text.replace("buildcrab-e2e-makedepend", name))
            .expect("name makedepend recipe");
        let outcome = run_step(
            &image,
            &root,
            StepRun {
                command: argv_command(&["abuild", "-m"]),
                env: prep_env.clone(),
                workdir: format!("/home/abuild/makedepend-src/{name}"),
                nested_userns: false,
                sys_chroot: false,
            },
            &mut executor,
            &metrics,
        );
        assert!(
            outcome.success(),
            "building staged makedepend {name} failed:\n{}",
            executor.log
        );
    }

    // Stage each built package at the plan's deps/ path and
    // plan with the caller-resolved closure.
    fn find_package(dir: &Path, file_name: &str) -> Option<PathBuf> {
        for entry in fs::read_dir(dir).ok()? {
            let path = entry.ok()?.path();
            if path.is_dir() {
                if let Some(found) = find_package(&path, file_name) {
                    return Some(found);
                }
            } else if path.file_name().is_some_and(|name| name == file_name) {
                return Some(path);
            }
        }
        None
    }
    let mut dependencies = Vec::new();
    for (index, (name, preinstall)) in packages.into_iter().enumerate() {
        let file_name = format!("{name}-1.0-r0.apk");
        let built = find_package(&home.join("makedepend-repo"), &file_name)
            .unwrap_or_else(|| panic!("built makedepend {file_name} not found"));
        let staged = staged_src.join("deps").join(format!("{index}-{file_name}"));
        fs::create_dir_all(staged.parent().expect("deps dir")).expect("create deps dir");
        fs::copy(&built, &staged).expect("stage makedepend package");
        dependencies.push(
            DependencyRef::new(name)
                .expect("dependency name")
                .with_preinstall(preinstall)
                .with_location(&file_name)
                .expect("dependency location"),
        );
    }
    let request = BuildRequest::new(
        None,
        "APKBUILD",
        staged_src.clone(),
        "x86_64",
        DistroConfig::new("alpine-3.22").expect("distro config"),
        RootLayout::new(case_root.path.clone()).expect("root layout"),
    )
    .expect("build request")
    .with_dependencies(dependencies.into_iter().collect());
    let backend = ApkBackend::new();
    let plan = backend
        .plan(&PlanContext::new(&request, backend.default_mode()))
        .expect("apk plan");
    let steps = plan.install().steps();
    assert_eq!(
        steps.len(),
        4,
        "preinstall unpack, cleanup, initdb, install: {steps:?}"
    );

    // The staged source tree is the harness prepared-root
    // stand-in, as in run_case. The preinstall unpack in a
    // real dispatch carries apk-tools/musl; here the staged
    // preinstall package is a payload-only stand-in, so
    // seed the root with the image's apk and its loader
    // before the chroot steps run.
    let root_in_container = "/buildroot/home/abuild/src";
    for (name, _) in packages {
        assert!(
            !staged_src.join("usr/bin").join(name).exists(),
            "{name} must be absent from the initial root"
        );
    }
    let outcome = run_step_as(
        &image,
        &root,
        StepRun::plain(
            argv_command(&[
                "sh",
                "-c",
                "mkdir -p \"$1/sbin\" \"$1/lib\" \"$1/usr/lib\" \
                 \"$1/var/cache/apk\" \"$1/etc/apk\" && \
                 cp /sbin/apk \"$1/sbin/apk\" && \
                 cp /lib/ld-musl-*.so.1 \"$1/lib/\" && \
                 for lib in libapk.so.* libz.so.* libcrypto.so.* \
                 libssl.so.*; do \
                 cp /lib/$lib \"$1/lib/\" 2>/dev/null || \
                 cp /usr/lib/$lib \"$1/usr/lib/\"; done && \
                 ln -sfn ../../var/cache/apk \"$1/etc/apk/cache\"",
                "sh",
                root_in_container,
            ]),
            "/home/abuild/src",
        ),
        RunAs::Root,
        &mut executor,
        &metrics,
    );
    assert!(
        outcome.success(),
        "prepared-root apk seed failed:\n{}",
        executor.log
    );

    // Execute the install steps in order as root, then
    // verify both packages inside the root (payload and
    // apk database) and absent outside it, in the same
    // container invocation that ran the last step: an
    // install targeting the container root would be
    // invisible to a later invocation, whose filesystem
    // starts from the image again.
    for step in steps {
        assert_eq!(
            step.run_as,
            RunAs::Root,
            "install step {} identity",
            step.id
        );
        let resolved = step
            .command
            .resolved_args(root_in_container)
            .expect("expansion-safe root prefix");
        let mut argv: Vec<&str> = vec![step.command.program()];
        argv.extend(resolved.iter().map(String::as_str));
        let mut run = StepRun::plain(argv_command(&argv), "/home/abuild/src");
        run.sys_chroot = step.sys_chroot;
        run.nested_userns = step.nested_userns;
        let outcome = run_step_as(&image, &root, run, RunAs::Root, &mut executor, &metrics);
        assert!(
            outcome.success(),
            "install step {} failed:\n{}",
            step.id,
            executor.log
        );
    }
    let wrapper = r#"
root=$1; shift
for pkg in "$@"; do
  test -x "$root/usr/bin/$pkg" || exit 15
  test ! -e "/usr/bin/$pkg" || exit 16
  apk --root "$root" info -e "$pkg" >/dev/null || exit 17
  if apk info -e "$pkg" >/dev/null 2>&1; then exit 18; fi
  "$root/usr/bin/$pkg" || exit 19
done
"#;
    let mut argv: Vec<&str> = vec!["sh", "-c", wrapper, "sh", root_in_container];
    argv.extend(packages.iter().map(|(name, _)| *name));
    let outcome = run_step_as(
        &image,
        &root,
        StepRun::plain(argv_command(&argv), "/home/abuild/src"),
        RunAs::Root,
        &mut executor,
        &metrics,
    );
    assert!(
        outcome.success(),
        "installed packages must live in the prepared root only:\n{}",
        executor.log
    );
    for (name, _) in packages {
        assert!(
            executor.log.contains(&format!("{name}-ok")),
            "installed {name} payload must run from the build root:\n{}",
            executor.log
        );
        assert!(
            staged_src.join("usr/bin").join(name).exists(),
            "{name} payload must be inside the build root after install"
        );
    }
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

/// Engine-owned identity drop, proven against the real binary:
/// a root process carrying supplementary groups drops to the
/// build user with empty supplementary groups, and an
/// unmapped user namespace, where `setgroups` is denied,
/// refuses Unsupported naming the construct instead of running
/// the step with inherited groups. `sudo` and `unshare` absence is a failure, not a skip.
/// Linux-only, like the identity drop it proves.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn engine_setgroups_drop_and_denial() {
    let binary = env!("CARGO_BIN_EXE_buildcrab");
    let dir = std::env::temp_dir().join(format!("buildcrab-e2e-setgroups-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create setgroups e2e dir");
    let report = dir.join("report");
    fs::write(&report, "").expect("create report file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&report, fs::Permissions::from_mode(0o666))
            .expect("report writable by the helper identities");
    }
    // Root with supplementary groups 0 and 1234, through the
    // helper to uid/gid 399: Groups: must be empty.
    let drop = Command::new("sudo")
        .args([
            "-n",
            "python3",
            "-c",
            "import os,sys; os.setgroups([0,1234]); os.execv(sys.argv[1], sys.argv[1:])",
            binary,
            "--buildcrab-exec-as",
            "399",
            "399",
        ])
        .arg(&report)
        .args([
            "1",
            "PATH=/usr/bin:/bin",
            "--",
            "sh",
            "-c",
            "id -u; id -g; grep '^Groups:' /proc/self/status",
        ])
        .output()
        .expect("run sudo identity drop");
    let drop_out = String::from_utf8_lossy(&drop.stdout).into_owned();
    assert!(
        drop.status.success(),
        "root drop failed: {drop_out}{}",
        String::from_utf8_lossy(&drop.stderr)
    );
    let lines: Vec<&str> = drop_out.lines().collect();
    assert_eq!(lines[0], "399", "{drop_out}");
    assert_eq!(lines[1], "399", "{drop_out}");
    assert_eq!(lines[2].trim_end(), "Groups:", "{drop_out}");
    assert_eq!(fs::read_to_string(&report).unwrap(), "");

    // Unmapped user namespace: no uid/gid mapping is written
    // (restricted runners deny the uid_map write before the
    // helper runs), and setgroups is denied in that namespace,
    // so the helper refuses Unsupported naming setgroups and
    // the step never runs. The refusal stays mandatory: a
    // namespace that cannot be created at all fails this test
    // instead of skipping the denial proof.
    fs::write(&report, "").expect("reset report file");
    let denied = Command::new("unshare")
        .args(["--user", binary, "--buildcrab-exec-as", "399", "399"])
        .arg(&report)
        .args(["1", "PATH=/usr/bin:/bin", "--", "sh", "-c", "echo step-ran"])
        .output()
        .expect("run unshare identity drop");
    assert_eq!(denied.status.code(), Some(125), "{denied:?}");
    assert!(
        !String::from_utf8_lossy(&denied.stdout).contains("step-ran"),
        "denied step ran: {denied:?}"
    );
    let report_text = fs::read_to_string(&report).unwrap();
    assert!(
        report_text.starts_with("unsupported\tunsupported: setgroups([]) denied"),
        "{report_text}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Adversarial container isolation proof: untrusted recipe code
/// in the runner shape cannot reach the network, host
/// filesystem, host processes, or host shared memory; cannot
/// escalate; and runs under enforced resource limits with a
/// read-only image rootfs. The prepared root is writable on an
/// SELinux-enforcing host through the runner's own relabel,
/// with no harness `chcon`.
/// podman absence is a failure, not a skip.
#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn container_isolation_proof() {
    require_podman();
    let image = ensure_image(&RPM_HELLO);
    let case_root = CaseRoot::new(&RPM_HELLO);
    let metrics = Metrics::new();
    let user = BuildUser::abuild(1000, 1000).expect("build user");
    let root = RootSpec::new(case_root.path.clone(), "buildcrab-e2e", user).expect("root spec");
    prepare_root(&root, &metrics).expect("prepare root");
    // Host shared-memory marker: private tmpfs must hide it.
    let shm_marker = format!("buildcrab-isolation-host-{}", std::process::id());
    fs::write(Path::new("/dev/shm").join(&shm_marker), "host").expect("host shm marker");
    let host_home = std::env::var("HOME").expect("host HOME");
    let script = format!(
        r#"
fail=0
check() {{ if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }}
check uid '[ "$(id -u)" = 1000 ] && [ "$(id -g)" = 1000 ]'
check groups '[ "$(id -G)" = 1000 ]'
check caps 'grep -q "^CapEff:\s*0000000000000000" /proc/self/status'
check no-new-privs 'grep -q "^NoNewPrivs:\s*1" /proc/self/status'
check network-lo-only '[ "$(awk "NR>2{{print \$1}}" /proc/net/dev | tr -d :)" = lo ]'
check host-fs-absent '[ ! -e "{host_home}" ]'
check root-proc-empty '[ -z "$(ls -A /buildroot/proc)" ]'
check root-sys-empty '[ -z "$(ls -A /buildroot/sys)" ]'
check host-shm-hidden '[ ! -e /buildroot/dev/shm/{shm_marker} ]'
check shm-private-writable 'echo x > /buildroot/dev/shm/proof && [ "$(cat /buildroot/dev/shm/proof)" = x ]'
check devpts-ptmx-open 'python3 -c "import os; os.open(\"/buildroot/dev/pts/ptmx\", os.O_RDWR)"'
check no-host-tty '[ ! -e /buildroot/dev/tty ]'
check image-readonly 'grep -qE " / ro(,| )" /proc/self/mountinfo'
check image-tmp-writable 'echo x > /tmp/isolation-proof && echo y > /var/tmp/isolation-proof && echo z > /dev/shm/isolation-proof'
check image-tmp-bounded 'grep -E " /tmp .* - tmpfs .*size=65536k" /proc/self/mountinfo'
check image-var-tmp-bounded 'grep -E " /var/tmp .* - tmpfs .*size=65536k" /proc/self/mountinfo'
check image-run-bounded 'grep -E " /run .* - tmpfs .*size=16384k" /proc/self/mountinfo'
check image-shm-bounded 'grep -E " /dev/shm .* - tmpfs .*size=65536k" /proc/self/mountinfo'
check root-shm-bounded 'grep -E " /buildroot/dev/shm .* - tmpfs .*size=65536k" /proc/self/mountinfo'
check root-writable 'echo proof > /buildroot/home/abuild/isolation-proof'
check python3-present 'command -v python3 >/dev/null'
check no-setuid 'python3 -c "import os,sys; os.setuid(0)" 2>/dev/null; [ $? -ne 0 ]'
check no-setgroups 'python3 -c "import os; os.setgroups([0])" 2>/dev/null; [ $? -ne 0 ]'
check no-mount 'python3 -c "import ctypes,sys; sys.exit(0 if ctypes.CDLL(None,use_errno=True).mount(b\"tmpfs\",b\"/buildroot/proc\",b\"tmpfs\",0,None)==0 else 1)"; [ $? -ne 0 ]'
exit $fail
"#
    );
    let mut executor = LogExecutor { log: String::new() };
    let outcome = run_step(
        &image,
        &root,
        StepRun::plain(argv_command(&["sh", "-c", &script]), "/home/abuild"),
        &mut executor,
        &metrics,
    );
    let _ = fs::remove_file(Path::new("/dev/shm").join(&shm_marker));
    assert!(
        outcome.success() && !executor.log.contains("FAIL "),
        "isolation proof failed:\n{}",
        executor.log
    );
    // Root write reached the host root through the relabelled bind.
    assert_eq!(
        fs::read_to_string(case_root.path.join("home/abuild/isolation-proof"))
            .expect("proof file on host root")
            .trim(),
        "proof"
    );

    // Resource limits enforced, not just rendered: pids ceiling
    // refuses excess forks, memory ceiling kills an over-limit
    // allocation. Separate invocations so one limit's failure
    // cannot mask the other.
    // No cpu limit in the proof shape: rootless cgroup
    // delegation without cpu.max refuses container start on
    // some hosts, which would mask the pids/memory proof.
    // Start markers below keep the proof non-vacuous either
    // way: a container that never starts fails the case.
    let limits = ResourceLimits {
        cpus_milli: None,
        memory_bytes: Some(64 * 1024 * 1024),
        pids: Some(32),
    };
    let run_limited = |argv: &[&str]| {
        let spec = ContainerSpec::new(
            ContainerEngine::Podman,
            image.clone(),
            root.clone(),
            argv_command(argv),
        )
        .expect("container spec")
        .with_run_as(RunAs::BuildUser)
        .with_limits(limits)
        .with_workdir(PosixPath::new("/home/abuild").expect("workdir"));
        let mut executor = LogExecutor { log: String::new() };
        let outcome = run_container(&spec, Stage::Build, &mut executor, &metrics)
            .expect("run limited container");
        (outcome, executor.log)
    };
    let (outcome, log) = run_limited(&[
        "sh",
        "-c",
        "echo started; n=0; while [ $n -lt 200 ]; do sleep 5 & n=$((n+1)); done; echo spawned-$n",
    ]);
    assert!(
        log.contains("started") && !log.contains("spawned-200"),
        "pids limit not enforced (exit {:?}): {log}",
        outcome.exit_code
    );
    let (outcome, log) = run_limited(&[
        "python3",
        "-c",
        "print('started', flush=True); x = bytearray(512 * 1024 * 1024); x[:] = b'x' * len(x); print('allocated')",
    ]);
    assert!(
        log.contains("started") && !outcome.success() && !log.contains("allocated"),
        "memory limit not enforced: exit {:?}\n{log}",
        outcome.exit_code
    );
}

/// Nested user namespace proof for flatpak's bubblewrap: the
/// declared step shape runs bwrap inside the runner container;
/// without the declaration, an SELinux-enforcing host refuses
/// it.
#[test]
#[ignore = "live e2e: run scripts/e2e-live.sh"]
fn container_nested_userns_proof() {
    require_podman();
    let image = ensure_image(&FLATPAK_HELLO);
    let case_root = CaseRoot::new(&FLATPAK_HELLO);
    let metrics = Metrics::new();
    let user = BuildUser::abuild(1000, 1000).expect("build user");
    let root = RootSpec::new(case_root.path.clone(), "buildcrab-e2e", user).expect("root spec");
    prepare_root(&root, &metrics).expect("prepare root");
    // --unshare-all is flatpak-builder's shape: the pid
    // namespace is what makes the proc mount the hard part.
    let bwrap = argv_command(&[
        "bwrap",
        "--unshare-all",
        "--ro-bind",
        "/",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "true",
    ]);
    let mut executor = LogExecutor { log: String::new() };
    let mut nested = StepRun::plain(bwrap.clone(), "/home/abuild");
    nested.nested_userns = true;
    let outcome = run_step(&image, &root, nested, &mut executor, &metrics);
    assert!(
        outcome.success(),
        "nested bwrap with declared step failed:\n{}",
        executor.log
    );
    // Undeclared: only an enforcing SELinux host refuses; where
    // it does, the refusal is the proof the label disable is
    // scoped to declared steps.
    let enforcing = fs::read_to_string("/sys/fs/selinux/enforce")
        .map(|value| value.trim() == "1")
        .unwrap_or(false);
    if enforcing {
        let mut executor = LogExecutor { log: String::new() };
        let outcome = run_step(
            &image,
            &root,
            StepRun::plain(bwrap, "/home/abuild"),
            &mut executor,
            &metrics,
        );
        assert!(
            !outcome.success(),
            "nested bwrap without declaration succeeded on enforcing host:\n{}",
            executor.log
        );
    }
}
