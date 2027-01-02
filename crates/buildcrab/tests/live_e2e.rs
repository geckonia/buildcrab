//! Live end-to-end harness: real recipes built by each
//! format's official builder under the deployment executor.
//!
//! Each corpus case runs the engine entry point
//! (`buildcrab_core::engine::run`) with `RootExecutor` inside
//! a per-backend podman container, as root, over a prepared
//! root copied from the backend image. The driver is this
//! static test binary embedding the engine and `RootExecutor`,
//! with the buildcrab binary beside it as the identity-drop
//! helper; it proves the deployment executor shape, not the
//! binary surface (argv, layout construction) itself. A staged dependency payload is absent
//! from the prepared root, installed by the plan's root
//! install steps, and required by the recipe build, which
//! runs chrooted at the step identity. Assertions target the
//! verdict (backend, outcome, stage results, manifest) plus
//! the install/build identity lines the payload prints.
//!
//! The container isolation and nested-userns proofs exercise
//! the per-step container executor, a library and test shape
//! with no deployment claim.
//!
//! Weekly CI and on demand; see `.github/workflows/e2e.yml`
//! and `docs/e2e.md`. Tests are `#[ignore]`d so the unit gate
//! does not build containers.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use buildcrab_core::Stage;
use buildcrab_core::backend::BuildCommand;
use buildcrab_core::contract::{
    BuildRequest, DependencyRef, DistroConfig, Outcome, RootLayout, StageOutcome, Verdict,
};
use buildcrab_core::metrics::Metrics;
use buildcrab_core::runner::{
    BuildUser, ContainerEngine, ContainerSpec, Invocation, PosixPath, ProcessError,
    ProcessExecutor, ProcessOutcome, ResourceLimits, RootSpec, RunAs, prepare_root, run_container,
};

/// Build user identity inside the prepared root, matching
/// the binary surfaces' default.
const BUILD_UID: u32 = 399;
const BUILD_GID: u32 = 399;

/// One corpus case: a recipe fixture, the claimed tuple it
/// builds for, the staged dependency payloads the install
/// steps must install, and the declared result.
#[derive(Clone, Copy)]
struct Case {
    /// Test function name; also the in-container dispatch key.
    key: &'static str,
    /// Backend id the case belongs to (`rpm`, `deb`, ...).
    backend: &'static str,
    /// Fixture directory under `tests/e2e-corpus/`.
    fixture: &'static str,
    /// Derived image tag; built from the backend's
    /// `Containerfile` (layer-cached) before the run.
    /// `BUILDCRAB_E2E_IMAGE_<BACKEND>` overrides it as-is.
    image: &'static str,
    /// Recipe path relative to the source tree.
    recipe: &'static str,
    /// Claimed target architecture and distro identifiers.
    arch: &'static str,
    distro: &'static str,
    /// Claimed distro release, when the entry binds one.
    distro_release: Option<&'static str>,
    /// Scheduler release stamp for the request, when the
    /// case stamps one.
    release: Option<&'static str>,
    /// Staged dependencies: (name, package file the prep
    /// script builds into the deps directory). The payload
    /// is absent from the prepared root before install.
    deps: &'static [(&'static str, &'static str)],
    /// Manifest kind of the primary package artifact.
    primary_kind: &'static str,
    /// Artifact file names the verdict manifest must carry:
    /// the complete set on success, the partial set on a
    /// broken recipe. An entry with a `*` matches the
    /// variable part of a name (the ephemeral apk public key
    /// carries a generation timestamp).
    artifact_names: &'static [&'static str],
    /// Optional metadata query run inside the container
    /// against the primary artifact; `{artifact}` is replaced
    /// with the artifact's path inside the container. The
    /// output must contain every string in `metadata_expect`.
    metadata: Option<&'static [&'static str]>,
    metadata_expect: &'static [&'static str],
    /// `true` when the recipe is broken: install succeeds,
    /// the build stage fails, the log carries `log_marker`,
    /// and the manifest is the incomplete partial set.
    broken: bool,
    log_marker: &'static str,
    /// Identity line the dependency payload (or, for
    /// flatpak, the module build command) prints from the
    /// build step: uid/gid and empty supplementary groups.
    build_identity: &'static str,
    /// Identity line the dependency package's install
    /// scriptlet prints: root, with empty supplementary
    /// groups except where the package manager itself
    /// initialises the scriptlet's groups (the Ubuntu rpm
    /// in the flatpak image adds the primary gid).
    install_identity: &'static str,
}

const DEP: &[(&str, &str)] = &[("buildcrab-e2e-dep", "buildcrab-e2e-dep-1.0-1.noarch.rpm")];
const BUILD_IDENTITY: &str = "dep-identity uid=399 gid=399 supplementary=";
const INSTALL_IDENTITY: &str = "dep-install uid=0 gid=0 supplementary=";

const RPM_HELLO: Case = Case {
    key: "rpm_hello_builds",
    backend: "rpm",
    fixture: "rpm/hello",
    image: "localhost/buildcrab-e2e-rpm:latest",
    recipe: "buildcrab-e2e-hello.spec",
    arch: "x86_64",
    distro: "openSUSE:Factory",
    distro_release: None,
    release: None,
    deps: DEP,
    primary_kind: "rpm",
    artifact_names: &[
        "buildcrab-e2e-hello-1.2.3-1.noarch.rpm",
        "buildcrab-e2e-hello-1.2.3-1.src.rpm",
        "rpmlint.log",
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
    build_identity: BUILD_IDENTITY,
    install_identity: INSTALL_IDENTITY,
};

const RPM_BROKEN: Case = Case {
    key: "rpm_broken_fails_closed",
    fixture: "rpm/broken",
    artifact_names: &[],
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..RPM_HELLO
};

const DEB_HELLO: Case = Case {
    key: "deb_hello_builds",
    backend: "deb",
    fixture: "deb/hello",
    image: "localhost/buildcrab-e2e-deb:latest",
    recipe: "debian/control",
    arch: "x86_64",
    distro: "debian",
    distro_release: Some("13"),
    release: None,
    deps: &[("buildcrab-e2e-dep", "buildcrab-e2e-dep_1.0_all.deb")],
    primary_kind: "deb",
    artifact_names: &[
        "buildcrab-e2e-hello_1.2.3_all.deb",
        "buildcrab-e2e-hello_1.2.3_amd64.changes",
        "buildcrab-e2e-hello_1.2.3_amd64.buildinfo",
        "buildcrab-e2e-hello_1.2.3.dsc",
        "buildcrab-e2e-hello_1.2.3.tar.xz",
    ],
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
    build_identity: BUILD_IDENTITY,
    install_identity: INSTALL_IDENTITY,
};

// The .dsc form: dpkg-source extracts the native tarball
// under the layout build directory, then dpkg-buildpackage
// builds source-inclusive beside the extracted tree.
const DEB_DSC_HELLO: Case = Case {
    key: "deb_dsc_hello_builds",
    fixture: "deb/dsc-hello",
    recipe: "buildcrab-e2e-hello_1.2.3.dsc",
    artifact_names: &[
        "buildcrab-e2e-hello_1.2.3_all.deb",
        "buildcrab-e2e-hello_1.2.3_amd64.changes",
        "buildcrab-e2e-hello_1.2.3_amd64.buildinfo",
        "buildcrab-e2e-hello_1.2.3.dsc",
        "buildcrab-e2e-hello_1.2.3.tar.xz",
    ],
    ..DEB_HELLO
};

// The stamped .dsc form: OBS-DCH-RELEASE: 1 plus a scheduler
// release stamps the changelog version and rebuilds the
// source package at the stamped version.
const DEB_DSC_STAMPED: Case = Case {
    key: "deb_dsc_stamped_builds",
    fixture: "deb/dsc-stamped",
    recipe: "buildcrab-e2e-hello_1.2.3.dsc",
    release: Some("6.1"),
    artifact_names: &[
        "buildcrab-e2e-hello_1.2.3+6.1_all.deb",
        "buildcrab-e2e-hello_1.2.3+6.1_amd64.changes",
        "buildcrab-e2e-hello_1.2.3+6.1_amd64.buildinfo",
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

// The baselibs form: a local 64bit target for the built
// architecture generates the renamed package beside it, on
// the claimed tuple (the corpus package's config generates
// nothing for its architecture).
const DEB_BASELIBS: Case = Case {
    key: "deb_baselibs_builds",
    fixture: "deb/baselibs",
    artifact_names: &[
        "buildcrab-e2e-hello_1.2.3_all.deb",
        "buildcrab-e2e-hello-64bit_1.2.3_arm64.deb",
        "buildcrab-e2e-hello_1.2.3_amd64.changes",
        "buildcrab-e2e-hello_1.2.3_amd64.buildinfo",
        "buildcrab-e2e-hello_1.2.3.dsc",
        "buildcrab-e2e-hello_1.2.3.tar.xz",
    ],
    metadata_expect: &[
        "Package: buildcrab-e2e-hello-64bit",
        "Version: 1.2.3",
        "Architecture: arm64",
    ],
    ..DEB_HELLO
};

// The baselibs form beside a .dsc: the same local 64bit
// target generates the renamed package beside the built
// one, as stock forcing baselibs for a baselibs-deb.conf
// beside the .dsc does.
const DEB_DSC_BASELIBS: Case = Case {
    key: "deb_dsc_baselibs_builds",
    fixture: "deb/dsc-baselibs",
    recipe: "buildcrab-e2e-hello_1.2.3.dsc",
    ..DEB_BASELIBS
};

// The origtar form: the control-form build.origtar
// directory exports beside the source root before the
// build, one tarball gzipped and one recreated through
// its pristine-tar delta, on the claimed tuple (the flat
// OBS corpus upload cannot carry the directory).
const DEB_ORIGTAR: Case = Case {
    key: "deb_origtar_builds",
    fixture: "deb/origtar",
    artifact_names: &[
        "buildcrab-e2e-origtar_1.2.3_all.deb",
        "buildcrab-e2e-origtar_1.2.3_amd64.changes",
        "buildcrab-e2e-origtar_1.2.3_amd64.buildinfo",
        "buildcrab-e2e-origtar_1.2.3.dsc",
        "buildcrab-e2e-origtar_1.2.3.tar.xz",
        "upstream.tar.gz",
        "pristine.tar.gz",
    ],
    metadata_expect: &[
        "Package: buildcrab-e2e-origtar",
        "Version: 1.2.3",
        "Architecture: all",
    ],
    log_marker: "dpkg-deb: building package 'buildcrab-e2e-origtar'",
    ..DEB_HELLO
};

// The overlay form: a debian.control/debian.changelog
// overlay beside the debian/ tree replaces the tree
// control and changelog, so the built package carries the
// overlay name and version, not the tree's.
const DEB_OVERLAY: Case = Case {
    key: "deb_overlay_builds",
    fixture: "deb/overlay",
    artifact_names: &[
        "buildcrab-e2e-overlay_1.2.4_all.deb",
        "buildcrab-e2e-overlay_1.2.4_amd64.changes",
        "buildcrab-e2e-overlay_1.2.4_amd64.buildinfo",
        "buildcrab-e2e-overlay_1.2.4.dsc",
        "buildcrab-e2e-overlay_1.2.4.tar.xz",
    ],
    metadata_expect: &[
        "Package: buildcrab-e2e-overlay",
        "Version: 1.2.4",
        "Architecture: all",
    ],
    log_marker: "dpkg-deb: building package 'buildcrab-e2e-overlay'",
    ..DEB_HELLO
};

// The obscpio form: a debian.obscpio overlay beside the
// debian/ tree merges its debian/control and
// debian/changelog over the tree, so the built package
// carries the archive name and version (local dual-run
// proof; the flat OBS corpus upload cannot carry the
// source tree).
const DEB_OBSCPIO: Case = Case {
    key: "deb_obscpio_builds",
    fixture: "deb/obscpio",
    artifact_names: &[
        "buildcrab-e2e-obscpio_1.2.5_all.deb",
        "buildcrab-e2e-obscpio_1.2.5_amd64.changes",
        "buildcrab-e2e-obscpio_1.2.5_amd64.buildinfo",
        "buildcrab-e2e-obscpio_1.2.5.dsc",
        "buildcrab-e2e-obscpio_1.2.5.tar.xz",
    ],
    metadata_expect: &[
        "Package: buildcrab-e2e-obscpio",
        "Version: 1.2.5",
        "Architecture: all",
    ],
    log_marker: "dpkg-deb: building package 'buildcrab-e2e-obscpio'",
    ..DEB_HELLO
};

// The .dsc obscpio form: the overlay archive beside a
// stock .dsc unpacks over the extracted debian/ tree,
// replacing the install file so the payload gains the
// overlay copy.
const DEB_DSC_OBSCPIO: Case = Case {
    key: "deb_dsc_obscpio_builds",
    fixture: "deb/dsc-obscpio",
    recipe: "buildcrab-e2e-hello_1.2.3.dsc",
    artifact_names: &[
        "buildcrab-e2e-hello_1.2.3_all.deb",
        "buildcrab-e2e-hello_1.2.3_amd64.changes",
        "buildcrab-e2e-hello_1.2.3_amd64.buildinfo",
        "buildcrab-e2e-hello_1.2.3.dsc",
        "buildcrab-e2e-hello_1.2.3.tar.xz",
    ],
    ..DEB_HELLO
};

// The stamped include-binaries quilt form: a stock quilt
// .dsc carrying OBS-DCH-RELEASE: 1 and DEBTRANSFORM-FILES
// stamps the changelog version and rebuilds the source
// with --include-binaries, keeping the binary file in
// debian/ the debian tarball carries without an
// include-binaries list.
const DEB_DSC_STAMPINC: Case = Case {
    key: "deb_dsc_stampinc_builds",
    fixture: "deb/dsc-stampinc",
    recipe: "buildcrab-e2e-stampinc_1.2.3-1.dsc",
    release: Some("6.1"),
    artifact_names: &[
        "buildcrab-e2e-stampinc_1.2.3-1+6.1_all.deb",
        "buildcrab-e2e-stampinc_1.2.3-1+6.1_amd64.changes",
        "buildcrab-e2e-stampinc_1.2.3-1+6.1_amd64.buildinfo",
        "buildcrab-e2e-stampinc_1.2.3-1+6.1.dsc",
        "buildcrab-e2e-stampinc_1.2.3-1+6.1.debian.tar.xz",
        "buildcrab-e2e-stampinc_1.2.3.orig.tar.gz",
    ],
    metadata_expect: &[
        "Package: buildcrab-e2e-stampinc",
        "Version: 1.2.3-1+6.1",
        "Architecture: all",
    ],
    log_marker: "dpkg-deb: building package 'buildcrab-e2e-stampinc'",
    ..DEB_HELLO
};

// The 3.0 (git) form: dpkg-source clones the bundle beside
// the .dsc and dpkg-buildpackage rebuilds the source set.
const DEB_DSC_GIT: Case = Case {
    key: "deb_dsc_git_builds",
    fixture: "deb/dsc-git",
    recipe: "buildcrab-e2e-git_1.2.3.dsc",
    artifact_names: &[
        "buildcrab-e2e-git_1.2.3_all.deb",
        "buildcrab-e2e-git_1.2.3_amd64.changes",
        "buildcrab-e2e-git_1.2.3_amd64.buildinfo",
        "buildcrab-e2e-git_1.2.3.dsc",
        "buildcrab-e2e-git_1.2.3.git",
    ],
    metadata_expect: &[
        "Package: buildcrab-e2e-git",
        "Version: 1.2.3",
        "Architecture: all",
    ],
    log_marker: "dpkg-deb: building package 'buildcrab-e2e-git'",
    ..DEB_HELLO
};

const DEB_BROKEN: Case = Case {
    key: "deb_broken_fails_closed",
    fixture: "deb/broken",
    artifact_names: &[],
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..DEB_HELLO
};

const ARCH_HELLO: Case = Case {
    key: "arch_hello_builds",
    backend: "arch",
    fixture: "arch/hello",
    image: "localhost/buildcrab-e2e-arch:latest",
    recipe: "PKGBUILD",
    arch: "x86_64",
    distro: "archlinux",
    distro_release: None,
    release: None,
    deps: &[(
        "buildcrab-e2e-dep",
        "buildcrab-e2e-dep-1.0-1-any.pkg.tar.zst",
    )],
    primary_kind: "pkg.tar.zst",
    artifact_names: &["buildcrab-e2e-hello-1.2.3-1-any.pkg.tar.zst"],
    metadata: Some(&["bsdtar", "-xOf", "{artifact}", ".PKGINFO"]),
    metadata_expect: &["pkgname = buildcrab-e2e-hello", "pkgver = 1.2.3-1"],
    broken: false,
    log_marker: "Finished making: buildcrab-e2e-hello 1.2.3-1",
    build_identity: BUILD_IDENTITY,
    install_identity: INSTALL_IDENTITY,
};

const ARCH_BROKEN: Case = Case {
    key: "arch_broken_fails_closed",
    fixture: "arch/broken",
    artifact_names: &[],
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..ARCH_HELLO
};

// The scheduler release stamp rewrites the literal pkgrel in
// a staged recipe copy makepkg reads through `-p`.
const ARCH_HELLO_STAMPED: Case = Case {
    key: "arch_hello_stamped_builds",
    release: Some("6.1"),
    artifact_names: &["buildcrab-e2e-hello-1.2.3-6.1-any.pkg.tar.zst"],
    metadata_expect: &["pkgname = buildcrab-e2e-hello", "pkgver = 1.2.3-6.1"],
    log_marker: "Finished making: buildcrab-e2e-hello 1.2.3-6.1",
    ..ARCH_HELLO
};

// Declaration-less: the caller-resolved closure installs in
// one chroot apk transaction as root, then abuild-keygen and
// `abuild -m` build as the build user. The recipe declares
// the staged payload in makedepends, so abuild's dependency
// checking proves the install landed.
const APK_HELLO: Case = Case {
    key: "apk_hello_builds",
    backend: "apk",
    fixture: "apk/hello",
    image: "localhost/buildcrab-e2e-apk:latest",
    recipe: "APKBUILD",
    arch: "x86_64",
    distro: "alpine",
    distro_release: Some("3.20"),
    release: None,
    deps: &[("buildcrab-e2e-dep", "buildcrab-e2e-dep-1.0-r0.apk")],
    primary_kind: "apk",
    artifact_names: &[
        "buildcrab-e2e-hello-1.2.3-r0.apk",
        "APKINDEX.tar.gz",
        "*.rsa.pub",
    ],
    metadata: Some(&["tar", "-xzOf", "{artifact}", ".PKGINFO"]),
    metadata_expect: &["pkgname = buildcrab-e2e-hello", "pkgver = 1.2.3-r0"],
    broken: false,
    log_marker: "buildcrab-e2e-hello-1.2.3-r0.apk",
    build_identity: BUILD_IDENTITY,
    install_identity: INSTALL_IDENTITY,
};

const APK_BROKEN: Case = Case {
    key: "apk_broken_fails_closed",
    fixture: "apk/broken",
    // Keygen runs before abuild, so the ephemeral public key
    // is the partial manifest.
    artifact_names: &["*.rsa.pub"],
    metadata: None,
    metadata_expect: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..APK_HELLO
};

// The claimed flatpak shape is the OBS rpm closure: the
// runtime/SDK tarball packages install as root and unpack
// into var/lib/flatpak/runtime. flatpak-builder then runs
// as root with the no-userns bwrap shim (the kernel refuses
// user namespaces to a chrooted process), so the module
// identity is root with empty supplementary groups; the
// bundle step runs as the build user and owns the artifact.
const FLATPAK_HELLO: Case = Case {
    key: "flatpak_hello_builds",
    backend: "flatpak",
    fixture: "flatpak/hello",
    image: "localhost/buildcrab-e2e-flatpak:latest",
    recipe: "flatpak.yaml",
    arch: "x86_64",
    distro: "org.freedesktop.Platform",
    distro_release: Some("24.08"),
    release: None,
    deps: &[
        (
            "org.freedesktop.Platform-v24.08",
            "org.freedesktop.Platform-v24.08-24.08-0.noarch.rpm",
        ),
        (
            "org.freedesktop.Sdk-v24.08",
            "org.freedesktop.Sdk-v24.08-24.08-0.noarch.rpm",
        ),
    ],
    primary_kind: "flatpak-bundle",
    artifact_names: &["org.buildcrab.E2eHello-1.2.3.flatpak"],
    metadata: None,
    metadata_expect: &[],
    broken: false,
    log_marker: "Exporting org.buildcrab.E2eHello to ",
    build_identity: "dep-identity uid=0 gid=0 supplementary=",
    install_identity: "dep-install uid=0 gid=0 supplementary=0",
};

const FLATPAK_BROKEN: Case = Case {
    key: "flatpak_broken_fails_closed",
    fixture: "flatpak/broken",
    artifact_names: &[],
    broken: true,
    log_marker: "buildcrab-e2e deliberate failure",
    ..FLATPAK_HELLO
};

// The claimed kiwi oem shape: kiwi-ng runs as root over
// the staged offline repository (the image's cached rpms
// plus the staged dependency, copied into the sources
// repos tree by prep), config.sh runs the dependency
// payload in the image root as root (kiwi-ng does not
// log its output, so the build identity is the
// config.sh call line), and the bundle step owns the
// primary artifact as root.
const KIWI_HELLO: Case = Case {
    key: "kiwi_hello_builds",
    backend: "kiwi",
    fixture: "kiwi/hello",
    image: "localhost/buildcrab-e2e-kiwi:latest",
    recipe: "buildcrab-e2e-hello.kiwi",
    arch: "x86_64",
    distro: "openSUSE:Factory",
    distro_release: None,
    release: Some("1.1"),
    deps: DEP,
    primary_kind: "kiwi-image",
    artifact_names: &[
        "buildcrab-e2e-hello.x86_64-1.2.3-Build1.1.raw.xz",
        "buildcrab-e2e-hello.x86_64-1.2.3-Build1.1.raw.xz.sha256",
        "buildcrab-e2e-hello.x86_64-1.2.3-Build1.1.packages",
        "buildcrab-e2e-hello.x86_64-1.2.3-Build1.1.verified",
    ],
    metadata: None,
    metadata_expect: &[],
    broken: false,
    log_marker: "Creating raw disk image",
    build_identity: "Calling config.sh script",
    install_identity: INSTALL_IDENTITY,
};

const KIWI_BROKEN: Case = Case {
    key: "kiwi_broken_fails_closed",
    fixture: "kiwi/broken",
    artifact_names: &[],
    broken: true,
    log_marker: "buildcrab-e2e-missing",
    // The missing package refuses during kiwi-ng's
    // install phase, before config.sh could run the
    // dependency payload.
    build_identity: "No provider of 'buildcrab-e2e-missing' found.",
    ..KIWI_HELLO
};

const ALL_CASES: &[&Case] = &[
    &RPM_HELLO,
    &RPM_BROKEN,
    &DEB_HELLO,
    &DEB_DSC_HELLO,
    &DEB_DSC_STAMPED,
    &DEB_BASELIBS,
    &DEB_DSC_BASELIBS,
    &DEB_ORIGTAR,
    &DEB_OVERLAY,
    &DEB_OBSCPIO,
    &DEB_DSC_OBSCPIO,
    &DEB_DSC_STAMPINC,
    &DEB_DSC_GIT,
    &DEB_BROKEN,
    &ARCH_HELLO,
    &ARCH_BROKEN,
    &ARCH_HELLO_STAMPED,
    &APK_HELLO,
    &APK_BROKEN,
    &FLATPAK_HELLO,
    &FLATPAK_BROKEN,
    &KIWI_HELLO,
    &KIWI_BROKEN,
];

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

/// Build the backend's derived image from its Containerfile.
/// The build runs every time (layer cache makes an unchanged
/// Containerfile cheap) so a cached image never masks a
/// Containerfile change. Image preparation may use the
/// network; the build itself runs with `--network=none`.
/// `BUILDCRAB_E2E_IMAGE_<BACKEND>` overrides the image as-is.
fn ensure_image(case: &Case) -> String {
    let override_var = format!("BUILDCRAB_E2E_IMAGE_{}", case.backend.to_uppercase());
    if let Ok(image) = std::env::var(&override_var) {
        return image;
    }
    let context = corpus_dir().join(case.backend);
    // Image preparation fetches from distribution mirrors; one
    // retry absorbs a transient mirror failure. A second
    // failure is the result.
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

/// Captures container output into a log instead of inheriting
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
            streams: Some(buildcrab_core::install::SeparateStreams::new(
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )),
            spool_error: None,
            timed_out: false,
        })
    }
}

/// A fresh per-case directory under the system temp dir,
/// holding the prepared root, sources, staged deps, and
/// outputs: a `tempfile` directory (random suffix), so no
/// pre-planted symlink at a predictable path is followed and
/// a stale tree from a killed run is never reused. Kept when
/// `BUILDCRAB_E2E_KEEP=1`, removed on drop otherwise. The
/// root tree carries subuid-owned files from the container,
/// so removal falls back to `podman unshare rm`.
struct CaseRoot {
    path: PathBuf,
    temp: Option<tempfile::TempDir>,
}

impl CaseRoot {
    fn new(case: &Case) -> Self {
        let temp = tempfile::Builder::new()
            .prefix(&format!(
                "buildcrab-e2e-{}-{}-",
                case.backend,
                case.fixture.replace('/', "-")
            ))
            .tempdir()
            .expect("create case root");
        let path = temp.path().canonicalize().expect("canonicalize case root");
        Self {
            path,
            temp: Some(temp),
        }
    }
}

impl Drop for CaseRoot {
    fn drop(&mut self) {
        if std::env::var("BUILDCRAB_E2E_KEEP").as_deref() == Ok("1") {
            eprintln!("keeping case root {}", self.path.display());
            if let Some(temp) = self.temp.take() {
                let _ = temp.keep();
            }
            return;
        }
        if fs::remove_dir_all(&self.path).is_err() {
            let _ = Command::new("podman")
                .args(["unshare", "rm", "-rf"])
                .arg(&self.path)
                .status();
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
    // Fixture permissions (debian/rules is executable) must
    // survive the copy.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(source) {
            let _ = fs::set_permissions(
                target,
                fs::Permissions::from_mode(meta.permissions().mode()),
            );
        }
    }
}

/// One command to run through the per-step container
/// executor, for the library-shape isolation proofs.
struct StepRun {
    command: BuildCommand,
    env: Vec<(String, String)>,
    workdir: String,
    nested_userns: bool,
    sys_chroot: bool,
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

fn argv_command(argv: &[&str]) -> BuildCommand {
    BuildCommand::new(
        argv[0],
        argv[1..].iter().map(|arg| (*arg).to_owned()).collect(),
    )
    .expect("argv names a program")
}

fn run_step(
    image: &str,
    root: &RootSpec,
    step: StepRun,
    executor: &mut LogExecutor,
    metrics: &std::sync::Arc<Metrics>,
) -> ProcessOutcome {
    let env: BTreeMap<String, String> = step.env.into_iter().collect();
    let spec = ContainerSpec::new(ContainerEngine::Podman, image, root.clone(), step.command)
        .expect("container spec")
        .with_run_as(RunAs::BuildUser)
        .with_env(env)
        .with_nested_userns(step.nested_userns)
        .with_sys_chroot(step.sys_chroot)
        .with_workdir(PosixPath::new(step.workdir).expect("workdir"));
    run_container(&spec, Stage::Build, executor, metrics).expect("run container")
}

/// The identity-printing payload every staged dependency
/// carries at /usr/bin/buildcrab-e2e-dep.
const DEP_PAYLOAD: &str = "#!/bin/sh\necho \"dep-identity uid=$(id -u) gid=$(id -g) supplementary=$(sed -n 's/^Groups:[[:space:]]*//p' /proc/self/status)\"\n";

/// The install scriptlet line: the package manager runs it
/// as root inside the prepared root.
const DEP_INSTALL_LINE: &str = "echo \"dep-install uid=$(id -u) gid=$(id -g) supplementary=$(sed -n 's/^Groups:[[:space:]]*//p' /proc/self/status)\"";

/// Prep script run as root in the backend container before
/// the engine: copy the image rootfs into the prepared root
/// (the preinstall root shape), seed the build user, assert
/// the dependency payload is absent, and build the staged
/// dependency package(s) into /deps-src with the image's own
/// packaging tools. The engine install steps are the only
/// path that puts the payload into the root.
fn prep_script(case: &Case) -> String {
    let extra_exclude = if case.backend == "flatpak" {
        " --exclude=./var/lib/flatpak"
    } else {
        ""
    };
    let mut script = format!(
        "set -eu\n\
         tar --exclude=./buildroot --exclude=./src --exclude=./deps-src \
         --exclude=./out --exclude=./proc --exclude=./sys --exclude=./dev \
         --exclude=./run --exclude=./tmp \
         --exclude=./usr/local/bin/live_e2e --exclude=./usr/local/bin/buildcrab{extra_exclude} \
         -cf - -C / . | tar -xf - -C /buildroot\n\
         mkdir -p /buildroot/proc /buildroot/dev /buildroot/run /buildroot/tmp\n\
         chmod 1777 /buildroot/tmp\n\
         grep -q '^abuild:' /buildroot/etc/passwd || \
         echo 'abuild:x:{BUILD_UID}:{BUILD_GID}:abuild:/home/abuild:/bin/sh' >> /buildroot/etc/passwd\n\
         grep -q '^abuild:' /buildroot/etc/group || \
         echo 'abuild:x:{BUILD_GID}:' >> /buildroot/etc/group\n\
         mkdir -p /buildroot/home/abuild\n"
    );
    match case.backend {
        "rpm" => script.push_str(&format!(
            "test ! -e /buildroot/usr/bin/buildcrab-e2e-dep\n\
             mkdir -p /tmp/dep/SPECS /tmp/dep/SOURCES\n\
             cat > /tmp/dep/SPECS/dep.spec <<'SPEC'\n\
             Name: buildcrab-e2e-dep\n\
             Version: 1.0\n\
             Release: 1\n\
             Summary: Live e2e staged dependency\n\
             License: Apache-2.0\n\
             BuildArch: noarch\n\
             %description\n\
             Staged dependency payload for the live e2e corpus.\n\
             %install\n\
             mkdir -p %{{buildroot}}/usr/bin\n\
             cat > %{{buildroot}}/usr/bin/buildcrab-e2e-dep <<'SH'\n\
             {DEP_PAYLOAD}SH\n\
             chmod 0755 %{{buildroot}}/usr/bin/buildcrab-e2e-dep\n\
             %post\n\
             {DEP_INSTALL_LINE}\n\
             %files\n\
             /usr/bin/buildcrab-e2e-dep\n\
             SPEC\n\
             rpmbuild --define \"_topdir /tmp/dep\" -bb /tmp/dep/SPECS/dep.spec\n\
             cp /tmp/dep/RPMS/noarch/buildcrab-e2e-dep-1.0-1.noarch.rpm /deps-src/\n"
        )),
        "deb" => script.push_str(&format!(
            "test ! -e /buildroot/usr/bin/buildcrab-e2e-dep\n\
             mkdir -p /tmp/dep/DEBIAN /tmp/dep/usr/bin\n\
             cat > /tmp/dep/DEBIAN/control <<'CTL'\n\
             Package: buildcrab-e2e-dep\n\
             Version: 1.0\n\
             Architecture: all\n\
             Maintainer: Buildcrab E2E <e2e@example.invalid>\n\
             Description: Live e2e staged dependency\n\
             CTL\n\
             cat > /tmp/dep/DEBIAN/postinst <<'SH'\n\
             #!/bin/sh\n\
             set -e\n\
             {DEP_INSTALL_LINE}\n\
             SH\n\
             chmod 0755 /tmp/dep/DEBIAN/postinst\n\
             cat > /tmp/dep/usr/bin/buildcrab-e2e-dep <<'SH'\n\
             {DEP_PAYLOAD}SH\n\
             chmod 0755 /tmp/dep/usr/bin/buildcrab-e2e-dep\n\
             dpkg-deb --root-owner-group --build /tmp/dep /deps-src/buildcrab-e2e-dep_1.0_all.deb\n"
        )),
        "arch" => script.push_str(&format!(
            "test ! -e /buildroot/usr/bin/buildcrab-e2e-dep\n\
             mkdir -p /tmp/dep/usr/bin\n\
             cat > /tmp/dep/.PKGINFO <<'INFO'\n\
             pkgname = buildcrab-e2e-dep\n\
             pkgbase = buildcrab-e2e-dep\n\
             pkgver = 1.0-1\n\
             pkgdesc = Live e2e staged dependency\n\
             url = https://example.invalid/buildcrab-e2e\n\
             builddate = 1704067200\n\
             packager = Buildcrab E2E <e2e@example.invalid>\n\
             size = 0\n\
             arch = any\n\
             license = Apache-2.0\n\
             INFO\n\
             cat > /tmp/dep/.INSTALL <<'SH'\n\
             post_install() {{\n\
             {DEP_INSTALL_LINE}\n\
             }}\n\
             SH\n\
             cat > /tmp/dep/usr/bin/buildcrab-e2e-dep <<'SH'\n\
             {DEP_PAYLOAD}SH\n\
             chmod 0755 /tmp/dep/usr/bin/buildcrab-e2e-dep\n\
             bsdtar --zstd -cf /deps-src/buildcrab-e2e-dep-1.0-1-any.pkg.tar.zst -C /tmp/dep .PKGINFO .INSTALL usr\n"
        )),
        "apk" => script.push_str(&format!(
            "test ! -e /buildroot/usr/bin/buildcrab-e2e-dep\n\
             mkdir -p /buildroot/var/cache/apk\n\
             ln -sfn ../../var/cache/apk /buildroot/etc/apk/cache\n\
             : > /buildroot/etc/apk/repositories\n\
             mkdir -p /tmp/dep-src /tmp/dep-home/.config/abuild\n\
             cat > /tmp/dep-src/APKBUILD <<'APK'\n\
             pkgname=buildcrab-e2e-dep\n\
             pkgver=1.0\n\
             pkgrel=0\n\
             pkgdesc=\"Live e2e staged dependency\"\n\
             url=\"https://example.invalid/buildcrab-e2e\"\n\
             arch=\"noarch\"\n\
             license=\"Apache-2.0\"\n\
             depends=\"\"\n\
             makedepends=\"\"\n\
             source=\"\"\n\
             options=\"!check\"\n\
             install=\"buildcrab-e2e-dep.post-install\"\n\
             build() {{\n\
             return 0\n\
             }}\n\
             package() {{\n\
             mkdir -p \"$pkgdir/usr/bin\"\n\
             cat > \"$pkgdir/usr/bin/buildcrab-e2e-dep\" <<'SH'\n\
             {DEP_PAYLOAD}SH\n\
             chmod 0755 \"$pkgdir/usr/bin/buildcrab-e2e-dep\"\n\
             }}\n\
             APK\n\
             cat > /tmp/dep-src/buildcrab-e2e-dep.post-install <<'SH'\n\
             #!/bin/sh\n\
             {DEP_INSTALL_LINE}\n\
             SH\n\
             chmod 0755 /tmp/dep-src/buildcrab-e2e-dep.post-install\n\
             grep -q '^abuild:' /etc/passwd || echo 'abuild:x:{BUILD_UID}:{BUILD_GID}:abuild:/tmp/dep-home:/bin/sh' >> /etc/passwd\n\
             grep -q '^abuild:' /etc/group || echo 'abuild:x:{BUILD_GID}:' >> /etc/group\n\
             chown -R {BUILD_UID}:{BUILD_GID} /tmp/dep-src /tmp/dep-home\n\
             su abuild -s /bin/sh -c 'cd /tmp/dep-src && HOME=/tmp/dep-home ABUILD_USERDIR=/tmp/dep-home/.config/abuild REPODEST=/tmp/dep-repo abuild-keygen -a -n && HOME=/tmp/dep-home ABUILD_USERDIR=/tmp/dep-home/.config/abuild REPODEST=/tmp/dep-repo APK=\"apk --keys-dir /tmp/dep-home/.config/abuild\" abuild -m'\n\
             cp /tmp/dep-repo/*/*/buildcrab-e2e-dep-1.0-r0.apk /deps-src/\n"
        )),
        "kiwi" => script.push_str(&format!(
            "test ! -e /buildroot/usr/bin/buildcrab-e2e-dep\n\
             mkdir -p /tmp/dep/SPECS /tmp/dep/SOURCES\n\
             cat > /tmp/dep/SPECS/dep.spec <<'SPEC'\n\
             Name: buildcrab-e2e-dep\n\
             Version: 1.0\n\
             Release: 1\n\
             Summary: Live e2e staged dependency\n\
             License: Apache-2.0\n\
             BuildArch: noarch\n\
             %description\n\
             Staged dependency payload for the live e2e corpus.\n\
             %install\n\
             mkdir -p %{{buildroot}}/usr/bin\n\
             cat > %{{buildroot}}/usr/bin/buildcrab-e2e-dep <<'SH'\n\
             {DEP_PAYLOAD}SH\n\
             chmod 0755 %{{buildroot}}/usr/bin/buildcrab-e2e-dep\n\
             %post\n\
             {DEP_INSTALL_LINE}\n\
             %files\n\
             /usr/bin/buildcrab-e2e-dep\n\
             SPEC\n\
             rpmbuild --define \"_topdir /tmp/dep\" -bb /tmp/dep/SPECS/dep.spec\n\
             cp /tmp/dep/RPMS/noarch/buildcrab-e2e-dep-1.0-1.noarch.rpm /deps-src/\n\
             mkdir -p '/buildroot/usr/src/packages/SOURCES/repos/buildcrab:e2e/standard'\n\
             cp /tmp/dep/RPMS/noarch/buildcrab-e2e-dep-1.0-1.noarch.rpm '/buildroot/usr/src/packages/SOURCES/repos/buildcrab:e2e/standard/'\n\
             find /var/cache/zypp/packages -name '*.rpm' -exec cp {{}} '/buildroot/usr/src/packages/SOURCES/repos/buildcrab:e2e/standard/' ';'\n"
        )),
        "flatpak" => script.push_str(&format!(
            "test ! -e /buildroot/var/lib/flatpak/runtime/org.freedesktop.Platform\n\
             mkdir -p /tmp/dep/SPECS /tmp/dep/SOURCES\n\
             for ref in org.freedesktop.Platform org.freedesktop.Sdk; do\n\
             tar --use-compress-program=\"gzip -1\" -cf \"/tmp/$ref-24.08.tar.gz\" -C /var/lib/flatpak/runtime \"$ref\"\n\
             cat > \"/tmp/dep/SPECS/$ref.spec\" <<SPEC\n\
             Name: $ref-v24.08\n\
             Version: 24.08\n\
             Release: 0\n\
             Summary: Live e2e staged runtime tarball\n\
             License: Apache-2.0\n\
             BuildArch: noarch\n\
             %global _binary_payload w.ufdio\n\
             %description\n\
             Staged runtime tarball for the live e2e corpus.\n\
             %install\n\
             mkdir -p %{{buildroot}}/var/lib/flatpak/tars\n\
             cp \"/tmp/$ref-24.08.tar.gz\" %{{buildroot}}/var/lib/flatpak/tars/\n\
             %post\n\
             {DEP_INSTALL_LINE}\n\
             %files\n\
             /var/lib/flatpak/tars/$ref-24.08.tar.gz\n\
             SPEC\n\
             rpmbuild --define \"_topdir /tmp/dep\" -bb \"/tmp/dep/SPECS/$ref.spec\"\n\
             cp \"/tmp/dep/RPMS/noarch/$ref-v24.08-24.08-0.noarch.rpm\" /deps-src/\n\
             rm -f \"/tmp/$ref-24.08.tar.gz\"\n\
             done\n"
        )),
        other => panic!("no prep script for backend {other}"),
    }
    script
}

/// Drive one case. On the host this orchestrates the
/// container; inside the container (dispatch env set) it
/// runs the engine over the prepared root and writes the
/// verdict for the host assertions.
fn run_case(case: &Case) {
    if let Ok(key) = std::env::var("BUILDCRAB_E2E_ENGINE_CASE") {
        assert_eq!(key, case.key, "engine dispatch key");
        run_case_engine(case);
        return;
    }
    run_case_host(case);
}

/// In-container half: the deployment executor shape. This
/// static test binary embeds the engine and runs as root in
/// the per-build container; `RootExecutor` runs the plan's
/// install steps as root against the prepared root and build
/// steps chrooted into it at the step identity, dropping
/// through the buildcrab helper binary. The binary surface
/// itself (argv, layout construction) is not what runs here.
fn run_case_engine(case: &Case) {
    // Deb and kiwi artifacts land beside the source root, so its
    // layout carries the OBS topdir and the artifact
    // directory is usr/src/packages, writable after the
    // ownership hand-over. Other backends use root-level
    // layout directories; flatpak's sandbox reserves /usr,
    // so its build directory must not sit under it.
    let layout = RootLayout::new("/buildroot").expect("root layout");
    let layout = if case.backend == "deb" || case.backend == "kiwi" {
        layout
            .with_sources("usr/src/packages/SOURCES")
            .expect("layout sources")
            .with_build("usr/src/packages/BUILD")
            .expect("layout build")
            .with_other("usr/src/packages/OTHER")
            .expect("layout other")
            .with_rpms("usr/src/packages/RPMS")
            .expect("layout rpms")
            .with_srpms("usr/src/packages/SRPMS")
            .expect("layout srpms")
    } else {
        layout
    }
    .with_home("home/abuild")
    .expect("layout home");
    let distro = if case.backend == "kiwi" {
        DistroConfig::new(case.distro)
            .expect("distro config")
            .with_setting(
                "kiwi-parameters".to_owned(),
                vec![
                    "--ignore-repos".to_owned(),
                    "--add-repo".to_owned(),
                    "dir:///./repos/buildcrab:/e2e/standard".to_owned(),
                    "--add-repotype".to_owned(),
                    "rpm-md".to_owned(),
                    "--add-repoprio".to_owned(),
                    "1".to_owned(),
                ],
            )
            .expect("kiwi parameters")
    } else {
        match case.distro_release {
            Some(release) => DistroConfig::new(case.distro)
                .expect("distro config")
                .with_release(release)
                .expect("distro release"),
            None => DistroConfig::new(case.distro).expect("distro config"),
        }
    };
    let dependencies = case
        .deps
        .iter()
        .map(|(name, file)| {
            DependencyRef::new(*name)
                .expect("dependency name")
                .with_location(format!("/deps-src/{file}"))
                .expect("dependency location")
        })
        .collect();
    let request = BuildRequest::new(None, case.recipe, "/src", case.arch, distro, layout.clone())
        .expect("build request")
        .with_dependencies(dependencies)
        .unwrap()
        .with_log_path("/out/build.log")
        .expect("log path");
    let request = match case.release {
        Some(release) => request.with_release(release).expect("release stamp"),
        None => request,
    };
    let registry = buildcrab::registry().expect("registry");
    let mut executor = buildcrab::RootExecutor::new(
        layout.root().to_owned(),
        layout.home_dir(),
        BUILD_UID,
        BUILD_GID,
    )
    .with_chroot_build_steps(vec![
        layout.sources_dir(),
        layout.build_dir(),
        layout.other_dir(),
        layout.rpms_dir(),
        layout.srpms_dir(),
    ]);
    #[cfg(target_os = "linux")]
    {
        let helper = std::env::var("BUILDCRAB_E2E_HELPER")
            .expect("BUILDCRAB_E2E_HELPER names the buildcrab binary in the container");
        executor = executor.with_helper_program(PathBuf::from(helper));
    }
    let verdict = buildcrab_core::engine::run(&request, &registry, &mut executor);
    let text = serde_json::to_string_pretty(&verdict).expect("serialize verdict");
    fs::write("/out/verdict.json", text).expect("write verdict");
}

/// Host half: prepare the case directories, run prep plus
/// the in-container engine case in one privileged,
/// network-less container, then assert on the verdict, the
/// build log identity lines, artifact metadata, and the
/// primary artifact's owner.
fn run_case_host(case: &Case) {
    require_podman();
    let test_binary = std::env::var("BUILDCRAB_E2E_TEST_BINARY").unwrap_or_else(|_| {
        panic!(
            "BUILDCRAB_E2E_TEST_BINARY is unset: run the corpus through \
             the e2e-live runner, which builds the static test and \
             buildcrab binaries the backend containers execute"
        )
    });
    let helper_binary = std::env::var("BUILDCRAB_E2E_HELPER_BINARY").unwrap_or_else(|_| {
        panic!(
            "BUILDCRAB_E2E_HELPER_BINARY is unset: run the corpus through \
             the e2e-live runner"
        )
    });
    let image = ensure_image(case);
    let case_root = CaseRoot::new(case);
    let root = case_root.path.join("root");
    let src = case_root.path.join("src");
    let deps = case_root.path.join("deps");
    let out = case_root.path.join("out");
    for dir in [&root, &deps, &out] {
        fs::create_dir_all(dir).expect("create case dir");
    }
    copy_fixture(&corpus_dir().join(case.fixture), &src);
    fs::write(out.join("prep.sh"), prep_script(case)).expect("write prep script");

    let mount = |host: &Path, container: &str, options: &str| {
        format!("{}:{container}:{options}", host.display())
    };
    let output = Command::new("podman")
        .args([
            "run",
            "--rm",
            "--network=none",
            "--privileged",
            "--user",
            "0:0",
            "-e",
            &format!("BUILDCRAB_E2E_ENGINE_CASE={}", case.key),
            "-e",
            "BUILDCRAB_E2E_HELPER=/usr/local/bin/buildcrab",
            "-v",
            &mount(&root, "/buildroot", "z"),
            "-v",
            &mount(&src, "/src", "ro,z"),
            "-v",
            &mount(&deps, "/deps-src", "z"),
            "-v",
            &mount(&out, "/out", "z"),
            "-v",
            &format!("{test_binary}:/usr/local/bin/live_e2e:ro,z"),
            "-v",
            &format!("{helper_binary}:/usr/local/bin/buildcrab:ro,z"),
            &image,
            "sh",
            "-c",
            // The container root carries supplementary group
            // 0; the deployment binary's identity helper
            // drops it (setgroups([]) -> setgid -> setuid,
            // verified) before the engine runs, so root
            // install steps and build-user steps alike run
            // with empty supplementary groups.
            &format!(
                "sh /out/prep.sh && : > /out/helper-report && \
                 printf 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\\0BUILDCRAB_E2E_ENGINE_CASE={}\\0BUILDCRAB_E2E_HELPER=/usr/local/bin/buildcrab\\0' > /out/helper-env && \
                 exec 3>>/out/helper-report 4</out/helper-env && \
                 exec /usr/local/bin/buildcrab --buildcrab-exec-as 0 0 3 4 -- \
                 /usr/local/bin/live_e2e --ignored --exact {} --nocapture",
                case.key, case.key
            ),
        ])
        .output()
        .expect("run engine container");
    let container_log = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "{} {}: engine container failed:\n{container_log}",
        case.backend,
        case.key
    );
    let verdict: Verdict =
        serde_json::from_str(&fs::read_to_string(out.join("verdict.json")).expect("read verdict"))
            .expect("parse verdict");
    let log = fs::read_to_string(out.join("build.log")).expect("read build log");
    eprintln!(
        "case {} {}: outcome {:?} stage {}",
        case.backend,
        case.key,
        verdict.outcome(),
        verdict.stage().as_str()
    );

    assert_eq!(verdict.backend(), Some(case.backend), "verdict backend");
    let stage_outcome = |name: &str| {
        verdict
            .stages()
            .iter()
            .find(|result| result.stage().as_str() == name)
            .unwrap_or_else(|| panic!("verdict has no {name} stage result: {verdict:?}"))
            .outcome()
    };
    assert_eq!(
        stage_outcome("init"),
        StageOutcome::Succeeded,
        "init stage: {verdict:?}\n{log}"
    );
    assert_eq!(
        stage_outcome("install"),
        StageOutcome::Succeeded,
        "root install steps must succeed: {verdict:?}\n{log}"
    );
    // Log lines carry a timestamp prefix; the identity
    // line must end the line exactly, so a supplementary
    // group list after `supplementary=` cannot pass.
    assert!(
        log.lines()
            .any(|line| line.trim_end().ends_with(case.install_identity)),
        "install scriptlet identity must be {:?}:\n{log}",
        case.install_identity
    );
    assert!(
        log.lines()
            .any(|line| line.trim_end().ends_with(case.build_identity)),
        "build step identity must be {:?}:\n{log}",
        case.build_identity
    );
    assert!(
        log.contains(case.log_marker),
        "build log must contain {:?}:\n{log}",
        case.log_marker
    );

    let names: Vec<&str> = verdict
        .manifest()
        .artifacts()
        .iter()
        .map(|artifact| {
            artifact
                .path()
                .file_name()
                .and_then(|name| name.to_str())
                .expect("artifact path has a file name")
        })
        .collect();
    assert!(
        artifact_names_match(&names, case.artifact_names),
        "manifest artifacts {names:?} must match {:?}: {verdict:?}\n{log}",
        case.artifact_names
    );
    assert!(
        verdict
            .manifest()
            .artifacts()
            .iter()
            .all(|artifact| artifact.size_bytes().is_some_and(|size| size > 0)),
        "artifacts must record a nonzero size: {verdict:?}"
    );

    if case.broken {
        assert_eq!(verdict.outcome(), Outcome::Failure, "{verdict:?}");
        assert_eq!(verdict.stage().as_str(), "build", "{verdict:?}");
        assert_eq!(stage_outcome("build"), StageOutcome::Failed, "{verdict:?}");
        assert_eq!(
            stage_outcome("artifacts"),
            StageOutcome::Skipped,
            "{verdict:?}"
        );
        assert!(
            !verdict.manifest().is_complete(),
            "broken recipe manifest must be incomplete: {verdict:?}"
        );
        return;
    }

    assert_eq!(
        verdict.outcome(),
        Outcome::Success,
        "verdict must succeed: {verdict:?}\n{log}"
    );
    assert_eq!(verdict.stage().as_str(), "artifacts", "{verdict:?}");
    assert_eq!(
        stage_outcome("build"),
        StageOutcome::Succeeded,
        "{verdict:?}"
    );
    assert_eq!(
        stage_outcome("artifacts"),
        StageOutcome::Succeeded,
        "{verdict:?}"
    );
    assert!(
        verdict.manifest().is_complete(),
        "manifest must be complete: {verdict:?}"
    );

    let primary = verdict
        .manifest()
        .artifacts()
        .iter()
        .find(|artifact| artifact.kind() == case.primary_kind)
        .expect("primary artifact in manifest");
    let artifact_in_container = format!("/buildroot/{}", primary.path().display());

    // The primary artifact is written by a build-user step
    // in every claimed plan shape (flatpak: the bundle step),
    // except kiwi, whose bundle step runs as root like
    // kiwi-ng itself.
    let stat = Command::new("podman")
        .args([
            "run",
            "--rm",
            "--network=none",
            "-v",
            &mount(&root, "/buildroot", "ro,z"),
            &image,
            "stat",
            "-c",
            "%u",
            &artifact_in_container,
        ])
        .output()
        .expect("stat primary artifact");
    assert_eq!(
        String::from_utf8_lossy(&stat.stdout).trim(),
        if case.backend == "kiwi" {
            "0".to_owned()
        } else {
            BUILD_UID.to_string()
        },
        "primary artifact owner mismatch: {}",
        String::from_utf8_lossy(&stat.stderr)
    );

    if let Some(metadata) = case.metadata {
        let argv: Vec<String> = metadata
            .iter()
            .map(|arg| {
                if *arg == "{artifact}" {
                    artifact_in_container.clone()
                } else {
                    (*arg).to_owned()
                }
            })
            .collect();
        let query = Command::new("podman")
            .args([
                "run",
                "--rm",
                "--network=none",
                "-v",
                &mount(&root, "/buildroot", "ro,z"),
                &image,
            ])
            .args(&argv)
            .output()
            .expect("run metadata query");
        let query_log = format!(
            "{}{}",
            String::from_utf8_lossy(&query.stdout),
            String::from_utf8_lossy(&query.stderr)
        );
        assert!(
            query.status.success(),
            "metadata query must succeed:\n{query_log}"
        );
        for expected in case.metadata_expect {
            assert!(
                query_log.contains(expected),
                "artifact metadata must contain {expected:?}:\n{query_log}"
            );
        }
    }
}

/// Whether collected file names match the expected names,
/// each expected entry matching a distinct collected name.
/// An entry with a single `*` matches any middle part, for
/// names carrying a variable component such as a generation
/// timestamp.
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

/// Every corpus case builds for a claimed entry of its
/// backend and stages at least one dependency payload, so
/// the corpus proves install-then-build for claimed tuples
/// only. Fixture/unit level: no containers.
#[test]
fn corpus_cases_are_claimed_with_staged_deps() {
    let registry = buildcrab::registry().expect("registry");
    let info = buildcrab_core::engine::info(&registry).expect("engine info");
    for case in ALL_CASES {
        assert!(
            !case.deps.is_empty(),
            "{} stages no dependency payload",
            case.key
        );
        let backend = info
            .backends()
            .iter()
            .find(|backend| backend.id() == case.backend)
            .unwrap_or_else(|| panic!("{}: backend not registered", case.key));
        assert!(
            backend.claimed().iter().any(|claimed| {
                claimed.distro() == case.distro
                    && claimed.release() == case.distro_release
                    && claimed.arches().iter().any(|arch| arch == case.arch)
            }),
            "{}: {}/{:?}/{} is not a claimed {} entry: {:?}",
            case.key,
            case.distro,
            case.distro_release,
            case.arch,
            case.backend,
            backend.claimed()
        );
    }
    // One install-then-build case and one broken case per
    // claimed backend: the broken recipe failing closed is
    // half the per-backend proof, so a backend losing its
    // broken case drops out of the corpus just as silently
    // as one losing its good case.
    for backend in info.backends() {
        if backend.claimed().is_empty() {
            continue;
        }
        assert!(
            ALL_CASES
                .iter()
                .any(|case| case.backend == backend.id() && !case.broken),
            "no corpus case for claimed backend {}",
            backend.id()
        );
        assert!(
            ALL_CASES
                .iter()
                .any(|case| case.backend == backend.id() && case.broken),
            "no broken corpus case for claimed backend {}",
            backend.id()
        );
    }
    // Every ALL_CASES key names an ignored test function,
    // uniquely: a case whose test function is renamed or
    // removed would otherwise drop out of the whole-corpus
    // live run while this pin still passes. The function
    // pointers pin the functions themselves (a rename or
    // removal stops compiling here), and the name set pins
    // the keys to them (a key renamed without its function,
    // or a case added without one, mismatches the set).
    let corpus_tests: &[(&str, fn())] = &[
        ("rpm_hello_builds", rpm_hello_builds),
        ("rpm_broken_fails_closed", rpm_broken_fails_closed),
        ("deb_hello_builds", deb_hello_builds),
        ("deb_dsc_hello_builds", deb_dsc_hello_builds),
        ("deb_dsc_stamped_builds", deb_dsc_stamped_builds),
        ("deb_baselibs_builds", deb_baselibs_builds),
        ("deb_dsc_baselibs_builds", deb_dsc_baselibs_builds),
        ("deb_origtar_builds", deb_origtar_builds),
        ("deb_overlay_builds", deb_overlay_builds),
        ("deb_obscpio_builds", deb_obscpio_builds),
        ("deb_dsc_obscpio_builds", deb_dsc_obscpio_builds),
        ("deb_dsc_stampinc_builds", deb_dsc_stampinc_builds),
        ("deb_dsc_git_builds", deb_dsc_git_builds),
        ("deb_broken_fails_closed", deb_broken_fails_closed),
        ("arch_hello_builds", arch_hello_builds),
        ("arch_broken_fails_closed", arch_broken_fails_closed),
        ("arch_hello_stamped_builds", arch_hello_stamped_builds),
        ("apk_hello_builds", apk_hello_builds),
        ("apk_broken_fails_closed", apk_broken_fails_closed),
        ("flatpak_hello_builds", flatpak_hello_builds),
        ("flatpak_broken_fails_closed", flatpak_broken_fails_closed),
        ("kiwi_hello_builds", kiwi_hello_builds),
        ("kiwi_broken_fails_closed", kiwi_broken_fails_closed),
    ];
    let mut keys: Vec<&str> = ALL_CASES.iter().map(|case| case.key).collect();
    keys.sort_unstable();
    let unique = keys.len();
    keys.dedup();
    assert_eq!(keys.len(), unique, "duplicate ALL_CASES key: {keys:?}");
    let mut test_names: Vec<&str> = corpus_tests.iter().map(|(name, _)| *name).collect();
    test_names.sort_unstable();
    assert_eq!(
        keys, test_names,
        "ALL_CASES keys and ignored corpus test functions diverge"
    );
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn rpm_hello_builds() {
    run_case(&RPM_HELLO);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn rpm_broken_fails_closed() {
    run_case(&RPM_BROKEN);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_hello_builds() {
    run_case(&DEB_HELLO);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_dsc_hello_builds() {
    run_case(&DEB_DSC_HELLO);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_dsc_stamped_builds() {
    run_case(&DEB_DSC_STAMPED);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_baselibs_builds() {
    run_case(&DEB_BASELIBS);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_dsc_baselibs_builds() {
    run_case(&DEB_DSC_BASELIBS);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_origtar_builds() {
    run_case(&DEB_ORIGTAR);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_overlay_builds() {
    run_case(&DEB_OVERLAY);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_obscpio_builds() {
    run_case(&DEB_OBSCPIO);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_dsc_obscpio_builds() {
    run_case(&DEB_DSC_OBSCPIO);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_dsc_stampinc_builds() {
    run_case(&DEB_DSC_STAMPINC);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_dsc_git_builds() {
    run_case(&DEB_DSC_GIT);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn deb_broken_fails_closed() {
    run_case(&DEB_BROKEN);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn arch_hello_builds() {
    run_case(&ARCH_HELLO);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn arch_broken_fails_closed() {
    run_case(&ARCH_BROKEN);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn arch_hello_stamped_builds() {
    run_case(&ARCH_HELLO_STAMPED);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn apk_hello_builds() {
    run_case(&APK_HELLO);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn apk_broken_fails_closed() {
    run_case(&APK_BROKEN);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn flatpak_hello_builds() {
    run_case(&FLATPAK_HELLO);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn flatpak_broken_fails_closed() {
    run_case(&FLATPAK_BROKEN);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn kiwi_hello_builds() {
    run_case(&KIWI_HELLO);
}

#[test]
#[ignore = "live e2e: run the e2e-live runner"]
fn kiwi_broken_fails_closed() {
    run_case(&KIWI_BROKEN);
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
#[ignore = "live e2e: run the e2e-live runner"]
fn engine_setgroups_drop_and_denial() {
    let binary = env!("CARGO_BIN_EXE_buildcrab");
    let temp = tempfile::Builder::new()
        .prefix("buildcrab-e2e-setgroups-")
        .tempdir()
        .expect("create setgroups e2e dir");
    let report = temp.path().join("report");
    fs::write(&report, "").expect("create report file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&report, fs::Permissions::from_mode(0o666))
            .expect("report writable by the helper identities");
    }
    // Root with supplementary groups 0 and 1234, through the
    // helper to uid/gid 399: Groups: must be empty.
    let env_file = temp.path().join("env");
    fs::write(&env_file, b"PATH=/usr/bin:/bin\0").expect("create env file");
    let launcher = buildcrab_core::test_helper::install_fake_helper(
        "buildcrab-fake-exec-helper",
        temp.path(),
        "setgroups-launcher",
    );
    let probe = buildcrab_core::test_helper::install_fake_helper(
        "buildcrab-fake-exec-helper",
        temp.path(),
        "probe",
    );
    let dropped = Command::new("sudo")
        .arg("-n")
        .arg(&launcher)
        .arg(&report)
        .arg(&env_file)
        .arg(binary)
        .args(["399", "399", "--"])
        .arg(&probe)
        .output()
        .expect("run sudo identity drop");
    let drop_out = String::from_utf8_lossy(&dropped.stdout).into_owned();
    assert!(
        dropped.status.success(),
        "root drop failed: {drop_out}{}",
        String::from_utf8_lossy(&dropped.stderr)
    );
    let lines: Vec<&str> = drop_out.lines().collect();
    assert_eq!(lines[1], "399", "{drop_out}");
    assert_eq!(lines[2], "399", "{drop_out}");
    assert_eq!(lines[3].trim_end(), "Groups:", "{drop_out}");
    assert_eq!(fs::read_to_string(&report).unwrap(), "");

    // Unmapped user namespace: no uid/gid mapping is written
    // (restricted runners deny the uid_map write before the
    // helper runs), and setgroups is denied in that namespace,
    // so the helper refuses Unsupported naming setgroups and
    // the step never runs. The refusal stays mandatory: a
    // namespace that cannot be created at all fails this test
    // instead of skipping the denial proof.
    fs::write(&report, "").expect("reset report file");
    let launcher = buildcrab_core::test_helper::install_fake_helper(
        "buildcrab-fake-exec-helper",
        temp.path(),
        "launcher",
    );
    let denied = Command::new("unshare")
        .arg("--user")
        .arg(&launcher)
        .arg(&report)
        .arg(&env_file)
        .arg(binary)
        .args(["399", "399", "--", "true"])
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
    drop(temp);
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
#[ignore = "live e2e: run the e2e-live runner"]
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
#[ignore = "live e2e: run the e2e-live runner"]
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
