use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use buildcrab_backends::rpm::RpmConfig;
use buildcrab_backends::{
    ApkBackend, ArchBackend, DebBackend, DockerBackend, FlatpakBackend, KiwiBackend,
    PreinstallImageBackend, ProductComposeBackend, RpmBackend,
};
use buildcrab_core::backend::{BackendError, PlanContext, RecipeBackend, Registry};
use buildcrab_core::contract::{BuildRequest, DependencyRef, DistroConfig, RootLayout};

struct Case {
    backend: &'static str,
    fixture: &'static str,
    recipe: &'static str,
    arch: &'static str,
    distro: &'static str,
    distro_release: Option<&'static str>,
    variant: Option<&'static str>,
    declared: Option<&'static str>,
    dependencies: Option<&'static [&'static str]>,
    resolved: Option<&'static [&'static str]>,
    builder: &'static str,
}

const CASES: &[Case] = &[
    Case {
        backend: "rpm",
        fixture: "rpm/hello",
        recipe: "buildcrab-e2e-hello.spec",
        arch: "x86_64",
        distro: "opensuse-tumbleweed",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: None,
        resolved: None,
        builder: "rpmbuild",
    },
    Case {
        backend: "rpm",
        fixture: "rpm/modulemd",
        recipe: "buildcrab-e2e-hello.spec",
        arch: "x86_64",
        distro: "opensuse-tumbleweed",
        distro_release: None,
        variant: None,
        declared: Some("_modulemd.yaml"),
        dependencies: None,
        resolved: None,
        builder: "rpmbuild",
    },
    Case {
        backend: "rpm",
        fixture: "rpm/broken",
        recipe: "buildcrab-e2e-hello.spec",
        arch: "x86_64",
        distro: "opensuse-tumbleweed",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: None,
        resolved: None,
        builder: "rpmbuild",
    },
    Case {
        backend: "deb",
        fixture: "deb/hello",
        recipe: "debian/control",
        arch: "amd64",
        distro: "ubuntu-24.04",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: None,
        resolved: None,
        builder: "dpkg-buildpackage",
    },
    Case {
        backend: "deb",
        fixture: "deb/dsc-hello",
        recipe: "buildcrab-e2e-hello_{version}.dsc",
        arch: "amd64",
        distro: "ubuntu-24.04",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: None,
        resolved: None,
        builder: "dpkg-buildpackage",
    },
    Case {
        backend: "arch",
        fixture: "arch/hello",
        recipe: "PKGBUILD",
        arch: "x86_64",
        distro: "archlinux",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: None,
        resolved: None,
        builder: "makepkg",
    },
    Case {
        backend: "apk",
        fixture: "apk/hello",
        recipe: "APKBUILD",
        arch: "x86_64",
        distro: "alpine-3.22",
        distro_release: None,
        variant: None,
        declared: None,
        dependencies: None,
        resolved: None,
        builder: "abuild",
    },
    Case {
        backend: "flatpak",
        fixture: "flatpak/hello",
        recipe: "flatpak.yaml",
        arch: "x86_64",
        distro: "org.freedesktop.Platform",
        distro_release: Some("24.08"),
        variant: None,
        declared: Some("OTHER/org.buildcrab.E2eHello-1.2.3.flatpak"),
        dependencies: None,
        resolved: None,
        builder: "flatpak-builder",
    },
    Case {
        backend: "deb",
        fixture: "deb/broken",
        recipe: "debian/control",
        arch: "amd64",
        distro: "ubuntu-24.04",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: None,
        resolved: None,
        builder: "dpkg-buildpackage",
    },
    Case {
        backend: "arch",
        fixture: "arch/broken",
        recipe: "PKGBUILD",
        arch: "x86_64",
        distro: "archlinux",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: None,
        resolved: None,
        builder: "makepkg",
    },
    Case {
        backend: "apk",
        fixture: "apk/broken",
        recipe: "APKBUILD",
        arch: "x86_64",
        distro: "alpine-3.22",
        distro_release: None,
        variant: None,
        declared: None,
        dependencies: None,
        resolved: None,
        builder: "abuild",
    },
    Case {
        backend: "flatpak",
        fixture: "flatpak/broken",
        recipe: "flatpak.yaml",
        arch: "x86_64",
        distro: "org.freedesktop.Platform",
        distro_release: Some("24.08"),
        variant: None,
        declared: Some("OTHER/org.buildcrab.E2eHello-1.2.3.flatpak"),
        dependencies: None,
        resolved: None,
        builder: "flatpak-builder",
    },
    Case {
        backend: "docker",
        fixture: "docker/hello",
        recipe: "Dockerfile",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello-1.2.3.x86_64.tar"),
        dependencies: None,
        resolved: None,
        builder: "podman",
    },
    Case {
        backend: "docker",
        fixture: "docker/broken",
        recipe: "Dockerfile",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello-1.2.3.x86_64.tar"),
        dependencies: None,
        resolved: None,
        builder: "podman",
    },
    Case {
        backend: "docker",
        fixture: "docker/flavor",
        recipe: "Dockerfile.extra",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: Some("extra"),
        declared: Some("buildcrab-e2e-hello-1.2.3.x86_64.tar"),
        dependencies: None,
        resolved: None,
        builder: "podman",
    },
    Case {
        backend: "productcompose",
        fixture: "productcompose/hello",
        recipe: "buildcrab-e2e-hello.productcompose",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: Some(&["skelcd-buildcrab-e2e-hello"]),
        resolved: None,
        builder: "product-composer",
    },
    Case {
        backend: "productcompose",
        fixture: "productcompose/broken",
        recipe: "buildcrab-e2e-hello.productcompose",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: Some(&["buildcrab-e2e-missing"]),
        resolved: None,
        builder: "product-composer",
    },
    Case {
        backend: "productcompose",
        fixture: "productcompose/flavor",
        recipe: "buildcrab-e2e-hello.productcompose",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: Some("extra"),
        declared: Some("buildcrab-e2e-hello-extra"),
        dependencies: Some(&["skelcd-buildcrab-e2e-hello-extra"]),
        resolved: None,
        builder: "product-composer",
    },
    Case {
        backend: "kiwi",
        fixture: "kiwi/hello",
        recipe: "buildcrab-e2e-hello.kiwi",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: Some(&[
            "kiwi-image:oem",
            "kiwi-filesystem:ext4",
            "kiwi-packagemanager:zypper",
            "filesystem",
            "bash",
            "buildcrab-e2e-dep",
            "kernel-default",
            "shim",
            "grub2-x86_64-efi",
            "grub2-i386-pc",
            "dracut-kiwi-oem-repart",
            "dracut",
        ]),
        resolved: None,
        builder: "kiwi-ng",
    },
    Case {
        backend: "kiwi",
        fixture: "kiwi/broken",
        recipe: "buildcrab-e2e-hello.kiwi",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello"),
        dependencies: Some(&[
            "kiwi-image:oem",
            "kiwi-filesystem:ext4",
            "kiwi-packagemanager:zypper",
            "filesystem",
            "bash",
            "kernel-default",
            "shim",
            "grub2-x86_64-efi",
            "grub2-i386-pc",
            "dracut-kiwi-oem-repart",
            "dracut",
            "buildcrab-e2e-missing",
        ]),
        resolved: None,
        builder: "kiwi-ng",
    },
    Case {
        backend: "kiwi",
        fixture: "kiwi/extra",
        recipe: "buildcrab-e2e-hello-extra.kiwi",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: None,
        declared: Some("buildcrab-e2e-hello-extra"),
        dependencies: Some(&[
            "kiwi-image:oem",
            "kiwi-filesystem:ext4",
            "kiwi-packagemanager:zypper",
            "filesystem",
            "bash",
            "coreutils",
            "vim",
            "grub2",
        ]),
        resolved: None,
        builder: "kiwi-ng",
    },
    Case {
        backend: "preinstallimage",
        fixture: "preinstallimage/hello",
        recipe: "_preinstallimage",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: None,
        declared: Some("preinstallimage.tar"),
        dependencies: Some(&["bash", "coreutils"]),
        resolved: Some(&["bash", "coreutils"]),
        builder: "sh",
    },
    Case {
        backend: "preinstallimage",
        fixture: "preinstallimage/broken",
        recipe: "_preinstallimage",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: None,
        declared: Some("preinstallimage.tar"),
        dependencies: Some(&["buildcrab-e2e-missing"]),
        resolved: Some(&["buildcrab-e2e-missing"]),
        builder: "sh",
    },
    Case {
        backend: "preinstallimage",
        fixture: "preinstallimage/extra",
        recipe: "_preinstallimage",
        arch: "x86_64",
        distro: "openSUSE:Factory",
        distro_release: None,
        variant: None,
        declared: Some("preinstallimage.tar"),
        dependencies: Some(&["bash", "coreutils", "vim"]),
        resolved: Some(&["bash", "coreutils", "vim"]),
        builder: "sh",
    },
];

fn registry() -> Registry {
    let mut registry = Registry::new();
    let rpm = RpmConfig::new("/buildroot/home/abuild/out").expect("rpm config");
    for backend in [
        Box::new(RpmBackend::with_config(rpm)) as Box<dyn RecipeBackend>,
        Box::new(DebBackend::new()),
        Box::new(ArchBackend::new()),
        Box::new(ApkBackend::new()),
        Box::new(FlatpakBackend::default()),
        Box::new(DockerBackend::new()),
        Box::new(ProductComposeBackend::new()),
        Box::new(KiwiBackend::new()),
        Box::new(PreinstallImageBackend::new()),
    ] {
        registry.register(backend).expect("register");
    }
    registry
}

fn copy_generated(source: &Path, target: &Path, version: &str) {
    fs::create_dir_all(target).expect("create fixture dir");
    for entry in fs::read_dir(source).expect("read fixture") {
        let entry = entry.expect("fixture entry");
        let dest = target.join(
            entry
                .file_name()
                .to_string_lossy()
                .replace("1.2.3", version),
        );
        if entry.path().is_dir() {
            copy_generated(&entry.path(), &dest, version);
        } else if let Ok(text) = fs::read_to_string(entry.path()) {
            fs::write(&dest, text.replace("1.2.3", version)).expect("write fixture");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = entry.metadata().expect("metadata").permissions().mode();
                fs::set_permissions(&dest, fs::Permissions::from_mode(mode)).expect("permissions");
            }
        } else {
            fs::copy(entry.path(), &dest).expect("copy fixture");
        }
    }
}

#[test]
fn fixture_cases_detect_declare_and_plan() {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/e2e-corpus");
    for (index, case) in CASES.iter().enumerate() {
        // The .dsc checksums pin its tarball, so that case
        // stays at the fixture version.
        for version in if case.recipe.ends_with(".dsc") {
            &["1.2.3"][..]
        } else {
            &["1.2.3", "2.0.0"][..]
        } {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "buildcrab-fixture-{}-{index}-{id}",
                std::process::id()
            ));
            let sources = dir.join("src");
            copy_generated(&corpus.join(case.fixture), &sources, version);
            let distro = match case.distro_release {
                Some(release) => DistroConfig::new(case.distro)
                    .expect("distro")
                    .with_release(release)
                    .expect("release"),
                None => DistroConfig::new(case.distro).expect("distro"),
            };
            let recipe = case.recipe.replace("{version}", version);
            // Deb artifacts land beside the source root, so
            // its layout carries the OBS topdir like the live
            // corpus; the default top-level SOURCES layout
            // refuses at plan time (the artifact directory
            // would be the root itself).
            let layout = RootLayout::new(dir.clone()).expect("layout");
            let layout = if case.backend == "deb" {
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
            };
            let request =
                BuildRequest::new(None, &recipe, sources.clone(), case.arch, distro, layout)
                    .expect("request");
            let request = match case.variant {
                Some(variant) => request.with_variant(variant).expect("variant"),
                None => request,
            };
            // The preinstallimage plan writes
            // preinstallimage.info from the solver-recorded
            // header digests and refuses an empty resolved
            // closure, so its cases carry a synthetic
            // resolved closure over the declared names with
            // dummy digests. This is fixture proof only: no
            // pool is consulted, and the broken case naming
            // a package no pool carries still fails against
            // a real pool.
            let request = match case.resolved {
                Some(resolved) => request.with_dependencies(
                    resolved
                        .iter()
                        .enumerate()
                        .map(|(index, name)| {
                            DependencyRef::new(*name)
                                .expect("resolved name")
                                .with_location(format!("deps/{name}.rpm"))
                                .expect("resolved location")
                                .with_hdrmd5(format!("{:032x}", index + 1))
                                .expect("resolved hdrmd5")
                        })
                        .collect(),
                ),
                None => request,
            };
            let registry = registry();
            let detected = registry.detect(&recipe).expect("detect").expect("claimed");
            assert_eq!(detected.id(), case.backend);
            let backend = registry.get(case.backend).expect("backend");
            match (backend.declare(&request), case.declared) {
                (Ok(declaration), Some(expected)) => {
                    let expected = expected.replace("1.2.3", version);
                    assert!(
                        declaration.outputs.iter().any(|o| o.name == expected),
                        "{} {version}: {:?}",
                        case.backend,
                        declaration.outputs
                    );
                    if let Some(expected) = case.dependencies {
                        let dependencies: Vec<&str> = declaration
                            .dependencies
                            .iter()
                            .map(|d| d.name.as_str())
                            .collect();
                        assert_eq!(
                            dependencies.as_slice(),
                            expected,
                            "{} {version}: {:?}",
                            case.fixture,
                            declaration.dependencies
                        );
                    }
                }
                (Err(BackendError::Unsupported(_)), None) => {}
                (result, expected) => {
                    panic!("{} declare: {result:?} expected {expected:?}", case.backend)
                }
            }
            let plan = backend
                .plan(&PlanContext::new(&request, backend.default_mode()))
                .expect("plan");
            // The builder runs as a step program or, for
            // the deb profile wrap, exec'd from the script
            // of the step named for it.
            assert!(
                plan.build_steps().iter().any(|s| {
                    s.command.program().rsplit('/').next() == Some(case.builder)
                        || (s.id == case.builder
                            && format!("{:?}", s.command.args())
                                .contains(&format!("exec {}", case.builder)))
                }),
                "{} plan: {:?}",
                case.backend,
                plan.build_steps()
                    .iter()
                    .map(|s| s.command.program())
                    .collect::<Vec<_>>()
            );
            if case.backend == "preinstallimage" {
                // The builder assertion above only pins the
                // shell the records/tar/info/compress steps run
                // under; the step ids pin the plan shape
                // itself, so a dropped or reordered step
                // cannot pass on the shell alone.
                let step_ids: Vec<&str> = plan
                    .build_steps()
                    .iter()
                    .map(|step| step.id.as_str())
                    .collect();
                assert_eq!(
                    step_ids,
                    [
                        "preinstallimage-records",
                        "preinstallimage-tar",
                        "preinstallimage-info",
                        "preinstallimage-compress"
                    ],
                    "{} {version}",
                    case.fixture
                );
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

#[test]
fn modulemd_fixture_declares_and_plans_stamp() {
    // The modulemd recipe shape: a spec with a
    // `_modulemd.yml` sidecar detects as rpm, declares
    // the sidecar input and the `_modulemd.yaml` module
    // artifact, and plans the stamp step after rpmlint.
    // An exotic stream identity refuses declare and plan
    // naming the field instead of stamping it.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/e2e-corpus");
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "buildcrab-fixture-modulemd-{}-{id}",
        std::process::id()
    ));
    let sources = dir.join("src");
    copy_generated(&corpus.join("rpm/modulemd"), &sources, "1.2.3");
    let request = BuildRequest::new(
        None,
        "buildcrab-e2e-hello.spec",
        sources.clone(),
        "x86_64",
        DistroConfig::new("opensuse-tumbleweed").expect("distro"),
        RootLayout::new(dir.clone()).expect("layout"),
    )
    .expect("request");
    let registry = registry();
    let detected = registry
        .detect("buildcrab-e2e-hello.spec")
        .expect("detect")
        .expect("claimed");
    assert_eq!(detected.id(), "rpm");
    let backend = registry.get("rpm").expect("backend");
    let declaration = backend.declare(&request).expect("declare");
    assert!(
        declaration
            .inputs
            .iter()
            .any(|input| input.name == "modulemd:_modulemd.yml"),
        "sidecar declared: {:?}",
        declaration.inputs
    );
    assert!(
        declaration
            .outputs
            .iter()
            .any(|output| output.name == "_modulemd.yaml" && output.kind == "modulemd"),
        "module artifact declared: {:?}",
        declaration.outputs
    );
    let plan = backend
        .plan(&PlanContext::new(&request, backend.default_mode()))
        .expect("plan");
    let step_ids: Vec<&str> = plan
        .build_steps()
        .iter()
        .map(|step| step.id.as_str())
        .collect();
    let modulemd_at = step_ids.iter().position(|id| *id == "modulemd").unwrap();
    let rpmlint_at = step_ids.iter().position(|id| *id == "rpmlint").unwrap();
    assert!(modulemd_at > rpmlint_at, "stamp after checks: {step_ids:?}");

    let sidecar = sources.join("_modulemd.yml");
    let text = fs::read_to_string(&sidecar).expect("sidecar");
    fs::write(&sidecar, text.replace("stream: stable", "stream: 'a:b'")).expect("mutate");
    let error = backend.declare(&request).unwrap_err();
    assert!(error.to_string().contains("data.stream"), "{error}");
    let error = backend
        .plan(&PlanContext::new(&request, backend.default_mode()))
        .unwrap_err();
    assert!(error.to_string().contains("data.stream"), "{error}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn preinstallimage_claimed_is_empty() {
    // Fixture coverage is not a claim: no dual-run corpus
    // leg has claimed a preinstallimage entry.
    assert!(PreinstallImageBackend::new().claimed().is_empty());
}

#[test]
fn unknown_recipe_has_no_backend() {
    assert!(
        registry()
            .detect("recipe.unknown")
            .expect("detect")
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn corpus_variants_share_packages() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = r#". tests/obs-harness/corpus.sh; for b in rpm deb arch flatpak; do validate_fixture_identity $b tumbleweed >/dev/null || exit 1; tier_packages $b full || exit 1; echo "$b ${PACKAGES[*]}"; done; ! validate_fixture_identity rpm unknown-variant >/dev/null 2>&1"#;
    let output = Command::new("bash")
        .arg("-c")
        .arg(script)
        .current_dir(&root)
        .output()
        .expect("bash");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("utf8");
    for expected in [
        "rpm buildcrab-hello buildcrab-flavor:extra buildcrab-baselibs buildcrab-failing buildcrab-unresolvable buildcrab-genbuildreqs buildcrab-modulemd",
        "deb buildcrab-hello buildcrab-extra buildcrab-quilt buildcrab-component buildcrab-diff buildcrab-clearsigned buildcrab-buildscript buildcrab-baselibs buildcrab-transform-diff buildcrab-transform-quilt buildcrab-transform-archive buildcrab-transform-zst buildcrab-failing buildcrab-unresolvable",
        "arch buildcrab-hello buildcrab-extra buildcrab-failing buildcrab-unresolvable",
        "flatpak buildcrab-hello buildcrab-extra buildcrab-failing buildcrab-unresolvable",
    ] {
        assert!(text.lines().any(|l| l == expected), "{text}");
    }
}
