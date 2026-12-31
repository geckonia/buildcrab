//! End-to-end declaration through the core backend trait.

use buildcrab_backends::RpmBackend;
use buildcrab_core::backend::{PlanContext, Registry};
use buildcrab_core::contract::{BuildRequest, DistroConfig, ExecutionMode, RootLayout};

#[test]
fn registry_detects_and_declares_a_spec() {
    let dir = std::env::temp_dir().join(format!("buildcrab-rpm-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("demo.spec"),
        "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo-1.tar.gz\nBuildRequires: gcc\n\n%package devel\n",
    )
    .unwrap();

    let mut registry = Registry::new();
    registry.register(Box::new(RpmBackend::new())).unwrap();
    let backend = registry.detect("demo.spec").unwrap().unwrap();
    assert_eq!(backend.id(), "rpm");
    assert!(registry.detect("PKGBUILD").unwrap().is_none());

    let request = BuildRequest::new(
        None,
        "demo.spec",
        dir.clone(),
        "x86_64",
        DistroConfig::new("example").unwrap(),
        RootLayout::new(dir.join("root")).unwrap(),
    )
    .unwrap();
    let declaration = backend.declare(&request).unwrap();
    assert_eq!(declaration.dependencies[0].name, "gcc");
    assert_eq!(declaration.outputs.len(), 5);
    assert!(
        declaration
            .outputs
            .iter()
            .any(|output| output.name == "rpmcrab.json"),
        "machine lint artifact declared beside rpmlint.log"
    );

    let plan = backend
        .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
        .unwrap();
    assert_eq!(plan.build_steps()[0].id, "finalize-system");
    let rpmbuild = plan
        .build_steps()
        .iter()
        .find(|step| step.id == "rpmbuild")
        .unwrap();
    assert_eq!(rpmbuild.command.program(), "rpmbuild");
    assert_eq!(rpmbuild.command.args()[0], "-ba");

    std::fs::remove_dir_all(&dir).unwrap();
}
