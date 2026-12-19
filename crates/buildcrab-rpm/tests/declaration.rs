//! End-to-end declaration through the core backend trait.

use std::path::PathBuf;

use buildcrab_core::backend::{BuildRequest, Registry};
use buildcrab_rpm::RpmBackend;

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

    let request = BuildRequest {
        recipe: PathBuf::from("demo.spec"),
        sources: dir.clone(),
        arch: "x86_64".into(),
        distro: "example".into(),
    };
    let declaration = backend.declare(&request).unwrap();
    assert_eq!(declaration.dependencies[0].name, "gcc");
    assert_eq!(declaration.outputs.len(), 3);

    let command = backend.build_command(&request).unwrap();
    assert_eq!(command.program(), "rpmbuild");
    assert_eq!(command.args()[0], "-ba");

    std::fs::remove_dir_all(&dir).unwrap();
}
