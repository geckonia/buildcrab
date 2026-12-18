//! Micro-benchmarks for the registry and metrics hot paths.
//!
//! Detection runs once per build request and recording once per
//! stage/event, so neither is throughput-critical today; the benches
//! exist from the start so a regression in either is measurable
//! against a baseline instead of argued about. Informational: CI
//! compiles them (`cargo bench --no-run`), it does not gate on
//! absolute time.

use buildcrab_core::backend::{BackendError, BuildRequest, Declaration, RecipeBackend, Registry};
use buildcrab_core::metrics::Metrics;
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::time::Duration;

struct Stub(&'static str, &'static [&'static str]);

impl RecipeBackend for Stub {
    fn id(&self) -> &'static str {
        self.0
    }
    fn recipe_patterns(&self) -> &'static [&'static str] {
        self.1
    }
    fn declare(&self, _request: &BuildRequest) -> Result<Declaration, BackendError> {
        Ok(Declaration::default())
    }
    fn build_command(
        &self,
        _request: &BuildRequest,
    ) -> Result<buildcrab_core::backend::BuildCommand, BackendError> {
        buildcrab_core::backend::BuildCommand::new("stub-build", vec![])
    }
}

fn registry() -> Registry {
    let mut registry = Registry::new();
    for (id, patterns) in [
        ("rpm", &["*.spec"][..]),
        ("deb", &["debian/control", "*.dsc"][..]),
        ("arch", &["PKGBUILD"][..]),
        ("flatpak", &["*.yaml", "*.yml", "*.json"][..]),
        ("kiwi", &["*.kiwi"][..]),
        ("docker", &["Dockerfile", "Containerfile"][..]),
    ] {
        registry.register(Box::new(Stub(id, patterns))).unwrap();
    }
    registry
}

fn bench_detect(c: &mut Criterion) {
    let registry = registry();
    c.bench_function("registry_detect_unique", |b| {
        b.iter(|| black_box(registry.detect(black_box("tmux.spec")).unwrap()))
    });
    c.bench_function("registry_detect_none", |b| {
        b.iter(|| black_box(registry.detect(black_box("Makefile")).unwrap()))
    });
}

fn bench_metrics(c: &mut Criterion) {
    let metrics = Metrics::new();
    c.bench_function("metrics_record", |b| {
        b.iter(|| {
            metrics.record(
                black_box("stage.build"),
                black_box(Duration::from_millis(1)),
            )
        })
    });
    c.bench_function("metrics_snapshot_render", |b| {
        b.iter(|| black_box(metrics.render()))
    });
}

criterion_group!(benches, bench_detect, bench_metrics);
criterion_main!(benches);
