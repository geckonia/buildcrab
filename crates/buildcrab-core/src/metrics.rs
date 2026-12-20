//! Observability counters and stage timings.
//!
//! Every build stage times itself through one shared helper so the
//! numbers are comparable across backends and visible in one place:
//! the structured build verdict. Counters record events (builds by
//! backend and result, cache hits, retries); timers record how long
//! each stage took. Names are dotted and stable
//! (`stage.build`, `builds.rpm.ok`) — they are a wire contract for
//! whoever scrapes the verdict, not free text.
//!
//! The store is in-memory only, per engine invocation: the verdict
//! lines are the durable record. Recording never fails a build — a
//! poisoned lock is recovered, not propagated.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// One counter/timer aggregate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counter {
    /// Observations recorded.
    pub count: u64,
    /// Sum of observed durations (zero for pure event counters).
    pub total: Duration,
    /// Slowest single observation.
    pub max: Duration,
}

impl Counter {
    fn record(&mut self, duration: Duration) {
        self.count = self.count.saturating_add(1);
        self.total = self.total.saturating_add(duration);
        self.max = self.max.max(duration);
    }
}

/// One named aggregate, as rendered in the build verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricSnapshot {
    pub name: String,
    pub counter: Counter,
}

/// Shared metrics store. Clone the `Arc` into every stage/backend;
/// all clones record into the same aggregates.
#[derive(Debug, Default)]
pub struct Metrics {
    counters: Mutex<BTreeMap<String, Counter>>,
}

impl Metrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Counter>> {
        // Recording must never fail a build: recover a poisoned lock
        // instead of propagating the panic that poisoned it.
        self.counters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Record one event (no duration), e.g. `builds.rpm.ok`.
    pub fn increment(&self, name: &str) {
        self.record(name, Duration::ZERO);
    }

    /// Record one timed observation, e.g. a stage duration measured
    /// elsewhere (worker-reported timestamps).
    pub fn record(&self, name: &str, duration: Duration) {
        self.lock()
            .entry(normalize_name(name))
            .or_default()
            .record(duration);
    }

    /// Time a stage: the returned guard records the wall-clock
    /// duration on drop, so early returns still record.
    pub fn timer(self: &Arc<Self>, name: &str) -> Timer {
        Timer {
            metrics: Arc::clone(self),
            name: name.to_owned(),
            start: Instant::now(),
        }
    }

    /// All aggregates, sorted by name.
    pub fn snapshot(&self) -> Vec<MetricSnapshot> {
        self.lock()
            .iter()
            .map(|(name, counter)| MetricSnapshot {
                name: name.clone(),
                counter: *counter,
            })
            .collect()
    }

    /// Machine-readable verdict lines, one per aggregate:
    /// `metric <name> count=<n> total_ms=<ms> max_ms=<ms>`.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for snapshot in self.snapshot() {
            out.push_str(&format!(
                "metric {} count={} total_ms={} max_ms={}\n",
                snapshot.name,
                snapshot.counter.count,
                snapshot.counter.total.as_millis(),
                snapshot.counter.max.as_millis(),
            ));
        }
        out
    }
}

/// Metric names are dotted ASCII (`builds.rpm.ok`); anything else
/// becomes `_`, empty segments drop, and an empty result is `_`,
/// so a name can never split a verdict line.
fn normalize_name(name: &str) -> String {
    let mapped: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let segments: Vec<&str> = mapped.split('.').filter(|seg| !seg.is_empty()).collect();
    if segments.is_empty() {
        "_".to_owned()
    } else {
        segments.join(".")
    }
}

/// RAII stage timer; records on drop. See [`Metrics::timer`].
#[derive(Debug)]
pub struct Timer {
    metrics: Arc<Metrics>,
    name: String,
    start: Instant,
}

impl Drop for Timer {
    fn drop(&mut self) {
        self.metrics.record(&self.name, self.start.elapsed());
    }
}

/// Stage timer name for a build stage: `stage.init`, `stage.build`, …
pub fn stage_metric(stage: crate::Stage) -> String {
    format!("stage.{}", stage.name())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_aggregate_count_total_and_max() {
        let metrics = Metrics::new();
        metrics.increment("builds.rpm.ok");
        metrics.increment("builds.rpm.ok");
        metrics.record("stage.build", Duration::from_millis(30));
        metrics.record("stage.build", Duration::from_millis(10));
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.len(), 2);
        // Sorted by name.
        assert_eq!(snapshot[0].name, "builds.rpm.ok");
        assert_eq!(snapshot[0].counter.count, 2);
        assert_eq!(snapshot[0].counter.total, Duration::ZERO);
        assert_eq!(snapshot[1].name, "stage.build");
        assert_eq!(snapshot[1].counter.count, 2);
        assert_eq!(snapshot[1].counter.total, Duration::from_millis(40));
        assert_eq!(snapshot[1].counter.max, Duration::from_millis(30));
    }

    #[test]
    fn timer_records_on_drop_including_early_return() {
        let metrics = Metrics::new();
        fn stage(metrics: &Arc<Metrics>) -> Result<(), ()> {
            let _timer = metrics.timer("stage.install");
            Err(())
        }
        assert!(stage(&metrics).is_err());
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].name, "stage.install");
        assert_eq!(snapshot[0].counter.count, 1);
    }

    #[test]
    fn render_is_machine_readable_and_sorted() {
        let metrics = Metrics::new();
        metrics.record("stage.build", Duration::from_millis(5));
        metrics.increment("builds.deb.ok");
        assert_eq!(
            metrics.render(),
            "metric builds.deb.ok count=1 total_ms=0 max_ms=0\n\
             metric stage.build count=1 total_ms=5 max_ms=5\n"
        );
        assert_eq!(Metrics::new().render(), "");
    }

    #[test]
    fn names_outside_the_dotted_contract_are_normalized() {
        let metrics = Metrics::new();
        metrics.increment("builds.demo\nok");
        metrics.increment("builds.demo ok");
        metrics.record("builds.demo\rok", Duration::ZERO);
        drop(metrics.timer("builds.demo\tok"));
        metrics.increment("");
        metrics.increment("..builds..demo_ok.");
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].name, "_");
        assert_eq!(snapshot[1].name, "builds.demo_ok");
        assert_eq!(snapshot[1].counter.count, 5);
        assert_eq!(metrics.render().lines().count(), 2);
    }

    #[test]
    fn stage_metric_names_match_stage_names() {
        assert_eq!(stage_metric(crate::Stage::Init), "stage.init");
        assert_eq!(stage_metric(crate::Stage::Build), "stage.build");
    }
}
