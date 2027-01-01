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

use std::collections::{BTreeMap, BTreeSet};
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
    /// Original name to aggregate. Rendered names are
    /// derived from the original at snapshot time, so
    /// distinct names never merge and recording order
    /// never decides who owns a rendered name.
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
        let mut counters = self.lock();
        // The common update allocates nothing: the stored
        // original name is the lookup key.
        if let Some(counter) = counters.get_mut(name) {
            counter.record(duration);
            return;
        }
        counters
            .entry(name.to_owned())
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

    /// All aggregates, sorted by rendered name. A name
    /// already in canonical identifier form renders as
    /// itself; any other spelling renders as its
    /// normalized form plus a suffix derived from the
    /// original spelling, so colliding spellings stay
    /// distinct, stable across recording order, and
    /// inside the verdict identifier rules.
    pub fn snapshot(&self) -> Vec<MetricSnapshot> {
        let counters = self.lock();
        let mut entries: Vec<(&str, String, Counter)> = counters
            .iter()
            .map(|(original, counter)| (original.as_str(), rendered_name(original), *counter))
            .collect();
        // Canonical spellings claim their own name first;
        // a derived name that collides with a claimed one
        // (a literal recording of the derived spelling, or
        // a hash collision) takes a further suffix. The
        // claim order is a function of the recorded set,
        // never of recording order.
        entries.sort_by(|a, b| (a.0 != a.1).cmp(&(b.0 != b.1)).then_with(|| a.0.cmp(b.0)));
        let mut claimed = BTreeSet::new();
        let mut snapshot: Vec<MetricSnapshot> = entries
            .into_iter()
            .map(|(original, candidate, counter)| MetricSnapshot {
                name: claim_name(&candidate, original, &mut claimed),
                counter,
            })
            .collect();
        snapshot.sort_by(|a, b| a.name.cmp(&b.name));
        snapshot
    }

    /// Machine-readable verdict lines, one per aggregate:
    /// `metric <name> count=<n> total_ms=<ms> max_ms=<ms>
    /// total_us=<us> max_us=<us>`. The microsecond fields
    /// keep a sub-millisecond stage distinct from a pure
    /// event counter; the millisecond fields stay for
    /// scrapers already reading them.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for snapshot in self.snapshot() {
            out.push_str(&format!(
                "metric {} count={} total_ms={} max_ms={} total_us={} max_us={}\n",
                snapshot.name,
                snapshot.counter.count,
                snapshot.counter.total.as_millis(),
                snapshot.counter.max.as_millis(),
                snapshot.counter.total.as_micros(),
                snapshot.counter.max.as_micros(),
            ));
        }
        out
    }
}

/// The rendered name for one original spelling: itself
/// when it already satisfies the verdict identifier
/// rules, otherwise its normalized form carrying a
/// suffix hashed from the original spelling. The suffix
/// keeps distinct spellings that normalize alike apart
/// without depending on which recorded first, and the
/// result always satisfies the identifier and length
/// rules, so no aggregate is dropped at the verdict
/// boundary.
fn rendered_name(original: &str) -> String {
    let normalized = normalize_name(original);
    if original == normalized && normalized.len() <= crate::contract::MAX_IDENTIFIER_LEN {
        normalized
    } else {
        append_suffix(&normalized, &format!(".x{:016x}", name_hash(original)))
    }
}

/// Claim `candidate` in `claimed`, deriving a further
/// suffixed name when it is taken. Every derived form
/// stays inside the identifier and length rules.
fn claim_name(candidate: &str, original: &str, claimed: &mut BTreeSet<String>) -> String {
    if claimed.insert(candidate.to_owned()) {
        return candidate.to_owned();
    }
    let hashed = append_suffix(candidate, &format!(".x{:016x}", name_hash(original)));
    if claimed.insert(hashed.clone()) {
        return hashed;
    }
    let mut suffix = 2usize;
    loop {
        let numbered = append_suffix(candidate, &format!(".{suffix}"));
        if claimed.insert(numbered.clone()) {
            return numbered;
        }
        suffix += 1;
    }
}

/// Append `suffix` to `base`, truncating `base` so the
/// result fits the identifier length bound and never
/// leaves a separator against the suffix. `base` is
/// ASCII by construction (see [`normalize_name`]).
fn append_suffix(base: &str, suffix: &str) -> String {
    let keep = crate::contract::MAX_IDENTIFIER_LEN
        .saturating_sub(suffix.len())
        .min(base.len());
    let mut name = base[..keep]
        .trim_end_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_owned();
    name.push_str(suffix);
    name
}

/// FNV-1a over the original spelling: a stable suffix
/// source across runs and releases, unlike a randomly
/// keyed hasher.
fn name_hash(name: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in name.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Metric names are dotted ASCII (`builds.rpm.ok`).
/// Normalization maps anything outside ASCII
/// alphanumeric, `.`, `_`, and `-` to `_`, collapses
/// separator runs, and drops empty segments, so the
/// result starts and ends alphanumeric with no adjacent
/// separators; a name with no alphanumeric segment
/// normalizes to `metric`. A canonical name normalizes
/// to itself.
fn normalize_name(name: &str) -> String {
    let mut segments: Vec<String> = Vec::new();
    for segment in name.split('.') {
        let mut cleaned = String::new();
        for c in segment.chars() {
            if c.is_ascii_alphanumeric() {
                cleaned.push(c);
            } else if !cleaned.is_empty()
                && cleaned
                    .chars()
                    .last()
                    .is_some_and(|last| last.is_ascii_alphanumeric())
            {
                cleaned.push(if c == '-' { '-' } else { '_' });
            }
        }
        let cleaned = cleaned
            .trim_end_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_owned();
        if !cleaned.is_empty() {
            segments.push(cleaned);
        }
    }
    if segments.is_empty() {
        "metric".to_owned()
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
        metrics.record("stage.fast", Duration::from_micros(250));
        assert_eq!(
            metrics.render(),
            "metric builds.deb.ok count=1 total_ms=0 max_ms=0 total_us=0 max_us=0\n\
             metric stage.build count=1 total_ms=5 max_ms=5 total_us=5000 max_us=5000\n\
             metric stage.fast count=1 total_ms=0 max_ms=0 total_us=250 max_us=250\n"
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
        // Distinct spellings that normalize alike keep
        // separate aggregates; the same spelling reuses its
        // own aggregate.
        metrics.increment("builds.demo ok");
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.len(), 6);
        // Every rendered name satisfies the verdict counter
        // identifier rules, so none is dropped at that
        // boundary.
        for entry in &snapshot {
            assert!(
                crate::contract::MetricCounter::new(entry.name.clone(), entry.counter.count, 0, 0,)
                    .is_ok(),
                "{entry:?}"
            );
        }
        let mut counts: Vec<u64> = snapshot.iter().map(|entry| entry.counter.count).collect();
        counts.sort_unstable();
        assert_eq!(counts, [1, 1, 1, 1, 1, 2]);
        // No producer recorded the canonical spelling, so
        // no aggregate claims it; each variant carries its
        // own derived suffix.
        let demo: Vec<&str> = snapshot
            .iter()
            .map(|entry| entry.name.as_str())
            .filter(|name| name.starts_with("builds.demo_ok"))
            .collect();
        assert_eq!(demo.len(), 5);
        assert!(
            demo.iter().all(|name| name.starts_with("builds.demo_ok.x")),
            "{demo:?}"
        );
        assert!(
            snapshot
                .iter()
                .any(|entry| entry.name.starts_with("metric.x")),
            "{snapshot:?}"
        );
        assert_eq!(metrics.render().lines().count(), 6);
    }

    #[test]
    fn colliding_names_are_stable_regardless_of_recording_order() {
        let long_a = format!("builds.{}.ok", "a".repeat(200));
        let long_b = format!("builds.{}.ok", "b".repeat(200));
        let entries: Vec<(&str, u64)> = vec![
            ("builds.demo_ok", 3),
            ("builds.demo ok", 2),
            ("builds.demo\nok", 1),
            ("", 1),
            ("___", 1),
            (long_a.as_str(), 1),
            (long_b.as_str(), 2),
        ];
        let build = |order: &[(&str, u64)]| {
            let metrics = Metrics::new();
            for (name, count) in order {
                for _ in 0..*count {
                    metrics.increment(name);
                }
            }
            metrics.snapshot()
        };
        let forward = build(&entries);
        let mut reversed = entries.clone();
        reversed.reverse();
        assert_eq!(forward, build(&reversed));
        // The canonical spelling owns the unsuffixed name
        // in either order; every other aggregate is a
        // bounded identifier distinct from the rest.
        assert_eq!(forward.len(), entries.len());
        let canonical = forward
            .iter()
            .find(|entry| entry.name == "builds.demo_ok")
            .unwrap();
        assert_eq!(canonical.counter.count, 3);
        for entry in &forward {
            assert!(entry.name.len() <= 128, "{entry:?}");
            assert!(
                crate::contract::MetricCounter::new(entry.name.clone(), entry.counter.count, 0, 0,)
                    .is_ok(),
                "{entry:?}"
            );
        }
    }

    #[test]
    fn a_literal_name_matching_a_derived_name_stays_distinct() {
        // Derive the variant name first, then record it as
        // a literal canonical name beside the variant, in
        // both orders: the literal keeps its spelling and
        // the variant moves, deterministically.
        let probe = Metrics::new();
        probe.increment("builds.demo ok");
        let derived = probe.snapshot()[0].name.clone();
        let build = |variant_first: bool| {
            let metrics = Metrics::new();
            if variant_first {
                metrics.increment("builds.demo ok");
                metrics.increment("builds.demo ok");
                metrics.increment(&derived);
            } else {
                metrics.increment(&derived);
                metrics.increment("builds.demo ok");
                metrics.increment("builds.demo ok");
            }
            metrics.snapshot()
        };
        let forward = build(true);
        assert_eq!(forward, build(false));
        assert_eq!(forward.len(), 2);
        let literal = forward.iter().find(|entry| entry.name == derived).unwrap();
        assert_eq!(literal.counter.count, 1);
        let variant = forward.iter().find(|entry| entry.name != derived).unwrap();
        assert_eq!(variant.counter.count, 2);
        assert!(
            crate::contract::MetricCounter::new(variant.name.clone(), 2, 0, 0).is_ok(),
            "{variant:?}"
        );
    }

    #[test]
    fn derived_names_carry_the_stable_hash_suffix() {
        // The suffix is a wire contract: scrapers key on
        // the rendered name, so the hash of the original
        // spelling must not drift. A doubled separator
        // collapses to one in the normalized form.
        let metrics = Metrics::new();
        metrics.increment("builds.demo ok");
        metrics.increment("builds.demo  ok");
        let names: Vec<String> = metrics
            .snapshot()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(
            names,
            [
                "builds.demo_ok.xe97c684e21666b09",
                "builds.demo_ok.xf1105dc18184068f",
            ]
        );
    }

    #[test]
    fn numbered_suffix_skips_every_claimed_name() {
        // Claim the variant's derived name, its hashed
        // fallback, and the first two numbered fallbacks
        // with literal recordings: the variant then takes
        // the next numbered suffix, in either recording
        // order.
        let probe = Metrics::new();
        probe.increment("builds.demo ok");
        let derived = probe.snapshot()[0].name.clone();
        let probe = Metrics::new();
        probe.increment("builds.demo ok");
        probe.increment("builds.demo ok");
        probe.increment(&derived);
        let hashed = probe
            .snapshot()
            .into_iter()
            .find(|entry| entry.counter.count == 2)
            .unwrap()
            .name;
        let literals = [
            derived.clone(),
            hashed,
            format!("{derived}.2"),
            format!("{derived}.3"),
        ];
        let build = |variant_first: bool| {
            let metrics = Metrics::new();
            let record_variant = |metrics: &Metrics| {
                metrics.increment("builds.demo ok");
                metrics.increment("builds.demo ok");
            };
            if variant_first {
                record_variant(&metrics);
            }
            for literal in &literals {
                metrics.increment(literal);
            }
            if !variant_first {
                record_variant(&metrics);
            }
            metrics.snapshot()
        };
        let forward = build(true);
        assert_eq!(forward, build(false));
        assert_eq!(forward.len(), literals.len() + 1);
        let variant = forward
            .iter()
            .find(|entry| entry.counter.count == 2)
            .unwrap();
        assert_eq!(variant.name, format!("{derived}.4"));
        for literal in &literals {
            let entry = forward.iter().find(|entry| &entry.name == literal).unwrap();
            assert_eq!(entry.counter.count, 1, "{entry:?}");
        }
    }

    #[test]
    fn stage_metric_names_match_stage_names() {
        assert_eq!(stage_metric(crate::Stage::Init), "stage.init");
        assert_eq!(stage_metric(crate::Stage::Build), "stage.build");
    }
}
