//! Service configuration: one JSON file the deployment owns.
//!
//! The file is re-read between driver chunks, so fleet shape
//! (workers, pools, jobs, publish candidate) changes without a
//! restart. State and transport paths are read once at start:
//! one process owns one state file and one transport root for
//! its whole life, and a changed path in a re-read config is
//! refused rather than silently splitting the deployment.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use buildcrab_scheduler::WorkerSpec;
use serde::{Deserialize, Serialize};

/// Largest config file read; the shape is a few KiB.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

fn default_interval_ms() -> u64 {
    1000
}

fn default_retry_max_attempts() -> u32 {
    3
}

fn default_ttl_seconds() -> u64 {
    3600
}

fn default_spool_mount_path() -> String {
    "/spool".to_owned()
}

fn default_token_path() -> PathBuf {
    PathBuf::from("/var/run/secrets/kubernetes.io/serviceaccount/token")
}

fn default_ca_path() -> PathBuf {
    PathBuf::from("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
}

fn default_namespace_path() -> PathBuf {
    PathBuf::from("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
}

fn default_capabilities_add() -> Vec<String> {
    [
        "SYS_ADMIN",
        "CHOWN",
        "DAC_OVERRIDE",
        "FOWNER",
        "MKNOD",
        "SETGID",
        "SETUID",
    ]
    .iter()
    .map(|capability| (*capability).to_owned())
    .collect()
}

/// Resource quantities for one worker Pod, as Kubernetes
/// quantity strings. Requests equal limits: a build Pod is
/// scheduled at the size it may use, never overcommitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    /// CPU quantity, for example `2` or `500m`.
    #[serde(default = "default_cpu")]
    pub cpu: String,
    /// Memory quantity, for example `4Gi`.
    #[serde(default = "default_memory")]
    pub memory: String,
    /// Ephemeral storage quantity, for example `20Gi`.
    #[serde(default = "default_ephemeral_storage")]
    pub ephemeral_storage: String,
}

fn default_cpu() -> String {
    "2".to_owned()
}

fn default_memory() -> String {
    "4Gi".to_owned()
}

fn default_ephemeral_storage() -> String {
    "20Gi".to_owned()
}

impl Default for Resources {
    fn default() -> Self {
        Self {
            cpu: default_cpu(),
            memory: default_memory(),
            ephemeral_storage: default_ephemeral_storage(),
        }
    }
}

/// One Kubernetes toleration for a worker pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toleration {
    /// Taint key.
    pub key: String,
    /// `Equal` or `Exists`.
    #[serde(default = "default_toleration_operator")]
    pub operator: String,
    /// Taint value for the `Equal` operator.
    #[serde(default)]
    pub value: String,
    /// `NoSchedule`, `PreferNoSchedule`, or `NoExecute`.
    #[serde(default = "default_toleration_effect")]
    pub effect: String,
}

fn default_toleration_operator() -> String {
    "Equal".to_owned()
}

fn default_toleration_effect() -> String {
    "NoSchedule".to_owned()
}

/// One architecture worker pool: `concurrency` worker slots,
/// each assignment becoming one Job whose Pod lands on nodes
/// matching `node_selector` and `tolerations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    /// Pool name; worker ids are `<name>-<slot>`.
    pub name: String,
    /// Build architecture jobs must name to land here, opaque
    /// to the scheduler core (for example `x86_64`).
    pub arch: String,
    /// Worker slots in this pool, at least one.
    pub concurrency: u32,
    /// Capabilities every slot declares.
    #[serde(default)]
    pub capabilities: BTreeSet<String>,
    /// Memory each slot declares to dispatch, MiB.
    pub memory_mib: u64,
    /// Disk each slot declares to dispatch, MiB.
    pub disk_mib: u64,
    /// Worker container image.
    pub image: String,
    /// Build command argv run by the worker mode. `{job}`,
    /// `{worker}`, and `{attempt}` substitute per assignment;
    /// any other brace placeholder is refused.
    pub command: Vec<String>,
    /// Node selector for the arch node pool, for example
    /// `kubernetes.io/arch: amd64`.
    #[serde(default)]
    pub node_selector: BTreeMap<String, String>,
    /// Tolerations for tainted arch node pools.
    #[serde(default)]
    pub tolerations: Vec<Toleration>,
    /// Pod resource requests and limits.
    #[serde(default)]
    pub resources: Resources,
    /// Service account for worker Pods. The token is never
    /// automounted; the account only names the identity.
    #[serde(default)]
    pub service_account: Option<String>,
    /// Seconds a finished Job stays readable.
    #[serde(default = "default_ttl_seconds")]
    pub ttl_seconds_after_finished: u64,
    /// Hard build deadline; the Job is killed past it.
    #[serde(default)]
    pub active_deadline_seconds: Option<u64>,
    /// Linux capabilities added back after dropping all. The
    /// engine runs as root in the Pod and prepares its build
    /// root, which needs mount, chown, device, and uid-drop
    /// capabilities; narrow or widen per deployment.
    #[serde(default = "default_capabilities_add")]
    pub capabilities_add: Vec<String>,
    /// Mount the host cgroup v2 tree writable so the engine
    /// can delegate per-step child cgroups. Off by default:
    /// without delegation the executor contains steps by
    /// process group alone.
    #[serde(default)]
    pub cgroup_delegation: bool,
}

impl Pool {
    /// Worker id for one slot.
    pub fn worker_id(&self, slot: u32) -> String {
        format!("{}-{slot}", self.name)
    }

    /// Whether `worker` is a slot of this pool.
    pub fn owns_worker(&self, worker: &str) -> bool {
        (0..self.concurrency).any(|slot| self.worker_id(slot) == worker)
    }
}

/// Kubernetes API access for creating worker Jobs. The token
/// is re-read per request so projected-token rotation lands
/// without a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kubernetes {
    /// Namespace worker Jobs are created in. Defaults to the
    /// service-account namespace file.
    #[serde(default)]
    pub namespace: Option<String>,
    /// API server base URL. Defaults to
    /// `https://kubernetes.default.svc`.
    #[serde(default)]
    pub api_server: Option<String>,
    /// Bearer token file.
    #[serde(default = "default_token_path")]
    pub token_path: PathBuf,
    /// Cluster CA bundle the API server certificate must
    /// chain to. Ignored only with
    /// `insecure_skip_tls_verify`.
    #[serde(default = "default_ca_path")]
    pub ca_path: PathBuf,
    /// Service-account namespace file.
    #[serde(default = "default_namespace_path")]
    pub namespace_path: PathBuf,
    /// Persistent volume claim holding the transport root,
    /// mounted into every worker Pod.
    pub spool_claim_name: String,
    /// Where the spool claim mounts in worker Pods. The
    /// transport root must live under the same claim at the
    /// matching path in the scheduler Pod.
    #[serde(default = "default_spool_mount_path")]
    pub spool_mount_path: String,
    /// Disable API-server certificate verification, and allow
    /// a plain-HTTP API server. For throwaway test clusters
    /// only; the bearer token rides this connection.
    #[serde(default)]
    pub insecure_skip_tls_verify: bool,
}

impl Kubernetes {
    /// The API server base URL, without a trailing slash.
    pub fn api_server(&self) -> String {
        self.api_server
            .clone()
            .unwrap_or_else(|| "https://kubernetes.default.svc".to_owned())
            .trim_end_matches('/')
            .to_owned()
    }
}

/// The whole service configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Scheduler state file, owned by this process.
    pub state_path: PathBuf,
    /// Directory transport root shared with workers.
    pub transport_root: PathBuf,
    /// Job graph file: a JSON array of job specs, re-read
    /// between chunks; new ids join the graph, known ids are
    /// left as the state recorded them.
    #[serde(default)]
    pub jobs_path: Option<PathBuf>,
    /// Driver cadence between steps, milliseconds.
    #[serde(default = "default_interval_ms")]
    pub interval_ms: u64,
    /// Total attempts per job before terminal failure.
    #[serde(default = "default_retry_max_attempts")]
    pub retry_max_attempts: u32,
    /// Bound the whole run to this many steps, then exit.
    #[serde(default)]
    pub max_steps: Option<u64>,
    /// Exit once every job is terminal and the publish
    /// candidate for the completed graph was judged.
    #[serde(default)]
    pub stop_when_complete: bool,
    /// Static worker fleet for the directory transport:
    /// external workers read assignments and report outcomes
    /// themselves. Mutually exclusive with `kubernetes`.
    #[serde(default)]
    pub workers: Vec<WorkerSpec>,
    /// Architecture worker pools. Requires `kubernetes`:
    /// each assignment becomes one Job.
    #[serde(default)]
    pub pools: Vec<Pool>,
    /// Publish candidate file: one publish set as JSON,
    /// re-read every step.
    #[serde(default)]
    pub publish_candidate_path: Option<PathBuf>,
    /// Directory a publish decision writes the set and its
    /// canonical index into, under
    /// `<project>/<repository>/<arch>/`.
    #[serde(default)]
    pub publish_dir: Option<PathBuf>,
    /// Kubernetes Job creation for the worker pools.
    #[serde(default)]
    pub kubernetes: Option<Kubernetes>,
}

impl Config {
    /// Read and validate the config file at `path`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let metadata = std::fs::metadata(path)
            .map_err(|error| format!("config {}: {error}", path.display()))?;
        if metadata.len() > MAX_CONFIG_BYTES {
            return Err(format!(
                "config {} is {} bytes, over the {MAX_CONFIG_BYTES} bound",
                path.display(),
                metadata.len()
            ));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("config {}: {error}", path.display()))?;
        let config: Config = serde_json::from_str(&text)
            .map_err(|error| format!("config {}: {error}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    /// Refuse inconsistent configuration whole, naming the
    /// field, before any state or transport is touched.
    pub fn validate(&self) -> Result<(), String> {
        if self.interval_ms == 0 || self.interval_ms > 3_600_000 {
            return Err("interval_ms must be between 1 and 3600000".to_owned());
        }
        if self.retry_max_attempts == 0 {
            return Err("retry_max_attempts must be at least 1".to_owned());
        }
        if self.max_steps == Some(0) {
            return Err("max_steps must be at least 1".to_owned());
        }
        match (&self.publish_candidate_path, &self.publish_dir) {
            (Some(_), None) => {
                return Err("publish_candidate_path requires publish_dir".to_owned());
            }
            (None, Some(_)) => {
                return Err("publish_dir requires publish_candidate_path".to_owned());
            }
            _ => {}
        }
        if self.kubernetes.is_some() && !self.workers.is_empty() {
            return Err(
                "workers and kubernetes are mutually exclusive: the fleet is the pools".to_owned(),
            );
        }
        if self.kubernetes.is_none() && !self.pools.is_empty() {
            return Err("pools require kubernetes: a pool assignment becomes a Job".to_owned());
        }
        if self.kubernetes.is_some() && self.pools.is_empty() {
            return Err("kubernetes requires at least one pool".to_owned());
        }
        if self.kubernetes.is_none() && self.workers.is_empty() {
            return Err("no workers and no pools: nothing can take a job".to_owned());
        }
        let mut worker_ids = BTreeSet::new();
        for worker in &self.workers {
            if !worker_ids.insert(&worker.id) {
                return Err(format!("worker {} is named twice", worker.id));
            }
        }
        let mut pool_names = BTreeSet::new();
        for pool in &self.pools {
            validate_pool(pool)?;
            if !pool_names.insert(&pool.name) {
                return Err(format!("pool {} is named twice", pool.name));
            }
        }
        if let Some(kubernetes) = &self.kubernetes {
            if kubernetes.spool_claim_name.trim().is_empty() {
                return Err("kubernetes.spool_claim_name must not be empty".to_owned());
            }
            if !kubernetes.spool_mount_path.starts_with('/') {
                return Err("kubernetes.spool_mount_path must be absolute".to_owned());
            }
            let expected_transport = Path::new(&kubernetes.spool_mount_path).join("transport");
            if self.transport_root != expected_transport {
                return Err(format!(
                    "transport_root must be {} with kubernetes: worker Pods read                      assignments from the spool claim at that path",
                    expected_transport.display()
                ));
            }
            let api_server = kubernetes.api_server();
            if api_server.starts_with("https://") {
                // The normal shape.
            } else if api_server.starts_with("http://") && kubernetes.insecure_skip_tls_verify {
                // Throwaway test cluster, explicitly opted in.
            } else {
                return Err("kubernetes.api_server must be https:// (http:// only with \
                     insecure_skip_tls_verify)"
                    .to_owned());
            }
        }
        Ok(())
    }

    /// The current worker fleet: static workers, or one
    /// worker spec per pool slot.
    pub fn workers(&self) -> Vec<WorkerSpec> {
        if self.pools.is_empty() {
            return self.workers.clone();
        }
        let mut workers = Vec::new();
        for pool in &self.pools {
            for slot in 0..pool.concurrency {
                workers.push(WorkerSpec {
                    id: pool.worker_id(slot),
                    arch: pool.arch.clone(),
                    capabilities: pool.capabilities.clone(),
                    memory_mib: pool.memory_mib,
                    disk_mib: pool.disk_mib,
                    busy: false,
                });
            }
        }
        workers
    }

    /// The pool owning `worker`, when the fleet is pools.
    pub fn pool_for_worker(&self, worker: &str) -> Option<&Pool> {
        self.pools.iter().find(|pool| pool.owns_worker(worker))
    }
}

fn validate_pool(pool: &Pool) -> Result<(), String> {
    let name = &pool.name;
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        || name.starts_with('-')
        || name.ends_with('-')
    {
        return Err(format!(
            "pool name {name:?} must be lowercase alphanumerics and inner dashes"
        ));
    }
    if pool.arch.trim().is_empty() {
        return Err(format!("pool {name}: arch must not be empty"));
    }
    if pool.concurrency == 0 || pool.concurrency > 1024 {
        return Err(format!(
            "pool {name}: concurrency must be between 1 and 1024"
        ));
    }
    if pool.image.trim().is_empty() {
        return Err(format!("pool {name}: image must not be empty"));
    }
    if pool.command.is_empty() || pool.command.iter().any(|arg| arg.is_empty()) {
        return Err(format!(
            "pool {name}: command must be a non-empty argv of non-empty strings"
        ));
    }
    for arg in &pool.command {
        validate_placeholders(name, arg)?;
    }
    for (field, value) in [
        ("cpu", &pool.resources.cpu),
        ("memory", &pool.resources.memory),
        ("ephemeral_storage", &pool.resources.ephemeral_storage),
    ] {
        if value.trim().is_empty() {
            return Err(format!("pool {name}: resources.{field} must not be empty"));
        }
    }
    if pool.active_deadline_seconds == Some(0) {
        return Err(format!(
            "pool {name}: active_deadline_seconds must be at least 1"
        ));
    }
    for toleration in &pool.tolerations {
        if toleration.key.trim().is_empty() {
            return Err(format!("pool {name}: toleration key must not be empty"));
        }
        if !matches!(toleration.operator.as_str(), "Equal" | "Exists") {
            return Err(format!(
                "pool {name}: toleration operator must be Equal or Exists"
            ));
        }
        if !matches!(
            toleration.effect.as_str(),
            "NoSchedule" | "PreferNoSchedule" | "NoExecute"
        ) {
            return Err(format!(
                "pool {name}: toleration effect must be NoSchedule, \
                 PreferNoSchedule, or NoExecute"
            ));
        }
    }
    Ok(())
}

/// Only `{job}`, `{worker}`, and `{attempt}` substitute in a
/// pool command; any other brace shape is refused so a typo
/// fails at config load, not inside a worker Pod.
fn validate_placeholders(pool: &str, arg: &str) -> Result<(), String> {
    let mut rest = arg;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}') else {
            return Err(format!(
                "pool {pool}: command argument {arg:?} has an unclosed brace"
            ));
        };
        let placeholder = &rest[open + 1..open + close];
        if !matches!(placeholder, "job" | "worker" | "attempt") {
            return Err(format!(
                "pool {pool}: command placeholder {{{placeholder}}} is not \
                 {{job}}, {{worker}}, or {{attempt}}"
            ));
        }
        rest = &rest[open + close + 1..];
    }
    if rest.contains('}') {
        return Err(format!(
            "pool {pool}: command argument {arg:?} has an unmatched closing brace"
        ));
    }
    Ok(())
}

/// Substitute the assignment placeholders in one command argv.
pub fn substitute_command(
    command: &[String],
    job: &str,
    worker: &str,
    attempt: u32,
) -> Vec<String> {
    // Single pass: a substituted value that itself spells a
    // placeholder is data, never a second substitution.
    command
        .iter()
        .map(|arg| {
            let mut out = String::with_capacity(arg.len());
            let mut rest = arg.as_str();
            while let Some(open) = rest.find('{') {
                out.push_str(&rest[..open]);
                let tail = &rest[open..];
                if let Some(after) = tail.strip_prefix("{job}") {
                    out.push_str(job);
                    rest = after;
                } else if let Some(after) = tail.strip_prefix("{worker}") {
                    out.push_str(worker);
                    rest = after;
                } else if let Some(after) = tail.strip_prefix("{attempt}") {
                    out.push_str(&attempt.to_string());
                    rest = after;
                } else {
                    // Unreachable for a validated pool; keep the
                    // byte rather than dropping input.
                    out.push('{');
                    rest = &tail[1..];
                }
            }
            out.push_str(rest);
            out
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> Pool {
        serde_json::from_value(serde_json::json!({
            "name": "x86-64",
            "arch": "x86_64",
            "concurrency": 2,
            "memory_mib": 4096,
            "disk_mib": 20480,
            "image": "ghcr.io/geckonia/buildcrab:v0.1.3",
            "command": ["buildcrab", "run", "/spool/jobs/{job}/request.json"]
        }))
        .expect("pool parses")
    }

    fn config(value: serde_json::Value) -> Config {
        serde_json::from_value(value).expect("config parses")
    }

    #[test]
    fn pools_expand_to_worker_slots() {
        let mut cfg = config(serde_json::json!({
            "state_path": "/state/state.json",
            "transport_root": "/spool/transport",
            "pools": [serde_json::to_value(pool()).unwrap()],
            "kubernetes": {"spool_claim_name": "buildcrab-spool"}
        }));
        cfg.validate().expect("valid");
        let workers = cfg.workers();
        assert_eq!(workers.len(), 2);
        assert_eq!(workers[0].id, "x86-64-0");
        assert_eq!(workers[1].arch, "x86_64");
        assert_eq!(cfg.pool_for_worker("x86-64-1").unwrap().name, "x86-64");
        assert!(cfg.pool_for_worker("x86-64-2").is_none());
        cfg.pools[0].command = vec!["run".to_owned(), "{package}".to_owned()];
        assert!(cfg.validate().unwrap_err().contains("{package}"));
    }

    #[test]
    fn fleet_shapes_are_exclusive() {
        let workers_only = config(serde_json::json!({
            "state_path": "s", "transport_root": "t",
            "workers": [{"id": "w1", "arch": "x86_64", "memory_mib": 1, "disk_mib": 1}]
        }));
        workers_only.validate().expect("static fleet");
        let pools_without_kube = config(serde_json::json!({
            "state_path": "s", "transport_root": "t",
            "pools": [serde_json::to_value(pool()).unwrap()]
        }));
        assert!(
            pools_without_kube
                .validate()
                .unwrap_err()
                .contains("pools require kubernetes")
        );
        let empty = config(serde_json::json!({"state_path": "s", "transport_root": "t"}));
        assert!(empty.validate().unwrap_err().contains("nothing can take"));
    }

    #[test]
    fn substitution_is_exact() {
        let command = vec![
            "buildcrab".to_owned(),
            "/spool/{job}/{worker}/{attempt}".to_owned(),
        ];
        assert_eq!(
            substitute_command(&command, "proj/pkg", "x86-64-0", 2),
            vec!["buildcrab", "/spool/proj/pkg/x86-64-0/2"]
        );
    }
}
