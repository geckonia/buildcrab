//! Kubernetes worker Jobs: one Job per assignment.
//!
//! The Job name is a digest of job, worker, and attempt, so
//! re-sending an assignment (a crash between sending and
//! persisting, a lost API response) creates the same Job
//! name and the API answers `AlreadyExists`, which is
//! success when the standing Job carries the same assignment
//! annotations and an error when it does not. The Pod is the
//! isolation boundary: no service-account token, no network
//! (the chart's NetworkPolicy selects these Pods), ephemeral
//! scratch, resource limits equal to requests, and the spool
//! claim as the only shared volume.

#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

use buildcrab_scheduler::AssignmentMessage;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::{Kubernetes, Pool, substitute_command};

/// Label selecting worker Pods, for the NetworkPolicy and
/// operator queries.
pub const WORKER_LABEL: &str = "buildcrab.geckonia.dev/worker";
/// Annotation carrying the assignment job id.
pub const JOB_ANNOTATION: &str = "buildcrab.geckonia.dev/job";
/// Annotation carrying the assignment worker id.
pub const WORKER_ANNOTATION: &str = "buildcrab.geckonia.dev/worker";
/// Annotation carrying the assignment attempt.
pub const ATTEMPT_ANNOTATION: &str = "buildcrab.geckonia.dev/attempt";

/// Deterministic Job name for one assignment delivery.
pub fn job_name(message: &AssignmentMessage) -> String {
    let mut hasher = Sha256::new();
    hasher.update(message.job.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(message.worker.as_bytes());
    hasher.update([0]);
    hasher.update(message.attempt.to_string().as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("buildcrab-{hex}")
}

/// The batch/v1 Job manifest for one assignment on one pool.
pub fn job_manifest(kubernetes: &Kubernetes, pool: &Pool, message: &AssignmentMessage) -> Value {
    let command = substitute_command(
        &pool.command,
        message.job.as_str(),
        &message.worker,
        message.attempt,
    );
    let mut worker_argv: Vec<String> = vec![
        "/usr/local/bin/buildcrab-scheduler".to_owned(),
        "worker".to_owned(),
        "--transport-root".to_owned(),
        format!(
            "{}/transport",
            kubernetes.spool_mount_path.trim_end_matches('/')
        ),
        "--worker".to_owned(),
        message.worker.clone(),
        "--job".to_owned(),
        message.job.as_str().to_owned(),
        "--attempt".to_owned(),
        message.attempt.to_string(),
        "--".to_owned(),
    ];
    worker_argv.extend(command);

    let resources = json!({
        "requests": {
            "cpu": pool.resources.cpu,
            "memory": pool.resources.memory,
            "ephemeral-storage": pool.resources.ephemeral_storage,
        },
        "limits": {
            "cpu": pool.resources.cpu,
            "memory": pool.resources.memory,
            "ephemeral-storage": pool.resources.ephemeral_storage,
        },
    });

    let mut volumes = vec![
        json!({
            "name": "spool",
            "persistentVolumeClaim": {"claimName": kubernetes.spool_claim_name},
        }),
        json!({
            "name": "scratch",
            "emptyDir": {"sizeLimit": pool.resources.ephemeral_storage},
        }),
        json!({"name": "tmp", "emptyDir": {}}),
    ];
    let mut volume_mounts = vec![
        json!({"name": "spool", "mountPath": kubernetes.spool_mount_path}),
        json!({"name": "scratch", "mountPath": "/scratch"}),
        json!({"name": "tmp", "mountPath": "/tmp"}),
    ];
    if pool.cgroup_delegation {
        volumes.push(json!({
            "name": "cgroup",
            "hostPath": {"path": "/sys/fs/cgroup", "type": "Directory"},
        }));
        volume_mounts.push(json!({"name": "cgroup", "mountPath": "/sys/fs/cgroup"}));
    }

    let mut pod_spec = json!({
        "restartPolicy": "Never",
        "automountServiceAccountToken": false,
        "nodeSelector": pool.node_selector,
        "tolerations": pool.tolerations.iter().map(|toleration| json!({
            "key": toleration.key,
            "operator": toleration.operator,
            "value": toleration.value,
            "effect": toleration.effect,
        })).collect::<Vec<_>>(),
        "securityContext": {
            "runAsUser": 0,
            "runAsGroup": 0,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [{
            "name": "worker",
            "image": pool.image,
            "command": worker_argv,
            "workingDir": "/scratch",
            "env": [
                {"name": "BUILDCRAB_JOB", "value": message.job.as_str()},
                {"name": "BUILDCRAB_WORKER", "value": message.worker},
                {"name": "BUILDCRAB_ATTEMPT", "value": message.attempt.to_string()},
                {"name": "HOME", "value": "/scratch"},
            ],
            "resources": resources,
            "securityContext": {
                "runAsUser": 0,
                "runAsGroup": 0,
                "allowPrivilegeEscalation": false,
                "readOnlyRootFilesystem": true,
                "capabilities": {
                    "drop": ["ALL"],
                    "add": pool.capabilities_add,
                },
            },
            "volumeMounts": volume_mounts,
        }],
        "volumes": volumes,
    });
    if let Some(service_account) = &pool.service_account {
        pod_spec["serviceAccountName"] = json!(service_account);
    }

    let mut job_spec = json!({
        "backoffLimit": 0,
        "completions": 1,
        "parallelism": 1,
        "ttlSecondsAfterFinished": pool.ttl_seconds_after_finished,
        "template": {
            "metadata": {
                "labels": {
                    "app.kubernetes.io/name": "buildcrab-worker",
                    "app.kubernetes.io/component": "worker",
                    WORKER_LABEL: "true",
                    "buildcrab.geckonia.dev/pool": pool.name,
                    "buildcrab.geckonia.dev/arch": pool.arch,
                },
                "annotations": {
                    JOB_ANNOTATION: message.job.as_str(),
                    WORKER_ANNOTATION: message.worker,
                    ATTEMPT_ANNOTATION: message.attempt.to_string(),
                },
            },
            "spec": pod_spec,
        },
    });
    if let Some(deadline) = pool.active_deadline_seconds {
        job_spec["activeDeadlineSeconds"] = json!(deadline);
    }

    json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job_name(message),
            "labels": {
                "app.kubernetes.io/name": "buildcrab-worker",
                "app.kubernetes.io/component": "worker",
                WORKER_LABEL: "true",
                "buildcrab.geckonia.dev/pool": pool.name,
                "buildcrab.geckonia.dev/arch": pool.arch,
            },
            "annotations": {
                JOB_ANNOTATION: message.job.as_str(),
                WORKER_ANNOTATION: message.worker,
                ATTEMPT_ANNOTATION: message.attempt.to_string(),
            },
        },
        "spec": job_spec,
    })
}

/// Creating worker Jobs, abstracted so the transport wrapper
/// is testable without a cluster.
pub trait JobCreator {
    /// Create the Job, or succeed when the same assignment's
    /// Job already stands.
    fn create_job(&mut self, manifest: &Value, message: &AssignmentMessage) -> Result<(), String>;
}

/// The in-cluster API client: bearer token from the projected
/// service-account file, server certificate chained to the
/// cluster CA bundle. Unix-only; the deployment target is
/// Linux, and the TLS provider compiles C a Windows
/// check-only cross build cannot.
#[cfg(unix)]
pub struct ApiJobCreator {
    agent: ureq::Agent,
    api_server: String,
    namespace: String,
    token_path: std::path::PathBuf,
}

#[cfg(unix)]
impl ApiJobCreator {
    /// Build the client from the kubernetes config section.
    /// The namespace defaults to the service-account
    /// namespace file, read once here.
    pub fn new(kubernetes: &Kubernetes) -> Result<Self, String> {
        let namespace = match &kubernetes.namespace {
            Some(namespace) => namespace.clone(),
            None => std::fs::read_to_string(&kubernetes.namespace_path)
                .map_err(|error| {
                    format!(
                        "kubernetes namespace file {}: {error}",
                        kubernetes.namespace_path.display()
                    )
                })?
                .trim()
                .to_owned(),
        };
        if namespace.is_empty()
            || namespace.len() > 63
            || !namespace
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            || namespace.starts_with('-')
            || namespace.ends_with('-')
        {
            return Err(format!(
                "kubernetes namespace {namespace:?} must be a DNS label"
            ));
        }
        let mut tls = ureq::tls::TlsConfig::builder();
        if kubernetes.insecure_skip_tls_verify {
            tls = tls.disable_verification(true);
        } else {
            let ca_pem = std::fs::read(&kubernetes.ca_path).map_err(|error| {
                format!(
                    "kubernetes CA file {}: {error}",
                    kubernetes.ca_path.display()
                )
            })?;
            let ca = ureq::tls::Certificate::from_pem(&ca_pem)
                .map_err(|error| format!("kubernetes CA file: {error}"))?
                .to_owned();
            tls = tls.root_certs(ureq::tls::RootCerts::Specific(Arc::new(vec![ca])));
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls.build())
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .into();
        Ok(Self {
            agent,
            api_server: kubernetes.api_server(),
            namespace,
            token_path: kubernetes.token_path.clone(),
        })
    }

    fn token(&self) -> Result<String, String> {
        let token = std::fs::read_to_string(&self.token_path).map_err(|error| {
            format!(
                "kubernetes token file {}: {error}",
                self.token_path.display()
            )
        })?;
        let token = token.trim().to_owned();
        if token.is_empty() {
            return Err("kubernetes token file is empty".to_owned());
        }
        Ok(token)
    }

    fn jobs_url(&self) -> String {
        format!(
            "{}/apis/batch/v1/namespaces/{}/jobs",
            self.api_server, self.namespace
        )
    }
}

#[cfg(unix)]
impl JobCreator for ApiJobCreator {
    fn create_job(&mut self, manifest: &Value, message: &AssignmentMessage) -> Result<(), String> {
        let token = self.token()?;
        let mut response = self
            .agent
            .post(&self.jobs_url())
            .header("Authorization", &format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .send(
                serde_json::to_string(manifest)
                    .map_err(|error| error.to_string())?
                    .as_str(),
            )
            .map_err(|error| format!("kubernetes create Job: {error}"))?;
        let status = response.status().as_u16();
        if status == 201 || status == 200 {
            return Ok(());
        }
        if status == 409 {
            // The deterministic name already stands. It is
            // this assignment's Job only when its annotations
            // say so; anything else is a name collision the
            // operator must see.
            let name = job_name(message);
            let mut existing = self
                .agent
                .get(&format!("{}/{name}", self.jobs_url()))
                .header("Authorization", &format!("Bearer {token}"))
                .call()
                .map_err(|error| format!("kubernetes read Job {name}: {error}"))?;
            if existing.status().as_u16() != 200 {
                return Err(format!(
                    "kubernetes Job {name} already exists but reading it answered {}",
                    existing.status().as_u16()
                ));
            }
            let text = existing
                .body_mut()
                .read_to_string()
                .map_err(|error| format!("kubernetes read Job {name}: {error}"))?;
            let body: Value = serde_json::from_str(&text)
                .map_err(|error| format!("kubernetes read Job {name}: {error}"))?;
            let annotations = &body["metadata"]["annotations"];
            let matches = annotations[JOB_ANNOTATION].as_str() == Some(message.job.as_str())
                && annotations[WORKER_ANNOTATION].as_str() == Some(message.worker.as_str())
                && annotations[ATTEMPT_ANNOTATION].as_str()
                    == Some(message.attempt.to_string().as_str());
            if matches {
                return Ok(());
            }
            return Err(format!(
                "kubernetes Job {name} already exists for a different assignment"
            ));
        }
        let body = response
            .body_mut()
            .read_to_string()
            .unwrap_or_else(|_| "<unreadable body>".to_owned());
        Err(format!(
            "kubernetes create Job answered {status}: {}",
            body.chars().take(512).collect::<String>()
        ))
    }
}

/// Non-Unix stub: pool fleets refuse at startup, naming the
/// bound, instead of silently never creating a Job.
#[cfg(not(unix))]
pub struct ApiJobCreator;

#[cfg(not(unix))]
impl ApiJobCreator {
    /// Refuse: Kubernetes Job creation is Unix-only.
    pub fn new(_kubernetes: &Kubernetes) -> Result<Self, String> {
        Err("kubernetes Job creation is Unix-only; use the static worker fleet".to_owned())
    }
}

#[cfg(not(unix))]
impl JobCreator for ApiJobCreator {
    fn create_job(
        &mut self,
        _manifest: &Value,
        _message: &AssignmentMessage,
    ) -> Result<(), String> {
        Err("kubernetes Job creation is Unix-only".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use buildcrab_scheduler::JobId;

    fn message() -> AssignmentMessage {
        AssignmentMessage {
            job: JobId::new("openSUSE:Factory/hello/x86_64").unwrap(),
            worker: "x86-64-0".to_owned(),
            attempt: 2,
        }
    }

    fn config() -> Config {
        serde_json::from_value(json!({
            "state_path": "/spool/state.json",
            "transport_root": "/spool/transport",
            "pools": [{
                "name": "x86-64",
                "arch": "x86_64",
                "concurrency": 4,
                "memory_mib": 4096,
                "disk_mib": 20480,
                "image": "ghcr.io/geckonia/buildcrab:v0.1.3",
                "command": ["buildcrab", "run", "/spool/jobs/{job}/request.json",
                            "/spool/jobs/{job}/verdict.json"],
                "node_selector": {"kubernetes.io/arch": "amd64"},
                "active_deadline_seconds": 7200
            }],
            "kubernetes": {"spool_claim_name": "buildcrab-spool"}
        }))
        .expect("config parses")
    }

    #[test]
    fn job_name_is_deterministic_and_assignment_scoped() {
        assert_eq!(job_name(&message()), job_name(&message()));
        let mut other = message();
        other.attempt = 3;
        assert_ne!(job_name(&message()), job_name(&other));
        assert!(job_name(&message()).starts_with("buildcrab-"));
    }

    #[test]
    fn manifest_is_one_isolated_pod_per_build() {
        let config = config();
        let kubernetes = config.kubernetes.as_ref().unwrap();
        let pool = &config.pools[0];
        let manifest = job_manifest(kubernetes, pool, &message());
        assert_eq!(manifest["kind"], "Job");
        assert_eq!(manifest["spec"]["backoffLimit"], 0);
        assert_eq!(manifest["spec"]["activeDeadlineSeconds"], 7200);
        let pod = &manifest["spec"]["template"]["spec"];
        assert_eq!(pod["restartPolicy"], "Never");
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert_eq!(pod["nodeSelector"]["kubernetes.io/arch"], "amd64");
        let container = &pod["containers"][0];
        assert_eq!(
            container["resources"]["limits"]["memory"],
            container["resources"]["requests"]["memory"]
        );
        assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(
            container["securityContext"]["capabilities"]["drop"][0],
            "ALL"
        );
        let argv: Vec<&str> = container["command"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg.as_str().unwrap())
            .collect();
        assert!(argv.contains(&"worker"));
        assert!(argv.contains(&"/spool/jobs/openSUSE:Factory/hello/x86_64/request.json"));
        let volumes = pod["volumes"].as_array().unwrap();
        assert!(volumes.iter().any(|volume| volume["name"] == "spool"
            && volume["persistentVolumeClaim"]["claimName"] == "buildcrab-spool"));
        assert!(
            volumes
                .iter()
                .any(|volume| volume["name"] == "scratch"
                    && volume["emptyDir"]["sizeLimit"] == "20Gi")
        );
    }
}
