//! The scheduler service binary.
//!
//! `serve` runs the service loop over the file deployment:
//! state file, directory transport, jobs and publish
//! candidate re-read from files between steps, and either a
//! static worker fleet reading the transport directory or
//! architecture pools where each assignment becomes one
//! Kubernetes Job. `worker` is the Pod side: it takes the
//! assignment named for its worker slot, runs the build
//! command, and reports the outcome through the same
//! directory protocol. See `docs/deployment.md`.

mod config;
mod kube;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use buildcrab_scheduler::{
    AssignmentMessage, DirectoryWorkerTransport, DriverConfig, DriverHooks, DriverReport,
    FileStateStore, IntakeResult, JobOutcome, JobSpec, OutcomeReport, PublishDiff, PublishSet,
    RetryPolicy, ServiceDriver, ServiceLoop, ServiceState, StopFlag, SystemClock, ThreadSleeper,
    WorkerDirectory, WorkerSpec, WorkerTransport,
};
use clap::{Parser, Subcommand};

use config::Config;
use kube::{ApiJobCreator, JobCreator, job_manifest};

#[derive(Debug, Parser)]
#[command(
    name = "buildcrab-scheduler",
    version,
    about = "Scheduler and publisher service for buildcrab"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the scheduler service loop from a JSON config file.
    Serve {
        /// Config file path. Re-read between steps; state and
        /// transport paths, retry policy, and the kubernetes
        /// section are fixed at start.
        #[arg(long)]
        config: PathBuf,
    },
    /// Run one assignment as a worker: execute the build
    /// command and report its outcome.
    Worker {
        /// Directory transport root shared with the scheduler.
        #[arg(long)]
        transport_root: PathBuf,
        /// Worker slot id this process serves.
        #[arg(long)]
        worker: String,
        /// Job id of the assignment to run. Without it the
        /// worker must hold exactly one assignment.
        #[arg(long)]
        job: Option<String>,
        /// Attempt number of the assignment to run.
        #[arg(long)]
        attempt: Option<u32>,
        /// Build command argv, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Serve { config } => serve(&config),
        Command::Worker {
            transport_root,
            worker,
            job,
            attempt,
            command,
        } => run_worker(&transport_root, &worker, job.as_deref(), attempt, &command),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("buildcrab-scheduler: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The directory transport plus, for pool fleets, one
/// Kubernetes Job per assignment. The assignment file lands
/// first, so a Pod never starts before its assignment is
/// readable; a Job creation failure leaves the file standing
/// and the loop re-sends the same attempt, which re-creates
/// the same deterministic Job name.
struct FleetTransport {
    inner: DirectoryWorkerTransport,
    shared: Arc<RwLock<Config>>,
    creator: Option<ApiJobCreator>,
}

impl WorkerTransport for FleetTransport {
    type Error = String;

    fn send_assignment(&mut self, message: &AssignmentMessage) -> Result<(), String> {
        self.inner
            .send_assignment(message)
            .map_err(|error| error.to_string())?;
        let Some(creator) = &mut self.creator else {
            return Ok(());
        };
        let config = self
            .shared
            .read()
            .map_err(|_| "config lock poisoned".to_owned())?
            .clone();
        let kubernetes = config
            .kubernetes
            .as_ref()
            .ok_or_else(|| "kubernetes config vanished".to_owned())?;
        let pool = config
            .pool_for_worker(&message.worker)
            .ok_or_else(|| format!("worker {} belongs to no configured pool", message.worker))?;
        let manifest = job_manifest(kubernetes, pool, message);
        creator.create_job(&manifest, message)
    }

    fn poll_outcomes(&mut self) -> Result<Vec<OutcomeReport>, String> {
        self.inner
            .poll_outcomes()
            .map_err(|error| error.to_string())
    }

    fn acknowledge_outcomes(&mut self, results: &[IntakeResult]) -> Result<(), String> {
        self.inner
            .acknowledge_outcomes(results)
            .map_err(|error| error.to_string())
    }
}

/// Driver hooks over the shared, reloadable config.
struct Hooks {
    shared: Arc<RwLock<Config>>,
}

impl Hooks {
    fn config(&self) -> Result<Config, String> {
        self.shared
            .read()
            .map(|config| config.clone())
            .map_err(|_| "config lock poisoned".to_owned())
    }
}

impl DriverHooks for Hooks {
    type Error = String;

    fn workers(&mut self, _state: &ServiceState) -> Result<Vec<WorkerSpec>, String> {
        Ok(self.config()?.workers())
    }

    fn publish_candidate(&mut self, _state: &ServiceState) -> Result<Option<PublishSet>, String> {
        let config = self.config()?;
        let Some(path) = &config.publish_candidate_path else {
            return Ok(None);
        };
        // An absent candidate file is "nothing to publish
        // yet"; a present malformed one is an operator error
        // the step must not judge past.
        let text = match read_bounded(path, "publish candidate")? {
            Some(text) => text,
            None => return Ok(None),
        };
        let set: PublishSet = serde_json::from_str(&text)
            .map_err(|error| format!("publish candidate {}: {error}", path.display()))?;
        set.validate().map_err(|error| error.to_string())?;
        Ok(Some(set))
    }

    fn publish(&mut self, set: &PublishSet, _diff: &PublishDiff) -> Result<(), String> {
        let config = self.config()?;
        let publish_dir = config
            .publish_dir
            .as_ref()
            .ok_or_else(|| "publish decision without publish_dir".to_owned())?;
        let target = publish_dir
            .join(&set.project)
            .join(&set.repository)
            .join(&set.arch);
        std::fs::create_dir_all(&target)
            .map_err(|error| format!("publish {}: {error}", target.display()))?;
        let index = set.canonical_index().map_err(|error| error.to_string())?;
        write_atomically(&target.join("index.txt"), index.as_bytes())?;
        let rendered = serde_json::to_string_pretty(set)
            .map_err(|error| format!("publish set render: {error}"))?;
        write_atomically(&target.join("set.json"), rendered.as_bytes())?;
        eprintln!(
            "buildcrab-scheduler: published {}/{}/{} ({} artifacts)",
            set.project,
            set.repository,
            set.arch,
            set.artifacts.len()
        );
        Ok(())
    }
}

/// Write `bytes` to `path` by temporary file and rename, so
/// a reader never sees a torn publish and republishing the
/// same set converges on the same bytes.
fn write_atomically(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    // Create-new under a process-unique name: a pre-planted
    // symlink at a predictable path must not redirect the
    // publish write.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let temporary = parent.join(format!(
        ".tmp-{}-{nonce}-{}",
        std::process::id(),
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| format!("publish {}: {error}", temporary.display()))?;
        file.write_all(bytes)
            .map_err(|error| format!("publish {}: {error}", temporary.display()))?;
    }
    std::fs::rename(&temporary, path)
        .map_err(|error| format!("publish {}: {error}", path.display()))
}

/// Read an operator file with a size bound: absent means
/// none yet, over the bound is named, never truncated into
/// a parse of a prefix.
fn read_bounded(path: &std::path::Path, what: &str) -> Result<Option<String>, String> {
    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.len() > MAX_BYTES => {
            return Err(format!(
                "{what} {} is {} bytes, over the {MAX_BYTES} bound",
                path.display(),
                metadata.len()
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{what} {}: {error}", path.display())),
    }
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{what} {}: {error}", path.display())),
    }
}

/// Jobs from the jobs file: absent file means none yet, a
/// malformed file is named and retried next chunk.
fn read_jobs(config: &Config) -> Result<Vec<JobSpec>, String> {
    let Some(path) = &config.jobs_path else {
        return Ok(Vec::new());
    };
    let Some(text) = read_bounded(path, "jobs")? else {
        return Ok(Vec::new());
    };
    serde_json::from_str(&text).map_err(|error| format!("jobs {}: {error}", path.display()))
}

/// A re-read config may change fleet shape, jobs, cadence,
/// and publish paths. The deployment identity — state file,
/// transport root, retry policy, kubernetes section — is
/// fixed at start; changing it is refused and the last good
/// config keeps serving.
fn check_reload(start: &Config, next: &Config) -> Result<(), String> {
    if next.state_path != start.state_path {
        return Err("state_path changed; restart to move state".to_owned());
    }
    if next.transport_root != start.transport_root {
        return Err("transport_root changed; restart to move the transport".to_owned());
    }
    if next.retry_max_attempts != start.retry_max_attempts {
        return Err("retry_max_attempts changed; restart to change the retry policy".to_owned());
    }
    if next.kubernetes != start.kubernetes {
        return Err("kubernetes section changed; restart to change API access".to_owned());
    }
    Ok(())
}

fn serve(config_path: &std::path::Path) -> Result<(), String> {
    let start = Config::load(config_path)?;
    let shared = Arc::new(RwLock::new(start.clone()));
    let creator = match &start.kubernetes {
        Some(kubernetes) => Some(ApiJobCreator::new(kubernetes)?),
        None => None,
    };
    let transport = FleetTransport {
        inner: DirectoryWorkerTransport::open(&start.transport_root)
            .map_err(|error| error.to_string())?,
        shared: Arc::clone(&shared),
        creator,
    };
    let store = FileStateStore::new(&start.state_path).map_err(|error| error.to_string())?;
    let policy = RetryPolicy::new(start.retry_max_attempts).map_err(|error| error.to_string())?;
    let service =
        match ServiceLoop::restore(policy, store, transport).map_err(|error| error.to_string())? {
            Some(service) => service,
            None => {
                // Fresh start: the store held nothing. The jobs
                // file seeds the graph; later chunks add new ids.
                let store =
                    FileStateStore::new(&start.state_path).map_err(|error| error.to_string())?;
                let transport = FleetTransport {
                    inner: DirectoryWorkerTransport::open(&start.transport_root)
                        .map_err(|error| error.to_string())?,
                    shared: Arc::clone(&shared),
                    creator: match &start.kubernetes {
                        Some(kubernetes) => Some(ApiJobCreator::new(kubernetes)?),
                        None => None,
                    },
                };
                ServiceLoop::new(read_jobs(&start)?, policy, store, transport)
                    .map_err(|error| error.to_string())?
            }
        };
    // One step per driver run: between chunks the binary
    // reloads config, intakes new jobs, and owns the cadence
    // sleep, so every deployment input is re-read at chunk
    // boundaries and nowhere else.
    let driver_config = DriverConfig::new(Duration::from_millis(1))
        .and_then(|config| config.with_max_steps(1))
        .map(|config| config.with_stop_when_complete(false))
        .map_err(|error| error.to_string())?;
    let stop = StopFlag::new();
    install_signal_stop(&stop);
    let mut driver = ServiceDriver::new(
        service,
        driver_config,
        SystemClock,
        ThreadSleeper,
        stop.clone(),
    );
    let mut hooks = Hooks {
        shared: Arc::clone(&shared),
    };
    eprintln!(
        "buildcrab-scheduler: serving {} jobs, {} workers, state {}",
        driver.service_loop().state().jobs.len(),
        start.workers().len(),
        start.state_path.display()
    );

    let mut steps_done: u64 = 0;
    let mut chunks: u64 = 0;
    let mut last_error: Option<String> = None;
    loop {
        if stop.is_stopped() {
            eprintln!("buildcrab-scheduler: stop requested, exiting");
            return Ok(());
        }
        let config = shared
            .read()
            .map_err(|_| "config lock poisoned".to_owned())?
            .clone();
        if let Some(max_steps) = config.max_steps
            && chunks >= max_steps
        {
            return match last_error {
                Some(error) => Err(format!("step bound reached with failures: {error}")),
                None => Ok(()),
            };
        }
        chunks += 1;
        let complete_at_start = driver.service_loop().is_complete();
        match run_chunk(&mut driver, &mut hooks, &shared, &start, config_path) {
            Ok(report) => {
                steps_done += report.steps;
                last_error = None;
                if report.assignments_sent > 0 || report.intake > 0 || report.published > 0 {
                    eprintln!(
                        "buildcrab-scheduler: step {steps_done}: {} assignments, \
                         {} outcomes judged, {} published, complete={}",
                        report.assignments_sent, report.intake, report.published, report.complete
                    );
                }
                if config.stop_when_complete && report.complete && complete_at_start {
                    eprintln!("buildcrab-scheduler: graph complete, exiting");
                    return Ok(());
                }
            }
            Err(error) => {
                // A chunk failure (malformed jobs or candidate
                // file, API refusal, publish failure) is
                // retried next chunk: the state and transport
                // contracts make every retry converge, and a
                // scheduler that exits on an operator typo
                // strands the fleet. The step bound still
                // terminates a bounded run, naming the failure.
                eprintln!("buildcrab-scheduler: chunk failed, retrying: {error}");
                last_error = Some(error);
            }
        }
        let interval = shared
            .read()
            .map(|config| config.interval_ms)
            .unwrap_or(1000);
        sleep_unless_stopped(Duration::from_millis(interval), &stop);
    }
}

/// One chunk: reload config, intake new jobs, step once.
fn run_chunk(
    driver: &mut ServiceDriver<FleetTransportStore, FleetTransport, SystemClock, ThreadSleeper>,
    hooks: &mut Hooks,
    shared: &Arc<RwLock<Config>>,
    start: &Config,
    config_path: &std::path::Path,
) -> Result<DriverReport, String> {
    match Config::load(config_path) {
        Ok(next) => match check_reload(start, &next) {
            Ok(()) => {
                *shared
                    .write()
                    .map_err(|_| "config lock poisoned".to_owned())? = next;
            }
            Err(error) => eprintln!("buildcrab-scheduler: config reload refused: {error}"),
        },
        Err(error) => eprintln!("buildcrab-scheduler: config reload refused: {error}"),
    }
    let config = shared
        .read()
        .map_err(|_| "config lock poisoned".to_owned())?
        .clone();
    let known: std::collections::BTreeSet<String> = driver
        .service_loop()
        .state()
        .jobs
        .iter()
        .map(|job| job.id.as_str().to_owned())
        .collect();
    let new_jobs: Vec<JobSpec> = read_jobs(&config)?
        .into_iter()
        .filter(|job| !known.contains(job.id.as_str()))
        .collect();
    if !new_jobs.is_empty() {
        eprintln!("buildcrab-scheduler: adding {} jobs", new_jobs.len());
        driver
            .service_loop_mut()
            .add_jobs(new_jobs)
            .map_err(|error| error.to_string())?;
    }
    driver.run(hooks).map_err(|failure| failure.to_string())
}

type FleetTransportStore = FileStateStore;

fn sleep_unless_stopped(duration: Duration, stop: &StopFlag) {
    let deadline = std::time::Instant::now() + duration;
    while !stop.is_stopped() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(25)));
    }
}

/// SIGTERM/SIGINT set the stop flag; the running step
/// finishes and persists before the driver stops.
#[cfg(unix)]
fn install_signal_stop(stop: &StopFlag) {
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        if let Err(error) = signal_hook::flag::register(signal, Arc::clone(&flag)) {
            eprintln!("buildcrab-scheduler: signal {signal} not registered: {error}");
        }
    }
    let stop = stop.clone();
    std::thread::spawn(move || {
        while !flag.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(25));
        }
        stop.stop();
    });
}

#[cfg(not(unix))]
fn install_signal_stop(_stop: &StopFlag) {}

fn run_worker(
    transport_root: &std::path::Path,
    worker_id: &str,
    job: Option<&str>,
    attempt: Option<u32>,
    command: &[String],
) -> Result<(), String> {
    let directory = WorkerDirectory::open(transport_root).map_err(|error| error.to_string())?;
    let assignments: Vec<AssignmentMessage> = directory
        .assignments_for(worker_id)
        .map_err(|error| error.to_string())?
        .into_iter()
        .filter(|message| job.is_none_or(|job| message.job.as_str() == job))
        .filter(|message| attempt.is_none_or(|attempt| message.attempt == attempt))
        .collect();
    let message = match assignments.as_slice() {
        [only] => only.clone(),
        [] => {
            return Err(format!(
                "no assignment for worker {worker_id} under {}",
                transport_root.display()
            ));
        }
        many => {
            return Err(format!(
                "worker {worker_id} holds {} assignments; name one with --job/--attempt",
                many.len()
            ));
        }
    };
    eprintln!(
        "buildcrab-scheduler: worker {} running job {} attempt {}",
        message.worker, message.job, message.attempt
    );
    let outcome = run_build_command(command, &message);
    directory
        .report_outcome(&OutcomeReport {
            job: message.job.clone(),
            worker: message.worker.clone(),
            attempt: message.attempt,
            outcome,
        })
        .map_err(|error| error.to_string())?;
    let _ = directory.remove_assignment(&message);
    match outcome {
        JobOutcome::Succeeded => Ok(()),
        JobOutcome::Failed => Err(format!(
            "job {} attempt {} failed; outcome reported",
            message.job, message.attempt
        )),
    }
}

/// Run the build command with the assignment in its
/// environment. Spawn failure and signal termination are
/// failed outcomes, reported like any other failure.
fn run_build_command(command: &[String], message: &AssignmentMessage) -> JobOutcome {
    let (program, args) = command
        .split_first()
        .expect("clap requires a non-empty command");
    let mut child = match std::process::Command::new(program)
        .args(args)
        .env("BUILDCRAB_JOB", message.job.as_str())
        .env("BUILDCRAB_WORKER", &message.worker)
        .env("BUILDCRAB_ATTEMPT", message.attempt.to_string())
        .stdin(std::process::Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            eprintln!("buildcrab-scheduler: cannot run {program}: {error}");
            return JobOutcome::Failed;
        }
    };
    let terminated = install_signal_flag();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    JobOutcome::Succeeded
                } else {
                    JobOutcome::Failed
                };
            }
            Ok(None) => {
                if terminated.load(std::sync::atomic::Ordering::SeqCst) {
                    eprintln!("buildcrab-scheduler: termination requested, killing build");
                    let _ = child.kill();
                    let _ = child.wait();
                    return JobOutcome::Failed;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => {
                eprintln!("buildcrab-scheduler: waiting for build: {error}");
                return JobOutcome::Failed;
            }
        }
    }
}

#[cfg(unix)]
fn install_signal_flag() -> Arc<std::sync::atomic::AtomicBool> {
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        if let Err(error) = signal_hook::flag::register(signal, Arc::clone(&flag)) {
            eprintln!("buildcrab-scheduler: signal {signal} not registered: {error}");
        }
    }
    flag
}

#[cfg(not(unix))]
fn install_signal_flag() -> Arc<std::sync::atomic::AtomicBool> {
    Arc::new(std::sync::atomic::AtomicBool::new(false))
}
