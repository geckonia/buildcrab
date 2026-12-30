//! Typed executor operations for the image backends.
//!
//! The kiwi, docker, and productcompose backends declare
//! their post-build engine logic (package summaries,
//! repository preparation, container postprocessing, SBOM
//! generation, archive and output pinning, milestone
//! stamps) as one of these operations on the step instead
//! of an embedded shell script. The executor runs the
//! operation in the engine process against the prepared
//! root directory; external tools (`kiwi-ng`, `skopeo`,
//! `umoci`, `rpm`, `createrepo`, `xzdec`,
//! `generate_sbom`) are spawned with typed argv, never a
//! shell. Recipe-inherent shell (a Dockerfile `RUN`, kiwi
//! config scripts) stays with the recipe tool.
//!
//! Summaries, SBOM, and containerinfo travel as machine
//! JSON records: package query lines parse into records
//! and render back to the stock sidecar shape, the SBOM
//! document parses as JSON before it publishes, and the
//! containerinfo document is a JSON record whose `file`
//! field the operation stamps per archive.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};

use crate::runner::PosixPath;

/// One typed image-backend operation. Paths are
/// root-relative; the executor resolves them against the
/// prepared root directory it owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageOperation {
    /// Link the staged kiwi repositories at `/repos` and
    /// create rpm-md repodata in each.
    KiwiReposPrep {
        sources: PosixPath,
        repositories: Vec<String>,
    },
    /// `kiwi-ng result bundle` plus the bundle file
    /// moves beside the target directory.
    KiwiBundle {
        target: PosixPath,
        bundle_id: String,
    },
    /// Container package-list introspection jobs
    /// (`.packages`, `.basepackages`, `.pkgsummaries`).
    PackageLists { jobs: Vec<PackageListJob> },
    /// Kiwi container postprocess: uncompress archives,
    /// write containerinfo records, generate SBOMs.
    KiwiContainerPostprocess {
        dir: PosixPath,
        containerinfo: serde_json::Value,
        sbom: Option<SbomSpec>,
    },
    /// SBOM generation for one declared target shape.
    SbomGenerate { target: SbomTarget, spec: SbomSpec },
    /// Pin one container archive wrapper (docker): retar
    /// an OCI archive, then pin the file mode and mtime.
    ArchivePin {
        archive: PosixPath,
        epoch: u64,
        oci: bool,
    },
    /// Pin every kiwi container archive in a directory
    /// and the top-level artifact files beside them.
    KiwiArchivePin { dir: PosixPath, epoch: u64 },
    /// Pin writer-owned output shape at an epoch:
    /// top-level regular files, or the whole product
    /// tree when `tree` is set.
    OutputPin {
        dirs: Vec<PosixPath>,
        epoch: u64,
        tree: bool,
    },
    /// Productcompose milestone stamps beside each iso,
    /// report, and product directory.
    Milestone {
        dir: PosixPath,
        milestone: String,
        epoch: Option<u64>,
    },
}

impl ImageOperation {
    /// Stable operation name, carried as the step's
    /// typed argv for plan display.
    pub fn name(&self) -> &'static str {
        match self {
            ImageOperation::KiwiReposPrep { .. } => "kiwi-repos-prep",
            ImageOperation::KiwiBundle { .. } => "kiwi-bundle",
            ImageOperation::PackageLists { .. } => "package-lists",
            ImageOperation::KiwiContainerPostprocess { .. } => "kiwi-container-postprocess",
            ImageOperation::SbomGenerate { .. } => "sbom-generate",
            ImageOperation::ArchivePin { .. } => "archive-pin",
            ImageOperation::KiwiArchivePin { .. } => "kiwi-archive-pin",
            ImageOperation::OutputPin { .. } => "output-pin",
            ImageOperation::Milestone { .. } => "milestone",
        }
    }
}

/// One package-list introspection job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageListJob {
    pub source: PackageSource,
    pub query: PackageQuery,
    /// Sidecar to write; `None` for the kiwi summaries
    /// scan, which derives it per `.packages` stem.
    pub output: Option<PosixPath>,
    /// Rootless umoci unpack (docker build-user shape).
    pub rootless: bool,
    /// Chroot the image rpm through a nested user
    /// namespace (docker build-user shape).
    pub nested_chroot: bool,
}

/// Where a package list introspects from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageSource {
    /// One saved archive through a skopeo transport
    /// (`docker-archive` or `oci-archive`).
    Archive {
        archive: PosixPath,
        transport: String,
    },
    /// Every `.packages` stem in the directory, paired
    /// with the container archive beside it.
    KiwiSummaries { dir: PosixPath },
}

/// The stock rpm query shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageQuery {
    /// `.packages` / `.basepackages` fields.
    Packages,
    /// `.pkgsummaries` fields.
    Summaries,
}

impl PackageQuery {
    fn query_format(self) -> &'static str {
        match self {
            PackageQuery::Packages => {
                "[%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{DISTURL}|%{LICENSE}\\n]"
            }
            PackageQuery::Summaries => {
                "[%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SUMMARY}\\n]"
            }
        }
    }

    fn fields(self) -> &'static [&'static str] {
        match self {
            PackageQuery::Packages => &[
                "name", "epoch", "version", "release", "arch", "disturl", "license",
            ],
            PackageQuery::Summaries => &["name", "epoch", "version", "release", "arch", "summary"],
        }
    }
}

/// SBOM generation parameters, as the stock
/// `generate_sbom` argv carries them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomSpec {
    pub dist: Option<String>,
    pub configdir: Option<String>,
    pub arch: Option<String>,
    pub vcs: Option<String>,
    pub disturl: Option<String>,
    pub buildtime: Option<u64>,
    pub no_files_generation: bool,
    pub formats: Vec<String>,
    /// Refuse a pre-existing sidecar instead of
    /// replacing it.
    pub exclusive: bool,
}

/// What an SBOM generation reads and where it writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SbomTarget {
    /// One saved archive, one explicit output per
    /// format (docker).
    Archive {
        archive: PosixPath,
        archive_flag: String,
        outputs: Vec<(String, PosixPath)>,
    },
    /// Every docker/oci archive in the directory, the
    /// sidecar beside each (kiwi container).
    ContainerDir { dir: PosixPath },
    /// The built image root, the sidecar beside the
    /// bundle `.packages` stem in the target directory
    /// (kiwi non-container).
    ImageRoot {
        image_root: PosixPath,
        target: PosixPath,
    },
}

struct Context<'a> {
    root: &'a Path,
    env: &'a BTreeMap<String, String>,
    log: String,
}

impl Context<'_> {
    fn resolve(&self, path: &PosixPath) -> PathBuf {
        self.root.join(path.relative())
    }

    fn line(&mut self, line: String) {
        self.log.push_str(&line);
        self.log.push('\n');
    }
}

/// Run one operation against the prepared root
/// directory. `env` is the step environment, resolved;
/// external tools inherit it beside the engine
/// environment. The returned text is the step log.
pub fn run_image_operation(
    operation: &ImageOperation,
    root: &Path,
    env: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut ctx = Context {
        root,
        env,
        log: String::new(),
    };
    match operation {
        ImageOperation::KiwiReposPrep {
            sources,
            repositories,
        } => kiwi_repos_prep(&mut ctx, sources, repositories)?,
        ImageOperation::KiwiBundle { target, bundle_id } => {
            kiwi_bundle(&mut ctx, target, bundle_id)?
        }
        ImageOperation::PackageLists { jobs } => {
            for job in jobs {
                package_list(&mut ctx, job)?;
            }
        }
        ImageOperation::KiwiContainerPostprocess {
            dir,
            containerinfo,
            sbom,
        } => kiwi_container_postprocess(&mut ctx, dir, containerinfo, sbom.as_ref())?,
        ImageOperation::SbomGenerate { target, spec } => sbom_generate(&mut ctx, target, spec)?,
        ImageOperation::ArchivePin {
            archive,
            epoch,
            oci,
        } => {
            let archive = ctx.resolve(archive);
            if *oci {
                retar_pinned(&archive, *epoch)?;
            }
            pin_file(&archive, *epoch)?;
        }
        ImageOperation::KiwiArchivePin { dir, epoch } => kiwi_archive_pin(&mut ctx, dir, *epoch)?,
        ImageOperation::OutputPin { dirs, epoch, tree } => {
            output_pin(&mut ctx, dirs, *epoch, *tree)?
        }
        ImageOperation::Milestone {
            dir,
            milestone,
            epoch,
        } => milestone_stamps(&mut ctx, dir, milestone, *epoch)?,
    }
    Ok(ctx.log)
}

fn io_error(action: &str, path: &Path, error: &std::io::Error) -> String {
    format!("{action} {}: {error}", path.display())
}

/// Sorted directory entries (names only).
fn entries(dir: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let read = std::fs::read_dir(dir).map_err(|error| io_error("cannot list", dir, &error))?;
    for entry in read {
        let entry = entry.map_err(|error| io_error("cannot list", dir, &error))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|error| io_error("cannot set mode on", path, &error))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn set_mtime(path: &Path, epoch: u64) -> Result<(), String> {
    #[cfg(unix)]
    {
        let times = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec {
                tv_sec: epoch as i64,
                tv_nsec: 0,
            },
            last_modification: rustix::fs::Timespec {
                tv_sec: epoch as i64,
                tv_nsec: 0,
            },
        };
        rustix::fs::utimensat(
            rustix::fs::CWD,
            path,
            &times,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| format!("cannot pin mtime of {}: {error}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = epoch;
    Ok(())
}

fn pin_file(path: &Path, epoch: u64) -> Result<(), String> {
    set_mode(path, 0o644)?;
    set_mtime(path, epoch)
}

/// Publish `bytes` at `path` through a same-directory
/// temporary file and rename, mode 0644.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = temp_path(dir, "write");
    let write = (|| -> Result<(), String> {
        std::fs::write(&tmp, bytes).map_err(|error| io_error("cannot write", &tmp, &error))?;
        set_mode(&tmp, 0o666 & !current_umask())?;
        std::fs::rename(&tmp, path).map_err(|error| io_error("cannot publish", path, &error))
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

/// The engine process umask, read without mutating it
/// (Linux `/proc/self/status`); the stock redirect mode
/// for writer-owned sidecars is `0666 & ~umask`.
fn current_umask() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("Umask:")
                    .and_then(|value| u32::from_str_radix(value.trim(), 8).ok())
            })
        })
        .unwrap_or(0o022)
}

fn temp_path(dir: &Path, tag: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let count = COUNTER.fetch_add(1, Ordering::SeqCst);
    dir.join(format!(".buildcrab-{tag}-{}-{count}", std::process::id()))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, String> {
        let path = temp_path(&std::env::temp_dir(), tag);
        std::fs::create_dir_all(&path)
            .map_err(|error| io_error("cannot create temporary directory", &path, &error))?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // An unpacked rootfs can carry read-only
        // directories; make the tree removable first.
        fn writable(path: &Path) {
            let _ = set_mode(path, 0o755);
            if let Ok(read) = std::fs::read_dir(path) {
                for entry in read.flatten() {
                    let child = entry.path();
                    if child.is_dir() && !is_symlink(&child) {
                        writable(&child);
                    }
                }
            }
        }
        writable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Spawn one external tool with typed argv. Stdin and
/// stdout optionally bind to files; captured output
/// returns for the log or the caller.
fn run_tool(
    ctx: &Context<'_>,
    program: &str,
    args: &[String],
    extra_env: &[(&str, &str)],
    stdin_file: Option<&Path>,
    stdout_file: Option<&Path>,
) -> Result<String, String> {
    let mut command = Command::new(program);
    command.args(args).envs(ctx.env.iter());
    for (key, value) in extra_env {
        command.env(key, value);
    }
    if let Some(path) = stdin_file {
        let file =
            std::fs::File::open(path).map_err(|error| io_error("cannot open", path, &error))?;
        command.stdin(Stdio::from(file));
    } else {
        command.stdin(Stdio::null());
    }
    if let Some(path) = stdout_file {
        let file =
            std::fs::File::create(path).map_err(|error| io_error("cannot create", path, &error))?;
        command.stdout(Stdio::from(file));
    } else {
        command.stdout(Stdio::piped());
    }
    command.stderr(Stdio::piped());
    let output = command
        .output()
        .map_err(|error| format!("cannot run {program}: {error}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if output.status.success() {
        Ok(format!("{stdout}{stderr}"))
    } else {
        Err(format!(
            "{program} {} failed ({}): {}{}",
            args.join(" "),
            output.status,
            stdout.trim(),
            stderr.trim()
        ))
    }
}

fn sha256_hex(path: &Path) -> Result<String, String> {
    let mut file =
        std::fs::File::open(path).map_err(|error| io_error("cannot open", path, &error))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| io_error("cannot read", path, &error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Regenerate a `<archive>.sha256` sidecar in the stock
/// `sha256sum` shape.
fn write_sha256_sidecar(archive: &Path) -> Result<(), String> {
    let name = archive
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let digest = sha256_hex(archive)?;
    let sidecar = PathBuf::from(format!("{}.sha256", archive.display()));
    write_atomic(&sidecar, format!("{digest}  {name}\n").as_bytes())
}

fn kiwi_repos_prep(
    ctx: &mut Context<'_>,
    sources: &PosixPath,
    repositories: &[String],
) -> Result<(), String> {
    let sources_dir = ctx.resolve(sources);
    let repos_link = ctx.root.join("repos");
    if repos_link.exists() && !is_symlink(&repos_link) {
        return Err("kiwi repos prep: /repos exists and is not a symlink".into());
    }
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&repos_link);
        std::os::unix::fs::symlink(format!("{}/repos", sources.as_str()), &repos_link)
            .map_err(|error| io_error("cannot link", &repos_link, &error))?;
    }
    for repository in repositories {
        let dir = sources_dir.join("repos").join(repository);
        if !dir.is_dir() {
            // The scheduler spells a colon project as a
            // trailing colon component; the staged tree
            // may carry the colon name itself.
            let alt = repository.replace(":/", ":");
            let alt_dir = sources_dir.join("repos").join(&alt);
            if alt_dir.is_dir() {
                if let Some(parent) = dir.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|error| io_error("cannot create", parent, &error))?;
                }
                #[cfg(unix)]
                {
                    let _ = std::fs::remove_file(&dir);
                    std::os::unix::fs::symlink(format!("{}/repos/{alt}", sources.as_str()), &dir)
                        .map_err(|error| io_error("cannot link", &dir, &error))?;
                }
            }
        }
        if !dir.is_dir() {
            return Err(format!("kiwi repository {repository} is not staged"));
        }
        let dir_arg = dir.to_string_lossy().into_owned();
        let simple = run_tool(
            ctx,
            "createrepo",
            &[
                "--no-database".into(),
                "--simple-md-filenames".into(),
                "--help".into(),
            ],
            &[],
            None,
            None,
        )
        .is_ok();
        let mut args = Vec::new();
        if simple {
            args.push("--no-database".to_owned());
            args.push("--simple-md-filenames".to_owned());
        }
        args.push(dir_arg);
        let output = run_tool(ctx, "createrepo", &args, &[], None, None)?;
        ctx.line(output.trim_end().to_owned());
    }
    Ok(())
}

fn kiwi_bundle(ctx: &mut Context<'_>, target: &PosixPath, bundle_id: &str) -> Result<(), String> {
    let target_dir = ctx.resolve(target);
    let bundle_dir = PathBuf::from(format!("{}.bundle", target_dir.display()));
    let _ = std::fs::remove_dir_all(&bundle_dir);
    std::fs::create_dir_all(&bundle_dir)
        .map_err(|error| io_error("cannot create", &bundle_dir, &error))?;
    let output = run_tool(
        ctx,
        "kiwi-ng",
        &[
            "result".into(),
            "bundle".into(),
            "--target-dir".into(),
            target_dir.to_string_lossy().into_owned(),
            "--id".into(),
            bundle_id.to_owned(),
            "--bundle-dir".into(),
            bundle_dir.to_string_lossy().into_owned(),
        ],
        &[("LANG", "en_US.UTF-8")],
        None,
        None,
    )?;
    ctx.line(output.trim_end().to_owned());
    for name in entries(&target_dir)? {
        let path = target_dir.join(&name);
        if path.is_file() && !is_symlink(&path) {
            std::fs::remove_file(&path)
                .map_err(|error| io_error("cannot remove", &path, &error))?;
        }
    }
    let mut found = false;
    for name in entries(&bundle_dir)? {
        let path = bundle_dir.join(&name);
        if name.ends_with(".changes.xz") {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        found = true;
        std::fs::rename(&path, target_dir.join(&name))
            .map_err(|error| io_error("cannot move bundle file", &path, &error))?;
    }
    if !found {
        return Err("kiwi bundle produced no files".into());
    }
    std::fs::remove_dir(&bundle_dir).map_err(|error| io_error("cannot remove", &bundle_dir, &error))
}

/// Introspect one container archive into package
/// records through skopeo, umoci, and the image rpm.
fn introspect(
    ctx: &Context<'_>,
    archive: &Path,
    transport: &str,
    query: PackageQuery,
    rootless: bool,
    nested_chroot: bool,
) -> Result<Vec<serde_json::Value>, String> {
    if !archive.is_file()
        || std::fs::metadata(archive)
            .map(|meta| meta.len())
            .unwrap_or(0)
            == 0
    {
        return Err(format!("archive {} is missing or empty", archive.display()));
    }
    let tmp = TempDir::new("packages")?;
    let container = tmp.0.join("cont");
    let name = archive.to_string_lossy();
    if name.ends_with(".xz") {
        run_tool(ctx, "xzdec", &[], &[], Some(archive), Some(&container))?;
    } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        let file = std::fs::File::open(archive)
            .map_err(|error| io_error("cannot open", archive, &error))?;
        let mut decoder = flate2::read::GzDecoder::new(file);
        let mut out = std::fs::File::create(&container)
            .map_err(|error| io_error("cannot create", &container, &error))?;
        std::io::copy(&mut decoder, &mut out)
            .map_err(|error| format!("cannot decompress {}: {error}", archive.display()))?;
    } else if name.ends_with(".tar") {
        std::fs::copy(archive, &container)
            .map_err(|error| io_error("cannot read", archive, &error))?;
    } else {
        return Err(format!("unsupported archive name {}", archive.display()));
    }
    run_tool(
        ctx,
        "skopeo",
        &[
            "copy".into(),
            format!("{transport}:{}", container.display()),
            format!("oci:{}/image:latest", tmp.0.display()),
        ],
        &[],
        None,
        None,
    )?;
    let mut umoci_args = vec!["unpack".to_owned()];
    if rootless {
        umoci_args.push("--rootless".to_owned());
    }
    umoci_args.push("--image".to_owned());
    umoci_args.push(format!("{}/image:latest", tmp.0.display()));
    umoci_args.push(format!("{}/unpack", tmp.0.display()));
    run_tool(ctx, "umoci", &umoci_args, &[], None, None)?;
    let rootfs = tmp.0.join("unpack/rootfs");
    let qf = query.query_format().to_owned();
    let host_query = |ctx: &Context<'_>| {
        run_tool(
            ctx,
            "rpm",
            &[
                "--root".into(),
                rootfs.to_string_lossy().into_owned(),
                "-qa".into(),
                "--qf".into(),
                qf.clone(),
            ],
            &[],
            None,
            None,
        )
    };
    let text = if rootfs.join("usr/bin/rpm").is_file() {
        let rootfs_arg = rootfs.to_string_lossy().into_owned();
        let chroot_args: Vec<String> = if nested_chroot {
            vec![
                "--user".into(),
                "--map-root-user".into(),
                "chroot".into(),
                rootfs_arg,
                "rpm".into(),
                "-qa".into(),
                "--qf".into(),
                qf.clone(),
            ]
        } else {
            vec![
                rootfs_arg,
                "rpm".into(),
                "-qa".into(),
                "--qf".into(),
                qf.clone(),
            ]
        };
        let program = if nested_chroot { "unshare" } else { "chroot" };
        match run_tool(ctx, program, &chroot_args, &[], None, None) {
            Ok(text) => text,
            // A foreign-arch image rpm cannot execute in
            // the chroot; the host rpm judges the same
            // rootfs, as stock falls back.
            Err(_) => host_query(ctx)?,
        }
    } else {
        host_query(ctx)?
    };
    let fields = query.fields();
    let mut records = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let values: Vec<&str> = line.split('|').collect();
        if values.len() != fields.len() {
            return Err(format!("rpm query line is not a package record: {line}"));
        }
        let mut record = serde_json::Map::new();
        for (field, value) in fields.iter().zip(values) {
            record.insert(
                (*field).to_owned(),
                serde_json::Value::String(value.to_owned()),
            );
        }
        records.push(serde_json::Value::Object(record));
    }
    Ok(records)
}

fn render_package_records(records: &[serde_json::Value], query: PackageQuery) -> String {
    let mut out = String::new();
    for record in records {
        let values: Vec<&str> = query
            .fields()
            .iter()
            .map(|field| {
                record
                    .get(field)
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
            })
            .collect();
        out.push_str(&values.join("|"));
        out.push('\n');
    }
    out
}

fn package_list(ctx: &mut Context<'_>, job: &PackageListJob) -> Result<(), String> {
    let mut jobs: Vec<(PathBuf, String, PathBuf)> = Vec::new();
    match &job.source {
        PackageSource::Archive { archive, transport } => {
            let output = job
                .output
                .as_ref()
                .map(|output| ctx.resolve(output))
                .ok_or("package list job carries no output")?;
            jobs.push((ctx.resolve(archive), transport.clone(), output));
        }
        PackageSource::KiwiSummaries { dir } => {
            let dir = ctx.resolve(dir);
            for name in entries(&dir)? {
                let Some(stem) = name.strip_suffix(".packages") else {
                    continue;
                };
                let mut archive = None;
                for (suffix, transport) in [
                    (".docker.tar.xz", "docker-archive"),
                    (".docker.tar", "docker-archive"),
                    (".oci.tar.xz", "oci-archive"),
                    (".oci.tar", "oci-archive"),
                ] {
                    let candidate = dir.join(format!("{stem}{suffix}"));
                    if candidate.is_file()
                        && std::fs::metadata(&candidate)
                            .map(|meta| meta.len())
                            .unwrap_or(0)
                            > 0
                    {
                        archive = Some((candidate, transport.to_owned()));
                        break;
                    }
                }
                let (archive, transport) = archive.ok_or_else(|| {
                    format!("kiwi pkgsummaries: no container archive beside {name}")
                })?;
                jobs.push((archive, transport, dir.join(format!("{stem}.pkgsummaries"))));
            }
            if jobs.is_empty() {
                return Err(format!(
                    "kiwi pkgsummaries: no .packages in {}",
                    dir.display()
                ));
            }
        }
    }
    for (archive, transport, output) in jobs {
        let records = introspect(
            ctx,
            &archive,
            &transport,
            job.query,
            job.rootless,
            job.nested_chroot,
        )?;
        ctx.line(
            serde_json::json!({
                "package_records": records,
                "output": output.file_name().map(|name| name.to_string_lossy().into_owned()),
            })
            .to_string(),
        );
        write_atomic(
            &output,
            render_package_records(&records, job.query).as_bytes(),
        )?;
    }
    Ok(())
}

/// The stock containerinfo rendering: sorted keys,
/// three-space indent, `"key" : value`, trailing
/// newline.
fn render_containerinfo(record: &serde_json::Value) -> String {
    fn render(value: &serde_json::Value, depth: usize, out: &mut String) {
        match value {
            serde_json::Value::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for (index, key) in keys.iter().enumerate() {
                    out.push_str(&"   ".repeat(depth + 1));
                    out.push_str(&serde_json::to_string(key).unwrap_or_default());
                    out.push_str(" : ");
                    render(&map[*key], depth + 1, out);
                    if index + 1 < keys.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"   ".repeat(depth));
                out.push('}');
            }
            serde_json::Value::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (index, item) in items.iter().enumerate() {
                    out.push_str(&"   ".repeat(depth + 1));
                    render(item, depth + 1, out);
                    if index + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"   ".repeat(depth));
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    render(record, 0, &mut out);
    out.push('\n');
    out
}

fn sbom_suffix(format: &str) -> &str {
    if format == "cyclonedx" { "cdx" } else { format }
}

/// One `generate_sbom` run publishing one sidecar. The
/// document parses as a JSON record before it
/// publishes; an empty or non-JSON result fails.
fn generate_one_sbom(
    ctx: &mut Context<'_>,
    spec: &SbomSpec,
    format: &str,
    source_flag: &str,
    operand: &str,
    output: &Path,
) -> Result<(), String> {
    if spec.exclusive && (output.exists() || is_symlink(output)) {
        return Err(format!(
            "sbom sidecar {} already exists; refusing to overwrite",
            output.display()
        ));
    }
    let mut args: Vec<String> = Vec::new();
    if let Some(dist) = &spec.dist {
        args.push("--dist".into());
        args.push(dist.clone());
    }
    if let Some(configdir) = &spec.configdir {
        args.push("--configdir".into());
        args.push(configdir.clone());
    }
    if let Some(arch) = &spec.arch {
        args.push("--arch".into());
        args.push(arch.clone());
    }
    args.push("--format".into());
    args.push(format.to_owned());
    if let Some(buildtime) = spec.buildtime {
        args.push(format!("--buildtime={buildtime}"));
    }
    if let Some(vcs) = &spec.vcs {
        args.push(format!("--vcs={vcs}"));
    }
    if let Some(disturl) = &spec.disturl {
        args.push(format!("--disturl={disturl}"));
    }
    args.push(source_flag.to_owned());
    if spec.no_files_generation {
        args.push("--no-files-generation".into());
    }
    // The archive or image-root operand rides last, as
    // stock passes it.
    args.push(operand.to_owned());
    let tool = ctx
        .env
        .get("BUILDCRAB_GENERATE_SBOM")
        .map(String::as_str)
        .unwrap_or("/usr/lib/build/generate_sbom");
    let document = match run_tool(ctx, tool, &args, &[], None, None) {
        Ok(document) => document,
        Err(error) => {
            let _ = std::fs::remove_file(output);
            return Err(format!("generate_sbom failed for {format}: {error}"));
        }
    };
    if document.trim().is_empty() {
        let _ = std::fs::remove_file(output);
        return Err(format!("generate_sbom produced an empty {format} SBOM"));
    }
    let record: serde_json::Value = match serde_json::from_str(&document) {
        Ok(record) => record,
        Err(error) => {
            let _ = std::fs::remove_file(output);
            return Err(format!(
                "generate_sbom produced a non-JSON {format} SBOM: {error}"
            ));
        }
    };
    ctx.line(
        serde_json::json!({
            "sbom_record": {
                "format": format,
                "output": output.file_name().map(|name| name.to_string_lossy().into_owned()),
                "top_level_keys": record.as_object().map(|map| map.keys().collect::<Vec<_>>()),
            }
        })
        .to_string(),
    );
    write_atomic(output, document.as_bytes())
}

fn container_archives(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut archives = Vec::new();
    for name in entries(dir)? {
        if name.ends_with(".docker.tar") || name.ends_with(".oci.tar") {
            archives.push(dir.join(name));
        }
    }
    Ok(archives)
}

fn sbom_for_container_archives(
    ctx: &mut Context<'_>,
    dir: &Path,
    spec: &SbomSpec,
    made: &mut Vec<PathBuf>,
) -> Result<bool, String> {
    let archives = container_archives(dir)?;
    for archive in &archives {
        let name = archive
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stem = name.strip_suffix(".tar").unwrap_or(&name);
        let container_format = if name.ends_with(".oci.tar") {
            "oci"
        } else {
            "docker"
        };
        for format in &spec.formats {
            let output = dir.join(format!("{stem}.{}.json", sbom_suffix(format)));
            generate_one_sbom(
                ctx,
                spec,
                format,
                &format!("--container-{container_format}-archive"),
                &archive.to_string_lossy(),
                &output,
            )?;
            made.push(output);
        }
    }
    Ok(!archives.is_empty())
}

fn sbom_generate(
    ctx: &mut Context<'_>,
    target: &SbomTarget,
    spec: &SbomSpec,
) -> Result<(), String> {
    let mut made: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<(), String> {
        match target {
            SbomTarget::Archive {
                archive,
                archive_flag,
                outputs,
            } => {
                let archive = ctx.resolve(archive);
                if !archive.is_file()
                    || std::fs::metadata(&archive)
                        .map(|meta| meta.len())
                        .unwrap_or(0)
                        == 0
                {
                    return Err(format!("archive {} is missing or empty", archive.display()));
                }
                for (format, output) in outputs {
                    let output = ctx.resolve(output);
                    generate_one_sbom(
                        ctx,
                        spec,
                        format,
                        archive_flag,
                        &archive.to_string_lossy(),
                        &output,
                    )?;
                    made.push(output);
                }
                Ok(())
            }
            SbomTarget::ContainerDir { dir } => {
                let dir = ctx.resolve(dir);
                if sbom_for_container_archives(ctx, &dir, spec, &mut made)? {
                    Ok(())
                } else {
                    Err(format!(
                        "no docker/oci container archive in {}",
                        dir.display()
                    ))
                }
            }
            SbomTarget::ImageRoot { image_root, target } => {
                let image_root = ctx.resolve(image_root);
                let target = ctx.resolve(target);
                let mut stem: Option<String> = None;
                for name in entries(&target)? {
                    if let Some(found) = name.strip_suffix(".packages") {
                        if stem.is_some() {
                            return Err("multiple bundle .packages files".into());
                        }
                        stem = Some(found.to_owned());
                    }
                }
                let stem = stem.ok_or("bundle carries no .packages file")?;
                if !image_root.is_dir() {
                    return Err(format!("image root {} is missing", image_root.display()));
                }
                for format in &spec.formats {
                    let output = target.join(format!("{stem}.{}.json", sbom_suffix(format)));
                    generate_one_sbom(
                        ctx,
                        spec,
                        format,
                        "--dir",
                        &image_root.to_string_lossy(),
                        &output,
                    )?;
                    made.push(output);
                }
                Ok(())
            }
        }
    })();
    if result.is_err() {
        for path in &made {
            let _ = std::fs::remove_file(path);
        }
    }
    result
}

fn kiwi_container_postprocess(
    ctx: &mut Context<'_>,
    dir: &PosixPath,
    containerinfo: &serde_json::Value,
    sbom: Option<&SbomSpec>,
) -> Result<(), String> {
    let dir = ctx.resolve(dir);
    if !dir.is_dir() {
        return Err(format!("target directory {} is missing", dir.display()));
    }
    let mut made: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<(), String> {
        for name in entries(&dir)? {
            if !(name.ends_with(".docker.tar.xz") || name.ends_with(".oci.tar.xz")) {
                continue;
            }
            let xz = dir.join(&name);
            let tar_name = name.strip_suffix(".xz").unwrap_or(&name);
            let tar = dir.join(tar_name);
            if tar.exists() || is_symlink(&tar) {
                return Err(format!(
                    "both {} and {} exist; refusing to overwrite",
                    tar.display(),
                    xz.display()
                ));
            }
            let tmp = temp_path(&dir, "uncompress");
            let uncompress =
                run_tool(ctx, "xzdec", &[], &[], Some(&xz), Some(&tmp)).and_then(|_| {
                    if std::fs::metadata(&tmp).map(|meta| meta.len()).unwrap_or(0) == 0 {
                        Err(format!(
                            "uncompressing {} produced an empty archive",
                            xz.display()
                        ))
                    } else {
                        std::fs::rename(&tmp, &tar)
                            .map_err(|error| io_error("cannot publish", &tar, &error))
                    }
                });
            if let Err(error) = uncompress {
                let _ = std::fs::remove_file(&tmp);
                let _ = std::fs::remove_file(&tar);
                return Err(error);
            }
            set_mode(&tar, 0o644)?;
            let xz_sidecar = PathBuf::from(format!("{}.sha256", xz.display()));
            if xz_sidecar.exists() {
                write_sha256_sidecar(&tar)?;
                let _ = std::fs::remove_file(&xz_sidecar);
            }
            let _ = std::fs::remove_file(&xz);
        }
        let archives = container_archives(&dir)?;
        if archives.is_empty() {
            return Err(format!(
                "no docker/oci container archive in {}",
                dir.display()
            ));
        }
        for archive in &archives {
            if std::fs::metadata(archive)
                .map(|meta| meta.len())
                .unwrap_or(0)
                == 0
            {
                return Err(format!("container archive {} is empty", archive.display()));
            }
            let name = archive
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let stem = name.strip_suffix(".tar").unwrap_or(&name);
            let info = dir.join(format!("{stem}.containerinfo"));
            if info.exists() || is_symlink(&info) {
                return Err(format!(
                    "containerinfo {} already exists; refusing to overwrite",
                    info.display()
                ));
            }
            let mut record = containerinfo.clone();
            if let Some(object) = record.as_object_mut() {
                object.insert("file".into(), serde_json::Value::String(name.clone()));
            }
            ctx.line(serde_json::json!({"containerinfo_record": record}).to_string());
            write_atomic(&info, render_containerinfo(&record).as_bytes())?;
            made.push(info);
        }
        if let Some(spec) = sbom {
            sbom_for_container_archives(ctx, &dir, spec, &mut made)?;
        }
        Ok(())
    })();
    if result.is_err() {
        for path in &made {
            let _ = std::fs::remove_file(path);
        }
    }
    result
}

/// Retar a container archive wrapper with member order
/// sorted bytewise, owners zeroed, directory/file modes
/// 0755/0644, and member mtimes at the epoch. Member
/// payloads spool through temporary files, so a large
/// blob never loads whole.
fn retar_pinned(archive: &Path, epoch: u64) -> Result<(), String> {
    let file =
        std::fs::File::open(archive).map_err(|error| io_error("cannot open", archive, &error))?;
    let mut reader = tar::Archive::new(file);
    let tmp = TempDir::new("retar")?;
    let mut members: Vec<(String, bool, PathBuf)> = Vec::new();
    let entries = reader
        .entries()
        .map_err(|error| format!("cannot list archive {}: {error}", archive.display()))?;
    for (index, entry) in entries.enumerate() {
        let mut entry =
            entry.map_err(|error| format!("cannot list archive {}: {error}", archive.display()))?;
        let path = entry
            .path()
            .map_err(|error| format!("archive member path: {error}"))?
            .to_string_lossy()
            .into_owned();
        let path = path
            .strip_prefix("./")
            .unwrap_or(&path)
            .trim_end_matches('/')
            .to_owned();
        if path.is_empty() || path == "." {
            continue;
        }
        let entry_type = entry.header().entry_type();
        let spool = tmp.0.join(index.to_string());
        if entry_type.is_dir() {
            members.push((path, true, spool));
        } else if entry_type.is_file() {
            let mut out = std::fs::File::create(&spool)
                .map_err(|error| io_error("cannot create", &spool, &error))?;
            std::io::copy(&mut entry, &mut out)
                .map_err(|error| format!("cannot read archive member {path}: {error}"))?;
            members.push((path, false, spool));
        } else {
            return Err(format!(
                "archive {} carries a non-file member {path}; refusing",
                archive.display()
            ));
        }
    }
    if members.is_empty() {
        return Err(format!("archive {} carries no members", archive.display()));
    }
    members.sort_by(|a, b| a.0.cmp(&b.0));
    if members.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(format!(
            "archive {} carries duplicate members; refusing",
            archive.display()
        ));
    }
    let out_path = temp_path(archive.parent().unwrap_or(Path::new(".")), "archive");
    let write = (|| -> Result<(), String> {
        let out = std::fs::File::create(&out_path)
            .map_err(|error| io_error("cannot create", &out_path, &error))?;
        let mut builder = tar::Builder::new(out);
        for (path, is_dir, spool) in &members {
            let mut header = tar::Header::new_gnu();
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(epoch);
            header.set_username("").ok();
            header.set_groupname("").ok();
            if *is_dir {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(0o755);
                header.set_size(0);
                builder
                    .append_data(&mut header, format!("{path}/"), std::io::empty())
                    .map_err(|error| format!("cannot retar archive member {path}: {error}"))?;
            } else {
                let size = std::fs::metadata(spool).map(|meta| meta.len()).unwrap_or(0);
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(0o644);
                header.set_size(size);
                let mut payload = std::fs::File::open(spool)
                    .map_err(|error| io_error("cannot open", spool, &error))?;
                builder
                    .append_data(&mut header, path, &mut payload)
                    .map_err(|error| format!("cannot retar archive member {path}: {error}"))?;
            }
        }
        builder
            .finish()
            .map_err(|error| format!("cannot retar archive {}: {error}", archive.display()))
    })();
    if let Err(error) = write {
        let _ = std::fs::remove_file(&out_path);
        return Err(error);
    }
    std::fs::rename(&out_path, archive).map_err(|error| io_error("cannot publish", archive, &error))
}

fn kiwi_archive_pin(ctx: &mut Context<'_>, dir: &PosixPath, epoch: u64) -> Result<(), String> {
    let dir = ctx.resolve(dir);
    if !dir.is_dir() {
        return Err(format!("target directory {} is missing", dir.display()));
    }
    let archives = container_archives(&dir)?;
    if archives.is_empty() {
        return Err(format!(
            "no docker/oci container archive in {}",
            dir.display()
        ));
    }
    for archive in &archives {
        retar_pinned(archive, epoch)?;
        let sidecar = PathBuf::from(format!("{}.sha256", archive.display()));
        if sidecar.exists() || is_symlink(&sidecar) {
            if !sidecar.is_file() || is_symlink(&sidecar) {
                return Err(format!(
                    "sha256 sidecar {} is not a regular file; refusing",
                    sidecar.display()
                ));
            }
            write_sha256_sidecar(archive)?;
        }
    }
    pin_top_level(&dir, epoch)?;
    Ok(())
}

/// Pin every top-level regular file in `dir` mode 0644
/// and the epoch mtime; directories and symlinks stay.
/// Returns how many files pinned.
fn pin_top_level(dir: &Path, epoch: u64) -> Result<usize, String> {
    let mut pinned = 0;
    for name in entries(dir)? {
        let path = dir.join(&name);
        if is_symlink(&path) || path.is_dir() {
            continue;
        }
        if !path.is_file() {
            return Err(format!(
                "output {} is not a regular file; refusing",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if std::fs::metadata(&path)
                .map(|meta| meta.nlink())
                .unwrap_or(1)
                > 1
            {
                return Err(format!(
                    "output {} is hardlinked; refusing to pin the shared inode",
                    path.display()
                ));
            }
        }
        pin_file(&path, epoch)?;
        pinned += 1;
    }
    if pinned == 0 {
        return Err(format!("no output files in {}", dir.display()));
    }
    Ok(pinned)
}

fn output_pin(
    ctx: &mut Context<'_>,
    dirs: &[PosixPath],
    epoch: u64,
    tree: bool,
) -> Result<(), String> {
    for (index, dir) in dirs.iter().enumerate() {
        let dir = ctx.resolve(dir);
        if !dir.is_dir() {
            return Err(format!("output directory {} is missing", dir.display()));
        }
        if tree {
            pin_tree(&dir, epoch)?;
        } else if index == 0 {
            pin_top_level(&dir, epoch)?;
        } else {
            // The beside directory pins what it carries;
            // empty is the container shape.
            let _ = pin_top_level(&dir, epoch);
        }
    }
    Ok(())
}

/// Productcompose tree pin: top-level modes pin, every
/// file/directory/symlink mtime stamps at the epoch
/// except a hardlinked tree file, whose shared inode
/// stays the pool's.
fn pin_tree(dir: &Path, epoch: u64) -> Result<(), String> {
    fn walk(path: &Path, epoch: u64, top: bool) -> Result<usize, String> {
        let mut found = 0;
        for name in entries(path)? {
            let child = path.join(&name);
            found += 1;
            if is_symlink(&child) {
                if top {
                    return Err(format!(
                        "productcompose output {} is a symlink; refusing",
                        child.display()
                    ));
                }
                set_mtime(&child, epoch)?;
            } else if child.is_dir() {
                if top {
                    set_mode(&child, 0o755)?;
                }
                walk(&child, epoch, false)?;
                set_mtime(&child, epoch)?;
            } else if child.is_file() {
                #[cfg(unix)]
                let hardlinked = {
                    use std::os::unix::fs::MetadataExt;
                    std::fs::metadata(&child)
                        .map(|meta| meta.nlink() > 1)
                        .unwrap_or(false)
                };
                #[cfg(not(unix))]
                let hardlinked = false;
                if top {
                    if hardlinked {
                        return Err(format!(
                            "productcompose output {} is hardlinked; refusing to pin the shared inode",
                            child.display()
                        ));
                    }
                    set_mode(&child, 0o644)?;
                }
                if !hardlinked {
                    set_mtime(&child, epoch)?;
                }
            } else {
                return Err(format!(
                    "productcompose output carries a special file {}; refusing",
                    child.display()
                ));
            }
        }
        Ok(found)
    }
    if walk(dir, epoch, true)? == 0 {
        return Err(format!("no productcompose output in {}", dir.display()));
    }
    set_mtime(dir, epoch)
}

fn milestone_stamps(
    ctx: &mut Context<'_>,
    dir: &PosixPath,
    milestone: &str,
    epoch: Option<u64>,
) -> Result<(), String> {
    let dir = ctx.resolve(dir);
    for name in entries(&dir)? {
        let path = dir.join(&name);
        let stem = if let Some(stem) = name.strip_suffix(".iso") {
            Some(stem.to_owned())
        } else if let Some(stem) = name.strip_suffix(".report") {
            Some(stem.to_owned())
        } else if path.is_dir() && !is_symlink(&path) {
            Some(name.clone())
        } else {
            None
        };
        let Some(stem) = stem else { continue };
        let stamp = dir.join(format!("{stem}.milestone"));
        let _ = std::fs::remove_file(&stamp);
        write_atomic(&stamp, format!("{milestone}\n").as_bytes())?;
        if let Some(epoch) = epoch {
            pin_file(&stamp, epoch)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let path = temp_path(&std::env::temp_dir(), name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn posix(path: &str) -> PosixPath {
        PosixPath::new(path).unwrap()
    }

    #[test]
    fn output_pin_and_milestone_stamp_the_tree() {
        let root = temp_root("pin");
        let other = root.join("OTHER");
        std::fs::create_dir_all(other.join("product")).unwrap();
        std::fs::write(other.join("image.iso"), b"iso").unwrap();
        std::fs::write(other.join("product/file"), b"data").unwrap();
        let env = BTreeMap::new();
        run_image_operation(
            &ImageOperation::OutputPin {
                dirs: vec![posix("/OTHER")],
                epoch: 1_767_225_600,
                tree: true,
            },
            &root,
            &env,
        )
        .unwrap();
        run_image_operation(
            &ImageOperation::Milestone {
                dir: posix("/OTHER"),
                milestone: "Beta1".into(),
                epoch: Some(1_767_225_600),
            },
            &root,
            &env,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(other.join("image.milestone")).unwrap(),
            "Beta1\n"
        );
        assert!(other.join("product.milestone").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let meta = std::fs::metadata(other.join("image.iso")).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o644);
            assert_eq!(meta.mtime(), 1_767_225_600);
            let tree = std::fs::metadata(other.join("product/file")).unwrap();
            assert_eq!(tree.mtime(), 1_767_225_600);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn container_postprocess_writes_the_containerinfo_record() {
        let root = temp_root("postprocess");
        let dir = root.join("OTHER/kiwi");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("image.docker.tar"), b"tar").unwrap();
        let env = BTreeMap::new();
        let log = run_image_operation(
            &ImageOperation::KiwiContainerPostprocess {
                dir: posix("/OTHER/kiwi"),
                containerinfo: serde_json::json!({
                    "name": "image",
                    "buildtime": 1_767_225_600u64,
                }),
                sbom: None,
            },
            &root,
            &env,
        )
        .unwrap();
        assert!(log.contains("containerinfo_record"), "{log}");
        let info = std::fs::read_to_string(dir.join("image.docker.containerinfo")).unwrap();
        assert!(info.contains("\"file\" : \"image.docker.tar\""), "{info}");
        assert!(info.contains("\"buildtime\" : 1767225600"), "{info}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn archive_pin_retars_sorted_and_pinned() {
        let root = temp_root("retar");
        let archive = root.join("image.oci.tar");
        {
            let file = std::fs::File::create(&archive).unwrap();
            let mut builder = tar::Builder::new(file);
            for (path, data) in [
                ("oci-layout", b"{}".as_slice()),
                ("index.json", b"{}".as_slice()),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o600);
                header.set_mtime(42);
                builder.append_data(&mut header, path, data).unwrap();
            }
            builder.finish().unwrap();
        }
        let env = BTreeMap::new();
        run_image_operation(
            &ImageOperation::ArchivePin {
                archive: posix("/image.oci.tar"),
                epoch: 1_767_225_600,
                oci: true,
            },
            &root,
            &env,
        )
        .unwrap();
        let file = std::fs::File::open(&archive).unwrap();
        let mut reader = tar::Archive::new(file);
        let mut seen = Vec::new();
        for entry in reader.entries().unwrap() {
            let entry = entry.unwrap();
            seen.push((
                entry.path().unwrap().to_string_lossy().into_owned(),
                entry.header().mtime().unwrap(),
                entry.header().mode().unwrap(),
            ));
        }
        assert_eq!(
            seen,
            [
                ("index.json".to_owned(), 1_767_225_600, 0o644),
                ("oci-layout".to_owned(), 1_767_225_600, 0o644),
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
