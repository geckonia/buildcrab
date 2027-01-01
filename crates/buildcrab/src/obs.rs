//! OBS-compat surface: obs-build argv verbatim, quarantined at the
//! edge. Thin adapter: parse argv into one typed request, call the
//! engine, render the verdict as exit code 0-4 and 9 for generated build-requires, TOPDIR root layout,
//! timestamped log, and `_statistics`. No solving, fetching,
//! signing, scheduling, VM, or shell semantics live here: flags
//! for unsupported isolation or caller-owned work refuse at init
//! naming the flag; inert VM plumbing is accepted, ignored, and
//! logged by name. `--signdummy` is the stock local stub, not
//! signing: the executor plants the dummy `sign` program in the
//! root before the first build step (the installed `sign` moves
//! to `sign_installed` and is restored on a later run without
//! the flag), so product builds that call `sign` produce the
//! stock dummy signature shape; real signing stays caller-owned
//! and no key enters the root. `--changelog` stamps the recipe's SUSE
//! `.changes` onto the spec through the rpm backend.
//! `--kiwi-parameter` carries the scheduler kiwi-ng
//! repository wiring for a kiwi recipe, judged whole
//! (ignore-repos plus staged rpm-md repository triples
//! in priority order) and carried into the kiwi plan;
//! any other kiwi parameter, or the flag beside a
//! non-kiwi recipe, refuses by name.
//! `--baselibs-internal` is honoured through the rpm backend:
//! modelled naming generates the baselibs package, naming
//! outside the modelled core refuses at init, and
//! `--baselibs` refuses naming the capability. The lifecycle
//! verbs are marker-safe: `--wipe` removes only a marked root
//! with no build processes running in it, `--kill` signals
//! only processes tied to a marked root, and `--sysrq`
//! refuses — container isolation has no VM kernel to sysrq.
//! Tied-process verification is Linux `/proc` only, so `--wipe`
//! and `--kill` refuse on other platforms naming the platform
//! instead of assuming nothing is running; they likewise
//! refuse when a process started since the root was marked
//! cannot be verified either way, whatever identity it runs
//! as, and when hidepid hides other users' processes.
//!
//! Root ownership: a root is engine-owned when it carries a
//! valid engine marker owned by the invoking identity (the
//! `.build` directory and the marker itself, neither group-
//! nor world-writable; marker content alone is public and
//! proves nothing), is absent, or is empty apart from a
//! previous `.build.log`. An unmarked root with other content
//! (a stock-built worker root) is refused, except under
//! `--clean`: the caller ordering the old root deleted before
//! init adopts it, once init validation has passed, and
//! the adopted root is then marked engine-owned. `--wipe`
//! stays marker-only. Fields, dependency flags, capabilities,
//! distro settings, and request shape no layer honours refuse
//! at init naming the field, before adoption: such a refusal
//! never creates the layout, plants the marker, or deletes
//! anything in the root. Init refusals write
//! the log only, and clear previous result markers only inside a
//! marked root. Layout writes refuse symlinked components instead
//! of writing through them.
//!
//! Parser compatibility: `--flag`, `-flag`, `--flag=value`, and
//! `--flag value` are accepted; a value starting with `-` is not
//! taken as the next token's argument; `--flag=value` on a
//! no-argument flag, an unknown option, and a missing argument all
//! exit 1 with the obs-build message shape before the root is
//! touched. A bare `--` ends option parsing (stock GetOptions):
//! every later token is a recipe, which is how a recipe named
//! like a reserved JSON token (`info`/`run`) or a flag is built.
//! A repeated scalar flag is stock GetOptions last-wins; flag
//! combinations that would drop one of two different settings
//! refuse naming both.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use buildcrab_backends::deb::select_changes_file;
use buildcrab_backends::rpm::buildconfig::parse_buildconfig_for_arch;
use buildcrab_backends::rpm::{MacroSet, validate_baselibs_internal_recipe};
use buildcrab_core::backend::{InputSource, Registry, validate_backend_init};
use buildcrab_core::contract::{
    BuildMetadata, BuildRequest, BuildUserRef, DepSet, DependencyRef, DistroConfig, ErrorKind,
    MaterializedInput, Outcome, RetryHint, RootLayout, RootPreparation, SbomConfig, Stage,
    StagingMode, Verdict, is_unsafe_build_root,
};
use buildcrab_core::engine;
use buildcrab_core::install::ExecutorFields;
use buildcrab_core::{named_symlink_metadata, physical_path};

use crate::executor::{
    DEFAULT_BUILD_GID, DEFAULT_BUILD_UID, PayloadDirOrder, RootExecutor,
    refuse_unhonourable_executor_fields,
};

/// Marker file proving a root was created by this engine; `--wipe`
/// refuses a root without it. Content, owner, and mode are all
/// validated (`marker_valid`): the content is public, so a
/// planted marker proves nothing without engine ownership.
const ENGINE_MARKER: &str = ".build/.buildcrab-engine";

/// Known marker content written when the engine takes a root.
fn marker_content() -> String {
    format!("buildcrab {}\n", engine::ENGINE_VERSION)
}

/// Whether marker file content is a marker this engine wrote:
/// `buildcrab <version>` on one line. The version itself is not
/// pinned, so roots from other engine versions stay owned.
fn marker_content_valid(content: &str) -> bool {
    let Some(version) = content
        .strip_suffix('\n')
        .and_then(|line| line.strip_prefix("buildcrab "))
    else {
        return false;
    };
    !version.is_empty()
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
}
/// Collection TOPDIR relative to the root: where bs_worker
/// reads results (`.build.packages`), `_statistics`, and the
/// same-result marker.
const TOPDIR: &str = "usr/src/packages";
/// Stock rpmbuild topdir relative to the root: obs-build runs
/// rpmbuild as the build user with rpm's default `%_topdir`
/// under its home, so build paths (and the LTO symbol hash
/// seeded from them) name this directory. The rpm request
/// layout names it; artifacts stage into TOPDIR afterwards.
const RPM_TOPDIR: &str = "home/abuild/rpmbuild";

/// Environment variables the adapter consumes. Only these are
/// read, each via `vars_os`, so an unrelated non-UTF-8 variable
/// in the process environment cannot panic the adapter.
const SUPPORTED_ENV: &[&str] = &[
    "BUILD_ROOT",
    "BUILD_DIST",
    "CONFIG_DIR",
    "BUILD_ARCH",
    "BUILD_HOST_ARCH",
    "HOST",
    "BUILD_RPMS",
    "BUILD_DEBUG",
    // Harness reproducibility dimension, modelled only
    // under the obs-harness feature; read in every build
    // so a reverse request refuses by name in the default
    // build instead of perturbing or silently not
    // perturbing (Env::payload_dir_order).
    "BUILDCRAB_PAYLOAD_DIR_ORDER",
    // Typed worker interface (patches/obs): the worker
    // manifest and the verdict/rpmcrab record paths the
    // engine writes for collection.
    "BUILDCRAB_MANIFEST",
    "BUILDCRAB_VERDICT",
    "BUILDCRAB_RPMCRAB_JSON",
    "BUILD_RPM_BUILD_STAGE",
    // Read only when a docker/kiwi container-timestamp
    // buildflag names it, as the stock recipes read the
    // build-environment epoch; ambient otherwise.
    "SOURCE_DATE_EPOCH",
];

/// Which processes a lifecycle scan classifies. Production
/// scans every process on the host; tests restrict the scan
/// to their own subtree, so an unrelated host process (a
/// root-owned runner starting inside the marker window)
/// cannot refuse a test's marked root. The classification
/// itself is identical either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ScanScope {
    #[default]
    All,
    // Constructed only by tests; production always scans All.
    #[allow(dead_code)]
    Subtree(u32),
}

/// Environment the adapter reads, injected for tests.
#[derive(Debug, Default)]
pub struct Env {
    vars: BTreeMap<String, String>,
    /// Supported variables present but not valid UTF-8; a build
    /// refuses naming the variable instead of guessing its value.
    invalid: Vec<String>,
    cwd: PathBuf,
    scan_scope: ScanScope,
}

impl Env {
    fn from_process() -> Self {
        let mut vars = BTreeMap::new();
        let mut invalid = Vec::new();
        for name in SUPPORTED_ENV {
            if let Some(value) = std::env::var_os(name) {
                match value.into_string() {
                    Ok(value) => {
                        vars.insert((*name).to_owned(), value);
                    }
                    // SOURCE_DATE_EPOCH is ambient unless a
                    // container-timestamp flag names it, so a
                    // non-UTF-8 value refuses only there (the
                    // sentinel fails the numeric judgement),
                    // never every build.
                    Err(_) if *name == "SOURCE_DATE_EPOCH" => {
                        vars.insert((*name).to_owned(), "\u{fffd}".to_owned());
                    }
                    Err(_) => invalid.push((*name).to_owned()),
                }
            }
        }
        Env {
            vars,
            invalid,
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
            scan_scope: ScanScope::All,
        }
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.vars
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Validate consumed environment before the root is touched:
    /// non-UTF-8 supported variables, `BUILD_RPMS` (fetching is
    /// caller-owned), and the `BUILD_DEBUG` boolean.
    fn validate(&self) -> Result<(), String> {
        if let Some(name) = self.invalid.first() {
            return Err(format!(
                "environment variable {name} is not valid UTF-8; refusing"
            ));
        }
        if self.get("BUILD_RPMS").is_some() {
            return Err(
                "BUILD_RPMS is not supported: dependency fetching is caller-owned; \
                 pass --rpmlist with placed files"
                    .to_owned(),
            );
        }
        self.build_debug()?;
        self.payload_dir_order().map(|_| ())
    }

    /// `BUILD_DEBUG` as a boolean: `1`/`true`/`yes`/`on` enable,
    /// `0`/`false`/`no`/`off`/empty disable, anything else refuses
    /// naming the variable instead of enabling by presence.
    fn build_debug(&self) -> Result<bool, String> {
        match self
            .vars
            .get("BUILD_DEBUG")
            .map(|v| v.trim().to_ascii_lowercase())
        {
            None => Ok(false),
            Some(value) => match value.as_str() {
                "1" | "true" | "yes" | "on" => Ok(true),
                "0" | "false" | "no" | "off" | "" => Ok(false),
                _ => Err(
                    "BUILD_DEBUG must be a boolean (1/true/yes/on or 0/false/no/off); \
                     refusing"
                        .to_owned(),
                ),
            },
        }
    }

    /// `BUILDCRAB_PAYLOAD_DIR_ORDER`: the payload
    /// directory order perturbation for the harness
    /// reproducibility perturbed rerun, modelled only
    /// under the obs-harness feature. Unset, empty, or
    /// `stock` keeps the installed order; `reverse`
    /// recreates payload directory entries in reverse
    /// readdir order before the first build step and
    /// refuses in the default build, which carries no
    /// env-controlled root mutation. Anything else
    /// refuses naming the variable instead of perturbing
    /// by accident or silently not perturbing.
    fn payload_dir_order(&self) -> Result<PayloadDirOrder, String> {
        match self
            .vars
            .get("BUILDCRAB_PAYLOAD_DIR_ORDER")
            .map(String::as_str)
        {
            None | Some("" | "stock") => Ok(PayloadDirOrder::Stock),
            #[cfg(feature = "obs-harness")]
            Some("reverse") => Ok(PayloadDirOrder::Reverse),
            #[cfg(not(feature = "obs-harness"))]
            Some("reverse") => Err(
                "BUILDCRAB_PAYLOAD_DIR_ORDER=reverse is not modelled in this build; refusing"
                    .to_owned(),
            ),
            Some(_) => {
                Err("BUILDCRAB_PAYLOAD_DIR_ORDER must be stock or reverse; refusing".to_owned())
            }
        }
    }
}

/// Parsed OBS-compat argv, before request construction.
#[derive(Debug, Default)]
pub struct ObsArgs {
    root: Option<String>,
    rpmlist: Option<String>,
    dist: Option<String>,
    configdir: Option<String>,
    arch: Option<String>,
    hostarch: Option<String>,
    logfile: Option<String>,
    no_timestamps: bool,
    clean: bool,
    no_init: u32,
    statistics: bool,
    norootforbuild: bool,
    uid: Option<(u32, u32)>,
    changelog: bool,
    release: Option<String>,
    flavor: Option<String>,
    obs_package: Option<String>,
    disturl: Option<String>,
    incarnation: Option<u64>,
    buildtime: Option<u64>,
    vcs: Option<String>,
    reason: Option<String>,
    jobs: Option<u32>,
    threads: Option<u32>,
    defines: Vec<String>,
    with_features: Vec<String>,
    without_features: Vec<String>,
    extra_packs: Vec<String>,
    target: Option<String>,
    stage: Option<String>,
    buildtool_opts: Vec<String>,
    debuginfo: bool,
    baselibs: Option<&'static str>,
    checks: Option<bool>,
    sccache: bool,
    /// Bare `--ccache` (bs_worker spelling): cache enabled,
    /// type carried by `--ccache-type`; without an sccache
    /// type it is the ccache default and refuses.
    ccache_bare: bool,
    /// Store locations by flag; at most one source may be given,
    /// each flag names its own store instead of conflating them.
    sccache_uri: Option<String>,
    sccache_archive: Option<String>,
    sccache_create_archive: bool,
    oldpackages: Vec<String>,
    repos_directory: Option<String>,
    /// Scheduler `--kiwi-parameter` values verbatim, in
    /// argv order; judged whole for a kiwi recipe.
    kiwi_parameters: Vec<String>,
    staging: StagingMode,
    /// `--signdummy`: plant the stock dummy `sign` stub in
    /// the root before the first build step.
    signdummy: bool,
    wipe: bool,
    kill: bool,
    sysrq: Option<String>,
    memory_bytes: Option<u64>,
    /// `--vm-disk-size` and `--vm-swap-size` are stored
    /// independently and added after parsing, so flag order
    /// cannot drop one of them.
    disk_size_bytes: Option<u64>,
    swap_size_bytes: Option<u64>,
    /// Inert VM plumbing accepted and ignored; each entry is logged
    /// by name in the build log.
    ignored: Vec<String>,
    /// Non-fatal parser warnings, logged in the build log.
    warnings: Vec<String>,
    recipes: Vec<String>,
}

impl ObsArgs {
    /// The single sccache store location, when one was given.
    /// Parsing refuses more than one store source.
    fn sccache_store(&self) -> Option<&str> {
        self.sccache_uri
            .as_deref()
            .or(self.sccache_archive.as_deref())
    }

    /// Disk limit: disk size plus swap size, checked.
    fn disk_bytes(&self) -> Result<Option<u64>, ParseExit> {
        match (self.disk_size_bytes, self.swap_size_bytes) {
            (Some(disk), Some(swap)) => disk
                .checked_add(swap)
                .map(Some)
                .ok_or_else(|| refuse("--vm-disk-size plus --vm-swap-size overflows".to_owned())),
            (disk, swap) => Ok(disk.or(swap)),
        }
    }
}

/// A parse outcome that exits before the root is touched.
#[derive(Debug)]
pub struct ParseExit {
    pub code: i32,
    pub message: String,
    pub to_stdout: bool,
}

fn refuse(message: String) -> ParseExit {
    ParseExit {
        code: 1,
        message,
        to_stdout: false,
    }
}

/// Flags refused at init, naming the flag and the unsupported or
/// caller-owned work it asks for. `(canonical, takes_arg, reason)`.
fn refused_flag(name: &str) -> Option<&'static str> {
    Some(match name {
        // Isolation the design deletes; the fix is worker config
        // selecting container isolation, never a silent downgrade.
        "kvm"
        | "xen"
        | "uml"
        | "qemu"
        | "lxc"
        | "zvm"
        | "openstack"
        | "ec2"
        | "pvm"
        | "emulator"
        | "emulator-script"
        | "vm-emulator-script"
        | "vm-args"
        | "vm-custom-opt"
        | "vm-network"
        | "vm-net"
        | "vm-netdev"
        | "vm-device"
        | "vm-telnet"
        | "vm-enable-console"
        | "vm-worker"
        | "vm-worker-nr"
        | "vm-worker-no"
        | "vm-server"
        | "vm-region"
        | "vm-openstack-flavor"
        | "openstack-flavor" => {
            "VM isolation is not supported; isolation is the container/Pod the caller runs"
        }
        // Interactive and lifecycle verbs with no engine consumer.
        "shell" | "shell-cmd" | "shell-after-fail" => {
            "an interactive shell inside the worker engine is not supported"
        }
        // Caller-owned work the engine never does.
        "repo" | "repository" | "rpms" | "obs" | "list-state" | "liststate" => {
            "dependency solving and fetching are caller-owned; pass --rpmlist with placed files"
        }
        "verify" | "nosignature" => "signature verification and signing are caller-owned",
        "useusedforbuild" | "lint" => {
            "no consumer honours this flag; refusing instead of ignoring it"
        }
        "icecream" => "icecream distributed compilation is not supported",
        "overlay" | "rsync-src" | "rsync-dest" => {
            "copying an untrusted tree into the root is not supported"
        }
        // Directory input with no request field to carry it.
        "containers-directory" => {
            "no request field honours this flag; refusing instead of ignoring it"
        }
        // VM disk spellings that are not inert plumbing this
        // adapter recognises; the recognised forms are
        // --vm-disk-filesystem and friends.
        "vm-options" | "vm-filesystem" | "vm-mount-options" | "vm-clean" => {
            "this VM setting is not honoured under container isolation; \
             refusing instead of ignoring it"
        }
        // Recipe-parser flags for formats or modes with no backend
        // slot or no request field.
        "skip-bundle"
        | "rpm-build-in-place"
        | "rpm-build-in-place-noprep"
        | "rpm-recipe-in-subdir"
        | "rpm-noprep" => {
            "no backend or request field honours this flag; refusing instead of ignoring it"
        }
        _ => return None,
    })
}

/// Inert VM plumbing: accepted, ignored, logged by name.
/// `(canonical, takes_arg)`.
fn ignored_flag(name: &str) -> Option<(&'static str, bool)> {
    Some(match name {
        "vm-disk" => ("--vm-disk", true),
        "vm-swap" | "xenswap" | "swap" => ("--vm-swap", true),
        "vm-disk-filesystem" | "vmdisk-filesystem" => ("--vm-disk-filesystem", true),
        "vm-disk-filesystem-options" | "vmdisk-filesystem-options" => {
            ("--vm-disk-filesystem-options", true)
        }
        "vm-disk-mount-options" | "vmdisk-mount-options" => ("--vm-disk-mount-options", true),
        "vm-disk-clean" | "vmdisk-clean" => ("--vm-disk-clean", false),
        "vm-use-mkfs-copyin" => ("--vm-use-mkfs-copyin", false),
        "vm-hugetlbfs" | "hugetlbfs" => ("--vm-hugetlbfs", true),
        "vm-kernel" => ("--vm-kernel", true),
        "vm-initrd" => ("--vm-initrd", true),
        "vm-cmdline" => ("--vm-cmdline", true),
        "vm-user" => ("--vm-user", true),
        "vm-watchdog" => ("--vm-watchdog", false),
        "cachedir" => ("--cachedir", true),
        _ => return None,
    })
}

fn parse_u64_flag(flag: &str, value: &str) -> Result<u64, ParseExit> {
    value
        .parse::<u64>()
        .map_err(|_| refuse(format!("{flag} argument must be a non-negative integer")))
}

/// Memory/disk sizes are mebibytes in obs-build VM options.
fn parse_mib_flag(flag: &str, value: &str) -> Result<u64, ParseExit> {
    let mib = parse_u64_flag(flag, value)?;
    mib.checked_mul(1024 * 1024)
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| refuse(format!("{flag} argument must be a positive size in MiB")))
}

/// A bare name: one path component of name characters, never a
/// separator, `.`/`..`, or empty. Arch, host arch, and dist names
/// are joined into paths, so anything else refuses naming the flag.
fn validate_bare_name(flag: &str, value: &str) -> Result<(), String> {
    let valid = !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    if valid {
        Ok(())
    } else {
        Err(format!("{flag} value is not a bare name; refusing"))
    }
}

/// Whether a value is a URL or authority form rather than a plain
/// path: any scheme (`https:`, `redis:`, `s3:`, `file:`) or a
/// leading `//host` authority. The engine never fetches, so
/// callers pass placed files. The value is never echoed in
/// errors, as it may carry credentials.
fn looks_like_url(value: &str) -> bool {
    // A Windows drive path (`C:\...`, `C:/...`) parses as a
    // one-letter scheme; it is a placed file, not a URL.
    let bytes = value.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return false;
    }
    value.starts_with("//") || url::Url::parse(value).is_ok()
}

/// Caller-file read caps. Each named file is a small text
/// input (a dependency list, a changelog, a buildconfig, a
/// recipe probed for identity); the cap sits well past any
/// real instance and refuses naming the file instead of
/// materialising an unbounded caller file whole.
pub(crate) const MAX_RPMLIST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CHANGES_BYTES: u64 = 32 * 1024 * 1024;
const MAX_BUILDCONFIG_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RECIPE_PROBE_BYTES: u64 = 4 * 1024 * 1024;

/// Read a caller text file whole, capped: the opened
/// descriptor is judged (regular file, length), and the
/// read itself is bounded one byte past the cap so a file
/// growing under the read still refuses naming the bound.
/// Regular files only, deliberately: a FIFO or device
/// (such as `/dev/stdin`) refuses naming the file instead
/// of blocking on open or streaming unbounded input;
/// callers pass placed regular files. The path is judged
/// before opening so a FIFO refuses without blocking,
/// and the opened descriptor is judged again so a swap
/// under the open still refuses.
pub(crate) fn read_bytes_capped(path: &Path, cap: u64, what: &str) -> Result<Vec<u8>, String> {
    let path_metadata = fs::metadata(path)
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
    if !path_metadata.is_file() {
        return Err(format!(
            "cannot read {what} {}: not a regular file; refusing",
            path.display()
        ));
    }
    // Non-blocking open: a FIFO swapped in after the
    // path judgement above refuses on the descriptor
    // judgement below instead of blocking the open
    // until a writer appears.
    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{Mode, OFlags};
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
        fs::File::from(fd)
    };
    #[cfg(not(unix))]
    let mut file = fs::File::open(path)
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "cannot read {what} {}: not a regular file; refusing",
            path.display()
        ));
    }
    if metadata.len() > cap {
        return Err(format!(
            "cannot read {what} {}: {} bytes exceeds the {cap} byte cap; refusing",
            path.display(),
            metadata.len()
        ));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
    if bytes.len() as u64 > cap {
        return Err(format!(
            "cannot read {what} {}: exceeds the {cap} byte cap; refusing",
            path.display()
        ));
    }
    Ok(bytes)
}

/// [`read_bytes_capped`] as UTF-8 text; invalid UTF-8
/// refuses naming the file, never transcoded by guess.
pub(crate) fn read_text_capped(path: &Path, cap: u64, what: &str) -> Result<String, String> {
    let bytes = read_bytes_capped(path, cap, what)?;
    String::from_utf8(bytes).map_err(|error| {
        format!(
            "cannot read {what} {} as UTF-8 text: {error}; refusing",
            path.display()
        )
    })
}

/// Replace control characters (including CR/LF) in a value
/// interpolated into a log line, so a field cannot forge lines.
fn sanitize_log_field(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Parse OBS-compat argv. Help exits 0; every refusal exits 1
/// before the root is touched.
pub fn parse(args: &[String], env: &Env) -> Result<ObsArgs, ParseExit> {
    let mut out = ObsArgs::default();
    let mut index = 0;
    let mut positional_only = false;
    while index < args.len() {
        let token = &args[index];
        index += 1;
        if !positional_only && token == "--" {
            positional_only = true;
            continue;
        }
        if positional_only || !token.starts_with('-') {
            if token.is_empty() {
                return Err(refuse(
                    "empty recipe argument; refusing instead of using the \
                     current directory"
                        .to_owned(),
                ));
            }
            out.recipes.push(token.clone());
            continue;
        }
        // `--flag=value` / `-flag=value`; a positional token never
        // starts with `-`, so an `=` here belongs to the flag.
        let (param, inline) = match token.split_once('=') {
            Some((param, value)) => (param.to_owned(), Some(value.to_owned())),
            None => (token.clone(), None),
        };
        let name = if let Some(rest) = param.strip_prefix("--") {
            if rest.starts_with('-') || rest.is_empty() {
                return Err(refuse("Unknown option. Exit.".to_owned()));
            }
            rest.to_owned()
        } else if let Some(rest) = param.strip_prefix('-') {
            if rest.is_empty() {
                return Err(refuse("Unknown option. Exit.".to_owned()));
            }
            rest.to_owned()
        } else {
            out.recipes.push(token.clone());
            continue;
        };
        // Value for an argument flag: the `=` form verbatim, else
        // the next token unless it starts with `-` (obs-build
        // clears such a value, then needarg fails).
        let take_value = |index: &mut usize| -> Result<String, ParseExit> {
            if let Some(value) = &inline {
                if value.is_empty() {
                    return Err(refuse(format!("{param} needs an agrument")));
                }
                return Ok(value.clone());
            }
            match args.get(*index) {
                Some(value) if !value.starts_with('-') && !value.is_empty() => {
                    *index += 1;
                    Ok(value.clone())
                }
                _ => Err(refuse(format!("{param} needs an agrument"))),
            }
        };
        let no_value = |inline: &Option<String>| -> Result<(), ParseExit> {
            if inline.is_some() {
                Err(refuse(format!("{param} does not take an argument")))
            } else {
                Ok(())
            }
        };
        match name.as_str() {
            "help" | "h" => {
                no_value(&inline)?;
                return Err(ParseExit {
                    code: 0,
                    message: help_text(env),
                    to_stdout: true,
                });
            }
            "root" => out.root = Some(take_value(&mut index)?),
            "rpmlist" => out.rpmlist = Some(take_value(&mut index)?),
            "dist" => out.dist = Some(take_value(&mut index)?),
            "configdir" => out.configdir = Some(take_value(&mut index)?),
            "arch" => {
                let value = take_value(&mut index)?;
                // `arch:dep-arch:...`: every component is a bare
                // name; an empty component (`--arch=:i586`) refuses.
                for component in value.split(':') {
                    validate_bare_name("--arch", component).map_err(refuse)?;
                }
                out.arch = Some(value);
            }
            "hostarch" | "host-arch" => {
                let value = take_value(&mut index)?;
                validate_bare_name("--hostarch", &value).map_err(refuse)?;
                out.hostarch = Some(value);
            }
            "logfile" => out.logfile = Some(take_value(&mut index)?),
            "no-timestamps" => {
                no_value(&inline)?;
                out.no_timestamps = true;
            }
            "clean" => {
                no_value(&inline)?;
                out.clean = true;
            }
            "no-init" | "noinit" => {
                no_value(&inline)?;
                out.no_init += 1;
            }
            "statistics" => {
                no_value(&inline)?;
                out.statistics = true;
            }
            "norootforbuild" => {
                no_value(&inline)?;
                out.norootforbuild = true;
            }
            "uid" => {
                let value = take_value(&mut index)?;
                let parsed = value
                    .split_once(':')
                    .and_then(|(uid, gid)| {
                        Some((uid.parse::<u32>().ok()?, gid.parse::<u32>().ok()?))
                    })
                    .filter(|(uid, gid)| *uid != 0 && *gid != 0);
                out.uid = Some(
                    parsed.ok_or_else(|| refuse("--uid argument must be uid:gid".to_owned()))?,
                );
            }
            "changelog" => {
                no_value(&inline)?;
                out.changelog = true;
            }
            "release" => out.release = Some(take_value(&mut index)?),
            "buildflavor" | "build-flavor" | "obs-multibuild" | "obsmultibuild" => {
                out.flavor = Some(take_value(&mut index)?)
            }
            "obs-package" | "obspackage" => out.obs_package = Some(take_value(&mut index)?),
            "disturl" => out.disturl = Some(take_value(&mut index)?),
            "incarnation" => {
                out.incarnation = Some(parse_u64_flag("--incarnation", &take_value(&mut index)?)?)
            }
            "buildtime" => {
                out.buildtime = Some(parse_u64_flag("--buildtime", &take_value(&mut index)?)?)
            }
            "vcs" => out.vcs = Some(take_value(&mut index)?),
            "reason" => out.reason = Some(take_value(&mut index)?),
            "jobs" => {
                let value = parse_u64_flag("--jobs", &take_value(&mut index)?)?;
                out.jobs = Some(
                    u32::try_from(value)
                        .ok()
                        .filter(|jobs| *jobs > 0)
                        .ok_or_else(|| refuse("--jobs argument must be positive".to_owned()))?,
                );
            }
            "threads" => {
                let value = parse_u64_flag("--threads", &take_value(&mut index)?)?;
                out.threads = Some(
                    u32::try_from(value)
                        .ok()
                        .filter(|threads| *threads > 0)
                        .ok_or_else(|| refuse("--threads argument must be positive".to_owned()))?,
                );
            }
            "define" => out.defines.push(take_value(&mut index)?),
            "with" => out.with_features.push(take_value(&mut index)?),
            "without" => out.without_features.push(take_value(&mut index)?),
            "extra-packs" | "extrapacks" | "X" => {
                let value = take_value(&mut index)?;
                let packs: Vec<String> = value.split_whitespace().map(str::to_owned).collect();
                if packs.is_empty() {
                    return Err(refuse(
                        "--extra-packs names no packages; refusing".to_owned(),
                    ));
                }
                out.extra_packs.extend(packs);
            }
            "target" => out.target = Some(take_value(&mut index)?),
            "stage" => out.stage = Some(take_value(&mut index)?),
            "buildtool-opt" => out.buildtool_opts.push(take_value(&mut index)?),
            "debuginfo" | "debug" => {
                no_value(&inline)?;
                out.debuginfo = true;
            }
            "baselibs" => {
                no_value(&inline)?;
                out.baselibs = Some("baselibs");
            }
            "baselibs-internal" => {
                no_value(&inline)?;
                out.baselibs = Some("baselibs-internal");
            }
            "checks" => {
                no_value(&inline)?;
                out.checks = Some(true);
            }
            "no-checks" | "nochecks" => {
                no_value(&inline)?;
                out.checks = Some(false);
            }
            "sccache" => {
                no_value(&inline)?;
                out.sccache = true;
            }
            "ccache" => match inline.as_deref() {
                Some("sccache") => out.sccache = true,
                Some(_) => {
                    return Err(refuse(
                        "--ccache value is not supported: sccache only".to_owned(),
                    ));
                }
                None => out.ccache_bare = true,
            },
            "ccache-type" => {
                let value = take_value(&mut index)?;
                if value == "sccache" {
                    out.sccache = true;
                } else {
                    return Err(refuse(
                        "--ccache-type value is not supported: sccache only".to_owned(),
                    ));
                }
            }
            "ccache-archive" | "pkg-ccache" => {
                // Stock defaults these flags to ccache type;
                // silently reinterpreting a ccache archive as
                // sccache is refused at parse time.
                return Err(refuse(format!(
                    "--{name} is not supported: sccache only \
                     (--sccache-archive for an sccache archive)"
                )));
            }
            "sccache-uri" | "sccache-archive" => {
                let value = take_value(&mut index)?;
                if looks_like_url(&value) {
                    return Err(refuse(format!(
                        "--{name} with a URL is not supported: the engine never \
                         fetches; pass a placed file path"
                    )));
                }
                out.sccache = true;
                match name.as_str() {
                    "sccache-uri" => out.sccache_uri = Some(value),
                    _ => out.sccache_archive = Some(value),
                }
            }
            "ccache-create-archive" => {
                no_value(&inline)?;
                out.sccache_create_archive = true;
            }
            "oldpackages" => out.oldpackages.push(take_value(&mut index)?),
            "repos-directory" => out.repos_directory = Some(take_value(&mut index)?),
            "kiwi-parameter" => {
                // Each value is one kiwi-ng parameter and
                // most spellings start with `-`
                // (`--ignore-repos`, `--add-repo`, ...), so
                // the next token is taken verbatim for
                // this flag alone; the sequence judges
                // whole once the recipe type is known.
                let value = match &inline {
                    Some(value) if !value.is_empty() => value.clone(),
                    Some(_) => {
                        return Err(refuse("--kiwi-parameter needs an agrument".to_owned()));
                    }
                    None => match args.get(index) {
                        Some(value) if !value.is_empty() => {
                            index += 1;
                            value.clone()
                        }
                        _ => {
                            return Err(refuse("--kiwi-parameter needs an agrument".to_owned()));
                        }
                    },
                };
                out.kiwi_parameters.push(value);
            }
            "copy-sources-asis" => {
                no_value(&inline)?;
                out.staging = StagingMode::CopyAsIs;
            }
            "linksources" => {
                no_value(&inline)?;
                out.staging = StagingMode::Link;
            }
            "signdummy" => {
                no_value(&inline)?;
                out.signdummy = true;
            }
            "wipe" => {
                no_value(&inline)?;
                out.wipe = true;
            }
            "kill" => {
                no_value(&inline)?;
                out.kill = true;
            }
            "sysrq" => {
                let value = take_value(&mut index)?;
                if value.chars().count() != 1 {
                    return Err(refuse(
                        "--sysrq argument must be a single character".to_owned(),
                    ));
                }
                out.sysrq = Some(value);
            }
            "verbose" => {
                let value = take_value(&mut index)?;
                match value.as_str() {
                    "vm" | "all" => out.ignored.push(format!("--verbose {value}")),
                    _ => out
                        .warnings
                        .push("WARNING: unknown verbose option".to_owned()),
                }
            }
            "vm-type" => {
                let value = take_value(&mut index)?;
                match value.as_str() {
                    "none" | "chroot" | "podman" | "docker" | "nspawn" => {
                        out.ignored.push(format!("--vm-type={value}"));
                    }
                    _ => {
                        return Err(refuse(
                            "--vm-type value is not supported: VM isolation is not \
                             supported; isolation is the container/Pod the caller runs"
                                .to_owned(),
                        ));
                    }
                }
            }
            "vm-memory" | "xenmemory" | "memory" => {
                out.memory_bytes = Some(parse_mib_flag("--vm-memory", &take_value(&mut index)?)?)
            }
            "vm-disk-size" | "vmdisk-rootsize" => {
                out.disk_size_bytes =
                    Some(parse_mib_flag("--vm-disk-size", &take_value(&mut index)?)?)
            }
            "vm-swap-size" | "vmdisk-swapsize" => {
                out.swap_size_bytes =
                    Some(parse_mib_flag("--vm-swap-size", &take_value(&mut index)?)?)
            }
            _ => {
                if let Some(reason) = refused_flag(&name) {
                    return Err(refuse(format!("--{name} is not supported: {reason}")));
                }
                if let Some((canonical, takes_arg)) = ignored_flag(&name) {
                    if takes_arg {
                        let _ = take_value(&mut index)?;
                    } else {
                        no_value(&inline)?;
                    }
                    out.ignored.push(canonical.to_owned());
                } else {
                    return Err(refuse("Unknown option. Exit.".to_owned()));
                }
            }
        }
    }
    // Combinations no single flag arm can judge. Each refuses
    // naming the flags instead of silently dropping one of them.
    if let (Some(jobs), Some(threads)) = (out.jobs, out.threads)
        && jobs != threads
    {
        return Err(refuse(format!(
            "--jobs {jobs} and --threads {threads} disagree; refusing instead \
             of dropping one"
        )));
    }
    if out.clean && out.no_init > 0 {
        return Err(refuse(
            "--clean and --no-init disagree; refusing instead of dropping one".to_owned(),
        ));
    }
    if out.norootforbuild
        && out
            .uid
            .is_some_and(|uid| uid != (DEFAULT_BUILD_UID, DEFAULT_BUILD_GID))
    {
        return Err(refuse(
            "--norootforbuild and --uid disagree; refusing instead of dropping one".to_owned(),
        ));
    }
    let store_sources = [
        ("--sccache-uri", &out.sccache_uri),
        ("--sccache-archive", &out.sccache_archive),
    ]
    .iter()
    .filter(|(_, value)| value.is_some())
    .map(|(flag, _)| *flag)
    .collect::<Vec<_>>();
    if store_sources.len() > 1 {
        return Err(refuse(format!(
            "{} name different sccache stores; refusing instead of dropping one",
            store_sources.join(" and ")
        )));
    }
    if out.ccache_bare && !out.sccache {
        return Err(refuse(
            "bare --ccache without --ccache-type=sccache is not supported: \
             sccache only"
                .to_owned(),
        ));
    }
    if out.sccache_create_archive && !out.sccache {
        return Err(refuse(
            "--ccache-create-archive without --sccache or a sccache store \
             archive; refusing"
                .to_owned(),
        ));
    }
    out.disk_bytes()?;
    // Lifecycle verbs act on the root alone: a second verb, a
    // recipe, or any build flag beside one refuses naming the
    // combination instead of silently dropping it. Inert VM
    // plumbing (`--vm-type=docker`, `--vm-disk`, ...) stays
    // accepted, as bs_worker passes it with lifecycle calls.
    let lifecycle: Vec<&str> = [
        ("--wipe", out.wipe),
        ("--kill", out.kill),
        ("--sysrq", out.sysrq.is_some()),
    ]
    .iter()
    .filter(|(_, set)| *set)
    .map(|(flag, _)| *flag)
    .collect();
    if lifecycle.len() > 1 {
        return Err(refuse(format!(
            "{} disagree; refusing instead of dropping one",
            lifecycle.join(" and ")
        )));
    }
    if let [verb] = lifecycle.as_slice() {
        let build_flags: Vec<&str> = [
            ("a recipe", !out.recipes.is_empty()),
            ("--clean", out.clean),
            ("--no-init", out.no_init > 0),
            ("--changelog", out.changelog),
            ("--rpmlist", out.rpmlist.is_some()),
            ("--dist", out.dist.is_some()),
            ("--configdir", out.configdir.is_some()),
            ("--arch", out.arch.is_some()),
            ("--hostarch", out.hostarch.is_some()),
            ("--logfile", out.logfile.is_some()),
            ("--no-timestamps", out.no_timestamps),
            ("--statistics", out.statistics),
            ("--norootforbuild", out.norootforbuild),
            ("--uid", out.uid.is_some()),
            ("--release", out.release.is_some()),
            ("--buildflavor", out.flavor.is_some()),
            ("--obs-package", out.obs_package.is_some()),
            ("--disturl", out.disturl.is_some()),
            ("--incarnation", out.incarnation.is_some()),
            ("--buildtime", out.buildtime.is_some()),
            ("--vcs", out.vcs.is_some()),
            ("--reason", out.reason.is_some()),
            ("--jobs", out.jobs.is_some()),
            ("--threads", out.threads.is_some()),
            ("--define", !out.defines.is_empty()),
            ("--with", !out.with_features.is_empty()),
            ("--without", !out.without_features.is_empty()),
            ("--extra-packs", !out.extra_packs.is_empty()),
            ("--target", out.target.is_some()),
            ("--stage", out.stage.is_some()),
            ("--buildtool-opt", !out.buildtool_opts.is_empty()),
            ("--debuginfo", out.debuginfo),
            (
                if out.baselibs == Some("baselibs-internal") {
                    "--baselibs-internal"
                } else {
                    "--baselibs"
                },
                out.baselibs.is_some(),
            ),
            ("--checks/--no-checks", out.checks.is_some()),
            (
                "--sccache",
                out.sccache || out.sccache_create_archive || out.ccache_bare,
            ),
            ("--oldpackages", !out.oldpackages.is_empty()),
            ("--repos-directory", out.repos_directory.is_some()),
            ("--kiwi-parameter", !out.kiwi_parameters.is_empty()),
            (
                "--copy-sources-asis/--linksources",
                out.staging != StagingMode::Copy,
            ),
            ("--signdummy", out.signdummy),
            ("--vm-memory", out.memory_bytes.is_some()),
            ("--vm-disk-size/--vm-swap-size", out.disk_bytes()?.is_some()),
        ]
        .iter()
        .filter(|(_, set)| *set)
        .map(|(flag, _)| *flag)
        .collect();
        if !build_flags.is_empty() {
            return Err(refuse(format!(
                "{verb} with {} disagree; refusing instead of dropping one",
                build_flags.join(", ")
            )));
        }
    }
    Ok(out)
}

fn help_text(env: &Env) -> String {
    let root = sanitize_log_field(env.get("BUILD_ROOT").unwrap_or("/var/tmp/build-root"));
    format!(
        "\nSome comments for build\n-----------------------\n\n\
         With build you can create binary packages. They will be built in a\n\
         container root. This root system will be setup automatically. Normally\n\
         you can simply call build with a recipe file as parameter - nothing\n\
         else has to be set.\n\n\
         If you want to set the directory where the build root will be setup\n\
         (at the moment it uses {root}), simply set the environment variable\n\
         BUILD_ROOT or pass --root.\n\n\
         Example:\n\n  export BUILD_ROOT=/var/tmp/mybuildroot\n\n\
         When the build command succeeds, the packages can be found under\n\
         $BUILD_ROOT/usr/src/packages/RPMS/ (rpm) or the per-format result\n\
         directory under $BUILD_ROOT/usr/src/packages/.\n\n\
         Known Parameters:\n\n\
         \x20 --help      You already got it :)\n\n\
         \x20 --clean     Delete old build root before initializing it\n\n\
         \x20 --wipe      Completely removes build environment and exits.\n\
         \x20             Only a root this engine created (valid marker)\n\
         \x20             is removed, and only with no build running in it.\n\
         \x20             Linux only; refuses elsewhere, and when build\n\
         \x20             processes cannot be verified.\n\n\
         \x20 --kill      Kill the build running in the build root and exit.\n\
         \x20             Only processes tied to a marked root are signalled.\n\
         \x20             Linux only; refuses elsewhere, and when build\n\
         \x20             processes cannot be verified.\n\n\
         \x20 --sysrq C   Refused: container isolation has no VM kernel.\n\n\
         \x20 --changelog Stamp the recipe .changes file onto the spec.\n\n\
         \x20 --baselibs-internal\n\
         \x20             Generate the modelled baselibs packages\n\
         \x20             a baselibs.conf names for this\n\
         \x20             architecture; unmodelled generation\n\
         \x20             refuses.\n\n\
         \x20 --no-init (--noinit) Skip initialization of build root and\n\
         \x20             start with build\n\
         \x20             immediately. Given twice, also skip TOPDIR init.\n\n\
         \x20 --no-checks Do not run checks (postbuild and %check)\n\n\
         \x20 --logfile logfile\n\
         \x20             Capture build output to logfile. Defaults to\n\
         \x20             .build.log in the build root.\n\n\
         \x20 --root DIR  Build root directory.\n\n\
         \x20 --rpmlist FILE\n\
         \x20             Resolved dependency list with placed package files.\n\
         \x20             Solving and fetching are the caller's job.\n\n\
         \x20 --dist DIST Distro buildconfig file, or name under --configdir.\n\n\
         \x20 --arch ARCH Target architecture.\n\n\
         \x20 --statistics\n\
         \x20             Write OTHER/_statistics timing lines.\n\n\
         \x20 --norootforbuild\n\
         \x20             Force building with user 'abuild'.\n\n\
         Modelled build parameters (a value flag takes --flag=value\n\
         or --flag value; repeating a scalar flag, the last value wins,\n\
         as stock GetOptions; combinations that would drop a setting\n\
         refuse naming both):\n\n\
         \x20 --configdir DIR   Directory bare --dist names resolve under.\n\
         \x20 --hostarch ARCH   Host architecture (alias --host-arch;\n\
         \x20                   default: --arch).\n\
         \x20 --uid UID:GID     Build user identity.\n\
         \x20 --release RELEASE Release stamped on built packages.\n\
         \x20 --buildflavor FLAVOR Multibuild flavor.\n\
         \x20 --obs-package NAME OBS package name.\n\
         \x20 --disturl URL     Distribution URL stamp.\n\
         \x20 --incarnation N   Worker incarnation stamp.\n\
         \x20 --buildtime EPOCH Build time stamp.\n\
         \x20 --vcs TEXT        Source revision stamp.\n\
         \x20 --reason TEXT     Build reason stamp.\n\
         \x20 --jobs N          Parallel jobs (alias shape: --threads N).\n\
         \x20 --threads N       Parallel jobs; must agree with --jobs.\n\
         \x20 --define TEXT     Macro define; repeatable.\n\
         \x20 --with FEATURE    Enable a build feature; repeatable.\n\
         \x20 --without FEATURE Disable a build feature; repeatable.\n\
         \x20 --extra-packs NAMES Extra packages to install; repeatable.\n\
         \x20 --target TARGET   Build target selection.\n\
         \x20 --stage STAGE     Build stage selection.\n\
         \x20 --buildtool-opt OPT Build tool option; repeatable.\n\
         \x20 --debuginfo       Generate debuginfo packages (alias --debug).\n\
         \x20 --baselibs        Refused: baselibs generation is\n\
         \x20                   --baselibs-internal only.\n\
         \x20 --checks          Run checks (the default).\n\
         \x20 --no-timestamps   Log lines without timestamps.\n\
         \x20 --sccache         Enable the sccache compiler cache.\n\
         \x20 --ccache=sccache / --ccache-type sccache\n\
         \x20                   sccache spelling of the cache; bare\n\
         \x20                   --ccache needs --ccache-type=sccache,\n\
         \x20                   any other cache type refuses.\n\
         \x20 --sccache-uri FILE Placed sccache store file.\n\
         \x20 --sccache-archive FILE Placed sccache store archive.\n\
         \x20 --ccache-create-archive Write the sccache store back.\n\
         \x20 --oldpackages DIR Previous packages directory; repeatable.\n\
         \x20 --repos-directory DIR Placed repositories directory.\n\
         \x20 --kiwi-parameter PARAM Scheduler kiwi parameter; repeatable,\n\
         \x20                   judged whole for a kiwi recipe.\n\
         \x20 --copy-sources-asis Stage sources as-is.\n\
         \x20 --linksources     Link sources into the root.\n\
         \x20 --signdummy       Plant the stock dummy sign stub.\n\
         \x20 --verbose WHAT    Verbose class (vm/all; others warn).\n\
         \x20 --vm-type TYPE    none/chroot/podman/docker/nspawn accepted\n\
         \x20                   as inert plumbing; VM types refuse.\n\
         \x20 --vm-memory MIB   Memory limit.\n\
         \x20 --vm-disk-size MIB Disk limit (plus --vm-swap-size).\n\
         \x20 --vm-swap-size MIB Swap size added to the disk limit.\n\n\
         Inert VM plumbing is accepted, ignored, and logged by name:\n\
         --vm-disk, --vm-swap, --vm-disk-filesystem,\n\
         --vm-disk-filesystem-options, --vm-disk-mount-options,\n\
         --vm-disk-clean, --vm-use-mkfs-copyin, --vm-hugetlbfs,\n\
         --vm-kernel, --vm-initrd, --vm-cmdline, --vm-user,\n\
         --vm-watchdog, --cachedir.\n\n\
         Refused by name: VM isolation flags (--kvm, --xen, --uml,\n\
         --qemu, --lxc, --zvm, --openstack, --ec2, --pvm,\n\
         --emulator, --emulator-script, --vm-emulator-script,\n\
         --vm-args, --vm-custom-opt, --vm-network, --vm-net,\n\
         --vm-netdev, --vm-device, --vm-telnet,\n\
         --vm-enable-console, --vm-worker, --vm-worker-nr,\n\
         --vm-worker-no, --vm-server, --vm-region,\n\
         --vm-openstack-flavor, --openstack-flavor), interactive\n\
         shell flags (--shell, --shell-cmd, --shell-after-fail),\n\
         solving/fetching flags (--repo, --repository, --rpms,\n\
         --obs, --list-state, --liststate), --verify,\n\
         --nosignature, --useusedforbuild, --lint, --icecream,\n\
         --overlay, --rsync-src, --rsync-dest,\n\
         --containers-directory, unhonoured VM settings\n\
         (--vm-options, --vm-filesystem, --vm-mount-options,\n\
         --vm-clean), ccache archives (--ccache-archive,\n\
         --pkg-ccache; sccache only), and recipe modes with no\n\
         backend slot (--skip-bundle, --rpm-build-in-place,\n\
         --rpm-build-in-place-noprep, --rpm-recipe-in-subdir,\n\
         --rpm-noprep). Unknown options\n\
         exit 1. The full surface contract is docs/integration.md\n\
         in the source tree.\n\n\
         A first argument of `info` or `run` selects the JSON\n\
         surface (buildcrab info <info.json>, buildcrab run\n\
         <request.json> <verdict.json>), so a recipe literally\n\
         named info or run builds after a bare -- : buildcrab -- run\n\
         A bare -- anywhere ends option parsing; every later\n\
         argument is a recipe.\n\n\
         VM isolation and --shell do not exist: isolation is the\n\
         container/Pod the caller runs.\n\n\
         Remember to have fun!\n"
    )
}

/// obs-build recipe type, from the recipe file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuildType {
    Spec,
    Dsc,
    Arch,
    Apk,
    Flatpak,
    Docker,
    Kiwi,
    ProductCompose,
    PreinstallImage,
    Other(&'static str),
}

impl BuildType {
    fn name(self) -> &'static str {
        match self {
            BuildType::Spec => "spec",
            BuildType::Dsc => "dsc",
            BuildType::Arch => "arch",
            BuildType::Apk => "apk",
            BuildType::Flatpak => "flatpak",
            BuildType::Docker => "docker",
            BuildType::Kiwi => "kiwi",
            BuildType::ProductCompose => "productcompose",
            BuildType::PreinstallImage => "preinstallimage",
            BuildType::Other(name) => name,
        }
    }

    /// Backend id for types with a backend slot; the rest refuse at
    /// init naming the type, never silently approximated.
    fn backend(self) -> Option<&'static str> {
        match self {
            BuildType::Spec => Some("rpm"),
            BuildType::Dsc => Some("deb"),
            BuildType::Arch => Some("arch"),
            BuildType::Apk => Some("apk"),
            BuildType::Flatpak => Some("flatpak"),
            BuildType::Docker => Some("docker"),
            BuildType::Kiwi => Some("kiwi"),
            BuildType::ProductCompose => Some("productcompose"),
            BuildType::PreinstallImage => Some("preinstallimage"),
            BuildType::Other(_) => None,
        }
    }

    /// Binary format the type builds, as buildconfig
    /// `Binarytype:` names it. Docker, kiwi,
    /// productcompose, and other types have no modelled
    /// binary format: no stock spelling is evidenced, so
    /// none is invented to refuse against.
    fn binary_type(self) -> Option<&'static str> {
        match self {
            // Preinstallimage is derived from the recipe
            // name in an rpm-shaped project.
            BuildType::Spec | BuildType::Flatpak | BuildType::PreinstallImage => Some("rpm"),
            BuildType::Dsc => Some("deb"),
            BuildType::Arch => Some("arch"),
            BuildType::Apk => Some("apk"),
            _ => None,
        }
    }

    /// TOPDIR directories created for the type, relative to TOPDIR.
    fn topdir_dirs(self, host_arch: &str) -> Vec<String> {
        let dirs: &[&str] = match self {
            BuildType::Spec => &[
                "BUILD",
                "SOURCES",
                "SPECS",
                "SRPMS",
                "BUILDROOT",
                "OTHER",
                "RPMS/noarch",
                "RPMS/i386",
            ],
            BuildType::Dsc => &["OTHER", "SOURCES", "DEBS"],
            BuildType::Arch => &["OTHER", "SOURCES", "ARCHPKGS", "BUILD"],
            BuildType::Apk => &["OTHER", "SOURCES", "APKS", "BUILD"],
            BuildType::Flatpak => &["OTHER", "SOURCES", "FLATPAK_ROOT"],
            BuildType::Docker => &["SOURCES"],
            BuildType::Kiwi => &["OTHER", "SOURCES", "KIWI"],
            BuildType::ProductCompose => &["OTHER", "SOURCES", "PRODUCT", "BUILD", "RPMS", "SRPMS"],
            BuildType::PreinstallImage => &["OTHER"],
            BuildType::Other(_) => &["OTHER", "SOURCES"],
        };
        let mut dirs: Vec<String> = dirs.iter().map(|dir| (*dir).to_owned()).collect();
        if self == BuildType::Spec {
            dirs.push(format!("RPMS/{host_arch}"));
        }
        dirs
    }
}

/// Strip a `_service:<service>:` prefix from a source file name,
/// preserving non-UTF-8 names byte for byte: staging a lossy
/// rename would stage a different name than the caller's tree.
fn strip_service_prefix_os(name: &OsStr) -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let bytes = name.as_bytes();
        if let Some(rest) = bytes.strip_prefix(b"_service:")
            && let Some(colon) = rest.iter().position(|byte| *byte == b':')
        {
            let stripped = &rest[colon + 1..];
            if !stripped.is_empty() {
                return OsString::from_vec(stripped.to_vec());
            }
        }
        name.to_owned()
    }
    #[cfg(not(unix))]
    {
        match name.to_str() {
            Some(text) => OsString::from(strip_service_prefix(text)),
            None => name.to_owned(),
        }
    }
}

/// Build type of a possibly non-UTF-8 recipe name: exact names
/// are ASCII, so a non-UTF-8 name can only claim by extension.
fn build_type_of_os(name: &OsStr) -> Option<BuildType> {
    let stripped = strip_service_prefix_os(name);
    if let Some(text) = stripped.to_str() {
        return build_type_of(text);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = stripped.as_bytes();
        let ends = |suffix: &[u8]| bytes.ends_with(suffix);
        Some(match () {
            _ if ends(b".spec") || ends(b".src.rpm") => BuildType::Spec,
            _ if ends(b".dsc") => BuildType::Dsc,
            _ if ends(b".kiwi") => BuildType::Kiwi,
            _ if ends(b".productcompose") => BuildType::ProductCompose,
            _ if bytes.starts_with(b"Dockerfile.") => BuildType::Docker,
            _ if ends(b".livebuild") => BuildType::Other("livebuild"),
            _ if bytes.starts_with(b"mkosi.") => BuildType::Other("mkosi"),
            _ => return None,
        })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Strip a `_service:<service>:` prefix from a source file name.
fn strip_service_prefix(name: &str) -> &str {
    match name.strip_prefix("_service:") {
        Some(rest) => match rest.split_once(':') {
            Some((_, stripped)) if !stripped.is_empty() => stripped,
            _ => name,
        },
        None => name,
    }
}

fn build_type_of(recipe_name: &str) -> Option<BuildType> {
    let name = strip_service_prefix(recipe_name);
    Some(match name {
        "PKGBUILD" => BuildType::Arch,
        "APKBUILD" => BuildType::Apk,
        "flatpak.yaml" | "flatpak.yml" | "flatpak.json" => BuildType::Flatpak,
        "Dockerfile" => BuildType::Docker,
        "build.collax" => BuildType::Other("collax"),
        "_preinstallimage" => BuildType::PreinstallImage,
        "simpleimage" => BuildType::Other("simpleimage"),
        "snapcraft.yaml" => BuildType::Other("snapcraft"),
        "appimage.yml" => BuildType::Other("appimage"),
        "Chart.yaml" => BuildType::Other("helm"),
        "fissile.yml" => BuildType::Other("fissile"),
        "debian.control" => BuildType::Dsc,
        _ if name.ends_with(".spec") || name.ends_with(".src.rpm") => BuildType::Spec,
        _ if name.ends_with(".dsc") => BuildType::Dsc,
        _ if name.ends_with(".kiwi") => BuildType::Kiwi,
        _ if name.ends_with(".productcompose") => BuildType::ProductCompose,
        _ if name.starts_with("Dockerfile.") => BuildType::Docker,
        _ if name.ends_with(".livebuild") => BuildType::Other("livebuild"),
        _ if name.starts_with("mkosi.") => BuildType::Other("mkosi"),
        _ => return None,
    })
}

#[derive(Debug)]
struct Recipe {
    build_type: BuildType,
    /// Recipe path relative to the source tree, `_service:` stripped.
    relative: PathBuf,
    /// Display name for log lines.
    file_name: String,
    sources: PathBuf,
}

fn absolutize(env: &Env, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        env.cwd.join(path)
    }
}

/// Recipe file name with any `_service:` prefix stripped.
fn stripped_recipe_name(path: &Path) -> OsString {
    strip_service_prefix_os(path.file_name().unwrap_or_default())
}

/// Whether a directory-scan candidate is a `.dsc` recipe,
/// including a non-UTF-8 name claiming by extension.
fn is_dsc_candidate(path: &Path) -> bool {
    let stripped = stripped_recipe_name(path);
    if let Some(text) = stripped.to_str() {
        return text.ends_with(".dsc");
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        stripped.as_bytes().ends_with(b".dsc")
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn resolve_recipe(args: &ObsArgs, env: &Env) -> Result<Recipe, String> {
    let positional = match args.recipes.as_slice() {
        [] => env.cwd.clone(),
        [one] => absolutize(env, Path::new(one)),
        many => {
            return Err(format!(
                "multiple recipes given ({}); one verdict per build, refusing",
                many.join(", ")
            ));
        }
    };
    if positional.is_dir() {
        let mut candidates: Vec<PathBuf> = Vec::new();
        let entries = fs::read_dir(&positional)
            .map_err(|error| format!("cannot read {}: {error}", positional.display()))?;
        for entry in entries {
            let entry = entry.map_err(|error| format!("cannot read recipe directory: {error}"))?;
            // Stock directory expansion globs "$f"/*$t with
            // dotglob off, so a raw leading-dot name is never
            // a recipe candidate for any type. The raw entry
            // name is judged, not the `_service:`-stripped
            // name: `_service:x:.hidden.dsc` matches stock
            // `*.dsc`. An explicit recipe path is not a
            // directory scan and is unaffected.
            if entry.path().is_file()
                && !entry.file_name().to_string_lossy().starts_with('.')
                && build_type_of_os(&entry.file_name()).is_some()
            {
                candidates.push(entry.path());
            }
        }
        let control = positional.join("debian/control");
        if control.is_file() {
            candidates.push(control.clone());
        }
        candidates.sort();
        // Stock directory expansion resolves the deb shapes
        // by precedence within the dsc type: `*.dsc` first,
        // then the `debian.control` overlay, then
        // `debian/control`. A directory whose candidates are
        // all deb shapes therefore has one stock pick when
        // exactly one `.dsc` is present, or the overlay
        // beside the tree control with no `.dsc`; a tree
        // carrying both the `debian/` tree and the overlay
        // builds with the overlay recipe instead of refusing
        // as ambiguous. Several `.dsc` files are several
        // stock builds and stay ambiguous under one verdict
        // per build, as does any candidate of another type
        // beside the deb shapes and, with no `.dsc`, plain
        // beside `_service:`-prefixed overlay spellings (a
        // lone prefixed overlay counts, as the source view
        // strips it to the overlay name; beside a single
        // `.dsc` the pick is the `.dsc` and the source view
        // refuses the stripping collision). A symlinked
        // overlay or tree still refuses in the source view /
        // backend as before.
        if candidates.len() > 1 {
            let is_overlay = |path: &PathBuf| stripped_recipe_name(path) == "debian.control";
            let deb_shape =
                |path: &PathBuf| path == &control || is_dsc_candidate(path) || is_overlay(path);
            if candidates.iter().all(deb_shape) {
                let dsc: Vec<&PathBuf> = candidates
                    .iter()
                    .filter(|path| is_dsc_candidate(path))
                    .collect();
                if let [one] = dsc.as_slice() {
                    return recipe_from_file(one);
                }
                if dsc.is_empty() && candidates.iter().filter(|path| is_overlay(path)).count() == 1
                {
                    let overlay = candidates
                        .iter()
                        .find(|path| is_overlay(path))
                        .expect("counted one overlay");
                    return recipe_from_file(overlay);
                }
            }
        }
        return match candidates.as_slice() {
            [one] => recipe_from_file(one),
            [] => Err(format!(
                "no recipe found in {}; refusing",
                positional.display()
            )),
            many => Err(format!(
                "ambiguous recipe directory {}: {}; select one recipe explicitly",
                positional.display(),
                many.iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        };
    }
    recipe_from_file(&positional)
}

fn recipe_from_file(path: &Path) -> Result<Recipe, String> {
    if !path.is_file() {
        return Err(format!("recipe {} does not exist", path.display()));
    }
    let raw_name = path.file_name().map(OsStr::to_owned).unwrap_or_default();
    let file_name = raw_name.to_string_lossy().into_owned();
    // debian/control: the source tree is the parent of debian/.
    if file_name == "control"
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "debian")
    {
        let sources = path
            .parent()
            .and_then(Path::parent)
            .map(Path::to_owned)
            .unwrap_or_else(|| PathBuf::from("/"));
        return Ok(Recipe {
            build_type: BuildType::Dsc,
            relative: PathBuf::from("debian/control"),
            file_name: "debian/control".to_owned(),
            sources,
        });
    }
    let stripped = strip_service_prefix_os(&raw_name);
    let build_type = build_type_of_os(&raw_name).ok_or_else(|| {
        format!(
            "I don't know how to build {}",
            sanitize_log_field(&stripped.to_string_lossy())
        )
    })?;
    let sources = path
        .parent()
        .map(Path::to_owned)
        .unwrap_or_else(|| PathBuf::from("/"));
    Ok(Recipe {
        build_type,
        relative: PathBuf::from(&stripped),
        file_name: stripped.to_string_lossy().into_owned(),
        sources,
    })
}

/// Source tree view with `_service:` prefixes stripped from
/// top-level names, materialised only when such entries exist.
/// Files are copied, never hard-linked, so a backend editing its
/// staging cannot mutate the caller's sources through the view.
/// A symlink resolving inside the tree materialises as the
/// regular file it names; an escaping, dangling, or
/// non-regular target refuses, naming the path.
struct SourceView {
    path: PathBuf,
    _temp: Option<tempfile::TempDir>,
}

/// A private temporary directory: mode `0700` requested at
/// creation on Unix (a plain `tempfile` directory stands
/// under the process umask until chmodded), then pinned
/// owner-only exactly, or the directory is removed with the
/// error. The one shape every staging tempdir here takes.
fn private_tempdir(prefix: &str) -> std::io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let temp = builder.tempdir().map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("cannot create temporary directory {prefix}*: {error}"),
        )
    })?;
    // The mode pin is part of creating the private
    // tempdir: its failure carries the creation context
    // as well as the path and mode operation
    // make_dir_private names, matching exclusive_temp_dir.
    // Returning drops `temp`, removing the directory.
    buildcrab_core::make_dir_private(temp.path()).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "cannot create temporary directory {}: {error}",
                temp.path().display()
            ),
        )
    })?;
    Ok(temp)
}

fn source_view(sources: &Path) -> Result<SourceView, String> {
    // The copy decision rests on the entries and service-name
    // stripping only: the source root is a container whose
    // mode staging never propagates (stage_source_tree walks
    // the entries and creates its own destination
    // directories), so a private 0o700 root with normalized
    // entries needs no temporary copy.
    let sources_physical = buildcrab_core::physical_path(sources)
        .map_err(|error| format!("cannot resolve source tree {}: {error}", sources.display()))?;
    let needs_normalize = scan_source_tree(sources, &sources_physical)?;
    let entries: Vec<_> = fs::read_dir(sources)
        .map_err(|error| format!("cannot read source tree {}: {error}", sources.display()))?
        .collect::<Result<_, _>>()
        .map_err(|error| format!("cannot read source tree {}: {error}", sources.display()))?;
    let needs_strip = entries
        .iter()
        .any(|entry| strip_service_prefix_os(&entry.file_name()) != entry.file_name());
    if !needs_strip && !needs_normalize {
        return Ok(SourceView {
            path: sources.to_owned(),
            _temp: None,
        });
    }
    let temp = private_tempdir("buildcrab-sources-")
        .map_err(|error| format!("cannot create source view: {error}"))?;
    copy_tree_stripped(sources, temp.path(), true, &sources_physical)?;
    Ok(SourceView {
        path: temp.path().to_owned(),
        _temp: Some(temp),
    })
}

/// Whether the symlink at `path` names a regular file
/// resolving inside the source tree at `root_physical`.
/// Escaping, dangling, looping, and non-regular targets
/// refuse fail-closed, naming the path.
fn internal_source_link(path: &Path, root_physical: &Path) -> Result<(), String> {
    let resolved = buildcrab_core::physical_path(path).map_err(|_| {
        format!(
            "source tree entry {} is a symlink that does not resolve inside the source tree; refusing to stage it",
            path.display()
        )
    })?;
    if resolved == root_physical || !resolved.starts_with(root_physical) {
        return Err(format!(
            "source tree entry {} is a symlink resolving outside the source tree; refusing to stage it",
            path.display()
        ));
    }
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        _ => Err(format!(
            "source tree entry {} is a symlink to a non-regular or missing file; refusing to stage it",
            path.display()
        )),
    }
}

/// Refuse escaping symlinks and non-regular entries anywhere
/// in the tree. Reports whether any mode differs from the
/// normalized source mode, so the view copies instead of
/// exposing the caller's modes; an internal symlink always
/// copies, materialising as a plain file.
fn scan_source_tree(dir: &Path, root_physical: &Path) -> Result<bool, String> {
    let mut needs_normalize = false;
    for entry in
        fs::read_dir(dir).map_err(|error| format!("cannot read {}: {error}", dir.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", dir.display()))?;
        let file_type = entry
            .file_type()
            .map_err(|error| format!("cannot stat {}: {error}", entry.path().display()))?;
        if file_type.is_symlink() {
            internal_source_link(&entry.path(), root_physical)?;
            needs_normalize = true;
        } else if file_type.is_dir() {
            needs_normalize |= mode_needs_normalize(&entry.path(), true)?;
            needs_normalize |= scan_source_tree(&entry.path(), root_physical)?;
        } else if file_type.is_file() {
            needs_normalize |= mode_needs_normalize(&entry.path(), false)?;
        } else {
            return Err(format!(
                "source tree entry {} is not a regular file or directory",
                entry.path().display()
            ));
        }
    }
    Ok(needs_normalize)
}

fn mode_needs_normalize(path: &Path, is_dir: bool) -> Result<bool, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|error| format!("cannot stat {}: {error}", path.display()))?
            .permissions()
            .mode()
            & 0o7777;
        Ok(mode != normalized_source_mode(mode, is_dir))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, is_dir);
        Ok(false)
    }
}

/// The one normalized source mode calculation, shared by
/// the scan fast path and the copy path so they cannot
/// disagree: directories and executable files 0o755,
/// other files 0o644. Special bits never survive.
fn normalized_source_mode(mode: u32, is_dir: bool) -> u32 {
    if is_dir || mode & 0o111 != 0 {
        0o755
    } else {
        0o644
    }
}

/// Copy the tree, stripping `_service:` prefixes at the top level
/// only; nested names are copied verbatim.
fn copy_tree_stripped(
    from: &Path,
    to: &Path,
    top_level: bool,
    root_physical: &Path,
) -> Result<(), String> {
    for entry in
        fs::read_dir(from).map_err(|error| format!("cannot read {}: {error}", from.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", from.display()))?;
        let name = entry.file_name();
        let target_name = if top_level {
            strip_service_prefix_os(&name)
        } else {
            name.clone()
        };
        let target = to.join(&target_name);
        if target.exists() {
            return Err(format!(
                "source entry {} collides with {} after _service: stripping; refusing",
                name.to_string_lossy(),
                target.display()
            ));
        }
        let file_type = entry
            .file_type()
            .map_err(|error| format!("cannot stat {}: {error}", entry.path().display()))?;
        if file_type.is_symlink() {
            internal_source_link(&entry.path(), root_physical)?;
            copy_contained_source(&entry.path(), root_physical, &target)?;
        } else if file_type.is_dir() {
            buildcrab_core::ensure_staged_dir(&target)
                .map_err(|error| format!("cannot ensure {}: {error}", target.display()))?;
            copy_tree_stripped(&entry.path(), &target, false, root_physical)?;
        } else if file_type.is_file() {
            copy_contained_source(&entry.path(), root_physical, &target)?;
        } else {
            return Err(format!(
                "source tree entry {} is not a regular file or directory",
                entry.path().display()
            ));
        }
    }
    Ok(())
}

/// Stage one source-tree entry through its verified
/// opened descriptor: containment resolves after the open
/// and must name the opened inode, so an entry swapped
/// after the scan cannot stage an outside file. The
/// published mode is the normalized mode of the opened
/// file.
fn copy_contained_source(source: &Path, root_physical: &Path, target: &Path) -> Result<(), String> {
    buildcrab_core::copy_contained_file_masked(source, root_physical, target, |mode| {
        normalized_source_mode(mode, false)
    })
    .map_err(|error| format!("cannot stage {}: {error}", source.display()))?;
    Ok(())
}

/// The distro identity macro family: every identity branch
/// (continuation refusal, presence, apk/arch conflict, and
/// the non-spec scheduler-macro consumption below) judges
/// this one list, so a new identity marker cannot be
/// silently missed by one branch. `distribution` is judged
/// beside it where its value names a distro; the arch
/// branch excepts `arch_linux`, which agrees with the arch
/// proof.
const IDENTITY_MACROS: &[&str] = &[
    "suse_version",
    "is_opensuse",
    "leap_version",
    "_vendor",
    "sle_version",
    "fedora",
    "rhel",
    "arch_linux",
];

/// Distros whose file-name stem alone proves nothing: the
/// identity needs the Type/Binarytype proof in
/// `distro_from_buildconfig_identity`, as with the Factory
/// stem. A format claiming a simple identity adds its
/// distro here and a `simple_identity_distro` branch there.
const STEM_ONLY_DISTROS: &[&str] = &["arch", "archlinux", "alpine", "debian", "Debian"];

/// Stem prefixes that likewise prove nothing alone
/// (`debian:13` without the prjconf tuple proof).
const STEM_ONLY_PREFIXES: &[&str] = &["debian:", "Debian:"];

/// The distro a simple Type/Binarytype identity proof
/// names: the file-name stem must agree with one of
/// `aliases`, or be the exact worker spelling
/// `.build.config` carrying no identity in its name, and
/// the result is always the `canonical` distro. A stem
/// naming another modelled distro, and any other
/// unmodelled stem, contradicts the proof.
fn simple_identity_distro(
    id: &str,
    canonical: &str,
    aliases: &[&str],
    worker_spelling: bool,
    disagree: &dyn Fn() -> String,
) -> Result<DistroConfig, String> {
    // Only an alias stem and the worker .build.config
    // spelling pass beside the proof; a noncanonical stem
    // is a named config, never the worker spelling.
    let stem_agrees = match DistroConfig::new(id).ok() {
        Some(named) => aliases.contains(&named.id()),
        None => worker_spelling,
    };
    if !stem_agrees {
        return Err(disagree());
    }
    DistroConfig::new(canonical).map_err(|error| error.to_string())
}

/// Identity macros whose continued definition (defined,
/// no single-line value) proves nothing either way.
const CONTINUED_IDENTITY_MACROS: [&str; 11] = [
    "arch_linux",
    "suse_version",
    "is_opensuse",
    "leap_version",
    "_vendor",
    "sle_version",
    "fedora",
    "rhel",
    "distribution",
    "debian",
    "debian_version",
];

/// A continued identity definition is present, not absent:
/// `get` alone reads it as unset.
fn continued_identity_macro(macros: &buildcrab_backends::rpm::MacroSet) -> bool {
    CONTINUED_IDENTITY_MACROS
        .iter()
        .any(|name| macros.is_defined(name) && macros.get(name).is_none())
}

/// What a `distribution` value names. It also carries the
/// worker project name, so only a value naming a distro at
/// its start counts as identity; a project called
/// `home:Leap:demo` is not Leap identity. A distro-naming
/// value outside the modelled forms (Slowroll, Factory
/// beside Leap macros, Debian, ...) is contradictory
/// identity, never a project name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DistributionIdentity {
    WorkerProject,
    Tumbleweed,
    Leap,
    Debian,
    Other,
}

fn distribution_identity(distribution: &str) -> DistributionIdentity {
    // Agreeing distribution forms per tuple, colon project
    // spellings included: Factory/Tumbleweed naming agrees
    // only with Tumbleweed, Leap naming only with Leap.
    if matches!(
        distribution,
        "Tumbleweed" | "openSUSE:Factory" | "openSUSE:Tumbleweed"
    ) || distribution.starts_with("openSUSE Tumbleweed")
    {
        return DistributionIdentity::Tumbleweed;
    }
    if distribution == "openSUSE Leap"
        || distribution == "openSUSE:Leap"
        || distribution.starts_with("openSUSE Leap ")
        || distribution.starts_with("openSUSE:Leap:")
    {
        return DistributionIdentity::Leap;
    }
    // Broad prefix detection, exact agreement judged
    // beside the tuple: a Debian-prefixed value outside
    // the agreeing spellings (Debian-12) is contradictory
    // identity, never a project name.
    if distribution.starts_with("Debian") {
        return DistributionIdentity::Debian;
    }
    if [
        "openSUSE", "SUSE", "SLE", "Fedora", "Red Hat", "CentOS", "Ubuntu", "Arch", "Alpine",
    ]
    .iter()
    .any(|name| distribution.starts_with(name))
    {
        return DistributionIdentity::Other;
    }
    DistributionIdentity::WorkerProject
}

/// Modelled Alpine distribution naming: `Alpine`,
/// `Alpine Linux`, each optionally carrying a
/// `major.minor` release after a space or colon.
/// `None` is an Alpine-prefixed form outside that shape
/// (`AlpineLinux 3.19`, `Alpine-3.19`): unmodelled
/// identity, never a prefix pass beside the apk proof.
fn alpine_distribution_release(distribution: &str) -> Option<Option<&str>> {
    let rest = distribution.strip_prefix("Alpine")?;
    let rest = rest.strip_prefix(" Linux").unwrap_or(rest);
    if rest.is_empty() {
        return Some(None);
    }
    let release = rest.strip_prefix(' ').or_else(|| rest.strip_prefix(':'))?;
    let (major, minor) = release.split_once('.')?;
    (!major.is_empty()
        && major.chars().all(|c| c.is_ascii_digit())
        && !minor.is_empty()
        && minor.chars().all(|c| c.is_ascii_digit()))
    .then_some(Some(release))
}

/// The distro a buildconfig names, from its file stem (`id`)
/// cross-checked against the macro identity proof. The worker
/// spelling `.build.config` carries no identity in its name,
/// so only a modelled identity proof names a distro there:
/// the Tumbleweed, Leap, SLE, or SLFO macro tuple, the
/// Debian prjconf tuple, or the Alpine apk proof below.
/// The Factory stem
/// is the claimed entry, so it requires the full tuple proof — no identity macros at all
/// does not pass on the stem alone; a Leap stem likewise
/// requires the Leap tuple, with any stem release
/// cross-checked against the tuple major. A non-Factory stem
/// must not carry Tumbleweed macros, and partial identity macros
/// (a Tumbleweed version alone, a lone vendor, an unexpanded
/// version) prove nothing either way and refuse. Contradictory
/// identity macros (`fedora`/`rhel`, a `distribution`
/// naming a different distro, `sle_version` beside a tuple
/// it does not belong to) refuse beside any tuple or
/// claimed stem. A plain non-Tumbleweed version
/// macro classifies the macros as not Tumbleweed. Alpine
/// identity is the buildconfig `Type: apk` or
/// `Binarytype: apk` proof (stock alpine.conf carries the
/// Binarytype and no Type): the worker spelling names
/// Alpine from the proof alone, the alpine stem without
/// the proof proves nothing, and the proof beside a stem
/// naming another distro or beside rpm identity macros
/// refuses. Arch Linux identity is the same shape: the
/// `Type: arch` or `Binarytype: arch` proof names
/// `archlinux` from the worker spelling or an arch stem,
/// the stem alone proves nothing, and the proof beside
/// another stem or rpm identity macros refuses. The stem arrives as a value, not a file name,
/// so the cross-check needs no colon-bearing file name on
/// disk.
fn distro_from_buildconfig_identity(
    id: &str,
    file: &Path,
    config: &buildcrab_backends::rpm::buildconfig::BuildConfig,
) -> Result<DistroConfig, String> {
    let macros = &config.macros;
    // The exact worker filename, stem included, is the only
    // noncanonical stem a proof may name a distro for; any
    // other invalid stem is a named config whose name
    // disagrees, never the worker spelling by default.
    let worker_spelling =
        id == ".build" && file.file_name().is_some_and(|name| name == ".build.config");
    if continued_identity_macro(macros) {
        return Err(format!(
            "buildconfig {} macro identity disagrees with the distro \
             named by its file name; refusing",
            file.display()
        ));
    }
    let tumbleweed = macros.get("suse_version") == Some("1699")
        && macros.get("is_opensuse") == Some("1")
        && matches!(macros.get("leap_version"), None | Some("0" | ""))
        && macros.get("_vendor") == Some("suse");
    // A plain nonzero numeric version macro for another
    // distro family; `%{nil}`/0/empty is the unset spelling.
    let plain_nonzero = |name: &str| {
        macros.get(name).is_some_and(|value| {
            !value.is_empty()
                && value.chars().all(|c| c.is_ascii_digit())
                && !value.trim_start_matches('0').is_empty()
        })
    };
    let distribution = macros.get("distribution").unwrap_or_default();
    let distribution_class = distribution_identity(distribution);
    let distribution_tumbleweed = distribution_class == DistributionIdentity::Tumbleweed;
    let distribution_leap = distribution_class == DistributionIdentity::Leap;
    let distribution_debian = distribution_class == DistributionIdentity::Debian;
    let distribution_other = distribution_class == DistributionIdentity::Other;
    let distribution_arch = distribution.starts_with("Arch");
    let distribution_alpine = distribution.starts_with("Alpine");
    let other_family = macros.is_defined("arch_linux")
        || plain_nonzero("sle_version")
        || plain_nonzero("fedora")
        || plain_nonzero("rhel")
        || distribution_other
        || distribution_leap;
    // Present-but-unmodelled identity values refuse beside
    // any tuple or stem: only the unset spellings (absent,
    // empty, `0`) pass, so a malformed or unexpanded
    // `sle_version`/`fedora`/`rhel`/`leap_version` beside a
    // modelled tuple is contradictory identity, not noise.
    let unset = |name: &str| matches!(macros.get(name), None | Some("" | "0"));
    let plain_numeric = |name: &str| {
        macros
            .get(name)
            .is_some_and(|value| !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()))
    };
    // Canonical modelled Leap release: major 15 or 16, a
    // single-digit minor, no leading zeros.
    let canonical_leap_release = |release: &str| {
        release.split_once('.').is_some_and(|(major, minor)| {
            matches!(major, "15" | "16")
                && minor.len() == 1
                && minor.chars().all(|c| c.is_ascii_digit())
        })
    };
    let leap_version_release = match macros.get("leap_version") {
        None | Some("" | "0") => None,
        Some(value) => {
            let release = format!(
                "{}.{}",
                value.get(..2).unwrap_or_default(),
                value.get(3..).unwrap_or_default()
            );
            (value.len() == 4
                && value.as_bytes().get(2) == Some(&b'0')
                && canonical_leap_release(&release))
            .then_some(release)
        }
    };
    let identity_malformed = ["sle_version", "fedora", "rhel"]
        .iter()
        .any(|name| !unset(name) && !plain_numeric(name))
        || (!unset("leap_version") && leap_version_release.is_none())
        || matches!(macros.get("is_opensuse"), Some(value) if !matches!(value, "" | "0" | "1"))
        || macros
            .get("suse_version")
            .is_some_and(|value| !value.is_empty() && !plain_numeric("suse_version"));
    // The modelled Leap tuple, bounded to the real Leap
    // 15/16 shapes: `is_opensuse` 1 and vendor `suse` beside
    // `suse_version` 1500 (Leap 15), 1600 (Leap 16), or 1610
    // (Leap 16.1), no fedora/rhel identity, and a
    // `distribution` that is either the worker project name
    // or Leap naming. On Leap 15 the SLE base identity is
    // part of the shape: `sle_version` 150600 proves 15.6.
    // The release minor is proven only by `leap_version`
    // (`1506` is 15.6), that `sle_version`, `1610`, or a
    // Leap-naming `distribution` (`openSUSE:Leap:16.0`);
    // `1600` alone proves the major, never the minor, so an
    // unproven minor stays `None` instead of guessing.
    let distribution_leap_release = distribution
        .strip_prefix("openSUSE:Leap:")
        .map(|release| release.strip_suffix(":Update").unwrap_or(release))
        .or_else(|| distribution.strip_prefix("openSUSE Leap "))
        .filter(|release| canonical_leap_release(release));
    let sle_version_release = match macros.get("sle_version") {
        Some(value) if value.len() == 6 && value.starts_with("150") && value.ends_with("00") => {
            let release = format!("15.{}", &value[3..4]);
            canonical_leap_release(&release).then_some(release)
        }
        _ => None,
    };
    let suse_version_release =
        (macros.get("suse_version") == Some("1610")).then(|| "16.1".to_owned());
    let proven_releases: Vec<&str> = [
        leap_version_release.as_deref(),
        distribution_leap_release,
        sle_version_release.as_deref(),
        suse_version_release.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    let leap_release = proven_releases.first().map(|release| (*release).to_owned());
    let leap_release_disagrees = proven_releases
        .iter()
        .any(|release| Some(*release) != leap_release.as_deref());
    let leap_major = match macros.get("suse_version") {
        Some("1500") => Some("15"),
        Some("1600" | "1610") => Some("16"),
        _ => None,
    };
    let leap = !macros.is_defined("arch_linux")
        && macros.get("is_opensuse") == Some("1")
        && macros.get("_vendor") == Some("suse")
        && leap_major.is_some()
        && leap_release.as_deref().is_none_or(|release| {
            release
                .split_once('.')
                .is_some_and(|(major, _)| Some(major) == leap_major)
        })
        && !leap_release_disagrees
        && !identity_malformed
        && !plain_nonzero("fedora")
        && !plain_nonzero("rhel")
        && (leap_major == Some("15") || !plain_nonzero("sle_version"))
        && (leap_major != Some("15") || unset("sle_version") || sle_version_release.is_some())
        && !distribution_tumbleweed
        && !distribution_other
        && (!distribution_leap
            || matches!(distribution, "openSUSE Leap" | "openSUSE:Leap")
            || distribution_leap_release.is_some());
    // The modelled SLE/SLFO tuples, bounded to the corpus
    // identity fixtures: `is_opensuse` 0 beside `suse_version`
    // 1500 and a `sle_version` proving the service pack
    // (`150700` is SP7, the same encoding the Leap 15 shape
    // carries) names `SUSE:SLE-15` with that release, and
    // `suse_version` 1600 with no `sle_version` names
    // `SUSE:SLFO` with no release. The vendor is absent or
    // `suse` (the fixtures carry none), no Leap/Fedora/RHEL
    // identity rides beside either, and `distribution` is
    // the worker project name: distro-naming distribution
    // outside the modelled forms refuses instead of passing
    // on a prefix.
    let sle_release = match macros.get("sle_version") {
        Some(value)
            if value.len() == 6
                && value.starts_with("150")
                && value.ends_with("00")
                && value.as_bytes()[3].is_ascii_digit()
                && value.as_bytes()[3] != b'0' =>
        {
            Some(format!("SP{}", &value[3..4]))
        }
        _ => None,
    };
    let suse_family = !macros.is_defined("arch_linux")
        && macros.get("is_opensuse") == Some("0")
        && matches!(macros.get("_vendor"), None | Some("suse"))
        && unset("leap_version")
        && !plain_nonzero("fedora")
        && !plain_nonzero("rhel")
        && !identity_malformed
        && distribution_class == DistributionIdentity::WorkerProject;
    let sle = suse_family && macros.get("suse_version") == Some("1500") && sle_release.is_some();
    let slfo = suse_family && macros.get("suse_version") == Some("1600") && unset("sle_version");
    let identity_macros_present = IDENTITY_MACROS.iter().any(|name| macros.is_defined(name))
        || distribution_tumbleweed
        || distribution_leap
        || distribution_other;
    let not_tumbleweed = macros.get("suse_version").is_some_and(|version| {
        !version.is_empty() && version.chars().all(|c| c.is_ascii_digit()) && version != "1699"
    }) || other_family;
    let contradictory = identity_malformed
        || (tumbleweed && (other_family || distribution_other))
        || (distribution_tumbleweed && (other_family || not_tumbleweed && !tumbleweed));
    let disagree = || {
        format!(
            "buildconfig {} macro identity disagrees with the distro \
             named by its file name; refusing",
            file.display()
        )
    };
    if contradictory {
        return Err(disagree());
    }
    // Debian identity is the stock prjconf tuple: Type dsc,
    // Binarytype deb, Repotype debian, and the version macros
    // (%debian 13 beside %debian_version 1300). The macros
    // name the release; a dsc/deb config without them (Ubuntu
    // and other deb derivatives share the type lines) proves
    // no Debian release and refuses. Partial or disagreeing
    // version macros refuse beside any stem.
    let debian_macro = macros.get("debian");
    let debian_version_macro = macros.get("debian_version");
    let debian_release = match (debian_macro, debian_version_macro) {
        (Some(release), Some(version))
            if !release.is_empty()
                && release.chars().all(|c| c.is_ascii_digit())
                && !release.starts_with('0')
                && version == format!("{release}00") =>
        {
            Some(release.to_owned())
        }
        _ => None,
    };
    // Repotype is exact debian, or debian:<release>
    // agreeing with the macros: a colon suffix naming
    // another release or distro is contradictory
    // identity, never an unjudged decoration.
    let debian_shape = config.recipe_type.as_deref() == Some("dsc")
        && config.binary_type.as_deref() == Some("deb")
        && config.repo_type.as_deref().is_some_and(|repo| {
            repo == "debian"
                || debian_release
                    .as_deref()
                    .is_some_and(|release| repo == format!("debian:{release}"))
        });
    let debian_macros_present = macros.is_defined("debian") || macros.is_defined("debian_version");
    if debian_shape || debian_macros_present {
        if !debian_shape || debian_release.is_none() || identity_macros_present {
            return Err(disagree());
        }
        let release = debian_release.expect("checked above");
        // The %distribution macro cross-checks beside the
        // tuple like every other identity; Ubuntu identity
        // macros never reach here, buildconfig_settings
        // refusing them as unmodelled for the dsc backend.
        // On the worker spelling %distribution
        // carries the project name, which proves nothing
        // either way; distro-naming values must agree with
        // the proven release (other distro naming already
        // refuses via identity_macros_present). The stem
        // bound below is the same shape: only debian,
        // debian:<release>, Debian:<release>, and the
        // worker .build.config spelling pass; other stems
        // fail closed.
        let distribution_agrees = !distribution_debian
            || distribution == "Debian"
            || distribution == format!("Debian {release}")
            || distribution == format!("Debian:{release}");
        if !distribution_agrees {
            return Err(disagree());
        }
        let stem_agrees = match DistroConfig::new(id).ok() {
            Some(named) => {
                named.id() == "debian"
                    || named.id() == format!("debian:{release}")
                    || named.id() == format!("Debian:{release}")
            }
            None => worker_spelling,
        };
        if !stem_agrees {
            return Err(disagree());
        }
        return DistroConfig::new("debian")
            .and_then(|distro| distro.with_release(release))
            .map_err(|error| error.to_string());
    }
    if distribution_debian {
        return Err(disagree());
    }
    let alpine = config.binary_type.as_deref() == Some("apk")
        || config.recipe_type.as_deref() == Some("apk");
    if alpine {
        // Alpine distribution naming agrees with the apk
        // proof; any other identity macro beside it
        // contradicts, as in the arch branch below.
        let alpine_conflict = IDENTITY_MACROS.iter().any(|name| macros.is_defined(name))
            || distribution_tumbleweed
            || distribution_leap
            || (distribution_other && !distribution_alpine);
        if alpine_conflict {
            return Err(disagree());
        }
        simple_identity_distro(id, "alpine", &["alpine"], worker_spelling, &disagree)?;
        // The Alpine release proof is the RepoURL version
        // segment (`.../alpine/v3.20/...`): every RepoURL
        // must agree on one modelled release, otherwise
        // the identity carries no release and no claimed
        // entry matches. latest-stable proves no release.
        let modelled = |url: &str| {
            url.split("/alpine/v").nth(1).and_then(|rest| {
                let version = rest.split('/').next()?;
                let (major, minor) = version.split_once('.')?;
                (major.chars().all(|c| c.is_ascii_digit())
                    && !major.is_empty()
                    && minor.chars().all(|c| c.is_ascii_digit())
                    && !minor.is_empty())
                .then(|| version.to_owned())
            })
        };
        // Any RepoURL without the modelled segment, or
        // modelled releases disagreeing, drops the release:
        // part of the closure is outside the proven scope.
        let mut releases = config.repo_urls.iter().map(|url| modelled(url));
        let release = releases
            .next()
            .flatten()
            .filter(|release| releases.all(|other| other.as_deref() == Some(release.as_str())));
        // Alpine distribution naming carrying a release
        // cross-checks against the RepoURL proof, as Debian
        // naming does beside its tuple; an Alpine-prefixed
        // form outside the modelled shape refuses instead
        // of passing on the prefix alone.
        if distribution_alpine {
            match alpine_distribution_release(distribution) {
                Some(Some(named)) if release.as_deref() != Some(named) => {
                    return Err(disagree());
                }
                Some(_) => {}
                None => return Err(disagree()),
            }
        }
        let distro = DistroConfig::new("alpine").map_err(|error| error.to_string())?;
        return match release {
            Some(release) => distro
                .with_release(release)
                .map_err(|error| error.to_string()),
            None => Ok(distro),
        };
    }
    let archlinux = config.binary_type.as_deref() == Some("arch")
        || config.recipe_type.as_deref() == Some("arch");
    if archlinux {
        // The arch_linux define and Arch distribution
        // naming agree with the arch proof; any other
        // identity macro beside it contradicts.
        let arch_conflict = IDENTITY_MACROS
            .iter()
            .filter(|name| **name != "arch_linux")
            .any(|name| macros.is_defined(name))
            || distribution_tumbleweed
            || distribution_leap
            || (distribution_other && !distribution_arch);
        if arch_conflict {
            return Err(disagree());
        }
        return simple_identity_distro(
            id,
            "archlinux",
            &["arch", "archlinux"],
            worker_spelling,
            &disagree,
        );
    }
    let leap_distro = |release: Option<String>| {
        let distro = DistroConfig::new("openSUSE:Leap").map_err(|error| error.to_string())?;
        match release {
            Some(release) => distro
                .with_release(release)
                .map_err(|error| error.to_string()),
            None => Ok(distro),
        }
    };
    let sle_distro = |release: Option<String>| {
        let distro = DistroConfig::new("SUSE:SLE-15").map_err(|error| error.to_string())?;
        match release {
            Some(release) => distro
                .with_release(release)
                .map_err(|error| error.to_string()),
            None => Ok(distro),
        }
    };
    let Some(named) = DistroConfig::new(id).ok() else {
        if worker_spelling && tumbleweed {
            return DistroConfig::new("openSUSE:Factory").map_err(|error| error.to_string());
        }
        if worker_spelling && leap {
            return leap_distro(leap_release);
        }
        if worker_spelling && sle {
            return sle_distro(sle_release);
        }
        if worker_spelling && slfo {
            return DistroConfig::new("SUSE:SLFO").map_err(|error| error.to_string());
        }
        if tumbleweed || leap || sle || slfo {
            // A complete tuple beside an unmodelled stem
            // disagrees with that stem, as in the apk and
            // arch branches; only absent proof is missing
            // identity.
            return Err(disagree());
        }
        return Err(format!(
            "buildconfig {} carries no modelled distro identity; refusing",
            file.display()
        ));
    };
    if named.id() == "openSUSE:Factory" {
        // The claimed entry: the stem alone proves nothing.
        if tumbleweed {
            return Ok(named);
        }
        return Err(disagree());
    }
    if STEM_ONLY_DISTROS.contains(&named.id())
        || STEM_ONLY_PREFIXES
            .iter()
            .any(|prefix| named.id().starts_with(prefix))
    {
        // No Type/Binarytype proof above: the stem alone
        // proves nothing, as with the Factory stem.
        return Err(disagree());
    }
    if named.id() == "openSUSE:Leap" || named.id().starts_with("openSUSE:Leap:") {
        // A Leap stem normalizes to the Leap distro with the
        // release split out, and requires the tuple proof: the
        // stem alone never names a Leap target. A stem release
        // must agree with a proven release, and its major must
        // agree with the tuple major when the minor is
        // unproven.
        let stem_release = named.id().strip_prefix("openSUSE:Leap:");
        if stem_release.is_some_and(|stem| !canonical_leap_release(stem)) {
            return Err(disagree());
        }
        if !leap
            || stem_release.is_some_and(|stem| {
                leap_release.as_deref().is_some_and(|proven| proven != stem)
                    || stem.split_once('.').map(|(major, _)| major) != leap_major
            })
        {
            return Err(disagree());
        }
        return leap_distro(leap_release.or_else(|| stem_release.map(str::to_owned)));
    }
    if named.id() == "SUSE:SLE-15" || named.id().starts_with("SUSE:SLE-15:") {
        // An SLE stem normalizes to the SLE distro with the
        // service pack split out, and requires the tuple
        // proof: the stem alone never names an SLE target,
        // and a stem service pack must agree with the one
        // the tuple proves.
        let stem_release = named.id().strip_prefix("SUSE:SLE-15:");
        if !sle || stem_release.is_some_and(|stem| Some(stem) != sle_release.as_deref()) {
            return Err(disagree());
        }
        return sle_distro(sle_release);
    }
    if named.id() == "SUSE:SLFO" || named.id().starts_with("SUSE:SLFO:") {
        // The SLFO stem likewise requires its tuple and
        // carries no release: a colon suffix is an
        // unmodelled release spelling, never split out.
        if !slfo || named.id() != "SUSE:SLFO" {
            return Err(disagree());
        }
        return DistroConfig::new("SUSE:SLFO").map_err(|error| error.to_string());
    }
    if tumbleweed || distribution_tumbleweed || leap || sle || slfo {
        // A claimed tuple beside a stem naming another
        // distro disagrees, Leap included: the tuple names
        // its own distro, never the stem's.
        return Err(disagree());
    }
    if !identity_macros_present || not_tumbleweed {
        return Ok(named);
    }
    Err(format!(
        "buildconfig {} carries partial distro identity macros; \
         refusing instead of trusting the file name alone",
        file.display()
    ))
}

/// The manifest runtime id and version a flatpak recipe
/// names, parsed typed from the recipe file.
fn flatpak_manifest_runtime(view: &Path, recipe: &Recipe) -> Result<(String, String), String> {
    // Read from the source view, never the caller tree: the
    // view refused symlinks and stripped _service: names, so
    // the identity read cannot escape the tree or miss the
    // stripped recipe the backend will load.
    let path = view.join(&recipe.relative);
    let format = buildcrab_backends::flatpak::ManifestFormat::from_path(&recipe.relative)
        .map_err(|error| error.to_string())?;
    let content = read_text_capped(&path, MAX_RECIPE_PROBE_BYTES, "flatpak manifest")?;
    let manifest = buildcrab_backends::flatpak::parse_manifest(format, &content)
        .map_err(|error| error.to_string())?;
    Ok((manifest.runtime, manifest.runtime_version))
}

/// Flatpak distro identity: the manifest runtime id and
/// version, proven against the buildconfig project shape.
/// `Type: flatpak` must be present (the recipe name alone
/// does not prove a flatpak project), and the base closure
/// identity macros must be the modelled Tumbleweed shape
/// the corpus proved (`suse_version` 1699, `is_opensuse` 1,
/// no Leap/SLE/Fedora/RHEL identity): another base is a
/// different, unproven shape and refuses instead of
/// building claimed against it.
fn flatpak_distro_from_buildconfig(
    file: &Path,
    config: &buildcrab_backends::rpm::buildconfig::BuildConfig,
    runtime: &str,
    version: &str,
) -> Result<DistroConfig, String> {
    if config.recipe_type.as_deref() != Some("flatpak") {
        return Err(format!(
            "buildconfig {} carries no Type: flatpak proof; refusing",
            file.display()
        ));
    }
    let macros = &config.macros;
    // The modelled Tumbleweed tuple, the same identity
    // checks the rpm buildconfig classifier runs: a
    // continued identity definition is present, not unset,
    // a contradictory `_vendor` refuses (absent or `suse`
    // both model the base: the identity proof here is the
    // version tuple beside Type: flatpak, and the rpm
    // classifier requires `_vendor` for spec recipes), the
    // Debian identity macros refuse in any form (the
    // ordinary classifier reads either beside a Tumbleweed
    // tuple as contradictory identity, continued
    // definitions included), and `distribution`
    // must be the worker project name or Tumbleweed naming
    // -- Slowroll/Leap/other distro naming beside the tuple
    // is a different base, not a project name. The
    // distribution value itself is never echoed.
    let unset = |name: &str| matches!(macros.get(name), None | Some("" | "0"));
    let distribution = macros.get("distribution").unwrap_or_default();
    let base_modelled = !continued_identity_macro(macros)
        && macros.get("suse_version") == Some("1699")
        && macros.get("is_opensuse") == Some("1")
        && matches!(macros.get("_vendor"), None | Some("suse"))
        && unset("leap_version")
        && unset("sle_version")
        && unset("fedora")
        && unset("rhel")
        && !macros.is_defined("arch_linux")
        && !macros.is_defined("debian")
        && !macros.is_defined("debian_version")
        && matches!(
            distribution_identity(distribution),
            DistributionIdentity::WorkerProject | DistributionIdentity::Tumbleweed
        );
    if !base_modelled {
        return Err(format!(
            "buildconfig {} base closure identity is not the modelled \
             Tumbleweed shape; refusing",
            file.display()
        ));
    }
    DistroConfig::new(runtime)
        .and_then(|distro| distro.with_release(version))
        .map_err(|error| error.to_string())
}

/// Resolve `--dist`: an existing file is a buildconfig parsed
/// typed; a bare name resolves to `<configdir>/<name>.conf`;
/// anything else refuses at init naming the dist. A dist that is
/// neither an existing file nor a bare name never joins the
/// configdir, so it cannot escape it. Returns the distro and any
/// precedence warnings for the log.
fn resolve_distro(
    args: &ObsArgs,
    env: &Env,
    build_type: BuildType,
    rpmlist_dist: Option<&str>,
    arch: &str,
    flatpak_runtime: Option<&(String, String)>,
) -> Result<(DistroConfig, Vec<String>), String> {
    let mut warnings = Vec::new();
    let explicit = args
        .dist
        .clone()
        .or_else(|| env.get("BUILD_DIST").map(str::to_owned));
    if let (Some(explicit), Some(from_rpmlist)) = (&explicit, rpmlist_dist)
        && explicit != from_rpmlist
    {
        warnings.push(format!(
            "dist {} from --dist/BUILD_DIST overrides rpmlist dist {}",
            sanitize_log_field(explicit),
            sanitize_log_field(from_rpmlist)
        ));
    }
    let dist = explicit.or_else(|| rpmlist_dist.map(str::to_owned));
    let Some(dist) = dist else {
        return DistroConfig::new("default")
            .map(|distro| (distro, warnings))
            .map_err(|error| error.to_string());
    };
    if looks_like_url(&dist) {
        return Err(
            "--dist with a URL needs config fetching, which is caller-owned; refusing".to_owned(),
        );
    }
    let as_file = absolutize(env, Path::new(&dist));
    let configdir = args
        .configdir
        .clone()
        .or_else(|| env.get("CONFIG_DIR").map(str::to_owned));
    let (id, file) = if as_file.is_file() {
        let id = as_file
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| dist.clone());
        (id, Some(as_file))
    } else if let Some(configdir) = &configdir {
        validate_bare_name("--dist", &dist)?;
        let configdir = absolutize(env, Path::new(configdir));
        let candidate = configdir.join(format!("{dist}.conf"));
        if candidate.is_file() {
            // The resolved file must stay inside the configdir,
            // symlink components included.
            let canonical_dir = physical_path(&configdir).map_err(|error| {
                format!("cannot resolve configdir {}: {error}", configdir.display())
            })?;
            let canonical_candidate = physical_path(&candidate).map_err(|error| {
                format!(
                    "cannot resolve buildconfig {}: {error}",
                    candidate.display()
                )
            })?;
            if canonical_candidate.parent() != Some(canonical_dir.as_path()) {
                return Err(format!(
                    "unknown dist {dist:?}: buildconfig {} escapes the configdir; refusing",
                    candidate.display()
                ));
            }
            (dist.clone(), Some(candidate))
        } else {
            return Err(format!(
                "unknown dist {dist:?}: no buildconfig at {}",
                candidate.display()
            ));
        }
    } else {
        return Err(format!(
            "unknown dist {dist:?}: not a buildconfig file and no --configdir given"
        ));
    };
    let distro = DistroConfig::new(id.clone()).ok();
    if let Some(file) = file {
        let text = read_text_capped(&file, MAX_BUILDCONFIG_BYTES, "buildconfig")?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let config = parse_buildconfig_for_arch(text, arch)
            .map_err(|error| format!("buildconfig {}: {error}", file.display()))?;
        // Format agreement first: a Type/Binarytype naming
        // another format refuses naming the mismatch,
        // never masked by the identity refusal below.
        // Buildconfig `Release:` may be an rpm release
        // template (`1.<CI_CNT>`) or the worker-substituted
        // concrete form; either travels as the `release`
        // distro setting below, never as
        // `DistroConfig::release`. The rpm plan honours a
        // template against the concrete request release and
        // refuses it without one.
        let mut settings = buildconfig_settings(&config, arch, build_type)
            .map_err(|message| format!("buildconfig {}: {message}", file.display()))?;
        // BuildFlags validate through the shared validator
        // for every non-spec backend (deb, arch, apk,
        // flatpak, docker, kiwi, preinstallimage,
        // productcompose): scheduler/publisher flags pass
        // and are consumed here, excludebuild naming this
        // package and unknown flags refuse naming the
        // flag, never silently dropped and never travelling
        // to a backend that would refuse the setting by
        // key. Docker and kiwi model `sbom:<format>` as
        // SBOM generation beside the build artifacts (the
        // stock recipes generate it there); the other
        // backends' SBOM is publisher-generated. Docker
        // additionally models `dockerarg:NAME=value` as
        // `--build-arg` (a malformed shape refuses instead
        // of dropping as stock drops it) and generates
        // against the resolved dist/configdir
        // (`sbom_config`); stock kiwi generation passes
        // dist/configdir only for the container types
        // (`postprocess_kiwi_containers`), so the config
        // travels exactly there and none travels for a
        // non-container type. Docker
        // also models the container format buildflags,
        // judged whole. Docker and kiwi model the judged
        // `container-timestamp` buildflag. The whole
        // buildflags list travels as the applied
        // `buildflags` setting and the backend judges it
        // whole at init, declare, and plan. No other
        // stock recipe consumes dockerarg.
        // Spec buildflags travel to the rpm backend, which
        // validates them under its richer policy. A type
        // with no backend slot keeps refusing the setting
        // below like every other unapplied setting.
        if build_type != BuildType::Spec && build_type.backend().is_some() {
            let policy = match build_type {
                BuildType::Docker => buildcrab_backends::BuildflagPolicy::docker(),
                BuildType::Kiwi => buildcrab_backends::BuildflagPolicy::kiwi(),
                _ => buildcrab_backends::BuildflagPolicy::scheduler_only(),
            };
            let mut retained = Vec::new();
            for (key, values) in settings {
                if key == "buildflags" {
                    buildcrab_backends::validate_buildflags(
                        &values,
                        policy,
                        buildcrab_backends::BuildflagContext {
                            package: buildcrab_backends::package_identity(
                                args.obs_package.as_deref(),
                                args.disturl.as_deref(),
                            ),
                            ..Default::default()
                        },
                    )
                    .map_err(|error| format!("buildconfig {}: {error}", file.display()))?;
                    if matches!(build_type, BuildType::Docker | BuildType::Kiwi) {
                        retained.push((key, values));
                    }
                } else {
                    retained.push((key, values));
                }
            }
            settings = retained;
        }
        if build_type == BuildType::Flatpak {
            // The buildconfig proves the project shape (Type:
            // flatpak over the modelled Tumbleweed base
            // closure); the target identity is the manifest
            // runtime. Base-closure directives (macros,
            // optflags, buildflags, release template) are
            // solver data already reflected in the rpmlist
            // closure, with no flatpak consumer, so they do
            // not travel as distro settings.
            let (runtime, version) = flatpak_runtime.ok_or_else(|| {
                "flatpak build without a manifest runtime identity; refusing".to_owned()
            })?;
            // Only the exact worker spelling may carry a
            // noncanonical stem beside the flatpak proof.
            if DistroConfig::new(&id).is_err()
                && !(id == ".build" && file.file_name().is_some_and(|name| name == ".build.config"))
            {
                return Err(format!(
                    "buildconfig {} macro identity disagrees with the distro \
                     named by its file name; refusing",
                    file.display()
                ));
            }
            return flatpak_distro_from_buildconfig(&file, &config, runtime, version)
                .map(|distro| (distro, warnings));
        }
        let mut distro = distro_from_buildconfig_identity(&id, &file, &config)?;
        // Settings a non-spec backend applies: arch honours
        // the buildconfig Release template as its pkgrel
        // stamp opt-in, docker and kiwi apply their
        // retained whole buildflags lists (dockerarg
        // stamps, sbom generation, container-timestamp,
        // and docker container format choices). Every
        // other setting refuses rather than
        // travelling to a backend that drops it.
        let applied: &[&str] = match build_type {
            BuildType::Arch => &["release"],
            BuildType::Docker | BuildType::Kiwi => &["buildflags"],
            _ => &[],
        };
        let unapplied: Vec<&str> = settings
            .iter()
            .map(|(key, _)| *key)
            .filter(|key| !applied.contains(key))
            .collect();
        if build_type != BuildType::Spec && !unapplied.is_empty() {
            // Name the setting keys, never their values: a
            // buildflag value is untrusted config text.
            return Err(format!(
                "buildconfig {} carries settings ({}) the {} backend does not understand; refusing",
                file.display(),
                unapplied.join(", "),
                build_type.name()
            ));
        }
        for (key, values) in settings {
            distro = distro
                .with_setting(key, values)
                .map_err(|error| error.to_string())?;
        }
        return Ok((distro, warnings));
    }
    let distro =
        distro.ok_or_else(|| format!("unknown dist {id:?}: not a canonical distro name"))?;
    Ok((distro, warnings))
}

/// Whether the SBOM dist/configdir travels with this
/// build: stock passes it to the docker generation and
/// to the kiwi container generation in
/// `postprocess_kiwi_containers`, never to the kiwi
/// non-container generation. The kiwi type judges
/// through the backend parse of the staged recipe; an
/// unparsable recipe carries no config and refuses
/// whole at the backend, where the recipe is read
/// again, but a recipe that cannot be read capped
/// (over the probe cap, unreadable, not UTF-8) refuses
/// naming it here instead of silently judging
/// non-container and dropping the config.
fn sbom_config_travels(
    backend: &str,
    distro: &DistroConfig,
    view: &SourceView,
    recipe: &Recipe,
    arch: &str,
) -> Result<bool, String> {
    let requested = distro
        .settings()
        .get("buildflags")
        .is_some_and(|flags| flags.iter().any(|flag| flag.starts_with("sbom:")));
    if !requested {
        return Ok(false);
    }
    match backend {
        "docker" => Ok(true),
        "kiwi" => {
            let text = read_text_capped(
                &view.path.join(&recipe.relative),
                MAX_RECIPE_PROBE_BYTES,
                "kiwi recipe",
            )?;
            Ok(buildcrab_backends::kiwi::kiwi_container_type(&text, arch).unwrap_or(false))
        }
        _ => Ok(false),
    }
}

/// The SBOM generation inputs a docker or kiwi
/// container buildconfig carrying `sbom:<format>`
/// travels with: the resolved
/// dist identity stock `generate_sbom --dist` is pointed
/// at (an existing buildconfig file as its absolute
/// path, a bare name as the name, from
/// `--dist`/`BUILD_DIST` over the rpmlist dist, the
/// `resolve_distro` precedence) and the config directory
/// bare names resolve under (`--configdir`/`CONFIG_DIR`,
/// defaulting to the stock `/usr/lib/build/configs`).
/// Generation runs host-side, as stock runs it, so
/// both paths resolve on the host and a host-only
/// buildconfig path travels as given. No dist
/// identity refuses instead of guessing a config.
fn sbom_config(
    args: &ObsArgs,
    env: &Env,
    rpmlist_dist: Option<&str>,
) -> Result<SbomConfig, String> {
    let dist = args
        .dist
        .clone()
        .filter(|dist| !dist.is_empty())
        .or_else(|| {
            env.get("BUILD_DIST")
                .filter(|dist| !dist.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| {
            rpmlist_dist
                .filter(|dist| !dist.is_empty())
                .map(str::to_owned)
        })
        .ok_or_else(|| {
            "sbom generation requires a dist identity from --dist/BUILD_DIST \
             or the rpmlist; refusing instead of generating against a guessed config"
                .to_owned()
        })?;
    if looks_like_url(&dist) {
        return Err(
            "--dist with a URL needs config fetching, which is caller-owned; refusing".to_owned(),
        );
    }
    // A POSIX-absolute dist/configdir is already the
    // host spelling generation reads and travels
    // unchanged; only a relative shape absolutizes
    // against the host cwd (refusing here where its
    // spelling is not POSIX).
    let as_file = absolutize(env, Path::new(&dist));
    let dist = if !dist.starts_with('/') && as_file.is_file() {
        as_file.to_string_lossy().into_owned()
    } else {
        dist
    };
    let configdir = args
        .configdir
        .clone()
        .filter(|configdir| !configdir.is_empty())
        .or_else(|| {
            env.get("CONFIG_DIR")
                .filter(|configdir| !configdir.is_empty())
                .map(str::to_owned)
        })
        .map(|configdir| {
            if configdir.starts_with('/') {
                PathBuf::from(configdir)
            } else {
                absolutize(env, Path::new(&configdir))
            }
        })
        .unwrap_or_else(|| PathBuf::from("/usr/lib/build/configs"));
    SbomConfig::new(dist, configdir)
        .map_err(|error| format!("docker sbom config: {error}; refusing"))
}

/// The macro name one rendered macro line defines or
/// undefines (`%name value`, `%define name value`,
/// `%global name value`, `%undefine name`, `%undef name`),
/// or `None` for a line shape carrying no single macro name
/// (a verbatim
/// directive, a continuation body, a conditional).
fn macro_line_name(line: &str) -> Option<&str> {
    let rest = line.strip_prefix('%')?;
    let (head, tail) = match rest.find(|c: char| c.is_ascii_whitespace()) {
        Some(index) => (&rest[..index], rest[index..].trim_start()),
        None => (rest, ""),
    };
    let name = match head {
        // Conditional and other verbatim directives define
        // no macro, exactly as classify_verbatim judges
        // them in the rpm config parser: `%ifarch x86_64`
        // names no macro `ifarch`.
        "dnl" | "if" | "ifarch" | "ifnarch" | "ifos" | "ifnos" | "elif" | "elifarch"
        | "elifnarch" | "elifos" | "elifnos" | "else" | "endif" | "include" | "load" => {
            return None;
        }
        "define" | "global" | "undefine" | "undef" => tail
            .split(|c: char| c.is_ascii_whitespace() || c == '(')
            .next()
            .unwrap_or_default(),
        _ => head,
    };
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then_some(name)
}

/// Buildconfig directives as distro settings: only what the
/// engine consumes travels. Solver and publishing directives
/// (Substitute, Prefer, Conflict, FileProvides, RepoURL, ...)
/// are already reflected in the resolved rpmlist and dispatch
/// the worker hands over; carrying them would refuse every
/// real prjconf for data no layer here re-decides. Directives
/// that change what the build produces and are not modelled
/// (Target) refuse, and a Type or Binarytype naming a
/// format other than the recipe's own refuses naming the
/// mismatch: a buildconfig for another format is not this
/// build's configuration.
/// Scheduler project/identity macros a non-spec buildconfig
/// may carry: consumed by the identity proof, never
/// travelling to a backend with no macro environment. A
/// format whose scheduler config carries another such macro
/// adds it here, not a branch in `buildconfig_settings`.
const SCHEDULER_IDENTITY_MACROS: &[&str] = &[
    "_project",
    "_repository",
    "_is_this_project",
    "_is_in_project",
    "arch_linux",
    "debian",
    "debian_version",
    "vendor",
    "_vendor",
    "distribution",
    "suse_version",
    "is_opensuse",
    "leap_version",
    "sle_version",
    "fedora",
    "rhel",
    "gcc_version",
];

/// Scheduler solver macros judged exactly in
/// `buildconfig_settings` for the backends whose
/// project config layers over the Tumbleweed auxiliary
/// config (kiwi, docker, productcompose):
/// `%qemu_tools` feeds the
/// kiwi-image:iso Substitute and is arch-matched
/// (`qemu-tools` on the arches whose config defines it
/// so, `%nil` elsewhere); `%image_package_conflicts`
/// feeds the build-packages:kiwi Substitute as a list
/// of `!package` conflict tokens; `%_buildcrab_corpus`
/// marks the harness corpus auxiliary config and is
/// judged only under the obs-harness feature (the
/// default build refuses it as unmodelled); the maintained
/// Tumbleweed config's toolchain preference macros
/// (lua/php/ffmpeg/ruby/python/rust prefs and friends)
/// are judged by name and plain token shape. All are solver data
/// already reflected in the rpmlist, with no
/// consumer in those backends: the judged shape neither travels nor
/// refuses, any other value refuses naming the macro.
fn judged_solver_macro(line: &str, name: &str, arch: &str) -> bool {
    // The macro parser renders a nil definition as
    // %{nil}; the source spelling is %nil. Both are the
    // same judged empty value.
    let expected: &[&str] = match name {
        "qemu_tools" => {
            if matches!(arch, "x86_64" | "aarch64" | "ppc64le" | "s390x" | "riscv64") {
                &["qemu-tools"]
            } else {
                &["%nil", "%{nil}"]
            }
        }
        #[cfg(feature = "obs-harness")]
        "_buildcrab_corpus" => &["1"],
        // Judged by token shape below, not exact value:
        // the maintained config's conflict list drifts
        // with the mini-package set, and its toolchain
        // preference values drift with the toolchain.
        "image_package_conflicts"
        | "lua_pref"
        | "php_pref"
        | "ffmpeg_pref"
        | "_with_ruby40"
        | "_with_ruby34"
        | "rb_default_ruby"
        | "rb_default_ruby_suffix"
        | "rb_default_ruby_abi"
        | "rb_build_ruby_abis"
        | "rb_build_versions"
        | "primary_python"
        | "modern_python"
        | "skip_python2"
        | "_without_python2"
        | "rust_arches"
        | "rust_tier1_arches"
        | "skelcd_compat"
        | "default_firewall_backend" => &[],
        _ => return false,
    };
    let Some(rest) = line.strip_prefix('%') else {
        return false;
    };
    let (head, tail) = match rest.find(|c: char| c.is_ascii_whitespace()) {
        Some(index) => (&rest[..index], rest[index..].trim()),
        None => (rest, ""),
    };
    let value = match head {
        // An undefine of a judged maintained macro
        // (the ruby34 opt-out beside _with_ruby40)
        // carries no value.
        "undefine" | "undef" if tail == name => "",
        "define" | "global" => {
            let Some(value) = tail.strip_prefix(name) else {
                return false;
            };
            // A parametric define (`%define name(args)`)
            // or a longer name sharing the prefix is not
            // the judged plain definition.
            if !value.starts_with(|c: char| c.is_ascii_whitespace()) {
                return false;
            }
            value.trim()
        }
        _ if head == name => tail,
        _ => return false,
    };
    let exact_value = name == "qemu_tools"
        || name == "image_package_conflicts"
        || (cfg!(feature = "obs-harness") && name == "_buildcrab_corpus");
    if !exact_value {
        // Maintained toolchain preference: plain token
        // list (a macro reference like modern_python's
        // %{primary_python} included), or the empty
        // undefine shape above.
        return value.split_whitespace().all(|token| {
            token.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '-' | '_' | '.' | '+' | ':' | '%' | '{' | '}')
            })
        });
    }
    if name == "image_package_conflicts" {
        return !value.is_empty()
            && value.split_whitespace().all(|token| {
                token.strip_prefix('!').is_some_and(|package| {
                    !package.is_empty()
                        && package.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+')
                        })
                })
            });
    }
    expected.contains(&value)
}

fn buildconfig_settings(
    config: &buildcrab_backends::rpm::buildconfig::BuildConfig,
    arch: &str,
    build_type: BuildType,
) -> Result<Vec<(&'static str, Vec<String>)>, String> {
    if let Some(target) = &config.target {
        return Err(format!(
            "Target: {target} is not modelled; refusing instead of building for the wrong target"
        ));
    }
    if let Some(recipe_type) = &config.recipe_type
        && recipe_type != build_type.name()
    {
        return Err(format!(
            "Type: {recipe_type} is not a {} build; refusing",
            build_type.name()
        ));
    }
    if let Some(binary_type) = &config.binary_type
        && let Some(expected) = build_type.binary_type()
        && binary_type != expected
    {
        return Err(format!(
            "Binarytype: {binary_type} is not {expected}; refusing"
        ));
    }
    // Release, BuildFlags, and Optflags travel as
    // settings for every build type bar preinstallimage
    // (below): resolve_distro consumes buildflags
    // through the shared validator for non-spec
    // backends, arch applies the Release template as
    // its pkgrel stamp, spec travels all three to the
    // rpm backend, and every other combination refuses
    // as an unapplied setting there instead of dropping
    // silently here. The Macros block validates below
    // for every backend bar flatpak and preinstallimage,
    // whose base macros neither travel nor refuse:
    // identity macros are consumed by the identity
    // proof, any other definition refuses naming it
    // instead of dropping unverified.
    let mut settings: Vec<(&'static str, Vec<String>)> = Vec::new();
    if let Some(release) = &config.release {
        settings.push(("release", vec![release.clone()]));
    }
    if !config.build_flags.is_empty() {
        settings.push(("buildflags", config.build_flags.clone()));
    }
    // Optflags in stock queryconfig form: the arch entry,
    // then the all-arch entry appended, rendered only when
    // an arch entry exists (stock prints no rpmrc line for a
    // lone all-arch entry). Duplicate entries are a hash in
    // stock, so the last entry per arch wins.
    // The last entry per arch wins. An arch entry that
    // exists with empty flags (the Leap shape:
    // `Optflags: x86_64` beside a flagged all-arch entry)
    // still prints in stock queryconfig, with the
    // all-arch flags appended; only a lone all-arch entry
    // prints nothing.
    let last_entry = |wanted: &str| {
        config
            .optflags
            .iter()
            .rev()
            .find(|(entry_arch, _)| entry_arch == wanted)
            .map(|(_, flags)| flags.as_str())
    };
    let mut optflags: Vec<&str> = Vec::new();
    if let Some(flags) = last_entry(arch) {
        if !flags.is_empty() {
            optflags.push(flags);
        }
        if let Some(all) = last_entry("*").filter(|flags| !flags.is_empty()) {
            optflags.push(all);
        }
    }
    if !optflags.is_empty() {
        // Optflags travel as rpmrc text, not a %optflags
        // macro define: rpmbuild reloads the platform
        // macros for --target after argv defines, so a
        // --define optflags is silently replaced by the
        // rpm platform default. Stock carries the
        // queryconfig optflags line in ~/.rpmrc, which
        // rpm reads after the platform macros. The
        // buildconfig `%%` escape is unescaped here:
        // rpmrc carries the literal `%{?_lto_cflags}`
        // macro reference.
        settings.push((
            "optflags",
            vec![format!("{arch} {}", optflags.join(" ").replace("%%", "%"))],
        ));
    }
    if build_type == BuildType::PreinstallImage {
        // The preinstallimage project carries the maintained
        // Tumbleweed config directly: stock derives the type
        // from the recipe name in an rpm-shaped project, so
        // there is no reduced config to model against. Its
        // macros (qemu_tools, image_package_conflicts,
        // lua_pref, ...), optflags, and release template are
        // scheduler solver data already reflected in the
        // rpmlist closure, with no preinstallimage consumer:
        // the backend tars the installed root and writes the
        // info file, applying none of them. The identity
        // proof reads the modelled tuple in
        // distro_from_buildconfig_identity. BuildFlags still
        // travel for the shared validator in resolve_distro
        // (excludebuild naming this package refuses there);
        // Target/Type/Binarytype agreement above still
        // refuses. Like flatpak below, ordinary base macros
        // neither travel nor refuse.
        settings.retain(|(key, _)| *key == "buildflags");
        return Ok(settings);
    }
    if build_type == BuildType::Flatpak {
        // The flatpak base is the Tumbleweed rpm config:
        // its macros are base-closure solver data with no
        // flatpak consumer, and the identity proof reads
        // the modelled tuple in
        // flatpak_distro_from_buildconfig. The rpmmacros
        // staging validation and the flattening/refusal
        // checks below guard settings a backend applies;
        // flatpak applies none, so ordinary base macros
        // (image_package_conflicts, lua_pref,
        // primary_python, continued definitions, ...)
        // neither travel nor refuse.
        // Target/Type/Binarytype agreement above still
        // refuses.
        return Ok(settings);
    }
    // Kiwi stages no macros, so it skips the rpmmacros
    // staging validation that refuses the eager judged
    // %qemu_tools %nil shape. The line gate below retains
    // that validation's non-staging refusals for kiwi:
    // %dnl, eager identity references, and continued
    // %define/%global/%undefine/%undef heads. Plain
    // continued definitions and the judged solver shape
    // stay exempt.
    if build_type != BuildType::Kiwi {
        config
            .macros
            .validate_rpmmacros()
            .map_err(|error| error.to_string())?;
    }
    let rendered = config.macros.render_macro_lines();
    if !rendered.is_empty() {
        // One macro line per setting value; setting values carry
        // no control characters, and the plan parses each value
        // as rpmmacros text, preserving backslash continuations
        // and %undefine/%global lines for plan validation. A
        // rendered line that is neither a macro definition nor
        // a comment, outside a continuation, would be corrupted
        // by this flattening.
        // Continuation state matches rpm: standalone
        // comments/%dnl do not continue, body lines continue
        // physically on a trailing backslash.
        let mut continued = false;
        for line in rendered.lines() {
            // Classify by trimmed text: indented comments
            // and whitespace-only lines are preserved
            // verbatim by the macro parser and are not
            // multiline macro bodies. Body bytes below stay
            // exactly as rendered.
            let trimmed = line.trim_start();
            if !continued
                && !trimmed.is_empty()
                && !trimmed.starts_with('%')
                && !trimmed.starts_with('#')
            {
                return Err("multiline macro in Macros: block cannot be represented \
                     faithfully; refusing"
                    .to_owned());
            }
            continued = if continued {
                line.ends_with('\\')
            } else {
                let trimmed = line.trim_start();
                let comment = trimmed.starts_with('#')
                    || trimmed.strip_prefix("%dnl").is_some_and(|rest| {
                        rest.chars()
                            .next()
                            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
                    });
                line.ends_with('\\') && !comment
            };
        }
        if continued {
            return Err("dangling macro continuation in Macros: block; refusing".to_owned());
        }
        // Blank lines terminate a continued body in rpm;
        // dropping one would swallow the next definition,
        // so blanks inside a continuation stay.
        let mut values = Vec::new();
        let mut in_body = false;
        for line in rendered.lines() {
            if line.trim().is_empty() && !in_body {
                continue;
            }
            values.push(line.to_owned());
            in_body = if in_body {
                line.ends_with('\\')
            } else {
                let trimmed = line.trim_start();
                let comment = trimmed.starts_with('#')
                    || trimmed.strip_prefix("%dnl").is_some_and(|rest| {
                        rest.chars()
                            .next()
                            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
                    });
                line.ends_with('\\') && !comment
            };
        }
        if build_type != BuildType::Spec {
            // Scheduler project/identity macros are consumed
            // by the identity proof and never travel: a
            // non-spec backend has no macro environment to
            // apply them to. The scheduler toolchain version
            // (gcc_version) is the same shape: only a spec
            // macro environment consumes it, and the stock
            // non-spec backends ignore it. The scheduler
            // solver macros are judged exactly beside
            // them for the auxiliary-config backends
            // (judged_solver_macro). Any other macro
            // definition refuses naming it, never dropped
            // unverified.
            let mut in_body = false;
            for value in &values {
                let trimmed = value.trim_start();
                let dnl = trimmed.strip_prefix("%dnl").is_some_and(|rest| {
                    rest.chars()
                        .next()
                        .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
                });
                // Continuation state as above: comments
                // and %dnl do not continue, body lines
                // continue physically. Only a top-level
                // line is a directive head; a body line
                // reading as one is body text.
                let was_body = in_body;
                in_body = if was_body {
                    value.ends_with('\\')
                } else {
                    value.ends_with('\\') && !trimmed.starts_with('#') && !dnl
                };
                // Kiwi skips the rpmmacros staging
                // validation above, so its refusals that
                // are not staging shape stay here: %dnl, an
                // eager identity definition carrying a
                // macro reference, and a continued
                // %define/%global/%undefine/%undef head
                // refuse as they did there. A plain
                // continued definition and the judged
                // solver shape stay exempt.
                if trimmed.is_empty()
                    || trimmed.starts_with('#')
                    || (dnl && build_type != BuildType::Kiwi)
                {
                    continue;
                }
                let eager_reference = trimmed
                    .strip_prefix("%global")
                    .is_some_and(|rest| rest.contains('%'));
                let name = macro_line_name(trimmed);
                let head = trimmed
                    .strip_prefix('%')
                    .map(|rest| {
                        rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .next()
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                if build_type == BuildType::Kiwi
                    && !was_body
                    && trimmed.ends_with('\\')
                    && matches!(head, "define" | "global" | "undefine" | "undef")
                {
                    return Err(format!(
                        "continued %{head} directive in Macros: block is not modelled \
                         for the kiwi backend; refusing"
                    ));
                }
                match name {
                    Some(name)
                        if SCHEDULER_IDENTITY_MACROS.contains(&name)
                            && !(build_type == BuildType::Kiwi && eager_reference) => {}
                    Some(name)
                        if matches!(
                            build_type,
                            BuildType::Kiwi | BuildType::Docker | BuildType::ProductCompose
                        ) && judged_solver_macro(trimmed, name, arch) => {}
                    Some(name) => {
                        return Err(format!(
                            "buildconfig macro {name} is not modelled for the {} backend; refusing",
                            build_type.name()
                        ));
                    }
                    None => {
                        return Err(format!(
                            "buildconfig macro line is not modelled for the {} backend; refusing",
                            build_type.name()
                        ));
                    }
                }
            }
            if matches!(
                build_type,
                BuildType::Kiwi | BuildType::Docker | BuildType::ProductCompose
            ) {
                // Release/optflags are auxiliary-config
                // solver data with no consumer in these
                // backends, like the judged macros above;
                // only BuildFlags travel, for the shared
                // validator and the docker/kiwi policies.
                settings.retain(|(key, _)| *key == "buildflags");
            }
            return Ok(settings);
        }
        settings.push(("macros", values));
    }
    if matches!(
        build_type,
        BuildType::Kiwi | BuildType::Docker | BuildType::ProductCompose
    ) {
        // Optflags are scheduler solver data with no
        // consumer in these backends, like the judged
        // macros above; only BuildFlags travel, for
        // the shared validator.
        settings.retain(|(key, _)| *key == "buildflags");
    }
    Ok(settings)
}

#[derive(Debug)]
struct Rpmlist {
    dependencies: DepSet,
    preinstall_image: Option<PathBuf>,
    dist: Option<String>,
}

/// Parse an rpmlist: `<name> <file>` lines, `sysroot:` entries, and
/// `preinstall:`/`vminstall:`/`runscripts:`/`noinstall:`/
/// `installonly:` name lists. URL locations refuse: the engine
/// never fetches. Unknown tags, duplicate entries, empty values,
/// and inline comments refuse instead of being approximated or
/// silently overwritten; refused values are never echoed.
fn parse_rpmlist(path: &Path, env: &Env) -> Result<Rpmlist, String> {
    let text = read_text_capped(path, MAX_RPMLIST_BYTES, "rpmlist")?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut deps: Vec<DependencyRef> = Vec::new();
    // Name to position in `deps`: duplicate checks and
    // flag/digest attachment stay indexed, never a scan
    // per dependency over the whole closure.
    let mut dep_index: HashMap<String, usize> = HashMap::new();
    let mut flag_lists: Vec<(&str, Vec<String>)> = Vec::new();
    let mut hdrmd5: Vec<(String, String)> = Vec::new();
    let mut hdrmd5_names: HashSet<String> = HashSet::new();
    let mut preinstall_image = None;
    let mut dist = None;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let head = parts.next().unwrap_or_default();
        let rest = parts.next().unwrap_or_default().trim();
        let at = format!("rpmlist line {}", index + 1);
        if rest.contains(" #") || rest.starts_with('#') {
            return Err(format!(
                "{at}: inline comments are not supported; refusing instead of \
                 guessing where the value ends"
            ));
        }
        match head {
            "preinstall:" | "vminstall:" | "runscripts:" | "noinstall:" | "installonly:" => {
                let flag = head.trim_end_matches(':');
                if flag_lists.iter().any(|(existing, _)| *existing == flag) {
                    return Err(format!("{at}: duplicate {head} list; refusing"));
                }
                // The scheduler emits empty flag lists when
                // no resolved package carries the flag
                // (runscripts:/noinstall:/installonly: with
                // no names); an empty list flags nothing.
                let names: Vec<String> = rest.split_whitespace().map(str::to_owned).collect();
                let mut seen: HashSet<&str> = HashSet::new();
                for name in &names {
                    if !seen.insert(name.as_str()) {
                        return Err(format!("{at}: {head} names a package twice; refusing"));
                    }
                }
                flag_lists.push((flag, names));
            }
            "dist:" => {
                if dist.is_some() {
                    return Err(format!("{at}: duplicate dist: entry; refusing"));
                }
                if rest.is_empty() {
                    return Err(format!("{at}: dist: names no dist; refusing"));
                }
                dist = Some(rest.to_owned());
            }
            "rpmid:" => match rest.split_once(':') {
                Some((name, id)) if !name.is_empty() && !id.is_empty() => {
                    if !hdrmd5_names.insert(name.to_owned()) {
                        return Err(format!("{at}: duplicate rpmid: entry; refusing"));
                    }
                    hdrmd5.push((name.to_owned(), id.to_owned()));
                }
                _ => return Err(format!("{at}: rpmid: takes <name>:<id>")),
            },
            "preinstallimage:" => {
                if preinstall_image.is_some() {
                    return Err(format!("{at}: duplicate preinstallimage: entry; refusing"));
                }
                if rest.is_empty() {
                    return Err(format!(
                        "{at}: preinstallimage: names no file; refusing instead \
                         of using the current directory"
                    ));
                }
                if looks_like_url(rest) {
                    return Err(format!(
                        "{at}: preinstallimage URL is not supported: the engine never fetches"
                    ));
                }
                preinstall_image = Some(absolutize(env, Path::new(rest)));
            }
            "sysroot:" => {
                let mut fields = rest.splitn(2, char::is_whitespace);
                let (Some(name), Some(file)) = (fields.next(), fields.next()) else {
                    return Err(format!("{at}: sysroot: takes <name> <file>"));
                };
                let file = file.trim();
                if name.is_empty() || file.is_empty() {
                    return Err(format!("{at}: sysroot: takes <name> <file>"));
                }
                push_dep(
                    &mut deps,
                    &mut dep_index,
                    dep_with_file(name, file, &at, env)?.with_sysroot(true),
                    &at,
                )?;
            }
            _ if head.ends_with(':') => {
                return Err(format!("{at}: unsupported rpmlist tag; refusing"));
            }
            _ => {
                if rest.is_empty() {
                    return Err(format!("{at}: dependency names no file"));
                }
                if rest == "preinstallimage" {
                    // Provided by the preinstall image; no placed file.
                    push_dep(
                        &mut deps,
                        &mut dep_index,
                        DependencyRef::new(head)
                            .map_err(|error| format!("{at}: {error}"))?
                            .with_noinstall(true),
                        &at,
                    )?;
                } else {
                    push_dep(
                        &mut deps,
                        &mut dep_index,
                        dep_with_file(head, rest, &at, env)?,
                        &at,
                    )?;
                }
            }
        }
    }
    for (flag, names) in &flag_lists {
        for name in names {
            match dep_index.get(name).copied() {
                Some(index) => {
                    let dep = &mut deps[index];
                    let updated = std::mem::replace(
                        dep,
                        DependencyRef::new("placeholder").expect("static name is valid"),
                    );
                    *dep = match *flag {
                        "preinstall" => updated.with_preinstall(true),
                        "vminstall" => updated.with_vminstall(true),
                        "runscripts" => updated.with_runscripts(true),
                        "noinstall" => updated.with_noinstall(true),
                        _ => updated.with_installonly(true),
                    };
                }
                None => {
                    // A flag list naming a package with no placed
                    // file: represent it so the engine refuses it
                    // by name instead of dropping it.
                    let dep = DependencyRef::new(name.clone())
                        .map_err(|error| format!("rpmlist: {error}"))?;
                    let dep = match *flag {
                        "preinstall" => dep.with_preinstall(true),
                        "vminstall" => dep.with_vminstall(true),
                        "runscripts" => dep.with_runscripts(true),
                        "noinstall" => dep.with_noinstall(true),
                        _ => dep.with_installonly(true),
                    };
                    dep_index.insert(name.clone(), deps.len());
                    deps.push(dep);
                }
            }
        }
    }
    for (name, id) in hdrmd5 {
        match dep_index.get(&name).copied() {
            Some(index) => {
                let dep = &mut deps[index];
                let updated = std::mem::replace(
                    dep,
                    DependencyRef::new("placeholder").expect("static name is valid"),
                );
                *dep = updated
                    .with_hdrmd5(id)
                    .map_err(|error| format!("rpmlist: {error}"))?;
            }
            None => {
                return Err("rpmlist: rpmid: names unknown dependency".to_owned());
            }
        }
    }
    // Bulk conversion: hash-indexed dedup and the
    // request dependency bound, judged at parse.
    let dependencies = DepSet::try_from(deps).map_err(|error| format!("rpmlist: {error}"))?;
    Ok(Rpmlist {
        dependencies,
        preinstall_image,
        dist,
    })
}

/// Attach the worker `.build.meta` header digests to the
/// rpmlist dependencies. The worker records the solver
/// hdrmd5 per resolved binary there (`<hdrmd5>  <name>`
/// lines after the leading source-md5/package line) and
/// forces that record for preinstallimage builds; the
/// rpmlist itself carries no `rpmid:` entries in that
/// shape. A malformed line, a duplicate, a name the
/// rpmlist does not resolve, or a digest conflicting with
/// an rpmlist `rpmid:` entry refuses instead of writing
/// records from a guessed digest.
fn apply_build_meta_hdrmd5(rpmlist: &mut Rpmlist, meta: &[u8]) -> Result<(), String> {
    let text =
        std::str::from_utf8(meta).map_err(|_| ".build.meta is not UTF-8; refusing".to_owned())?;
    let mut digests: Vec<(&str, &str)> = Vec::new();
    let mut digest_by_name: HashMap<&str, &str> = HashMap::new();
    for (index, line) in text.lines().enumerate() {
        let mut fields = line.split_whitespace();
        let (Some(md5), Some(name), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err(format!(
                ".build.meta line {} is not <hdrmd5> <name>; refusing",
                index + 1
            ));
        };
        if index == 0 {
            // The leading line records the source md5 and
            // the package being built, not a dependency.
            continue;
        }
        if digest_by_name.insert(name, md5).is_some() {
            return Err(format!(".build.meta records {name} twice; refusing"));
        }
        digests.push((name, md5));
    }
    let dependencies: Vec<DependencyRef> =
        std::mem::replace(&mut rpmlist.dependencies, DepSet::new()).into();
    let mut updated = Vec::with_capacity(dependencies.len());
    for dep in dependencies {
        match digest_by_name.get(dep.name()) {
            Some(md5) => {
                if let Some(existing) = dep.hdrmd5() {
                    if existing != *md5 {
                        return Err(format!(
                            ".build.meta hdrmd5 for {} conflicts with the rpmlist rpmid: entry; refusing",
                            dep.name()
                        ));
                    }
                    updated.push(dep);
                } else {
                    updated.push(
                        dep.with_hdrmd5(*md5)
                            .map_err(|error| format!(".build.meta: {error}"))?,
                    );
                }
            }
            None => updated.push(dep),
        }
    }
    let updated_names: HashSet<&str> = updated.iter().map(|dep| dep.name()).collect();
    for (name, _) in &digests {
        if !updated_names.contains(name) {
            return Err(format!(
                ".build.meta records {name}, which the rpmlist does not resolve; refusing"
            ));
        }
    }
    rpmlist.dependencies = updated.into_iter().collect();
    Ok(())
}

/// Add a dependency, refusing a second entry for the same name
/// instead of letting one silently win.
fn push_dep(
    deps: &mut Vec<DependencyRef>,
    dep_index: &mut HashMap<String, usize>,
    dep: DependencyRef,
    at: &str,
) -> Result<(), String> {
    if dep_index.contains_key(dep.name()) {
        return Err(format!("{at}: duplicate dependency; refusing"));
    }
    dep_index.insert(dep.name().to_owned(), deps.len());
    deps.push(dep);
    Ok(())
}

fn dep_with_file(name: &str, file: &str, at: &str, env: &Env) -> Result<DependencyRef, String> {
    if file.is_empty() {
        return Err(format!("{at}: dependency names no file"));
    }
    if looks_like_url(file) {
        return Err(format!(
            "{at}: dependency location is a URL; the engine never fetches, \
             pass a placed file"
        ));
    }
    DependencyRef::new(name)
        .and_then(|dep| dep.with_location(absolutize(env, Path::new(file))))
        .map_err(|error| format!("{at}: {error}"))
}

/// Pure exit-code mapping from a verdict: 0 success, 2 success
/// unchanged under the obs dispatch reason, 3 retry, 4 retry on
/// another host, 9 generated build-requires awaiting
/// re-resolution (the stock bs_worker signal, emitted only for
/// that typed verdict kind), 1 any other failure.
pub fn exit_code(verdict: &Verdict, reason: Option<&str>) -> u8 {
    match verdict.outcome() {
        Outcome::Success => {
            if verdict.unchanged() && reason.is_some_and(is_dispatch_reason) {
                2
            } else {
                0
            }
        }
        Outcome::Failure
            if verdict.error_kind().and_then(|kind| kind.known())
                == Some(ErrorKind::GeneratedBuildRequires) =>
        {
            9
        }
        Outcome::Failure => match verdict.retry() {
            RetryHint::Retry => 3,
            RetryHint::RetryOtherHost => 4,
            RetryHint::None => 1,
        },
    }
}

/// The obs dispatch reason shape `Building * for project *
/// repository * srcmd5 *` gates exit 2.
fn is_dispatch_reason(reason: &str) -> bool {
    let Some(rest) = reason.strip_prefix("Building ") else {
        return false;
    };
    let Some((_, rest)) = rest.split_once(" for project ") else {
        return false;
    };
    let Some((_, rest)) = rest.split_once(" repository ") else {
        return false;
    };
    rest.contains(" srcmd5 ")
}

fn raw_root_path(args: &ObsArgs, env: &Env) -> PathBuf {
    let root = args
        .root
        .clone()
        .or_else(|| env.get("BUILD_ROOT").map(str::to_owned))
        .unwrap_or_else(|| "/var/tmp/build-root".to_owned());
    absolutize(env, Path::new(&root))
}

/// The build root at its physical location, resolved with the
/// shared core resolution: symlinks are followed before a later
/// `..` applies, so `--root $x/link/../marked` names the marked
/// directory beside the link target, and every layout, wipe,
/// log, and overlap decision acts on that directory. Lexical
/// normalization would name a different directory.
fn root_path(args: &ObsArgs, env: &Env) -> Result<PathBuf, String> {
    let raw = raw_root_path(args, env);
    physical_path(&raw)
        .map_err(|error| format!("cannot resolve build root {}: {error}", raw.display()))
}

/// Ownership of the build root. Recorded at entry and
/// updated as the run takes the root: `--clean` adoption
/// deletes an unmarked root (absent), then `prepare_root`
/// marks it engine-owned. Downstream log/layout handling
/// keys off the current state, never the entry state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootState {
    /// Does not exist yet.
    Absent,
    /// Carries a valid engine marker.
    Marked,
    /// Exists but is empty apart from a previous `.build.log`;
    /// the engine may take it when a build proceeds.
    Adoptable,
    /// Exists with other content and no valid marker; the engine
    /// must not modify or delete anything in it.
    Unmarked,
}

fn root_state(root: &Path) -> Result<RootState, String> {
    match fs::symlink_metadata(root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(RootState::Absent),
        Err(error) => Err(format!(
            "cannot stat build root {}: {error}",
            root.display()
        )),
        Ok(metadata) if metadata.file_type().is_symlink() => Ok(RootState::Unmarked),
        Ok(metadata) if !metadata.is_dir() => {
            Err(format!("build root {} is not a directory", root.display()))
        }
        Ok(_) => {
            if marker_valid(root) {
                return Ok(RootState::Marked);
            }
            let entries = fs::read_dir(root)
                .map_err(|error| format!("cannot read build root {}: {error}", root.display()))?;
            let mut adoptable = true;
            for entry in entries {
                let entry = entry.map_err(|error| {
                    format!("cannot read build root {}: {error}", root.display())
                })?;
                let is_log = entry.file_name() == ".build.log"
                    && entry
                        .file_type()
                        .is_ok_and(|kind| kind.is_file() && !kind.is_symlink());
                if !is_log {
                    adoptable = false;
                }
            }
            Ok(if adoptable {
                RootState::Adoptable
            } else {
                RootState::Unmarked
            })
        }
    }
}

/// Whether `uid`/`mode` are an engine identity a lifecycle
/// verb may trust: owned by the invoking identity and not
/// group- or world-writable, so no other identity could
/// have planted or swapped the entry.
#[cfg(unix)]
fn engine_owned_identity(uid: u32, mode: u32, euid: u32) -> bool {
    uid == euid && mode & 0o022 == 0
}

/// `engine_owned_identity` over entry metadata. Platforms
/// without uid/mode cannot judge ownership; the lifecycle
/// verbs refuse there for want of process verification,
/// and root adoption keeps the content check alone.
fn engine_identity_ok(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        engine_owned_identity(
            metadata.uid(),
            metadata.mode(),
            rustix::process::geteuid().as_raw(),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        true
    }
}

/// Whether the root carries a valid engine marker: `.build` a
/// real directory and the marker a real file with known
/// content, both owned by the invoking identity and neither
/// group- nor world-writable. The content is public
/// (`buildcrab <version>`), so content alone would let any
/// identity that can write a directory plant a marker and
/// have `--wipe`/`--kill` treat it as engine-owned; the
/// ownership check is what makes the marker a claim only
/// this identity could have made. The engine keeps both
/// entries under its own identity (never chowned to the
/// build user) so a root it marked stays valid for the
/// same invoker.
fn marker_valid(root: &Path) -> bool {
    let build = root.join(".build");
    let build_ok = fs::symlink_metadata(&build).is_ok_and(|metadata| {
        metadata.is_dir() && !metadata.file_type().is_symlink() && engine_identity_ok(&metadata)
    });
    if !build_ok {
        return false;
    }
    let marker_ok = fs::symlink_metadata(root.join(ENGINE_MARKER)).is_ok_and(|metadata| {
        metadata.is_file() && !metadata.file_type().is_symlink() && engine_identity_ok(&metadata)
    });
    if !marker_ok {
        return false;
    }
    // Descriptor-validated, no symlink traversal: the
    // marker decides whether the root may be deleted, so
    // the checked file and the read file must be one.
    read_plain_file_capped(root, Path::new(ENGINE_MARKER), 64 * 1024)
        .ok()
        .flatten()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .is_some_and(|content| marker_content_valid(&content))
}

/// Read a root-planted plain file with a size cap, refusing
/// symlinks and non-regular files instead of following them
/// out of the root. Absence is `None`; every other failure
/// names the file. The file is opened relative to the
/// trusted `base` directory, component by component with
/// no symlink traversal, and the opened descriptor is
/// validated before reading: a metadata check and a
/// separate path open would resolve twice, and in a
/// build-user-owned tree the opened file could differ
/// from the checked one.
fn read_plain_file_capped(base: &Path, rel: &Path, cap: u64) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    let path = base.join(rel);
    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{Mode, OFlags};
        let mut dir = match rustix::fs::open(
            base,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(dir) => dir,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => {
                return Err(format!("cannot read {}: {error}", path.display()));
            }
        };
        let components: Vec<_> = rel.components().collect();
        let mut opened = None;
        for (index, component) in components.iter().enumerate() {
            let Component::Normal(name) = component else {
                return Err(format!(
                    "refusing to read {}: not a plain file",
                    path.display()
                ));
            };
            let last = index + 1 == components.len();
            let flags = if last {
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK
            } else {
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
            };
            match rustix::fs::openat(&dir, *name, flags, Mode::empty()) {
                Ok(fd) if last => opened = Some(fs::File::from(fd)),
                Ok(fd) => dir = fd,
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                Err(error) => {
                    return Err(format!(
                        "refusing to read {}: not a plain file ({error})",
                        path.display()
                    ));
                }
            }
        }
        match opened {
            Some(file) => file,
            None => return Ok(None),
        }
    };
    #[cfg(not(unix))]
    let mut file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!("cannot read {}: {error}", path.display()));
        }
    };
    // Validate the opened descriptor, never a path checked
    // separately.
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot stat {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "refusing to read {}: not a plain file",
            path.display()
        ));
    }
    if metadata.len() > cap {
        return Err(format!(
            "refusing to read {}: {} bytes exceeds the {cap} byte cap",
            path.display(),
            metadata.len()
        ));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if bytes.len() as u64 > cap {
        return Err(format!(
            "refusing to read {}: exceeds the {cap} byte cap",
            path.display()
        ));
    }
    Ok(Some(bytes))
}

/// Open `base/rel` as a directory descriptor, component by
/// component with no symlink traversal. `None` when a
/// component is absent.
#[cfg(unix)]
fn open_dir_relative(base: &Path, rel: &Path) -> Result<Option<std::os::fd::OwnedFd>, String> {
    use rustix::fs::{Mode, OFlags};
    let mut dir = match rustix::fs::open(
        base,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(dir) => dir,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => {
            return Err(format!("cannot open {}: {error}", base.join(rel).display()));
        }
    };
    for component in rel.components() {
        let Component::Normal(name) = component else {
            return Err(format!(
                "refusing to traverse {}: not a plain directory",
                base.join(rel).display()
            ));
        };
        match rustix::fs::openat(
            &dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => dir = fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => {
                return Err(format!(
                    "refusing to traverse {}: not a plain directory ({error})",
                    base.join(rel).display()
                ));
            }
        }
    }
    Ok(Some(dir))
}

/// Write `base/rel` atomically relative to a trusted
/// directory descriptor: the temporary file is created in
/// the opened parent directory and renamed over the name
/// with `renameat`, so swapping a parent component for a
/// symlink after the read cannot redirect the write. A
/// symlinked or directory target refuses.
fn write_plain_file_relative(base: &Path, rel: &Path, bytes: &[u8]) -> Result<(), String> {
    let path = base.join(rel);
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode};
        use std::io::Write;
        let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
        let Some(dir) = open_dir_relative(base, parent_rel)? else {
            return Err(format!("cannot write {}: parent is absent", path.display()));
        };
        let name = rel
            .file_name()
            .ok_or_else(|| format!("refusing to write {}: no file name", path.display()))?;
        match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_symlink() => {
                return Err(format!(
                    "refusing to write through symlinked path {}",
                    path.display()
                ));
            }
            Ok(stat) if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir() => {
                return Err(format!("{} is a directory", path.display()));
            }
            Ok(stat) if !rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file() => {
                return Err(format!("{} is not a plain file", path.display()));
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(format!("cannot stat {}: {error}", path.display()));
            }
        }
        // Create the temporary file in the opened directory,
        // exclusively: a planted name retries with a fresh
        // name instead of being truncated.
        let (temp_name, mut temp) = crate::fsutil::create_exclusive_temp(&dir)
            .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
        // Private while writing; the published mode is
        // set on the descriptor before the rename.
        let written = temp
            .write_all(bytes)
            .and_then(|()| {
                rustix::fs::fchmod(&temp, Mode::from_raw_mode(0o644)).map_err(std::io::Error::from)
            })
            .and_then(|()| temp.sync_all())
            .map_err(|error| format!("cannot write {}: {error}", path.display()));
        drop(temp);
        if let Err(error) = written {
            let _ = rustix::fs::unlinkat(&dir, temp_name.as_str(), AtFlags::empty());
            return Err(error);
        }
        rustix::fs::renameat(&dir, temp_name.as_str(), &dir, name).map_err(|error| {
            let _ = rustix::fs::unlinkat(&dir, temp_name.as_str(), AtFlags::empty());
            format!("cannot write {}: {error}", path.display())
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (base, rel);
        atomic_write_no_symlink(&path, bytes)
    }
}

/// Copy `base/src_rel` to `base/dest_rel` without ever
/// resolving a path twice. Both parents are opened
/// component by component with no symlink traversal and
/// pinned as directory descriptors; the source is opened
/// relative to its pinned parent with `O_NOFOLLOW`, the
/// opened descriptor is verified a regular file of the
/// expected size when one is recorded, the copied bytes are
/// verified against the manifest SHA-256 when one is
/// recorded (size alone cannot detect a same-length byte
/// swap after collection), and the copy is
/// published atomically by renaming a new file created in
/// the pinned destination directory over the destination
/// name. The build user owns these trees, so a path
/// component swapped for a symlink between a metadata
/// check and a path-based copy must not redirect either
/// side. A missing source is an error naming it: it was
/// collected into the manifest, so its absence at staging
/// is an incomplete collection, never a skip that leaves
/// an older destination in place.
fn copy_plain_file_relative(
    base: &Path,
    src_rel: &Path,
    dest_rel: &Path,
    expected_size: Option<u64>,
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags};
        use std::io::Read;
        // A pre-existing special-bit destination must not
        // survive a refusal below (missing source, size or
        // digest mismatch); a plain older destination stands.
        let dest_parent = dest_rel.parent().unwrap_or_else(|| Path::new(""));
        let dest_name = dest_rel.file_name().ok_or_else(|| {
            format!(
                "destination {} is not a plain relative path",
                dest_rel.display()
            )
        })?;
        let dest_dir = open_dir_relative(base, dest_parent)?;
        if let Some(dest_dir) = &dest_dir {
            match rustix::fs::statat(dest_dir, dest_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat)
                    if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file()
                        && stat.st_mode & 0o7000 != 0 =>
                {
                    rustix::fs::unlinkat(dest_dir, dest_name, AtFlags::empty()).map_err(
                        |error| format!("cannot replace {}: {error}", dest_rel.display()),
                    )?;
                }
                Ok(_) | Err(rustix::io::Errno::NOENT) => {}
                Err(error) => {
                    return Err(format!("cannot stat {}: {error}", dest_rel.display()));
                }
            }
        }
        let src_parent = src_rel.parent().unwrap_or_else(|| Path::new(""));
        let src_name = src_rel.file_name().ok_or_else(|| {
            format!(
                "artifact {} is not a plain relative path",
                src_rel.display()
            )
        })?;
        let Some(src_dir) = open_dir_relative(base, src_parent)? else {
            return Err(format!(
                "artifact {} is missing; refusing to stage an incomplete collection",
                src_rel.display()
            ));
        };
        let fd = match rustix::fs::openat(
            &src_dir,
            src_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => {
                return Err(format!(
                    "artifact {} is missing; refusing to stage an incomplete collection",
                    src_rel.display()
                ));
            }
            Err(error) => {
                return Err(format!(
                    "artifact {} is not a regular file; refusing to stage it ({error})",
                    src_rel.display()
                ));
            }
        };
        let mut source = fs::File::from(fd);
        let metadata = source
            .metadata()
            .map_err(|error| format!("cannot stat artifact {}: {error}", src_rel.display()))?;
        if !metadata.is_file() {
            return Err(format!(
                "artifact {} is not a regular file; refusing to stage it",
                src_rel.display()
            ));
        }
        if let Some(expected) = expected_size
            && metadata.len() != expected
        {
            return Err(format!(
                "artifact {} is {} bytes, manifest records {expected}; refusing to stage it",
                src_rel.display(),
                metadata.len()
            ));
        }
        let Some(dest_dir) = dest_dir else {
            return Err(format!(
                "cannot stage artifact {} to {}: destination directory is absent",
                src_rel.display(),
                dest_rel.display()
            ));
        };
        // The collection destination is build-user-owned
        // staging, not a caller file: a symlink or other
        // non-regular name there is replaced as a name by
        // the rename publish in the pinned directory, and
        // its target is never written through. Only a
        // directory refuses.
        match rustix::fs::statat(&dest_dir, dest_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir() => {
                return Err(format!("{} is a directory", dest_rel.display()));
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(format!("cannot stat {}: {error}", dest_rel.display()));
            }
        }
        let (temp_name, mut temp) =
            crate::fsutil::create_exclusive_temp(&dest_dir).map_err(|error| {
                format!(
                    "cannot stage artifact {} to {}: {error}",
                    src_rel.display(),
                    dest_rel.display()
                )
            })?;
        let copied = (|| -> Result<u64, String> {
            let mut limited = Read::by_ref(&mut source).take(metadata.len() + 1);
            let (copied, digest) =
                buildcrab_core::artifacts::copy_hashing_sha256(&mut limited, &mut temp).map_err(
                    |error| {
                        format!(
                            "cannot stage artifact {} to {}: {error}",
                            src_rel.display(),
                            dest_rel.display()
                        )
                    },
                )?;
            if copied != metadata.len() {
                return Err(format!(
                    "artifact {} changed size while staging; refusing to publish it",
                    src_rel.display()
                ));
            }
            if let Some(expected) = expected_sha256
                && digest != expected
            {
                return Err(format!(
                    "artifact {} digest {digest} does not match manifest sha256 \
                     {expected}; refusing to publish it",
                    src_rel.display()
                ));
            }
            use std::os::unix::fs::PermissionsExt;
            temp.set_permissions(fs::Permissions::from_mode(
                metadata.permissions().mode() & 0o777,
            ))
            .and_then(|()| temp.sync_all())
            .map_err(|error| {
                format!(
                    "cannot stage artifact {} to {}: {error}",
                    src_rel.display(),
                    dest_rel.display()
                )
            })?;
            Ok(copied)
        })();
        drop(temp);
        if let Err(error) = copied {
            let _ = rustix::fs::unlinkat(&dest_dir, temp_name.as_str(), AtFlags::empty());
            return Err(error);
        }
        rustix::fs::renameat(&dest_dir, temp_name.as_str(), &dest_dir, dest_name).map_err(|error| {
            let _ = rustix::fs::unlinkat(&dest_dir, temp_name.as_str(), AtFlags::empty());
            format!(
                "cannot stage artifact {} to {}: {error}",
                src_rel.display(),
                dest_rel.display()
            )
        })
    }
    #[cfg(not(unix))]
    {
        use std::io::Read;
        let source_path = base.join(src_rel);
        let metadata = match fs::symlink_metadata(&source_path) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
            Ok(_) => {
                return Err(format!(
                    "artifact {} is not a regular file; refusing to stage it",
                    src_rel.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "artifact {} is missing; refusing to stage an incomplete collection",
                    src_rel.display()
                ));
            }
            Err(error) => {
                return Err(format!(
                    "cannot stat artifact {}: {error}",
                    src_rel.display()
                ));
            }
        };
        if let Some(expected) = expected_size
            && metadata.len() != expected
        {
            return Err(format!(
                "artifact {} is {} bytes, manifest records {expected}; refusing to stage it",
                src_rel.display(),
                metadata.len()
            ));
        }
        let mut source = fs::File::open(&source_path)
            .map_err(|error| format!("cannot stage artifact {}: {error}", src_rel.display()))?;
        // Copy to a new temporary in the destination directory
        // and publish only after size and digest verify, like
        // the unix path: a same-size replacement never lands
        // on the destination name.
        let dest = base.join(dest_rel);
        let dest_parent = dest.parent().unwrap_or(base);
        let (temp, mut temp_file) = crate::fsutil::create_exclusive_temp_path(dest_parent)
            .map_err(|error| {
                format!(
                    "cannot stage artifact {} to {}: {error}",
                    src_rel.display(),
                    dest_rel.display()
                )
            })?;
        let staged = (|| -> Result<(), String> {
            let mut limited = Read::by_ref(&mut source).take(metadata.len() + 1);
            let (copied, digest) =
                buildcrab_core::artifacts::copy_hashing_sha256(&mut limited, &mut temp_file)
                    .map_err(|error| {
                        format!(
                            "cannot stage artifact {} to {}: {error}",
                            src_rel.display(),
                            dest_rel.display()
                        )
                    })?;
            if copied != metadata.len() {
                return Err(format!(
                    "artifact {} changed size while staging; refusing to publish it",
                    src_rel.display()
                ));
            }
            if let Some(expected) = expected_sha256
                && digest != expected
            {
                return Err(format!(
                    "artifact {} digest {digest} does not match manifest sha256 \
                     {expected}; refusing to publish it",
                    src_rel.display()
                ));
            }
            temp_file.sync_all().map_err(|error| {
                format!(
                    "cannot stage artifact {} to {}: {error}",
                    src_rel.display(),
                    dest_rel.display()
                )
            })?;
            drop(temp_file);
            // `fs::rename` replaces an existing regular
            // file on Windows as on Unix: never remove
            // the destination first, so a failed publish
            // leaves the old file standing.
            fs::rename(&temp, &dest).map_err(|error| {
                format!(
                    "cannot stage artifact {} to {}: {error}",
                    src_rel.display(),
                    dest_rel.display()
                )
            })
        })();
        if staged.is_err() {
            let _ = fs::remove_file(&temp);
        }
        staged
    }
}

/// Verify `base/rel` in place under the same discipline
/// `copy_plain_file_relative` applies to a copied source:
/// the parent is opened component by component with no
/// symlink traversal and pinned as a directory descriptor,
/// the file is opened relative to it with `O_NOFOLLOW`,
/// the opened descriptor is verified a regular file of
/// the expected size when one is recorded, and its bytes
/// are verified against the manifest SHA-256 when one is
/// recorded. An artifact already at its collection
/// destination stages through this instead of a copy onto
/// itself, so already-placed never means unverified: a
/// missing, symlinked, non-regular, resized, or
/// digest-mismatched artifact refuses naming it, exactly
/// as a copied row refuses, and a refusal leaves the
/// placed bytes untouched. Special mode bits are stripped
/// on the verified descriptor, the state a copied row
/// publishes (source mode masked to 0o777), so they never
/// reach the collection either way.
fn verify_plain_file_relative(
    base: &Path,
    rel: &Path,
    expected_size: Option<u64>,
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    use std::io::Read;
    #[cfg(unix)]
    let (mut file, metadata) = {
        use rustix::fs::{Mode, OFlags};
        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
        let name = rel
            .file_name()
            .ok_or_else(|| format!("artifact {} is not a plain relative path", rel.display()))?;
        let Some(dir) = open_dir_relative(base, parent)? else {
            return Err(format!(
                "artifact {} is missing; refusing to stage an incomplete collection",
                rel.display()
            ));
        };
        let fd = match rustix::fs::openat(
            &dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => {
                return Err(format!(
                    "artifact {} is missing; refusing to stage an incomplete collection",
                    rel.display()
                ));
            }
            Err(error) => {
                return Err(format!(
                    "artifact {} is not a regular file; refusing to stage it ({error})",
                    rel.display()
                ));
            }
        };
        let file = fs::File::from(fd);
        let metadata = file
            .metadata()
            .map_err(|error| format!("cannot stat artifact {}: {error}", rel.display()))?;
        (file, metadata)
    };
    #[cfg(not(unix))]
    let (mut file, metadata) = {
        let path = base.join(rel);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "artifact {} is missing; refusing to stage an incomplete collection",
                    rel.display()
                ));
            }
            Err(error) => {
                return Err(format!("cannot stat artifact {}: {error}", rel.display()));
            }
        };
        // `is_file` on symlink metadata is false for a
        // symlink, so a link at the destination refuses
        // here instead of being read through, like the
        // no-follow open above.
        if !metadata.is_file() {
            return Err(format!(
                "artifact {} is not a regular file; refusing to stage it",
                rel.display()
            ));
        }
        let file = fs::File::open(&path)
            .map_err(|error| format!("cannot stage artifact {}: {error}", rel.display()))?;
        (file, metadata)
    };
    if !metadata.is_file() {
        return Err(format!(
            "artifact {} is not a regular file; refusing to stage it",
            rel.display()
        ));
    }
    if let Some(expected) = expected_size
        && metadata.len() != expected
    {
        return Err(format!(
            "artifact {} is {} bytes, manifest records {expected}; refusing to stage it",
            rel.display(),
            metadata.len()
        ));
    }
    let mut limited = Read::by_ref(&mut file).take(metadata.len() + 1);
    let (read, digest) =
        buildcrab_core::artifacts::copy_hashing_sha256(&mut limited, &mut std::io::sink())
            .map_err(|error| format!("cannot stage artifact {}: {error}", rel.display()))?;
    if read != metadata.len() {
        return Err(format!(
            "artifact {} changed size while staging; refusing to stage it",
            rel.display()
        ));
    }
    if let Some(expected) = expected_sha256
        && digest != expected
    {
        return Err(format!(
            "artifact {} digest {digest} does not match manifest sha256 \
             {expected}; refusing to stage it",
            rel.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        if mode & 0o7000 != 0 {
            // Stripping special bits through a hard link
            // would rewrite an inode another name outside
            // the collection may own; refuse instead.
            use std::os::unix::fs::MetadataExt as _;
            if metadata.nlink() > 1 {
                return Err(format!(
                    "artifact {} is hard-linked and carries special mode bits; \
                     refusing to strip them through the link",
                    rel.display()
                ));
            }
            file.set_permissions(fs::Permissions::from_mode(mode & 0o777))
                .map_err(|error| format!("cannot stage artifact {}: {error}", rel.display()))?;
        }
    }
    Ok(())
}

/// Remove `base/rel` relative to a trusted directory
/// descriptor (`unlinkat` in the opened parent), so a
/// swapped parent symlink cannot redirect the delete. A
/// symlinked target is removed as a link; a directory
/// refuses; absence is fine.
fn remove_plain_file_relative(base: &Path, rel: &Path) -> Result<(), String> {
    let path = base.join(rel);
    #[cfg(unix)]
    {
        use rustix::fs::AtFlags;
        let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
        let Some(dir) = open_dir_relative(base, parent_rel)? else {
            return Ok(());
        };
        let name = rel
            .file_name()
            .ok_or_else(|| format!("refusing to remove {}: no file name", path.display()))?;
        match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(error) => {
                return Err(format!("cannot stat {}: {error}", path.display()));
            }
            Ok(stat) if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir() => {
                return Err(format!("refusing to delete directory {}", path.display()));
            }
            Ok(_) => {}
        }
        rustix::fs::unlinkat(&dir, name, AtFlags::empty())
            .map_err(|error| format!("cannot remove {}: {error}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = (base, rel);
        remove_file_no_follow(&path)
    }
}

/// The worker `.build.meta` (dependency hdrmd5 list), read
/// before the run and restored in layout. A symlink,
/// non-regular, or oversize meta refuses instead of being
/// read through and disclosed into the layout chowned to
/// the build user.
fn read_build_meta(root: &Path) -> Result<Option<Vec<u8>>, String> {
    read_plain_file_capped(root, Path::new(".build.meta"), 16 * 1024 * 1024)
        .map_err(|message| format!(".build.meta: {message}"))
}

/// Create the root directory itself when absent. The root path is
/// canonicalized, so existing ancestors are already resolved.
fn ensure_root_dir(root: &Path) -> Result<(), String> {
    match fs::symlink_metadata(root) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(format!(
                "refusing to use symlinked build root {}",
                root.display()
            ));
        }
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err(format!("build root {} is not a directory", root.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            buildcrab_core::create_dir_all_leaf_pinned(root)
                .map_err(|error| format!("cannot create build root {}: {error}", root.display()))?
        }
        Err(error) => {
            return Err(format!(
                "cannot stat build root {}: {error}",
                root.display()
            ));
        }
    }
    buildcrab_core::sanitize_dir_mode(root)
        .map_err(|error| format!("cannot set mode on build root {}: {error}", root.display()))
}

/// Ensure `root/rel` exists as a directory, refusing any symlinked
/// or non-directory component instead of writing through it. The
/// root itself is created when absent. Created components pin
/// 0o755; existing components (a restrictive usr/src) keep their
/// mode, stripped of unsafe bits, never widened. `tmp` takes the
/// runner's planned 0o1777; with no shm configuration here, no
/// other component keeps an existing 0o1777.
fn ensure_dir_no_symlink(root: &Path, rel: &Path) -> Result<PathBuf, String> {
    ensure_root_dir(root)?;
    crate::fsutil::ensure_dir_no_symlink(root, rel, crate::fsutil::EnsureDirWording::Layout)
}

/// Ensure `root/rel` and record every component for chown, so
/// no ensured directory (an architecture directory outside
/// the modelled topdir dirs included) stays root-owned while
/// its files are handed to the build user.
fn ensure_dir_recorded(
    root: &Path,
    rel: &Path,
    chown: &mut Vec<PathBuf>,
) -> Result<PathBuf, String> {
    let path = ensure_dir_no_symlink(root, rel)?;
    let mut prefix = root.to_owned();
    for component in rel.components() {
        if let Component::Normal(name) = component {
            prefix.push(name);
            chown.push(prefix.clone());
        }
    }
    Ok(path)
}

/// Write a marker file without following a symlink at the target
/// and without truncating a hardlinked target through to another
/// name for the same inode: the atomic rename replaces the name.
fn write_file_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    // Mode 0o644 lands on the temp handle before the
    // rename publishes it: no pathname chmod after the
    // persist for a swapped name to redirect.
    atomic_write_no_symlink_mode(path, bytes, Some(0o644))
}

/// Write a file atomically (temporary file in the same directory,
/// renamed over the target), refusing a symlinked target instead
/// of writing through it.
fn atomic_write_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write_no_symlink_mode(path, bytes, None)
}

fn atomic_write_no_symlink_mode(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<(), String> {
    crate::fsutil::atomic_write(
        path,
        bytes,
        mode,
        crate::fsutil::AtomicTarget::RefuseNonRegular,
        crate::fsutil::AtomicParent::RefuseSymlink,
    )
}

/// Write a caller-owned file atomically: a symlinked
/// parent directory resolves (the caller's own layout,
/// accepted by the caller directory creation), while a
/// symlinked or other non-regular target name still
/// refuses instead of being replaced or written
/// through.
fn atomic_write_caller_owned(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::fsutil::atomic_write(
        path,
        bytes,
        None,
        crate::fsutil::AtomicTarget::RefuseNonRegular,
        crate::fsutil::AtomicParent::Resolve,
    )
}

/// Remove a file or symlink; a real directory refuses instead of
/// being deleted. Absence is fine.
fn remove_file_no_follow(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot stat {}: {error}", path.display())),
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            Err(format!("refusing to delete directory {}", path.display()))
        }
        Ok(_) => fs::remove_file(path)
            .map_err(|error| format!("cannot remove {}: {error}", path.display())),
    }
}

/// Clear previous same-result markers. Parent components under
/// the root must not be symlinks; a marker symlink itself is
/// removed as a link, never followed.
fn clear_result_markers(root: &Path) -> Result<(), String> {
    clear_result_markers_except(root, None)
}

fn clear_result_markers_except(root: &Path, skip: Option<&Path>) -> Result<(), String> {
    for rel in [
        Path::new(".build/.same_result_marker"),
        Path::new("usr/src/packages/same_result_marker"),
    ] {
        if skip == Some(rel) {
            continue;
        }
        let mut current = root.to_owned();
        let mut parent_ok = true;
        if let Some(parent) = rel.parent() {
            for component in parent.components() {
                let Component::Normal(name) = component else {
                    parent_ok = false;
                    break;
                };
                current.push(name);
                match fs::symlink_metadata(&current) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        return Err(format!(
                            "refusing to write through symlinked path {}",
                            current.display()
                        ));
                    }
                    Ok(metadata) if metadata.is_dir() => {}
                    Ok(_) => {
                        parent_ok = false;
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        parent_ok = false;
                        break;
                    }
                    Err(error) => {
                        return Err(format!("cannot stat {}: {error}", current.display()));
                    }
                }
            }
        }
        if parent_ok {
            remove_file_no_follow(&root.join(rel))?;
        }
    }
    Ok(())
}

/// Chown layout paths to the build user when running as root,
/// regardless of who owns the marker. Links are chowned as links
/// (`AT_SYMLINK_NOFOLLOW`), never followed.
fn chown_paths(paths: &[PathBuf], uid: u32, gid: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        if rustix::process::geteuid().as_raw() != 0 {
            return Ok(());
        }
        for path in paths {
            rustix::fs::chownat(
                rustix::fs::CWD,
                path,
                Some(rustix::process::Uid::from_raw(uid)),
                Some(rustix::process::Gid::from_raw(gid)),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|error| format!("cannot chown {}: {error}", path.display()))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (paths, uid, gid);
        Ok(())
    }
}

/// Run the OBS-compat surface; returns the process exit code.
pub fn run(args: &[String], registry: &Registry) -> i32 {
    run_with_env(args, registry, &Env::from_process())
}

fn run_with_env(args: &[String], registry: &Registry, env: &Env) -> i32 {
    let parsed = match parse(args, env) {
        Ok(parsed) => parsed,
        Err(exit) => {
            if exit.to_stdout {
                print!("{}", exit.message);
            } else {
                eprintln!("{}", exit.message);
            }
            // A refusal still replaces any previous job's
            // verdict at the worker-named path; help
            // (exit 0) is not a build outcome and leaves
            // the record alone.
            if exit.code != 0
                && let Some(records) = refusal_records(env)
            {
                write_typed_refusal(&records, exit.message.trim());
            }
            return exit.code;
        }
    };
    // Consumed environment is validated before the root is
    // touched, for wipe as well as build.
    if let Err(message) = env.validate() {
        eprintln!("{message}");
        if let Some(records) = refusal_records(env) {
            write_typed_refusal(&records, &message);
        }
        return 1;
    }
    if parsed.wipe {
        return wipe(&parsed, env);
    }
    if parsed.kill {
        return kill(&parsed, env);
    }
    if parsed.sysrq.is_some() {
        return sysrq(&parsed);
    }
    build(&parsed, registry, env)
}

/// The marked root a lifecycle verb may act on, or the refusal
/// message. The named root itself must not be a symlink, even
/// though the canonical path would resolve it: lifecycle verbs
/// act on the directory the caller named, proven engine-owned
/// by its marker content. The check reads the name as named, so
/// a trailing separator or dot component cannot hide the link.
/// Nothing is created, deleted, or signalled on refusal.
fn marked_lifecycle_root(args: &ObsArgs, env: &Env, verb: &str) -> Result<PathBuf, String> {
    let raw = raw_root_path(args, env);
    let root = physical_path(&raw)
        .map_err(|error| format!("cannot resolve build root {}: {error}", raw.display()))?;
    if root.parent().is_none() || is_unsafe_build_root(&root) {
        // A marker planted in a system or home directory does
        // not make it a build root a lifecycle verb may wipe.
        return Err(format!(
            "refusing to {verb} {}: a shallow system or home directory is not a build root",
            root.display()
        ));
    }
    match named_symlink_metadata(&raw) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(format!(
                "refusing to {verb} symlinked build root {}",
                raw.display()
            ));
        }
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err(format!("build root {} is not a directory", raw.display())),
        Err(error) => {
            return Err(format!("refusing to {verb} {}: {error}", raw.display()));
        }
    }
    if !marker_valid(&root) {
        return Err(format!(
            "refusing to {verb} {}: no valid engine marker ({ENGINE_MARKER})",
            root.display()
        ));
    }
    Ok(root)
}

fn lifecycle_refusal(message: String) -> i32 {
    eprintln!("{}", sanitize_log_field(&message));
    1
}

fn wipe(args: &ObsArgs, env: &Env) -> i32 {
    let root = match marked_lifecycle_root(args, env, "wipe") {
        Ok(root) => root,
        Err(message) => return lifecycle_refusal(message),
    };
    // A root with build processes still tied to it is not
    // wiped from under them; the caller kills first. The
    // caller chain itself counts here: wiping a root the
    // caller is standing in deletes its own working
    // directory, and --kill cannot fix that. Where tied
    // processes cannot be verified (non-Linux, hidepid,
    // unreadable processes), wipe refuses instead of assuming
    // none are running.
    let scan = match scan_processes(&root, "wipe", env.scan_scope) {
        Ok(scan) => scan,
        Err(message) => return lifecycle_refusal(message),
    };
    if !scan.tied.is_empty() {
        return lifecycle_refusal(format!(
            "refusing to wipe {}: {} build process(es) still running in it; \
             pass --kill first",
            root.display(),
            scan.tied.len()
        ));
    }
    if !scan.caller_tied.is_empty() {
        return lifecycle_refusal(format!(
            "refusing to wipe {}: the calling process chain is tied to it; \
             change directory out of the root first",
            root.display()
        ));
    }
    if scan.unverifiable > 0 {
        return lifecycle_refusal(format!(
            "refusing to wipe {}: cannot verify {} process(es) started since \
             the root was marked (their /proc links are unreadable); run as root",
            root.display(),
            scan.unverifiable
        ));
    }
    if let Err(message) = refuse_mount_inside(&root, false) {
        return lifecycle_refusal(format!("refusing to wipe {}: {message}", root.display()));
    }
    // Revalidate the marker immediately before deleting: the
    // scan-to-delete window is narrowed, not closed (no lock
    // exists against a process entering the root meanwhile).
    if !marker_valid(&root) {
        return lifecycle_refusal(format!(
            "refusing to wipe {}: no valid engine marker ({ENGINE_MARKER})",
            root.display()
        ));
    }
    match fs::remove_dir_all(&root) {
        Ok(()) => 0,
        Err(error) => lifecycle_refusal(format!("cannot wipe {}: {error}", root.display())),
    }
}

/// `--kill`: signal only processes tied to the marked root
/// (working directory, chroot root, or executable inside it,
/// or descended from such a process — the executor runs steps
/// with the root as working directory), never an arbitrary
/// pid. This process and its ancestors are never signalled:
/// the caller chain is not the build. Signalling repeats per
/// scan until no tied process remains, so a supervisor
/// respawning a tied process between steps is signalled too,
/// not just the first scan's set. A marked root with nothing
/// running is already killed and exits 0, as the stock
/// `killchroot` does; an unmarked or absent root refuses, so
/// a mistyped root cannot kill anything.
fn kill(args: &ObsArgs, env: &Env) -> i32 {
    let root = match marked_lifecycle_root(args, env, "kill") {
        Ok(root) => root,
        Err(message) => return lifecycle_refusal(message),
    };
    #[cfg(not(target_os = "linux"))]
    {
        // Tied-process verification is Linux /proc only; refuse
        // naming the platform rather than exit 0 having
        // signalled nothing.
        match scan_processes(&root, "kill", env.scan_scope) {
            Err(message) => lifecycle_refusal(message),
            Ok(_) => {
                lifecycle_refusal("--kill is not supported on this platform; refusing".to_owned())
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let mut signalled: std::collections::BTreeSet<ProcId> = Default::default();
        let mut failures: BTreeMap<ProcId, String> = BTreeMap::new();
        // One settle rescan after the first empty scan when
        // something was killed, narrowing the window where a
        // respawn lands just after the empty scan.
        let mut settled = false;
        loop {
            let scan = match scan_processes(&root, "kill", env.scan_scope) {
                Ok(scan) => scan,
                Err(message) => return lifecycle_refusal(message),
            };
            if scan.tied.is_empty() {
                if scan.unverifiable > 0 {
                    return lifecycle_refusal(format!(
                        "refusing to kill {}: cannot verify {} process(es) started \
                         since the root was marked (their /proc links are \
                         unreadable); run as root",
                        root.display(),
                        scan.unverifiable
                    ));
                }
                if !signalled.is_empty() && !settled {
                    settled = true;
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    continue;
                }
                return 0;
            }
            settled = false;
            for proc in &scan.tied {
                if signalled.contains(proc) {
                    continue;
                }
                // Only a delivered signal (or a process proven
                // gone) is recorded: a failure is retried on
                // the next scan until the deadline, never
                // dropped from the set still to signal.
                match signal_tied(*proc) {
                    Ok(()) => {
                        signalled.insert(*proc);
                        failures.remove(proc);
                    }
                    Err(message) => {
                        failures.insert(*proc, message);
                    }
                }
            }
            // A failure for a process that has since gone or
            // untied no longer blocks success.
            failures.retain(|proc, _| scan.tied.contains(proc));
            if Instant::now() >= deadline {
                let mut message = format!(
                    "could not kill build in {}: {} process(es) still running",
                    root.display(),
                    scan.tied.len()
                );
                if !failures.is_empty() {
                    message.push_str("; ");
                    message.push_str(&failures.values().cloned().collect::<Vec<_>>().join("; "));
                }
                if scan.unverifiable > 0 {
                    message.push_str(&format!(
                        "; {} process(es) cannot be verified",
                        scan.unverifiable
                    ));
                }
                return lifecycle_refusal(message);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

/// `--sysrq`: there is no VM kernel under container isolation,
/// so the verb refuses naming that, before the root is touched.
/// bs_worker only sends sysrq for VM types, which this engine
/// refuses at parse time in the same argv.
fn sysrq(args: &ObsArgs) -> i32 {
    let key = args.sysrq.as_deref().unwrap_or_default();
    lifecycle_refusal(format!(
        "--sysrq {key} is not supported: can not send a sysrq to container \
         builds; isolation is the container/Pod the caller runs"
    ))
}

/// One process incarnation: pid plus start time in clock
/// ticks, so a reused pid is a different process.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ProcId {
    pid: u32,
    start_ticks: u64,
}

/// The shared tied/unverifiable classification both lifecycle
/// verbs consume; the verbs differ only in policy over it.
/// `tied` never contains the caller chain; `caller_tied`
/// does, so wipe can refuse what kill must not signal.
#[derive(Debug, Default)]
struct ProcessScan {
    #[cfg(target_os = "linux")]
    tied: Vec<ProcId>,
    #[cfg(not(target_os = "linux"))]
    tied: Vec<u32>,
    #[cfg(target_os = "linux")]
    caller_tied: Vec<ProcId>,
    #[cfg(not(target_os = "linux"))]
    caller_tied: Vec<u32>,
    unverifiable: usize,
}

/// Classify processes against `root` in one `/proc` pass.
///
/// Tied: working directory, chroot root, or executable inside
/// the root, or descended from a tied process (a child that
/// chdir'd out is still the build). The caller chain (this
/// process and its ancestors, snapshotted once) is classified
/// separately and never signalled.
///
/// Signalling requires positive evidence, so a process whose
/// links cannot be read is never tied; but neither is it
/// proof that nothing is running. A non-kernel process
/// started since the root was marked whose links are
/// unreadable is unverifiable when it runs as a build
/// identity (root, the default build user, the marker or
/// root owner), when it is orphaned (a custom `--uid` build
/// process whose parent is gone; `--uid` beside a lifecycle
/// verb refuses at parse, so the caller cannot name it), or
/// when it descends from a tied or unverifiable process.
/// Unrelated fresh processes of other users on a shared host
/// are not this root's build and do not block the verbs. The
/// marker is refreshed at every build start, so the window
/// is this build, not the root's lifetime. A process started
/// before the marker that later enters the root, a daemon
/// that escaped its tied parent and was reparented to a
/// non-init subreaper, and processes hidden by a pid
/// namespace remain outside what `/proc` can prove; they are
/// residuals, not silently claimed covered.
///
/// Linux `/proc` only: on any other platform, when `/proc`
/// cannot be read, or when hidepid makes enumeration
/// incomplete for this caller, this refuses naming the cause
/// instead of reporting an empty scan the caller would read
/// as "nothing running".
#[cfg(target_os = "linux")]
fn scan_processes(root: &Path, verb: &str, scope: ScanScope) -> Result<ProcessScan, String> {
    let marker = fs::symlink_metadata(root.join(ENGINE_MARKER)).map_err(|error| {
        format!(
            "refusing to {verb} {}: cannot stat the engine marker to verify \
             build processes tied to the marked root: {error}",
            root.display()
        )
    })?;
    let marker_modified = marker.modified().map_err(|error| {
        format!(
            "refusing to {verb} {}: cannot read the engine marker time to \
             verify build processes tied to the marked root: {error}",
            root.display()
        )
    })?;
    // Hidepid enumeration silently omits other users'
    // processes; an incomplete enumeration proves nothing.
    // An unreadable or malformed mountinfo, no /proc mount
    // listed, or an unmodelled hidepid value is unverifiable
    // and refuses, never read as "no hiding".
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").map_err(|error| {
        format!(
            "refusing to {verb} {}: cannot read /proc/self/mountinfo to \
             verify process enumeration is complete: {error}",
            root.display()
        )
    })?;
    let (hidepid, gid) = proc_hidepid(&mountinfo)
        .map_err(|message| format!("refusing to {verb} {}: {message}", root.display()))?;
    if hidepid > 0
        && rustix::process::geteuid().as_raw() != 0
        && !gid.is_some_and(|gid| {
            rustix::process::getegid().as_raw() == gid
                || rustix::process::getgroups()
                    .is_ok_and(|groups| groups.iter().any(|group| group.as_raw() == gid))
        })
    {
        return Err(format!(
            "refusing to {verb} {}: /proc is mounted hidepid={hidepid}, so \
             other users' build processes are invisible to this caller; run as root",
            root.display()
        ));
    }
    let boot_time = boot_time();
    let caller = self_and_ancestors()
        .map_err(|message| format!("refusing to {verb} {}: {message}", root.display()))?;
    let identities = {
        use std::os::unix::fs::MetadataExt;
        let mut identities = std::collections::BTreeSet::from([0, DEFAULT_BUILD_UID, marker.uid()]);
        let root_metadata = fs::metadata(root).map_err(|error| {
            format!(
                "refusing to {verb} {}: cannot stat the root to verify \
                 build process identities: {error}",
                root.display()
            )
        })?;
        identities.insert(root_metadata.uid());
        identities
    };
    let identity_of = |pid: u32| -> bool {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(format!("/proc/{pid}"))
            .is_ok_and(|metadata| identities.contains(&metadata.uid()))
    };
    let dir_entries = fs::read_dir("/proc").map_err(|error| {
        format!(
            "refusing to {verb} {}: cannot read /proc to verify build \
             processes tied to the marked root: {error}",
            root.display()
        )
    })?;
    let mut entries: Vec<ScanEntry> = Vec::new();
    for entry in dir_entries {
        let entry = entry.map_err(|error| {
            format!(
                "refusing to {verb} {}: cannot enumerate /proc to verify build \
                 processes tied to the marked root: {error}",
                root.display()
            )
        })?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            // Exited between enumeration and stat: not running.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                // Present but unreadable: neither tied nor
                // proven untied, when it runs as a build
                // identity. Other users' unreadable processes
                // are not this root's build.
                entries.push(ScanEntry::StatUnverifiable {
                    pid,
                    build_identity: identity_of(pid),
                });
                continue;
            }
        };
        let Some(parsed) = parse_proc_stat(&stat) else {
            entries.push(ScanEntry::StatUnverifiable {
                pid,
                build_identity: identity_of(pid),
            });
            continue;
        };
        // Zombies and dead processes hold nothing.
        if matches!(parsed.state, 'Z' | 'X' | 'x') {
            continue;
        }
        let tie = process_tie(pid, root);
        let unverifiable = tie == ProcessTie::Unreadable
            && !parsed.kernel
            && started_since_marker(parsed.start_ticks, boot_time, marker_modified)
            && (parsed.ppid <= 1 || identity_of(pid));
        entries.push(ScanEntry::Process(ProcSnapshot {
            id: ProcId {
                pid,
                start_ticks: parsed.start_ticks,
            },
            ppid: parsed.ppid,
            tie,
            unverifiable,
        }));
    }
    Ok(classify_processes(
        &scope_entries(entries, &caller, scope),
        &caller,
    ))
}

/// One process as the scan saw it: identity, parent, link
/// tie, and whether its unreadable links make it
/// unverifiable (build identity or orphan, started since
/// the marker, not a kernel thread).
#[cfg(target_os = "linux")]
#[derive(Clone)]
struct ProcSnapshot {
    id: ProcId,
    ppid: u32,
    tie: ProcessTie,
    unverifiable: bool,
}

/// One enumerated process: a readable snapshot, or a process
/// whose stat could not be read or parsed at all.
#[cfg(target_os = "linux")]
#[derive(Clone)]
enum ScanEntry {
    Process(ProcSnapshot),
    StatUnverifiable { pid: u32, build_identity: bool },
}

/// Restrict a snapshot to the scan scope. `All` is the
/// production host scan, unchanged. A subtree scope keeps
/// the caller chain plus the subtree root's descendants;
/// stat-unverifiable entries carry no parent, so they cannot
/// be proven inside the subtree and are dropped there (in
/// production they count, fail-closed).
#[cfg(target_os = "linux")]
fn scope_entries(
    entries: Vec<ScanEntry>,
    caller: &std::collections::BTreeSet<u32>,
    scope: ScanScope,
) -> Vec<ScanEntry> {
    let ScanScope::Subtree(root_pid) = scope else {
        return entries;
    };
    // Descendant closure grows from the subtree root only:
    // the caller chain reaches pid 1, and seeding from it
    // would keep every orphan on the host.
    let mut kept: std::collections::BTreeSet<u32> = [root_pid].into_iter().collect();
    loop {
        let mut grew = false;
        for entry in &entries {
            if let ScanEntry::Process(proc) = entry
                && !kept.contains(&proc.id.pid)
                && kept.contains(&proc.ppid)
            {
                kept.insert(proc.id.pid);
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    kept.extend(caller.iter().copied());
    entries
        .into_iter()
        .filter(|entry| match entry {
            ScanEntry::Process(proc) => kept.contains(&proc.id.pid),
            ScanEntry::StatUnverifiable { .. } => false,
        })
        .collect()
}

/// Classify a process snapshot against the caller chain:
/// tied descendant closure, unverifiable descendant closure,
/// caller-tied separately. Pure over the snapshot, so the
/// fail-closed rules are pinned without a host `/proc`.
#[cfg(target_os = "linux")]
fn classify_processes(
    entries: &[ScanEntry],
    caller: &std::collections::BTreeSet<u32>,
) -> ProcessScan {
    let processes: Vec<&ProcSnapshot> = entries
        .iter()
        .filter_map(|entry| match entry {
            ScanEntry::Process(proc) => Some(proc),
            ScanEntry::StatUnverifiable { .. } => None,
        })
        .collect();
    let stat_unverifiable = entries
        .iter()
        .filter(|entry| match entry {
            ScanEntry::StatUnverifiable {
                pid,
                build_identity,
            } => *build_identity && !caller.contains(pid),
            ScanEntry::Process(_) => false,
        })
        .count();
    // Descendant closure over the ppid graph: children of a
    // tied process are the build even when their own links
    // point elsewhere or cannot be read. The caller chain is
    // never absorbed.
    let mut tied_pids: std::collections::BTreeSet<u32> = processes
        .iter()
        .filter(|proc| proc.tie == ProcessTie::Tied && !caller.contains(&proc.id.pid))
        .map(|proc| proc.id.pid)
        .collect();
    // Parent-to-children index, then a linear breadth
    // walk: rescanning the whole table per generation
    // is quadratic in a deep chain and delays the
    // kill/wipe bound it feeds.
    let mut children: std::collections::BTreeMap<u32, Vec<u32>> = std::collections::BTreeMap::new();
    for proc in &processes {
        children.entry(proc.ppid).or_default().push(proc.id.pid);
    }
    let mut queue: std::collections::VecDeque<u32> = tied_pids.iter().copied().collect();
    while let Some(pid) = queue.pop_front() {
        for child in children.get(&pid).into_iter().flatten() {
            if !caller.contains(child) && tied_pids.insert(*child) {
                queue.push_back(*child);
            }
        }
    }
    // Descendants of an unverifiable process are unverifiable
    // too: a custom-uid child of a root-owned build process
    // whose links cannot be read is not shown untied by its
    // own unreadable links.
    let mut unverifiable_pids: std::collections::BTreeSet<u32> = processes
        .iter()
        .filter(|proc| {
            proc.unverifiable && !caller.contains(&proc.id.pid) && !tied_pids.contains(&proc.id.pid)
        })
        .map(|proc| proc.id.pid)
        .collect();
    let unreadable: std::collections::BTreeSet<u32> = processes
        .iter()
        .filter(|proc| proc.tie == ProcessTie::Unreadable)
        .map(|proc| proc.id.pid)
        .collect();
    let mut queue: std::collections::VecDeque<u32> = unverifiable_pids.iter().copied().collect();
    while let Some(pid) = queue.pop_front() {
        for child in children.get(&pid).into_iter().flatten() {
            if !caller.contains(child)
                && !tied_pids.contains(child)
                && unreadable.contains(child)
                && unverifiable_pids.insert(*child)
            {
                queue.push_back(*child);
            }
        }
    }
    let mut scan = ProcessScan {
        unverifiable: stat_unverifiable,
        ..Default::default()
    };
    for proc in &processes {
        if caller.contains(&proc.id.pid) {
            // Positive evidence only: an unreadable ancestor
            // is the normal shape (a root-owned supervisor),
            // not proof the caller stands in the root.
            if proc.tie == ProcessTie::Tied {
                scan.caller_tied.push(proc.id);
            }
        } else if tied_pids.contains(&proc.id.pid) {
            scan.tied.push(proc.id);
        } else if unverifiable_pids.contains(&proc.id.pid) {
            scan.unverifiable += 1;
        }
    }
    scan.tied.sort_unstable();
    scan.caller_tied.sort_unstable();
    scan
}

#[cfg(not(target_os = "linux"))]
fn scan_processes(root: &Path, verb: &str, _scope: ScanScope) -> Result<ProcessScan, String> {
    Err(format!(
        "--{verb} is not supported on {}: cannot verify build processes \
         tied to {} (tied-process verification is Linux /proc only); \
         refusing",
        std::env::consts::OS,
        root.display()
    ))
}

/// Boot time from `/proc/stat`, for turning a process
/// starttime (clock ticks since boot) into a wall time.
#[cfg(target_os = "linux")]
fn boot_time() -> Option<std::time::SystemTime> {
    let stat = fs::read_to_string("/proc/stat").ok()?;
    let seconds: u64 = stat
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    Some(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
}

/// Whether a process started since the marker was written
/// (with slack for clock granularity). An unknown boot time
/// cannot prove the process predates the marker, so it
/// counts as since.
#[cfg(target_os = "linux")]
fn started_since_marker(
    start_ticks: u64,
    boot_time: Option<std::time::SystemTime>,
    marker_modified: std::time::SystemTime,
) -> bool {
    let Some(boot_time) = boot_time else {
        return true;
    };
    let ticks = rustix::param::clock_ticks_per_second().max(1);
    let started = boot_time
        + std::time::Duration::from_secs(start_ticks / ticks)
        + std::time::Duration::from_nanos((start_ticks % ticks) * 1_000_000_000 / ticks);
    started + std::time::Duration::from_secs(2) >= marker_modified
}

#[cfg(target_os = "linux")]
struct ProcStat {
    state: char,
    ppid: u32,
    kernel: bool,
    start_ticks: u64,
}

/// `/proc/<pid>/stat` fields after the comm: state is field
/// 3, ppid 4, flags 9, starttime 22. The comm may carry
/// spaces and parentheses, so fields follow the final `)`.
#[cfg(target_os = "linux")]
fn parse_proc_stat(stat: &str) -> Option<ProcStat> {
    let (_, rest) = stat.rsplit_once(')')?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    const PF_KTHREAD: u64 = 0x0020_0000;
    Some(ProcStat {
        state: fields.first()?.chars().next()?,
        ppid: fields.get(1)?.parse().ok()?,
        kernel: fields
            .get(6)
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|flags| flags & PF_KTHREAD != 0),
        start_ticks: fields.get(19)?.parse().ok()?,
    })
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessTie {
    Tied,
    Untied,
    /// A link exists but cannot be read (another identity's
    /// process): neither proven tied nor proven untied.
    Unreadable,
}

#[cfg(target_os = "linux")]
fn process_tie(pid: u32, root: &Path) -> ProcessTie {
    let mut unreadable = false;
    for link in ["cwd", "root", "exe"] {
        match fs::read_link(format!("/proc/{pid}/{link}")) {
            Ok(target) if link_tied(&target, root) => {
                return ProcessTie::Tied;
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                unreadable = true;
            }
            Err(_) => {}
        }
    }
    if unreadable {
        ProcessTie::Unreadable
    } else {
        ProcessTie::Untied
    }
}

/// Whether a `/proc` link target lies in `root`. A deleted
/// target reads back with a ` (deleted)` suffix; the path
/// before it is still where the process stands.
#[cfg(target_os = "linux")]
fn link_tied(target: &Path, root: &Path) -> bool {
    let target = target
        .to_str()
        .and_then(|target| target.strip_suffix(" (deleted)"))
        .map_or_else(|| target.to_owned(), PathBuf::from);
    target == root || target.starts_with(root)
}

/// Signal one incarnation the scan classified as tied. The
/// scan's tied set is the descendant closure, so signalling
/// follows that classification, not the process's own links:
/// a descendant that chdir'd out of the root, or a directly
/// tied process momentarily untied, is still the build the
/// scan identified. Identity is the pid plus start time,
/// re-verified after opening the pidfd that pins the
/// incarnation, so neither KILL nor the following CONT can
/// land on a reused pid. A process proven gone or replaced
/// is done; an identity that cannot be read is an error the
/// caller retries, never a silent skip. Where pidfd is
/// unavailable (kernel before 5.3), the legacy signal path
/// runs after the same identity check — the reuse window
/// there is narrowed, not closed.
#[cfg(target_os = "linux")]
fn signal_tied(proc: ProcId) -> Result<(), String> {
    let Ok(raw) = i32::try_from(proc.pid) else {
        return Err(format!(
            "cannot kill process {}: pid out of range",
            proc.pid
        ));
    };
    let Some(pid) = rustix::process::Pid::from_raw(raw) else {
        return Ok(());
    };
    // Ok(true): this incarnation is alive. Ok(false): gone,
    // replaced, or a zombie — nothing left to signal.
    let incarnation_alive = |proc: ProcId| -> Result<bool, String> {
        match fs::read_to_string(format!("/proc/{}/stat", proc.pid)) {
            Ok(stat) => match parse_proc_stat(&stat) {
                Some(parsed) => Ok(parsed.start_ticks == proc.start_ticks
                    && !matches!(parsed.state, 'Z' | 'X' | 'x')),
                None => Err(format!(
                    "cannot kill process {}: its /proc stat is unparsable; \
                     identity cannot be verified",
                    proc.pid
                )),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!(
                "cannot kill process {}: cannot read its /proc stat to \
                 verify identity: {error}",
                proc.pid
            )),
        }
    };
    match rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()) {
        Ok(pidfd) => {
            if !incarnation_alive(proc)? {
                return Ok(());
            }
            match rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL) {
                Ok(()) => {
                    let _ =
                        rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::CONT);
                    Ok(())
                }
                Err(error) if error == rustix::io::Errno::SRCH => Ok(()),
                Err(error) => Err(format!("cannot kill process {}: {error}", proc.pid)),
            }
        }
        Err(error) if error == rustix::io::Errno::SRCH => Ok(()),
        Err(error) if error == rustix::io::Errno::NOSYS => {
            if !incarnation_alive(proc)? {
                return Ok(());
            }
            match rustix::process::kill_process(pid, rustix::process::Signal::KILL) {
                Ok(()) => {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::CONT);
                    Ok(())
                }
                Err(error) if error == rustix::io::Errno::SRCH => Ok(()),
                Err(error) => Err(format!("cannot kill process {}: {error}", proc.pid)),
            }
        }
        Err(error) => Err(format!("cannot kill process {}: {error}", proc.pid)),
    }
}

/// Mount points and super options from `/proc/self/mountinfo`
/// text: `(mountpoint, super_options)` per line, octal
/// escapes in the mountpoint decoded. A malformed line is an
/// error, not a dropped mount: the callers prove a negative
/// (no mount inside the root, no hidepid) from this list.
#[cfg(target_os = "linux")]
pub(crate) fn mountinfo_entries(text: &str) -> Result<Vec<(PathBuf, String)>, String> {
    let mut entries = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let malformed = || {
            format!(
                "cannot parse /proc/self/mountinfo line {line:?}; \
                 enumeration cannot be verified"
            )
        };
        let (left, right) = line.split_once(" - ").ok_or_else(malformed)?;
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 6 || right_fields.len() < 3 {
            return Err(malformed());
        }
        entries.push((
            PathBuf::from(crate::fsutil::unescape_mountinfo(left_fields[4])),
            right_fields[2].to_owned(),
        ));
    }
    Ok(entries)
}

/// The hidepid setting of the `/proc` mount this process
/// sees (the last such mount wins), as `(hidepid, gid
/// exception)`. No `/proc` mount listed, or a hidepid/gid
/// value outside the kernel's grammar, is unverifiable and
/// an error — never read as no hiding.
#[cfg(target_os = "linux")]
fn proc_hidepid(mountinfo: &str) -> Result<(u32, Option<u32>), String> {
    let (_, options) = mountinfo_entries(mountinfo)?
        .into_iter()
        .rev()
        .find(|(mountpoint, _)| mountpoint == Path::new("/proc"))
        .ok_or_else(|| {
            "no /proc mount is listed in /proc/self/mountinfo; process \
             enumeration cannot be verified"
                .to_owned()
        })?;
    let mut hidepid = 0;
    let mut gid = None;
    for option in options.split(',') {
        if let Some(value) = option.strip_prefix("hidepid=") {
            hidepid = match value {
                "off" => 0,
                "noaccess" => 1,
                "invisible" => 2,
                "ptraceable" => 4,
                numeric => numeric.parse().map_err(|_| {
                    format!(
                        "unmodelled hidepid value {value:?} on /proc; process \
                         enumeration cannot be verified"
                    )
                })?,
            };
        } else if let Some(value) = option.strip_prefix("gid=") {
            gid = Some(value.parse().map_err(|_| {
                format!(
                    "unmodelled gid value {value:?} on /proc; process \
                     enumeration cannot be verified"
                )
            })?);
        }
    }
    Ok((hidepid, gid))
}

/// Refuse a recursive delete of `path` when a mount sits
/// inside it (or, with `at_path`, on it): deleting
/// through a mount deletes the mounted tree, which is
/// not the path's own content. An unreadable or
/// malformed mountinfo proves nothing about mounts, so
/// it refuses. Off Linux there is no mountinfo to judge
/// and the delete proceeds as before. Judged on the
/// physical path: mountinfo mountpoints are
/// canonical, so a root
/// reached through a symlinked ancestor must compare
/// by its real spelling or the mount is missed.
/// Wipe/adoption pass `at_path=false`: a mount on the
/// root itself is the caller's chosen root and
/// deleting its contents is the requested clean. The
/// oldpackages target is an engine-owned subdirectory,
/// so a mount there is planted and refuses at-path.
fn refuse_mount_inside(path: &Path, at_path: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let physical = physical_path_fallback(path);
        let path = physical.as_path();
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").map_err(|error| {
            format!(
                "cannot read /proc/self/mountinfo to verify no mount sits inside {}: {error}",
                path.display()
            )
        })?;
        let mount = if at_path {
            mountinfo_entries(&mountinfo)?
                .into_iter()
                .map(|(mountpoint, _)| mountpoint)
                .find(|mountpoint| mountpoint.starts_with(path))
        } else {
            mount_under_root(&mountinfo, path)?
        };
        if let Some(mount) = mount {
            return Err(mount_refusal_message(&mount, path));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (path, at_path);
    Ok(())
}

/// The mount refusal wording: a mount at the path
/// itself is not inside itself.
#[cfg(target_os = "linux")]
fn mount_refusal_message(mount: &Path, path: &Path) -> String {
    if mount == path {
        format!(
            "{} is a mount point at {}; unmount it first",
            mount.display(),
            path.display()
        )
    } else {
        format!(
            "{} is a mount point inside {}; unmount it first",
            mount.display(),
            path.display()
        )
    }
}

/// A mount point strictly inside `root`, if any: deleting
/// through it would delete the mounted tree.
#[cfg(target_os = "linux")]
fn mount_under_root(mountinfo: &str, root: &Path) -> Result<Option<PathBuf>, String> {
    Ok(mountinfo_entries(mountinfo)?
        .into_iter()
        .map(|(mountpoint, _)| mountpoint)
        .find(|mountpoint| mountpoint != root && mountpoint.starts_with(root)))
}

/// This process and its ancestors, never signalled and never
/// absorbed into the tied closure. An ancestor whose stat
/// cannot be read makes the chain unverifiable — the unseen
/// remainder could be tied and signalled — so it is an
/// error, not the end of the chain.
#[cfg(target_os = "linux")]
fn self_and_ancestors() -> Result<std::collections::BTreeSet<u32>, String> {
    let mut excluded = std::collections::BTreeSet::new();
    let mut pid = std::process::id();
    loop {
        if !excluded.insert(pid) || pid <= 1 {
            break;
        }
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|error| {
            format!(
                "cannot read /proc/{pid}/stat to verify the calling \
                 process chain: {error}"
            )
        })?;
        let parsed = parse_proc_stat(&stat).ok_or_else(|| {
            format!(
                "cannot parse /proc/{pid}/stat to verify the calling \
                 process chain"
            )
        })?;
        if parsed.ppid == 0 {
            break;
        }
        pid = parsed.ppid;
    }
    Ok(excluded)
}

struct BuildContext {
    root: PathBuf,
    /// Final log location the worker reads.
    logfile: PathBuf,
    /// Fresh per-run staging file the engine writes its log to.
    /// The final log is rendered from this file only, never from
    /// a pre-existing logfile, so a previous job's log cannot
    /// leak into this run's output.
    engine_log: tempfile::NamedTempFile,
    host: String,
    arch: String,
    host_arch: String,
    started: Instant,
    root_state: RootState,
    /// Warnings collected after parsing (dist precedence, ...),
    /// printed in the log header.
    extra_warnings: Vec<String>,
    /// Absolutized --oldpackages directories, validated outside
    /// the root before it was touched.
    oldpackages: Vec<PathBuf>,
    /// Original caller `--oldpackages` directories whose
    /// cache archives stay protected after staging replaced
    /// `oldpackages` with staged copies.
    protected_oldpackages: Vec<PathBuf>,
    /// Staged OBS worker inputs held until the run finishes.
    _staged_inputs: Option<tempfile::TempDir>,
    /// Worker-written .build.meta (dependency hdrmd5 list):
    /// engine Clean deletes it with the root, and the
    /// scheduler refuses a success claim without meta, so
    /// it is read before the run and restored in layout.
    build_meta: Option<Vec<u8>>,
    /// Worker-named typed record paths, when the typed
    /// interface is in use.
    typed_records: TypedRecords,
    /// Caller working directory relative paths resolve
    /// against, as injected; never the process cwd.
    cwd: PathBuf,
}

impl BuildContext {
    fn engine_logfile(&self) -> &Path {
        self.engine_log.path()
    }

    fn prefix(&self, args: &ObsArgs, elapsed_secs: u64) -> String {
        if args.no_timestamps {
            String::new()
        } else {
            format!("[{elapsed_secs:5}s] ")
        }
    }

    fn header_lines(&self, args: &ObsArgs, recipe_name: &str) -> Vec<String> {
        let prefix = self.prefix(args, 0);
        let recipe_name = sanitize_log_field(recipe_name);
        let host = sanitize_log_field(&self.host);
        let mut lines = vec![
            format!(
                "{prefix}Using BUILD_ROOT={}",
                sanitize_log_field(&self.root.display().to_string())
            ),
            format!(
                "{prefix}Using BUILD_ARCH={}",
                sanitize_log_field(&self.arch)
            ),
            prefix.to_string(),
            format!(
                "{prefix}{host} started \"build {recipe_name}\" at {}.",
                utc_date_now()
            ),
            prefix.to_string(),
        ];
        if let Some(reason) = &args.reason {
            lines.push(format!("{prefix}{}", sanitize_log_field(reason)));
            lines.push(prefix.to_string());
        }
        for ignored in &args.ignored {
            lines.push(format!(
                "{prefix}ignoring {}: inert under container isolation",
                sanitize_log_field(ignored)
            ));
        }
        for warning in args.warnings.iter().chain(&self.extra_warnings) {
            lines.push(format!("{prefix}{}", sanitize_log_field(warning)));
        }
        if let Some(arch) = &args.arch
            && let Some((_, extra)) = arch.split_once(':')
        {
            lines.push(format!(
                "{prefix}dep-selection arches {} ignored: dependencies are caller-resolved",
                sanitize_log_field(extra)
            ));
        }
        // The log names the identity that actually builds;
        // --norootforbuild with a disagreeing --uid refused at
        // parse time, so the two never conflict here.
        let build_user = match args.uid {
            Some((uid, gid)) => format!("{uid}:{gid}"),
            None => "abuild".to_owned(),
        };
        if args.norootforbuild {
            lines.push(format!("{prefix}building as abuild (--norootforbuild)"));
        }
        lines.push(format!(
            "{prefix}----- building {recipe_name} (user {build_user})"
        ));
        lines
    }
}

/// OBS worker inputs staged outside the build root.
///
/// bs_worker places the source tree at `<root>/.build-srcdir`,
/// dependency packages at `<root>/.pkgs/<file>`, and previous
/// packages at `<root>/.build.oldpackages[N]`, then orders the
/// root cleaned. The engine contract requires caller inputs
/// physically disjoint from the root, so the adapter stages
/// exactly those reserved inputs into a temporary directory
/// before validation or adoption. Any other overlap refuses:
/// staging an arbitrary caller tree inside the root would
/// silently turn the clean order into deletion of that tree.
struct StagedInputs {
    temp: Option<tempfile::TempDir>,
    sources: PathBuf,
    oldpackages: Vec<PathBuf>,
    /// Original caller `--oldpackages` directories, retained
    /// beside the staged copies: replacing them would lose
    /// protection for the caller's cache archive (a
    /// `--logfile` naming it must never replace it).
    protected_oldpackages: Vec<PathBuf>,
    rpmlist: Option<Rpmlist>,
}

fn stage_file(from: &Path, to: &Path) -> Result<(), String> {
    if let Some(parent) = to.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        // Created staging parents pin 0o755; a pre-existing
        // restrictive parent is never widened.
        buildcrab_core::ensure_staged_dir(parent)
            .map_err(|error| format!("cannot ensure {}: {error}", parent.display()))?;
    }
    if fs::symlink_metadata(to).is_ok() {
        // An existing target is the same input only when
        // it is the same plain file without special
        // bits; a different file at the staged name
        // refuses instead of silently substituting, and
        // a symlink name refuses instead of standing as
        // a link. The one same-inode exception is a
        // plain special-bit target: staging copy-replaces
        // it stripped below.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let same = match (fs::metadata(from), fs::metadata(to)) {
                (Ok(source), Ok(target)) => {
                    source.dev() == target.dev() && source.ino() == target.ino()
                }
                _ => false,
            };
            let plain_target = fs::symlink_metadata(to)
                .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink());
            if same && plain_target && !buildcrab_core::has_special_bits(to) {
                return Ok(());
            }
            if !(same && plain_target) {
                return Err(format!(
                    "staged input {} already exists with different content; refusing",
                    to.display()
                ));
            }
        }
        #[cfg(not(unix))]
        return Err(format!(
            "staged input {} already exists with different content; refusing",
            to.display()
        ));
    }
    // Hard-link where possible: dependency and oldpackages
    // trees are large, read-only inputs, and linking preserves
    // file identity for unchanged and sccache-archive checks.
    // A cross-filesystem staging directory falls back to copy.
    // A hard link shares the source inode, so special bits
    // would survive staging; those inputs copy and strip.
    // A symlink input copies its referent: hardlinking
    // links the symlink itself on Linux, and a relative
    // link would dangle in the staging tree.
    let plain_source = fs::symlink_metadata(from)
        .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink());
    // The linked candidate is validated no-follow before
    // it publishes at the staged name, so a source
    // swapped to a symlink or special-bit file after the
    // type check copies instead of staging the link.
    let linked = plain_source
        && !buildcrab_core::has_special_bits(from)
        && buildcrab_core::hard_link_no_replace(from, to)
            .map_err(|error| format!("cannot stage {}: {error}", from.display()))?;
    if !linked {
        let mode = buildcrab_core::masked_file_mode(from)
            .map_err(|error| format!("cannot stat {}: {error}", from.display()))?;
        buildcrab_core::copy_file_masked(from, to, mode)
            .map_err(|error| format!("cannot stage {}: {error}", from.display()))?;
    }
    Ok(())
}

fn stage_tree(from: &Path, to: &Path) -> Result<(), String> {
    buildcrab_core::ensure_staged_dir(to)
        .map_err(|error| format!("cannot ensure {}: {error}", to.display()))?;
    for entry in
        fs::read_dir(from).map_err(|error| format!("cannot read {}: {error}", from.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", from.display()))?;
        let target = to.join(entry.file_name());
        let file_type = entry
            .file_type()
            .map_err(|error| format!("cannot stat {}: {error}", entry.path().display()))?;
        if file_type.is_dir() && !file_type.is_symlink() {
            stage_tree(&entry.path(), &target)?;
        } else if file_type.is_file() && !file_type.is_symlink() {
            stage_file(&entry.path(), &target)?;
        } else {
            return Err(format!(
                "staged input entry {} is not a regular file or directory; refusing",
                entry.path().display()
            ));
        }
    }
    Ok(())
}

fn stage_worker_inputs(
    root: &Path,
    recipe: &Recipe,
    args: &ObsArgs,
    env: &Env,
    rpmlist: Option<Rpmlist>,
) -> Result<StagedInputs, String> {
    // Every containment decision below compares physical
    // locations; the root spelling the caller used (a ..
    // component, a symlinked prefix, a verbatim prefix) must
    // not hide an input inside the root.
    let physical_root = physical_path(root)
        .map_err(|error| format!("cannot resolve build root {}: {error}", root.display()))?;
    let root = &physical_root;
    let physical_sources = physical_path(&recipe.sources)
        .map_err(|error| format!("cannot resolve source tree: {error}"))?;
    if root.starts_with(&physical_sources) {
        return Err("source tree overlaps the build root; refusing".to_owned());
    }
    let sources_reserved = physical_sources == root.join(".build-srcdir");
    if physical_sources.starts_with(root) && !sources_reserved {
        return Err("source tree overlaps the build root; refusing".to_owned());
    }

    let mut oldpackages: Vec<PathBuf> = Vec::new();
    let mut oldpackages_reserved: Vec<bool> = Vec::new();
    for dir in &args.oldpackages {
        let dir = absolutize(env, Path::new(dir));
        if !dir.is_dir() {
            return Err(format!(
                "--oldpackages {} is not a directory; refusing",
                dir.display()
            ));
        }
        let physical = physical_path(&dir)
            .map_err(|error| format!("cannot resolve --oldpackages {}: {error}", dir.display()))?;
        // The reserved worker names stage at any argument
        // position: `.build.oldpackages` or
        // `.build.oldpackages<N>` directly under the root.
        let reserved = physical.parent() == Some(root)
            && physical
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name == ".build.oldpackages"
                        || name
                            .strip_prefix(".build.oldpackages")
                            .is_some_and(|suffix| {
                                !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit())
                            })
                });
        if (physical.starts_with(root) || root.starts_with(&physical)) && !reserved {
            return Err(format!(
                "--oldpackages {} overlaps the build root; refusing",
                dir.display()
            ));
        }
        oldpackages.push(physical);
        oldpackages_reserved.push(reserved);
    }

    // Dependency locations inside the root are staged only
    // from the reserved `.pkgs` directory bs_worker populates.
    let mut dependency_stage: Vec<Option<PathBuf>> = Vec::new();
    if let Some(rpmlist) = &rpmlist {
        for dependency in rpmlist.dependencies.iter() {
            let Some(location) = dependency.location() else {
                dependency_stage.push(None);
                continue;
            };
            let physical = physical_path(location).unwrap_or_else(|_| location.to_owned());
            // The link may be named through a symlinked root
            // alias, with further links below it: any prefix
            // component resolving inside the root means
            // cleaning the root breaks the spelling, even
            // when neither the spelling nor the parent
            // starts with the physical root.
            let prefix_inside = location.ancestors().skip(1).any(|ancestor| {
                physical_path(ancestor)
                    .is_ok_and(|physical| physical == *root || physical.starts_with(root))
            });
            if (location.starts_with(root) || prefix_inside) && !physical.starts_with(root) {
                // A link under the root to an external file:
                // stage the resolved file, or cleaning the
                // root removes the link the rpmlist names.
                dependency_stage.push(Some(physical));
            } else if physical.starts_with(root) {
                let reserved = physical.parent() == Some(root.join(".pkgs").as_path())
                    && physical.is_file()
                    && !fs::symlink_metadata(location)
                        .is_ok_and(|metadata| metadata.file_type().is_symlink());
                if !reserved {
                    return Err(
                        "a dependency location is inside the build root; refusing".to_owned()
                    );
                }
                dependency_stage.push(Some(physical));
            } else {
                dependency_stage.push(None);
            }
        }
    }

    let needs_staging = sources_reserved
        || oldpackages_reserved.iter().any(|reserved| *reserved)
        || dependency_stage.iter().any(Option::is_some);
    if !needs_staging {
        return Ok(StagedInputs {
            temp: None,
            // The resolved tree, not the caller's spelling:
            // a link under the root to an external tree must
            // not be the path cleaning the root removes.
            sources: physical_sources,
            protected_oldpackages: oldpackages.clone(),
            oldpackages,
            rpmlist,
        });
    }
    let temp = private_tempdir("buildcrab-worker-inputs-")
        .map_err(|error| format!("cannot create worker input staging directory: {error}"))?;
    match physical_path(temp.path()) {
        Ok(path) if path.starts_with(root) => {
            return Err("temporary directory is inside the build root; refusing".to_owned());
        }
        Ok(_) => {}
        Err(error) => {
            return Err(format!(
                "cannot resolve worker input staging directory: {error}"
            ));
        }
    }

    let sources = if sources_reserved {
        let staged = temp.path().join("sources");
        stage_tree(&physical_sources, &staged)?;
        staged
    } else {
        physical_sources.clone()
    };
    let mut staged_oldpackages = Vec::new();
    // Two arguments resolving to the same reserved
    // directory reuse one staged copy: distinct copies
    // defeat downstream deduplication and cache selection
    // would report several archives for one store.
    let mut staged_by_dir: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (index, (dir, reserved)) in oldpackages.iter().zip(&oldpackages_reserved).enumerate() {
        if *reserved {
            if let Some((_, staged)) = staged_by_dir.iter().find(|(seen, _)| seen == dir) {
                staged_oldpackages.push(staged.clone());
                continue;
            }
            let staged = temp.path().join(format!("oldpackages{index}"));
            stage_tree(dir, &staged)?;
            staged_by_dir.push((dir.clone(), staged.clone()));
            staged_oldpackages.push(staged);
        } else {
            staged_oldpackages.push(dir.clone());
        }
    }
    let rpmlist = match rpmlist {
        Some(mut rpmlist) => {
            if dependency_stage.iter().any(Option::is_some) {
                // Bulk rebuild through `collect`: dedup
                // stays hash-indexed over the whole
                // closure, never a scan per dependency.
                let staged: Vec<DependencyRef> = rpmlist
                    .dependencies
                    .iter()
                    .zip(&dependency_stage)
                    .enumerate()
                    .map(
                        |(index, (dependency, stage))| -> Result<DependencyRef, String> {
                            match stage {
                                Some(location) => {
                                    let file_name = location.file_name().ok_or_else(|| {
                                        "dependency location names no file; refusing".to_owned()
                                    })?;
                                    // Unique per dependency: two staged
                                    // files sharing a basename are
                                    // different inputs, never one file.
                                    let staged = temp
                                        .path()
                                        .join("pkgs")
                                        .join(format!("{index}-{}", file_name.to_string_lossy()));
                                    stage_file(location, &staged)?;
                                    dependency
                                        .clone()
                                        .with_location(staged)
                                        .map_err(|error| error.to_string())
                                }
                                None => Ok(dependency.clone()),
                            }
                        },
                    )
                    .collect::<Result<_, _>>()?;
                rpmlist.dependencies = staged.into_iter().collect();
            }
            Some(rpmlist)
        }
        None => None,
    };
    Ok(StagedInputs {
        temp: Some(temp),
        sources,
        oldpackages: staged_oldpackages,
        protected_oldpackages: oldpackages,
        rpmlist,
    })
}

/// Typed record paths the OBS worker named for this
/// build (`BUILDCRAB_MANIFEST` / `BUILDCRAB_VERDICT` /
/// `BUILDCRAB_RPMCRAB_JSON`, patches/obs). The engine
/// is the producer: it reads and validates the manifest
/// before the root is touched, writes the verdict JSON
/// to the verdict path on every build outcome including
/// init refusal, and copies the staged
/// `OTHER/rpmcrab.json` to the rpmcrab path when the
/// lint step produced one. Absent variables keep the
/// stock argv surface exactly.
#[derive(Debug, Clone, Default)]
struct TypedRecords {
    verdict: Option<PathBuf>,
    rpmcrab: Option<PathBuf>,
}

fn typed_records(env: &Env) -> Result<TypedRecords, String> {
    let named = |name: &str| env.get(name).map(|value| absolutize(env, Path::new(value)));
    let mut verdict = named("BUILDCRAB_VERDICT");
    let mut rpmcrab = named("BUILDCRAB_RPMCRAB_JSON");
    if let Some(manifest_path) = named("BUILDCRAB_MANIFEST") {
        // The manifest sits in the root the build may
        // clean, so it is read and judged now, before
        // adoption. A symlinked or non-regular manifest
        // refuses: the worker writes a regular file.
        match fs::symlink_metadata(&manifest_path) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(format!(
                    "BUILDCRAB_MANIFEST {} is not a regular file; refusing",
                    manifest_path.display()
                ));
            }
            Err(error) => {
                return Err(format!(
                    "cannot stat BUILDCRAB_MANIFEST {}: {error}; refusing",
                    manifest_path.display()
                ));
            }
        }
        let text = read_text_capped(&manifest_path, 64 * 1024, "buildcrab manifest")?;
        let manifest: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
            format!(
                "BUILDCRAB_MANIFEST {} is not a JSON document: {error}; refusing",
                manifest_path.display()
            )
        })?;
        let field = |name: &str| manifest.get(name);
        let bare_name = |name: &str| -> Result<String, String> {
            let value = field(name)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    format!("buildcrab manifest carries no {name:?} file name; refusing")
                })?;
            if value.is_empty()
                || value.contains(['/', '\\', '\0'])
                || value == "."
                || value == ".."
            {
                return Err(format!(
                    "buildcrab manifest {name:?} {value:?} is not a bare file name; refusing"
                ));
            }
            Ok(value.to_owned())
        };
        if field("contract_version").and_then(serde_json::Value::as_u64) != Some(1)
            || field("kind").and_then(serde_json::Value::as_str) != Some("obs-job-manifest")
            || field("fallback").and_then(serde_json::Value::as_str) != Some("stock-argv")
        {
            return Err(
                "buildcrab manifest is not contract_version 1 obs-job-manifest \
                 with stock-argv fallback; refusing"
                    .to_owned(),
            );
        }
        for name in [
            "project",
            "package",
            "repository",
            "arch",
            "hostarch",
            "file",
            "srcmd5",
        ] {
            if let Some(value) = field(name)
                && !value.is_string()
                && !value.is_null()
            {
                return Err(format!(
                    "buildcrab manifest field {name:?} is not a string; refusing"
                ));
            }
        }
        let parent = manifest_path
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_owned);
        // The manifest names the record files; the
        // environment paths must agree with those names,
        // and a manifest alone derives both paths beside
        // itself.
        for (slot, name) in [(&mut verdict, "verdict_file"), (&mut rpmcrab, "lint_file")] {
            let file_name = bare_name(name)?;
            match slot {
                Some(path) => {
                    if path.file_name().and_then(OsStr::to_str) != Some(file_name.as_str()) {
                        return Err(format!(
                            "typed record path {} disagrees with manifest {name:?} \
                             {file_name:?}; refusing",
                            path.display()
                        ));
                    }
                }
                None => *slot = Some(parent.join(file_name)),
            }
        }
        let manifest_physical = physical_path_fallback(&manifest_path);
        if verdict
            .as_deref()
            .is_some_and(|path| physical_path_fallback(path) == manifest_physical)
            || rpmcrab
                .as_deref()
                .is_some_and(|path| physical_path_fallback(path) == manifest_physical)
        {
            return Err("typed record path names the manifest itself; refusing".to_owned());
        }
    }
    if verdict.is_some()
        && verdict.as_deref().map(physical_path_fallback)
            == rpmcrab.as_deref().map(physical_path_fallback)
    {
        return Err(
            "BUILDCRAB_VERDICT and BUILDCRAB_RPMCRAB_JSON name the same path; refusing".to_owned(),
        );
    }
    Ok(TypedRecords { verdict, rpmcrab })
}

/// Write the verdict document to the worker-named path,
/// atomically; a symlinked parent resolves, a
/// symlinked target name refuses.
fn write_typed_verdict(records: &TypedRecords, verdict: &Verdict) -> Result<(), String> {
    let Some(path) = &records.verdict else {
        return Ok(());
    };
    let mut text = serde_json::to_string_pretty(verdict)
        .map_err(|error| format!("cannot serialize verdict for {}: {error}", path.display()))?;
    text.push('\n');
    // The verdict must land even under a symlinked
    // worker directory (the parent resolves), or a
    // stale verdict survives; the target name itself
    // still refuses a symlink.
    crate::fsutil::atomic_write(
        path,
        text.as_bytes(),
        None,
        crate::fsutil::AtomicTarget::RefuseNonRegular,
        crate::fsutil::AtomicParent::Resolve,
    )
    .map_err(|message| format!("cannot write typed verdict: {message}"))
}

/// The records a refusal may write when the typed
/// contract itself cannot be judged (argv parse,
/// environment validation, a broken manifest): the
/// worker-named verdict path, unless it names the
/// manifest or the rpmcrab record, which would
/// overwrite a record the refusal is about.
fn refusal_records(env: &Env) -> Option<TypedRecords> {
    let named = |name: &str| env.get(name).map(|value| absolutize(env, Path::new(value)));
    let verdict = named("BUILDCRAB_VERDICT")?;
    // Physical comparison: a `./` spelling of the
    // manifest is still the manifest.
    let physical = physical_path_fallback(&verdict);
    if named("BUILDCRAB_MANIFEST").is_some_and(|path| physical_path_fallback(&path) == physical)
        || named("BUILDCRAB_RPMCRAB_JSON")
            .is_some_and(|path| physical_path_fallback(&path) == physical)
    {
        return None;
    }
    Some(TypedRecords {
        verdict: Some(verdict),
        rpmcrab: None,
    })
}

/// Best-effort refusal verdict at the worker-named
/// verdict path from the process environment, for
/// refusals outside the OBS surface proper (non-UTF-8
/// argv, a caught panic, registry construction). Same
/// manifest/rpmcrab guard and symlinked-target refusal
/// as the OBS typed writer; the caller names the error
/// kind the surface promises.
pub(crate) fn write_env_refusal(message: &str, kind: ErrorKind) {
    if let Some(records) = refusal_records(&Env::from_process()) {
        write_typed_refusal_kind(&records, message, kind);
    }
}

/// Best-effort refusal verdict for failures before the
/// build context exists; the caller reports the failure
/// either way.
fn write_typed_refusal(records: &TypedRecords, message: &str) {
    write_typed_refusal_kind(records, message, ErrorKind::InvalidRequest);
}

fn write_typed_refusal_kind(records: &TypedRecords, message: &str, kind: ErrorKind) {
    let verdict = Verdict::stable_refusal(engine::ENGINE_VERSION, kind, message.to_owned());
    if let Err(error) = write_typed_verdict(records, &verdict) {
        eprintln!("{}", sanitize_log_field(&error));
    }
}

/// Copy the staged `OTHER/rpmcrab.json` to the
/// worker-named rpmcrab path, streamed (the machine
/// document can pass the render bound), atomically,
/// never through a symlink at either end and never
/// from a hardlinked source, whose other name can sit
/// outside the root. No staged
/// document (a non-rpm recipe, an init refusal) copies
/// nothing; the worker states the absence.
fn copy_typed_rpmcrab(records: &TypedRecords, root: &Path) -> Result<(), String> {
    let Some(target) = &records.rpmcrab else {
        return Ok(());
    };
    let source = root.join(TOPDIR).join("OTHER/rpmcrab.json");
    // Every directory component below the root is
    // judged, not only the final file: a symlinked
    // OTHER (or TOPDIR component) would copy a
    // document from outside the root through a plain
    // final file there.
    {
        let mut current = root.to_path_buf();
        for component in Path::new(TOPDIR).join("OTHER").components() {
            let Component::Normal(name) = component else {
                continue;
            };
            current.push(name);
            match fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(format!(
                        "staged rpmcrab document path {} is a symlink; refusing to copy through it",
                        current.display()
                    ));
                }
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => {
                    return Err(format!(
                        "staged rpmcrab document path {} is not a directory; refusing to copy through it",
                        current.display()
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => {
                    return Err(format!(
                        "cannot stat staged rpmcrab document path {}: {error}",
                        current.display()
                    ));
                }
            }
        }
    }
    match fs::symlink_metadata(&source) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.nlink() != 1 {
                    return Err(format!(
                        "staged rpmcrab document {} is hardlinked; refusing to copy it",
                        source.display()
                    ));
                }
            }
        }
        Ok(_) => {
            return Err(format!(
                "staged rpmcrab document {} is not a regular file; refusing to copy it",
                source.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "cannot stat staged rpmcrab document {}: {error}",
                source.display()
            ));
        }
    }
    // Shared atomic-write discipline, streamed: a
    // symlinked parent or target, a directory, or a
    // FIFO target refuses instead of being written
    // through or replaced; the parent syncs after
    // the rename.
    crate::fsutil::atomic_write_with(
        target,
        None,
        crate::fsutil::AtomicTarget::RefuseNonRegular,
        crate::fsutil::AtomicParent::RefuseSymlink,
        &format!("cannot write typed rpmcrab document {}", target.display()),
        |temp| {
            let mut input = fs::File::open(&source).map_err(|error| {
                crate::fsutil::AtomicWriteError::Message(format!(
                    "cannot read staged rpmcrab document {}: {error}",
                    source.display()
                ))
            })?;
            std::io::copy(&mut input, temp)
                .map(|_| ())
                .map_err(crate::fsutil::AtomicWriteError::from)
        },
    )
}

/// Resolve a caller-named `--logfile` for the build
/// context: the parent directory resolves physically
/// (a caller-owned symlinked parent is the caller's
/// layout), while the final name is preserved
/// unresolved so the atomic write's non-regular
/// target check judges the name the caller gave -- a
/// symlinked log name refuses instead of silently
/// writing through to its target, and a FIFO name
/// refuses instead of blocking. Ownership downstream
/// follows the resolved physical location: a parent
/// resolving outside the root is a caller-owned
/// external log even when spelled through a link
/// inside the root. A path with no final
/// name (a root or `..`) resolves whole and refuses
/// at the write as a directory.
fn resolve_logfile_path(path: &Path) -> std::io::Result<PathBuf> {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            Ok(physical_path(parent)?.join(name))
        }
        _ => physical_path(path),
    }
}

fn build(args: &ObsArgs, registry: &Registry, env: &Env) -> i32 {
    let started = Instant::now();
    // The typed worker contract is judged before the
    // root is touched: a broken manifest refuses here,
    // never silently falls back.
    let typed = match typed_records(env) {
        Ok(typed) => typed,
        Err(message) => {
            eprintln!("{}", sanitize_log_field(&message));
            // A manifest refusal still writes the refusal
            // verdict to the worker-named verdict path:
            // the manifest is what is broken, so its
            // verdict_file cannot be trusted, but the
            // environment path the worker exported can --
            // unless it names the manifest itself or the
            // rpmcrab path, which would overwrite a record
            // the refusal is about.
            if let Some(records) = refusal_records(env) {
                write_typed_refusal(&records, &message);
            }
            return 1;
        }
    };
    let root = match root_path(args, env) {
        Ok(root) => root,
        Err(message) => {
            eprintln!("{}", sanitize_log_field(&message));
            write_typed_refusal(&typed, &message);
            return 1;
        }
    };
    let logfile = match &args.logfile {
        Some(logfile) => match resolve_logfile_path(&absolutize(env, Path::new(logfile))) {
            Ok(logfile) => logfile,
            Err(error) => {
                eprintln!(
                    "{}",
                    sanitize_log_field(&format!("cannot resolve logfile {logfile}: {error}"))
                );
                if !store_at_statistics_early(args, env, &root) {
                    clear_statistics_if_marked(&root);
                }
                write_typed_refusal(
                    &typed,
                    &format!("cannot resolve logfile {logfile}: {error}"),
                );
                return 1;
            }
        },
        None => root.join(".build.log"),
    };
    let arch_raw = args
        .arch
        .clone()
        .or_else(|| env.get("BUILD_ARCH").map(str::to_owned))
        .unwrap_or_else(|| std::env::consts::ARCH.to_owned());
    let arch = arch_raw.split(':').next().unwrap_or_default().to_owned();
    let arch = if arch == "all" {
        std::env::consts::ARCH.to_owned()
    } else {
        arch
    };
    let host = env.get("HOST").map(str::to_owned).unwrap_or_else(hostname);
    let host_arch = args
        .hostarch
        .clone()
        .or_else(|| env.get("BUILD_HOST_ARCH").map(str::to_owned))
        .unwrap_or_else(|| std::env::consts::ARCH.to_owned());
    let engine_log = match tempfile::Builder::new().prefix("buildcrab-log-").tempfile() {
        Ok(file) => file,
        Err(error) => {
            eprintln!("cannot create engine log staging file: {error}");
            if !store_at_statistics_early(args, env, &root) {
                clear_statistics_if_marked(&root);
            }
            write_typed_refusal(
                &typed,
                &format!("cannot create engine log staging file: {error}"),
            );
            return 1;
        }
    };
    let (root_state, root_error) = match root_state(&root) {
        Ok(state) => (state, None),
        Err(message) => (RootState::Unmarked, Some(message)),
    };
    let mut context = BuildContext {
        root: root.clone(),
        logfile,
        engine_log,
        host,
        arch,
        host_arch,
        started,
        root_state,
        extra_warnings: Vec::new(),
        oldpackages: args
            .oldpackages
            .iter()
            .map(|dir| {
                let dir = absolutize(env, Path::new(dir));
                // Physical location for layout reads; a
                // resolution failure is refused in validation
                // below before the root is touched.
                physical_path(&dir).unwrap_or(dir)
            })
            .collect(),
        protected_oldpackages: Vec::new(),
        _staged_inputs: None,
        // Read only after the root state is validated below:
        // an unmarked root's .build.meta is never read.
        build_meta: None,
        typed_records: typed.clone(),
        cwd: env.cwd.clone(),
    };
    // Everything that can refuse at init is validated before the
    // root is touched. Init refusals write the log only (and
    // clear result markers in a marked root); they never create
    // the layout or plant the marker.
    if let Some(message) = root_error {
        return init_failure(args, &context, "recipe", None, &message);
    }
    if context.root_state == RootState::Unmarked && !args.clean {
        return init_failure(
            args,
            &context,
            "recipe",
            None,
            &format!(
                "build root {} exists and was not created by this engine \
                 (no valid engine marker); refusing to modify it \
                 (pass --clean to delete and adopt it)",
                root.display()
            ),
        );
    }
    match read_build_meta(&root) {
        Ok(meta) => context.build_meta = meta,
        Err(message) => return init_failure(args, &context, "recipe", None, &message),
    }
    match physical_path(context.engine_logfile()) {
        Ok(engine_log) if engine_log.starts_with(&root) => {
            return init_failure(
                args,
                &context,
                "recipe",
                None,
                "temporary directory is inside the build root; refusing",
            );
        }
        Ok(_) => {}
        Err(error) => {
            return init_failure(
                args,
                &context,
                "recipe",
                None,
                &format!("cannot resolve engine log staging file: {error}"),
            );
        }
    }
    for component in arch_raw.split(':') {
        if let Err(message) = validate_bare_name("--arch/BUILD_ARCH", component) {
            return init_failure(args, &context, "recipe", None, &message);
        }
    }
    if let Err(message) = validate_bare_name("--hostarch/BUILD_HOST_ARCH", &context.host_arch) {
        return init_failure(args, &context, "recipe", None, &message);
    }
    let recipe = match resolve_recipe(args, env) {
        Ok(recipe) => recipe,
        Err(message) => return init_failure(args, &context, "recipe", None, &message),
    };
    let Some(backend) = recipe.build_type.backend() else {
        return init_failure(
            args,
            &context,
            &recipe.file_name,
            Some(recipe.build_type),
            &format!(
                "recipe type {} has no backend; refusing",
                recipe.build_type.name()
            ),
        );
    };
    if (args.target.is_some() || args.stage.is_some() || !args.buildtool_opts.is_empty())
        && backend != "rpm"
    {
        let flag = if args.target.is_some() {
            "--target"
        } else if args.stage.is_some() {
            "--stage"
        } else {
            "--buildtool-opt"
        };
        return init_failure(
            args,
            &context,
            &recipe.file_name,
            Some(recipe.build_type),
            &format!("{flag} is only supported for the rpm backend; refusing"),
        );
    }
    if !args.kiwi_parameters.is_empty() {
        // The scheduler kiwi-ng wiring judges whole here,
        // before adoption: beside a non-kiwi recipe no backend
        // honours it, and an unmodelled parameter changes
        // where kiwi-ng resolves packages.
        if backend != "kiwi" {
            return init_failure(
                args,
                &context,
                &recipe.file_name,
                Some(recipe.build_type),
                &format!(
                    "--kiwi-parameter is only supported for the kiwi backend, \
                     not {backend}; refusing"
                ),
            );
        }
        if let Err(message) = buildcrab_backends::kiwi::judge_kiwi_parameters(&args.kiwi_parameters)
        {
            return init_failure(
                args,
                &context,
                &recipe.file_name,
                Some(recipe.build_type),
                &message,
            );
        }
    }
    // Rpmlist and buildconfig are read before adoption, so
    // their root-resident worker spellings need no staging;
    // the parsed request data is what the engine consumes.
    let mut rpmlist = match &args.rpmlist {
        Some(rpmlist) => match parse_rpmlist(&absolutize(env, Path::new(rpmlist)), env) {
            Ok(rpmlist) => Some(rpmlist),
            Err(message) => {
                return init_failure(
                    args,
                    &context,
                    &recipe.file_name,
                    Some(recipe.build_type),
                    &message,
                );
            }
        },
        None => None,
    };
    // The preinstallimage records carry the solver header
    // digest per installed package; the worker records it
    // in `.build.meta`, not the rpmlist, so attach it
    // before the request is built. Without the meta the
    // backend refuses by name as before.
    if backend == "preinstallimage"
        && let (Some(rpmlist), Some(meta)) = (&mut rpmlist, &context.build_meta)
        && let Err(message) = apply_build_meta_hdrmd5(rpmlist, meta)
    {
        return init_failure(
            args,
            &context,
            &recipe.file_name,
            Some(recipe.build_type),
            &message,
        );
    }
    // Stage the reserved worker inputs outside the root;
    // every other caller-input/root overlap refuses here,
    // before the root is adopted, laid out, or marked.
    let staged = match stage_worker_inputs(&root, &recipe, args, env, rpmlist) {
        Ok(staged) => staged,
        Err(message) => {
            return init_failure(
                args,
                &context,
                &recipe.file_name,
                Some(recipe.build_type),
                &message,
            );
        }
    };
    context.oldpackages = staged.oldpackages.clone();
    context.protected_oldpackages = staged.protected_oldpackages.clone();
    context._staged_inputs = staged.temp;
    let rpmlist = staged.rpmlist;
    let view = match source_view(&staged.sources) {
        Ok(view) => view,
        Err(message) => {
            return init_failure(
                args,
                &context,
                &recipe.file_name,
                Some(recipe.build_type),
                &message,
            );
        }
    };
    if view._temp.is_some() {
        match physical_path(&view.path) {
            Ok(view_path) if view_path.starts_with(&root) => {
                return init_failure(
                    args,
                    &context,
                    &recipe.file_name,
                    Some(recipe.build_type),
                    "temporary directory is inside the build root; refusing",
                );
            }
            Ok(_) => {}
            Err(error) => {
                return init_failure(
                    args,
                    &context,
                    &recipe.file_name,
                    Some(recipe.build_type),
                    &format!("cannot resolve source view: {error}"),
                );
            }
        }
    }
    // A flatpak target names its runtime id and version in
    // the distro fields; the manifest is the identity source
    // and the buildconfig only proves the project shape.
    let flatpak_runtime = if recipe.build_type == BuildType::Flatpak {
        match flatpak_manifest_runtime(&view.path, &recipe) {
            Ok(runtime) => Some(runtime),
            Err(message) => {
                return init_failure(
                    args,
                    &context,
                    &recipe.file_name,
                    Some(recipe.build_type),
                    &message,
                );
            }
        }
    } else {
        None
    };
    let distro = match resolve_distro(
        args,
        env,
        recipe.build_type,
        rpmlist.as_ref().and_then(|rpmlist| rpmlist.dist.as_deref()),
        &context.arch,
        flatpak_runtime.as_ref(),
    ) {
        Ok((distro, warnings)) => {
            context.extra_warnings.extend(warnings);
            distro
        }
        Err(message) => {
            return init_failure(
                args,
                &context,
                &recipe.file_name,
                Some(recipe.build_type),
                &message,
            );
        }
    };
    let (mut request, _merged_oldpackages) =
        match build_request(args, env, &context, &recipe, &view, distro, rpmlist) {
            Ok((request, merged, warnings)) => {
                context.extra_warnings.extend(warnings);
                (request, merged)
            }
            Err(message) => {
                return init_failure(
                    args,
                    &context,
                    &recipe.file_name,
                    Some(recipe.build_type),
                    &message,
                );
            }
        };
    // Refused fields, flags, capabilities, and settings are
    // init refusals: validate them against the selected backend
    // before the root is adopted, laid out, or marked, so a
    // refusal deletes nothing, --clean notwithstanding.
    let Some(selected) = registry.select(backend) else {
        return init_failure(
            args,
            &context,
            &recipe.file_name,
            Some(recipe.build_type),
            &format!("backend {backend:?} is not registered; refusing"),
        );
    };
    // OBS sources already carry the fetched file for every
    // declared URL input (the scheduler materializes sources
    // before dispatch): pair each declared URL with the
    // source-view file it names, so the engine stages it
    // instead of refusing a URL input with no materialized
    // file. A URL naming no present file stays unpaired and
    // the engine refuses it as before.
    if let Ok(declaration) = selected.backend().declare(&request) {
        let mut materialized: Vec<MaterializedInput> = Vec::new();
        for input in &declaration.inputs {
            let InputSource::Url(url) = &input.source else {
                continue;
            };
            if materialized.iter().any(|entry| entry.url() == url) {
                continue;
            }
            let Some(name) = declared_url_file_name(url) else {
                continue;
            };
            let file = view.path.join(&name);
            if file.is_file()
                && let Ok(entry) = MaterializedInput::new(url.clone(), file)
            {
                materialized.push(entry);
            }
        }
        if !materialized.is_empty()
            && let Ok(updated) = request.clone().with_materialized_inputs(materialized)
        {
            request = updated;
        }
    }
    if let Err(error) = validate_backend_init(&request, &selected) {
        return init_failure(
            args,
            &context,
            &recipe.file_name,
            Some(recipe.build_type),
            &error.to_string(),
        );
    }
    // Executor fields this surface's executor cannot honour
    // (the VM memory/disk sizing the caller-owned isolation
    // carries) refuse at the same init point, before adoption.
    if let Err(error) = refuse_unhonourable_executor_fields(&ExecutorFields::from_request(&request))
    {
        return init_failure(
            args,
            &context,
            &recipe.file_name,
            Some(recipe.build_type),
            &error.message,
        );
    }
    // Proceeding to the engine run: adopt an unmarked root
    // under --clean (the init validation above has passed, so
    // a refused field, flag, capability, setting, or shape
    // never deletes), then take the root (absent,
    // adoptable, or marked), plant or validate the marker, and
    // clear previous result markers before the outcome is known.
    if context.root_state == RootState::Unmarked {
        match adopt_unmarked_root(&root, &raw_root_path(args, env)) {
            // The stock root is deleted; what remains is an
            // absent root the engine is about to take. Only a
            // successful adoption flips the state: a refused
            // adoption keeps unmarked handling (log only,
            // nothing created in the root).
            Ok(()) => context.root_state = RootState::Absent,
            Err(message) => {
                return init_failure(
                    args,
                    &context,
                    &recipe.file_name,
                    Some(recipe.build_type),
                    &message,
                );
            }
        }
    }
    if let Err(message) = prepare_root(&context, &recipe) {
        return init_failure(
            args,
            &context,
            &recipe.file_name,
            Some(recipe.build_type),
            &message,
        );
    }
    // The root is marked engine-owned now, whatever it was
    // at entry (absent, adoptable, adopted, or marked).
    context.root_state = RootState::Marked;
    let (uid, gid) = args.uid.unwrap_or((DEFAULT_BUILD_UID, DEFAULT_BUILD_GID));
    // Engine Clean deletes the marker with the old root
    // content; the executor replants it before the first step
    // so --kill during the build finds a marked root.
    let payload_dir_order = match env.payload_dir_order() {
        Ok(order) => order,
        Err(message) => {
            return init_failure(
                args,
                &context,
                &recipe.file_name,
                Some(recipe.build_type),
                &message,
            );
        }
    };
    let mut executor = RootExecutor::new(root.clone(), root.join("home/abuild"), uid, gid)
        .with_engine_marker(PathBuf::from(ENGINE_MARKER), marker_content())
        .with_payload_dir_order(payload_dir_order)
        .with_signdummy(args.signdummy)
        .with_chroot_build_steps(vec![root.join(TOPDIR), root.join(RPM_TOPDIR)]);
    let verdict = engine::run(&request, registry, &mut executor);
    finish(args, &context, &recipe, Some(&verdict), None)
}

/// Adopt an unmarked root under `--clean`: delete the old
/// root the caller ordered deleted. The named root must not
/// be a symlink (adoption acts on the directory the caller
/// named, not its target) and must have a parent, so `/` and
/// a symlinked stock root refuse instead of being deleted.
fn adopt_unmarked_root(root: &Path, raw: &Path) -> Result<(), String> {
    if root.parent().is_none() || is_unsafe_build_root(root) {
        // --clean adoption deletes the whole root; a shallow
        // system or home directory is never adoptable, however
        // explicitly the caller ordered the clean.
        return Err(format!(
            "refusing to clean {}: a shallow system or home directory is not a build root",
            root.display()
        ));
    }
    for named in [raw, root] {
        // As named, never as spelled: `link/` and `link/.`
        // must refuse exactly like `link`.
        match named_symlink_metadata(named) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to clean symlinked build root {}",
                    named.display()
                ));
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(format!("build root {} is not a directory", named.display()));
            }
            Err(error) => {
                return Err(format!(
                    "cannot stat build root {}: {error}",
                    named.display()
                ));
            }
        }
    }
    // A bind mount inside the unmarked stock root is
    // not the root's own content; adoption must not
    // delete through it any more than wipe may.
    refuse_mount_inside(root, false)
        .map_err(|message| format!("refusing to clean {}: {message}", root.display()))?;
    fs::remove_dir_all(root)
        .map_err(|error| format!("cannot clean build root {}: {error}", root.display()))
}

/// Take ownership of the root for an engine run: create it when
/// absent, ensure `.build`, write the marker when absent and
/// refresh it when present (a present marker must already be
/// valid), and clear previous result markers. The refresh
/// makes the marker time this build's start, which is the
/// window the lifecycle unverifiable check judges; it is
/// best-effort, as a marker the invoker cannot rewrite
/// (a read-only root) must not fail the build it marks.
fn prepare_root(context: &BuildContext, recipe: &Recipe) -> Result<(), String> {
    let root = &context.root;
    ensure_dir_no_symlink(root, Path::new(".build"))?;
    // Ensure the layout directories before the engine runs, so a
    // symlinked component planted in a reused root refuses here
    // instead of being written through during the build.
    for dir in recipe.build_type.topdir_dirs(&context.host_arch) {
        ensure_dir_no_symlink(root, &Path::new(TOPDIR).join(&dir))?;
        if recipe.build_type == BuildType::Spec {
            ensure_dir_no_symlink(root, &Path::new(RPM_TOPDIR).join(&dir))?;
        }
    }
    ensure_dir_no_symlink(root, Path::new("home/abuild"))?;
    let marker = root.join(ENGINE_MARKER);
    match fs::symlink_metadata(&marker) {
        Ok(_) => {
            if !marker_valid(root) {
                return Err(format!(
                    "engine marker {} is not valid; refusing",
                    marker.display()
                ));
            }
            let _ = write_file_no_symlink(&marker, marker_content().as_bytes());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_file_no_symlink(&marker, marker_content().as_bytes())?;
        }
        Err(error) => {
            return Err(format!("cannot stat {}: {error}", marker.display()));
        }
    }
    clear_result_markers(root)
}

/// Whether the distro buildflags ask for full-timestamp
/// changelog headings. A bare flag is value 1 and the last
/// entry wins, as in the stock config parser; only value 1
/// turns the form on.
/// The build-environment epoch a judged
/// `container-timestamp:source_date_epoch` flag names,
/// judged whole: digits only (as stock kiwi judges it)
/// and a plausible timestamp (the typed field's bound;
/// an epoch of 0 is the explicit zero pin and validates
/// as-is). Docker is always a container
/// build, so a malformed or implausible epoch refuses
/// naming the variable. For kiwi a malformed or
/// implausible epoch is left unstamped and the backend
/// refuses for the missing epoch the flag names,
/// whatever the image type. A plausible epoch beside a
/// mount-populated kiwi type is the stock flag no-op:
/// the backend leaves it unstamped there, where a typed
/// epoch alone refuses by name.
fn container_env_epoch(backend: &str, epoch: &str) -> Result<Option<u64>, String> {
    let judged = (!epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()))
        .then(|| epoch.parse::<u64>().ok())
        .flatten()
        .filter(|epoch| *epoch <= 4_102_444_800);
    match judged {
        Some(epoch) => Ok(Some(epoch)),
        None if backend == "docker" => Err(
            "SOURCE_DATE_EPOCH is not a plausible numeric epoch; refusing \
             instead of building unpinned"
                .to_owned(),
        ),
        None => Ok(None),
    }
}

fn changelog_full_timestamps(distro: &DistroConfig) -> bool {
    let mut value: Option<&str> = None;
    if let Some(flags) = distro.settings().get("buildflags") {
        for flag in flags {
            match flag.split_once(':') {
                Some(("changelogfulltimestamps", rest)) => value = Some(rest),
                None if flag == "changelogfulltimestamps" => value = Some("1"),
                _ => {}
            }
        }
    }
    value == Some("1")
}

/// Whether changelog headings keep only the mail address: the
/// stock rule is a nonzero `suse_version`, no nonzero
/// `is_opensuse` (SLE/ALP define it as 0), and no
/// `fullname_in_changelog` definition at all. The last macro
/// definition wins and `%undefine` removes one. A relevant
/// macro whose value is not a plain number refuses instead of
/// guessing the heading form from an unexpanded value.
fn email_only_headings(distro: &DistroConfig) -> Result<bool, String> {
    // The distro macro lines are read through the same
    // MacroSet model the backend renders them with, so the
    // canonical empty definition (`%suse_version %{nil}`)
    // reads as empty here exactly as it does there, instead
    // of a second hand parser diverging on it.
    let mut macros = MacroSet::new();
    if let Some(lines) = distro.settings().get("macros") {
        for line in lines {
            let trimmed = line.trim_start();
            // A conditional or include can define the relevant
            // macros where the set cannot see it; guessing the
            // heading form from the visible lines would stamp
            // the wrong one, so it refuses naming the construct.
            if ["%if", "%else", "%endif", "%include", "%load"]
                .iter()
                .any(|keyword| {
                    trimmed.strip_prefix(keyword).is_some_and(|rest| {
                        rest.is_empty() || rest.starts_with(char::is_whitespace)
                    })
                })
            {
                return Err(
                    "distro macros carry a conditional or include; refusing instead of \
                     guessing the changelog heading form"
                        .to_owned(),
                );
            }
            macros
                .verbatim_line(line.clone())
                .map_err(|error| error.to_string())?;
        }
    }
    let nonzero = |name: &str| -> Result<bool, String> {
        match macros.get(name) {
            // Defined without a single-line value (continued):
            // present, not absent; guessing refuses.
            None if macros.is_defined(name) => Err(format!(
                "distro macro {name} has no single-line value; \
                 refusing instead of guessing the changelog heading form"
            )),
            None => Ok(false),
            Some(value) if value.chars().all(|c| c.is_ascii_digit()) => {
                Ok(value.chars().any(|c| c != '0'))
            }
            Some(value) => Err(format!(
                "distro macro {name} value {value:?} is not a plain number; \
                 refusing instead of guessing the changelog heading form"
            )),
        }
    };
    Ok(!macros.is_defined("fullname_in_changelog")
        && nonzero("suse_version")?
        && !nonzero("is_opensuse")?)
}

/// The converted `.changes` text for an rpm recipe under
/// `--changelog`, or `None` when no `.changes` sits beside the
/// recipe. Selection is stock `changelog2spec` selection
/// among the `.changes` files in the recipe directory: the
/// recipe stem, then its stripped forms, then the shortest
/// name. The distro macros decide the stock
/// email-only heading form (SLE: nonzero `suse_version`,
/// no nonzero `is_opensuse`, no `fullname_in_changelog`); a
/// `changelogfulltimestamps` buildflag refuses naming it, as
/// full-timestamp headings are not modelled.
fn changelog_from_changes(
    recipe: &Recipe,
    view: &SourceView,
    distro: &DistroConfig,
    warnings: &mut Vec<String>,
) -> Result<Option<(String, u64, String)>, String> {
    if changelog_full_timestamps(distro) {
        return Err(
            "buildflag changelogfulltimestamps is not supported; refusing              instead of stamping a different changelog heading form"
                .to_owned(),
        );
    }
    let recipe_dir = match recipe.relative.parent() {
        Some(parent) => view.path.join(parent),
        None => view.path.clone(),
    };
    let file_name = recipe
        .relative
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = file_name
        .strip_suffix(".src.rpm")
        .or_else(|| file_name.strip_suffix(".spec"))
        .unwrap_or(&file_name);
    let mut candidates: Vec<String> = Vec::new();
    let entries = fs::read_dir(&recipe_dir)
        .map_err(|error| format!("cannot read {}: {error}", recipe_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read recipe directory: {error}"))?;
        // A non-UTF-8 `.changes` candidate refuses like the
        // deb form's: filtering it out would select a
        // different file than the sources carry.
        if entry.file_name().to_str().is_none()
            && entry.file_name().to_string_lossy().ends_with(".changes")
        {
            return Err(format!(
                "{} is not modelled; .changes names are UTF-8; refusing",
                entry.file_name().to_string_lossy()
            ));
        }
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(".changes")
        {
            // A non-file candidate refuses instead of being
            // silently excluded from selection into the
            // no-.changes warning or a different file.
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                return Err(format!(
                    "{} is not a regular file; refusing",
                    entry.file_name().to_string_lossy()
                ));
            }
            candidates.push(name.to_owned());
        }
    }
    let Some(chosen) = select_changes_file(stem, &candidates) else {
        warnings.push(format!(
            "WARNING: --changelog given but no .changes file beside {}; building without a stamped changelog",
            recipe.file_name
        ));
        return Ok(None);
    };
    let changes_path = recipe_dir.join(chosen);
    // Legacy-encoded `.changes` bytes refuse here, never
    // transcoded by a guessed decode: stock `changelog2spec`
    // is byte-transparent, so legacy bytes reach the stamped
    // `%changelog` verbatim and rpm then refuses the spec
    // (`invalid utf-8 encoding in Changelogtext`); a UTF-16
    // `.changes` stock refuses outright (`unknown changelog
    // format`). Refusing at this boundary keeps the stock
    // net outcome -- no build -- with the file named.
    let bytes = read_bytes_capped(&changes_path, MAX_CHANGES_BYTES, ".changes")?;
    let text = String::from_utf8(bytes).map_err(|error| {
        format!(
            "cannot read .changes {} as UTF-8 text: {error}; \
             legacy-encoded .changes is refused, not transcoded; refusing",
            changes_path.display()
        )
    })?;
    let email_only = email_only_headings(distro)?;
    let (converted, epoch) = crate::changes::convert_changes_with_epoch(&text, email_only)
        .map_err(|error| {
            format!(
                "{}: {error}",
                changes_path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            )
        })?;
    // An empty .changes converts to no text: the stock
    // no-stamp build, logged like a missing file.
    if converted.is_empty() {
        warnings.push(format!(
            "WARNING: --changelog given but {} carries no entries; building without a stamped changelog",
            changes_path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
        return Ok(None);
    }
    let epoch = epoch.expect("non-empty .changes carries a latest epoch");
    // The filename travels with the epoch: the request
    // builder's epoch bound (beyond 2100-01-01) refuses
    // after this path would otherwise be discarded, and the
    // diagnostic must name the .changes like every other
    // malformed-heading refusal above.
    let changes_name = changes_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(Some((converted, epoch, changes_name)))
}

/// Directories a non-RPM trigger check covers: the sources
/// root and, when the recipe sits below it (`debian/control`
/// is the case), the recipe directory. Stock reads
/// `baselibs.conf` in both places (read_confs), and a
/// `.changes` at the sources root triggers the same refusal
/// as one beside the recipe, so neither check may look at
/// only one of them.
fn trigger_dirs(view: &SourceView, recipe: &Recipe) -> Vec<PathBuf> {
    let recipe_path = view.path.join(&recipe.relative);
    let recipe_dir = recipe_path.parent().unwrap_or(&view.path);
    let mut dirs = vec![view.path.clone()];
    if recipe_dir != view.path {
        dirs.push(recipe_dir.to_owned());
    }
    dirs
}

/// Whether a `.changes` trigger sits in any trigger
/// directory. Fail closed: a directory that cannot be read,
/// or an entry that cannot be read, refuses naming the
/// directory instead of reading as no trigger, which would
/// silently turn `--changelog` into a no-op.
fn changes_trigger_present(dirs: &[PathBuf]) -> Result<bool, String> {
    for dir in dirs {
        let entries = fs::read_dir(dir).map_err(|error| {
            format!(
                "cannot read {} to check for a .changes trigger: {error}; refusing",
                dir.display()
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!(
                    "cannot read {} to check for a .changes trigger: {error}; refusing",
                    dir.display()
                )
            })?;
            if entry.file_name().to_string_lossy().ends_with(".changes") {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Whether a `baselibs.conf` trigger sits in any trigger
/// directory, judged as read_confs judges the locations
/// stock reads: only NotFound is absence; a present entry
/// that is not a regular file, and any other stat failure,
/// refuse naming it instead of reading as no trigger.
fn baselibs_trigger_present(dirs: &[PathBuf]) -> Result<bool, String> {
    for dir in dirs {
        let conf = dir.join("baselibs.conf");
        match fs::symlink_metadata(&conf) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                return Ok(true);
            }
            Ok(_) => {
                return Err(format!(
                    "baselibs.conf {} is not a regular file; refusing",
                    conf.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "cannot stat baselibs.conf {}: {error}; refusing",
                    conf.display()
                ));
            }
        }
    }
    Ok(false)
}

/// Backends where a `.changes` trigger beside
/// `--changelog` is modelled (rpm stamps it) or stock
/// ignores it outright, so the trigger check does not
/// refuse. Every other backend refuses naming the shape.
// deb is exempt: stock generates the changelog for the
// debtransform form (modelled in the deb backend from the
// `.changes` beside the recipe) and ignores it in the
// native/control forms, so the trigger is never dropped
// silently there either.
const CHANGELOG_TRIGGER_EXEMPT_BACKENDS: &[&str] = &["rpm", "apk", "deb"];

/// Backends declaring the debuginfo capability the
/// scheduler-generic `--debug` flag requests.
const DEBUGINFO_BACKENDS: &[&str] = &["rpm", "arch"];

/// Backends where stock drops `--baselibs-internal`
/// entirely, trigger file or not, so the adapter omits it
/// instead of forwarding it to refuse at init. Other
/// non-rpm backends keep the trigger check below.
const BASELIBS_INTERNAL_DROPPED_BACKENDS: &[&str] = &["apk"];

/// The source file a declared URL input names: the fragment
/// rename (`.../v1.tar.gz#/name-1.tar.gz`) when present, else
/// the URL path's last segment. `None` for a URL naming no
/// plain file segment.
fn declared_url_file_name(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let name = match parsed
        .fragment()
        .filter(|fragment| fragment.starts_with('/') && fragment.len() > 1)
    {
        Some(fragment) => fragment.rsplit('/').next()?.to_owned(),
        None => parsed
            .path_segments()?
            .next_back()
            .filter(|segment| !segment.is_empty())?
            .to_owned(),
    };
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(|c| c.is_control())
    {
        return None;
    }
    Some(name)
}

/// Package-summaries enablement the adapter carries into
/// the request: the staged `repos/.pkgsummaries` marker
/// for the docker and kiwi recipes stock judges it in,
/// or the marker in a `--repos-directory` the worker
/// passes beside the sources (stock copies that
/// directory to `SOURCES/repos` for the docker and
/// kiwi recipes; `-` names no directory and drops
/// nothing on any recipe). A repos directory carrying
/// anything but the marker refuses naming the entry:
/// repository definitions in it are not modelled and
/// must not be dropped. A directory beside any other
/// recipe refuses instead of being ignored, as no
/// stock recipe but docker and kiwi writes the
/// sidecar.
fn package_summaries(
    args: &ObsArgs,
    env: &Env,
    backend: &str,
    view: &SourceView,
) -> Result<bool, String> {
    let container = matches!(backend, "docker" | "kiwi");
    let mut enabled = container && view.path.join("repos/.pkgsummaries").exists();
    match args.repos_directory.as_deref() {
        None => {}
        Some("-") => {}
        Some(directory) => {
            if !container {
                return Err(format!(
                    "--repos-directory is not supported for a {backend} recipe; \
                     refusing instead of ignoring it"
                ));
            }
            let directory = absolutize(env, Path::new(directory));
            let entries = fs::read_dir(&directory).map_err(|error| {
                format!(
                    "--repos-directory {} cannot be read: {error}; refusing",
                    directory.display()
                )
            })?;
            for entry in entries {
                let entry = entry.map_err(|error| {
                    format!(
                        "--repos-directory {} cannot be read: {error}; refusing",
                        directory.display()
                    )
                })?;
                if entry.file_name() != ".pkgsummaries" {
                    return Err(format!(
                        "--repos-directory entry {:?} is not modelled; \
                         refusing instead of dropping it",
                        entry.file_name()
                    ));
                }
                let marker = entry.path();
                if marker.exists() {
                    if let Ok(canonical) = marker.canonicalize()
                        && let Ok(root) = directory.canonicalize()
                        && !canonical.starts_with(&root)
                    {
                        return Err("--repos-directory .pkgsummaries marker escapes the \
                             directory; refusing"
                            .to_owned());
                    }
                    enabled = true;
                }
            }
        }
    }
    Ok(enabled)
}

fn build_request(
    args: &ObsArgs,
    env: &Env,
    context: &BuildContext,
    recipe: &Recipe,
    view: &SourceView,
    distro: DistroConfig,
    rpmlist: Option<Rpmlist>,
) -> Result<(BuildRequest, Option<tempfile::TempDir>, Vec<String>), String> {
    let backend = recipe.build_type.backend().expect("checked by caller");
    let stamp_release = backend != "arch" || distro.settings().contains_key("release");
    // A docker or kiwi container buildconfig carrying
    // sbom:<format> travels with the dist/configdir
    // generation reads; the flag itself rides the
    // retained buildflags setting.
    let sbom_requested = sbom_config_travels(backend, &distro, view, recipe, &context.arch)?;
    let rpmlist_dist = rpmlist.as_ref().and_then(|rpmlist| rpmlist.dist.clone());
    // Stock recipe_setup_arch renders PACKAGER from the
    // worker host into TOPDIR/makepkg.conf; the host travels
    // as the arch `packager` distro setting the plan renders
    // that file from, after the engine clean.
    let distro = if backend == "arch" {
        let host = &context.host;
        distro
            .with_setting(
                "packager".to_owned(),
                vec![format!("{host} <abuild@{host}>")],
            )
            .map_err(|error| error.to_string())?
    } else {
        distro
    };
    // The scheduler kiwi-parameter wiring travels as the
    // kiwi-parameters distro setting the kiwi backend
    // judges whole at init, declare, and plan and carries
    // into the kiwi-ng plan. Judged here as well as in
    // `build`, so no caller smuggles an unjudged sequence
    // into the request; beside a non-kiwi recipe it
    // refuses instead of dropping.
    let distro = if args.kiwi_parameters.is_empty() {
        distro
    } else if backend == "kiwi" {
        buildcrab_backends::kiwi::judge_kiwi_parameters(&args.kiwi_parameters)?;
        distro
            .with_setting("kiwi-parameters".to_owned(), args.kiwi_parameters.clone())
            .map_err(|error| error.to_string())?
    } else {
        return Err(format!(
            "--kiwi-parameter is only supported for the kiwi backend, \
             not {backend}; refusing"
        ));
    };
    // The rpm layout is the stock rpmbuild topdir under the
    // build user's home; every other backend keeps the
    // collection TOPDIR shape. OTHER stays in TOPDIR either
    // way: `_statistics` and rpmlint collection read it there.
    // Productcompose output is the stock PRODUCT directory:
    // bs_worker annotates `.report` files there with the
    // buildinfo version/release/buildtime/disturl and binary
    // origins, so composer output in OTHER would publish a
    // bare report stock never produces.
    let topdir = if backend == "rpm" { RPM_TOPDIR } else { TOPDIR };
    let other = if backend == "productcompose" {
        format!("{TOPDIR}/PRODUCT")
    } else {
        format!("{TOPDIR}/OTHER")
    };
    let layout = RootLayout::new(context.root.clone())
        .and_then(|layout| layout.with_sources(format!("{topdir}/SOURCES")))
        .and_then(|layout| layout.with_build(format!("{topdir}/BUILD")))
        .and_then(|layout| layout.with_other(other))
        .and_then(|layout| layout.with_rpms(format!("{topdir}/RPMS")))
        .and_then(|layout| layout.with_srpms(format!("{topdir}/SRPMS")))
        .and_then(|layout| layout.with_home("home/abuild"))
        .map_err(|error| error.to_string())?;
    // `--changelog`: the rpm backend stamps the recipe's SUSE
    // `.changes` onto the spec. The converted text travels as
    // the request changelog field plus the required capability,
    // so a backend that does not declare it refuses at init
    // naming it. No `.changes` beside the recipe is the stock
    // no-changelog build, logged as a warning; a malformed
    // `.changes` refuses here, before the root is
    // adopted, laid out, or marked.
    let mut warnings: Vec<String> = Vec::new();
    let mut changelog_text: Option<(String, u64, String)> = None;
    if args.changelog && backend == "rpm" {
        changelog_text = changelog_from_changes(recipe, view, &distro, &mut warnings)?;
    }
    let mut request = BuildRequest::new(
        Some(backend.to_owned()),
        recipe.relative.clone(),
        view.path.clone(),
        context.arch.clone(),
        distro,
        layout,
    )
    .map_err(|error| error.to_string())?;
    // Values rendered into .buildenv must not carry control
    // characters, which would forge extra lines there.
    for (flag, value) in [("--disturl", &args.disturl), ("--release", &args.release)] {
        if let Some(value) = value
            && value.chars().any(|c| c.is_control())
        {
            return Err(format!(
                "{flag} value contains control characters; refusing"
            ));
        }
    }
    let mut metadata = BuildMetadata::default();
    if let Some(package) = &args.obs_package {
        metadata = metadata
            .with_package(package.clone())
            .map_err(|error| error.to_string())?;
    }
    if let Some(disturl) = &args.disturl {
        metadata = metadata
            .with_disturl(disturl.clone())
            .map_err(|error| error.to_string())?;
    }
    if let Some(incarnation) = args.incarnation {
        metadata = metadata.with_incarnation(incarnation);
    }
    if let Some(buildtime) = args.buildtime {
        metadata = metadata.with_buildtime(buildtime);
    }
    if let Some(vcs) = &args.vcs {
        metadata = metadata
            .with_vcs(vcs.clone())
            .map_err(|error| error.to_string())?;
    }
    let hostarch = args
        .hostarch
        .clone()
        .or_else(|| env.get("BUILD_HOST_ARCH").map(str::to_owned));
    if let Some(hostarch) = hostarch {
        metadata = metadata
            .with_host_arch(hostarch)
            .map_err(|error| error.to_string())?;
    }
    request = request.with_metadata(metadata);
    if sbom_requested {
        request = request.with_sbom(sbom_config(args, env, rpmlist_dist.as_deref())?);
    }
    if let Some(rpmlist) = rpmlist {
        request = request
            .with_dependencies(rpmlist.dependencies)
            .map_err(|error| error.to_string())?;
        if let Some(image) = rpmlist.preinstall_image {
            request = request
                .with_preinstall_image(image)
                .map_err(|error| error.to_string())?;
        }
    }
    if let Some(flavor) = &args.flavor {
        request = request
            .with_variant(flavor.clone())
            .map_err(|error| error.to_string())?;
    }
    if let Some(jobs) = args.jobs.or(args.threads) {
        request = request.with_jobs(NonZeroU32::new(jobs).expect("parser checks positive"));
    }
    if let Some(memory) = args.memory_bytes {
        request =
            request.with_memory_bytes(NonZeroU64::new(memory).expect("parser checks positive"));
    }
    if let Some(disk) = args.disk_bytes().map_err(|exit| exit.message)? {
        request = request.with_disk_bytes(NonZeroU64::new(disk).expect("parser checks positive"));
    }
    // Capability-gated flags: the engine refuses at init unless the
    // backend declares the capability, naming it. No request field
    // carries these yet, so nothing is silently dropped.
    // bs_worker passes --changelog, --baselibs-internal, and
    // --debug unconditionally for every recipe type; stock
    // honours changelog stamping and baselibs generation only
    // on the rpm path, and debuginfo on rpm/arch. On other
    // backends the flags are scheduler-generic no-ops unless a
    // triggering file sits in the sources (.changes,
    // baselibs.conf), which refuses naming the unmodelled
    // shape instead of dropping it -- flatpak included: its
    // corpus carries no trigger file, so trigger-present
    // refuses instead of dropping silently. On apk they are stock
    // no-ops outright: abuild stamps no changelog and
    // generates no baselibs, so even a triggering file is
    // inert there.
    let mut capabilities: Vec<String> = Vec::new();
    let flatpak_worker_flags = backend == "flatpak"
        && (args.changelog
            || args.debuginfo
            || env.build_debug()?
            || args.baselibs == Some("baselibs-internal"));
    if flatpak_worker_flags {
        warnings.push(
            "worker --changelog/--baselibs-internal/--debug flags do not apply \
             to a flatpak recipe; ignored as stock"
                .to_owned(),
        );
    }
    if args.changelog && backend == "rpm" && changelog_text.is_some() {
        capabilities.push("changelog".to_owned());
    }
    if args.changelog
        && !CHANGELOG_TRIGGER_EXEMPT_BACKENDS.contains(&backend)
        && changes_trigger_present(&trigger_dirs(view, recipe))?
    {
        return Err(format!(
            "--changelog with a .changes file in the sources of a {backend} recipe is not modelled; refusing"
        ));
    }
    if (args.debuginfo || env.build_debug()?) && DEBUGINFO_BACKENDS.contains(&backend) {
        capabilities.push("debuginfo".to_owned());
    }
    if let Some(baselibs) = args.baselibs {
        // `--baselibs-internal` travels as the request field
        // plus the capability, so the rpm backend generates
        // the modelled packages; `--baselibs` carries the
        // capability alone and refuses naming it, as no
        // backend declares it. On a non-rpm recipe
        // baselibs-internal is the scheduler-generic no-op
        // unless a baselibs.conf sits in the sources.
        if baselibs == "baselibs-internal" && backend != "rpm" {
            if !BASELIBS_INTERNAL_DROPPED_BACKENDS.contains(&backend)
                && baselibs_trigger_present(&trigger_dirs(view, recipe))?
            {
                return Err(format!(
                    "--baselibs-internal with a baselibs.conf in the sources of a {backend} recipe is not modelled; refusing"
                ));
            }
        } else {
            capabilities.push(baselibs.to_owned());
        }
    }
    if args.target.is_some() {
        capabilities.push("rpm-target".to_owned());
    }
    if args.stage.is_some() || env.get("BUILD_RPM_BUILD_STAGE").is_some() {
        capabilities.push("rpm-stage".to_owned());
    }
    if !args.buildtool_opts.is_empty() {
        capabilities.push("rpm-buildtool-opt".to_owned());
    }
    if args.sccache {
        capabilities.push(buildcrab_core::sccache::CAPABILITY.to_owned());
    }
    if !capabilities.is_empty() {
        request = request
            .with_required_capabilities(capabilities)
            .map_err(|error| error.to_string())?;
    }
    request = request.with_root_preparation(if args.clean {
        RootPreparation::Clean
    } else if args.no_init >= 2 {
        RootPreparation::ReuseTopdir
    } else if args.no_init == 1 {
        RootPreparation::Reuse
    } else {
        RootPreparation::Init
    });
    // Stock stamps the arch pkgrel only when the buildconfig
    // carries a Release template; the scheduler incarnation
    // alone builds at the recipe pkgrel. The template travels
    // as the distro release setting and the arch backend
    // judges the concrete release against it.
    if let Some(release) = &args.release
        && stamp_release
    {
        request = request
            .with_release(release.clone())
            .map_err(|error| error.to_string())?;
    }
    if let Some((changelog, epoch, changes_name)) = changelog_text {
        // Stock obs-build stamps SOURCE_DATE_EPOCH from the
        // latest .changes entry beside the changelog text;
        // carrying only the text would build at build time.
        request = request
            .with_changelog(changelog)
            .and_then(|request| request.with_source_date_epoch(epoch))
            .map_err(|error| format!("{changes_name}: {error}"))?;
    }
    // The judged `container-timestamp:source_date_epoch`
    // channel: the stock docker/kiwi recipes read the
    // build-environment SOURCE_DATE_EPOCH, so the adapter
    // carries that epoch as the typed request field the
    // backend stamps. No epoch in the environment leaves
    // the field unset and the backend refuses instead of
    // stock warning-and-building-unpinned; a malformed
    // or implausible epoch refuses here naming the
    // variable for docker, and is left unstamped for
    // kiwi (see `container_env_epoch`).
    if matches!(backend, "docker" | "kiwi")
        && request
            .distro()
            .settings()
            .get("buildflags")
            .is_some_and(|flags| {
                flags
                    .iter()
                    .any(|flag| flag == "container-timestamp:source_date_epoch")
            })
        && let Some(epoch) = env.get("SOURCE_DATE_EPOCH")
        && let Some(epoch) = container_env_epoch(backend, epoch)?
    {
        request = request
            .with_source_date_epoch(epoch)
            .map_err(|error| format!("SOURCE_DATE_EPOCH: {error}"))?;
    }
    if args.baselibs == Some("baselibs-internal") && backend == "rpm" {
        request = request.with_baselibs_internal(true);
        // Unmodelled generation-triggering baselibs.conf
        // refuses here, before the root is adopted, laid out,
        // or marked; the backend plan re-checks the same rule
        // for the JSON surface. On other backends the adapter
        // omits baselibs-internal when there is no trigger
        // (the scheduler-generic no-op above), rather than
        // forwarding it to refuse at init.
        validate_baselibs_internal_recipe(
            &view.path,
            &recipe.relative,
            &context.arch,
            request
                .required_capabilities()
                .iter()
                .any(|capability| capability == "debuginfo"),
        )
        .map_err(|error| error.to_string())?;
    }
    if args.sccache {
        let store = match args.sccache_store() {
            Some(store) => Some(absolutize(env, Path::new(store))),
            // Stock obs-build reuses the previous build's cache
            // archive from oldpackages when none was named.
            None if args.no_init == 0 => oldpackages_sccache_archive_dirs(&context.oldpackages)?,
            None => None,
        };
        if let Some(store) = store {
            if args.no_init > 0 {
                return Err(
                    "sccache store with --no-init is not supported: the existing \
                     cache stands and the store would never be unpacked"
                        .to_owned(),
                );
            }
            // Whole-path resolution: a final-component
            // symlink to a file inside the root is inside
            // the root, however the store was spelled.
            let physical_store = physical_path_fallback(&store);
            let physical_root = request
                .root_layout()
                .root()
                .canonicalize()
                .unwrap_or_else(|_| request.root_layout().root().to_owned());
            {
                let logfile = &context.logfile;
                let physical_log = physical_path_fallback(logfile);
                if physical_store == physical_log
                    || store_physical_paths(args, context).contains(&physical_log)
                {
                    return Err(format!(
                        "sccache store {} is the --logfile; refusing",
                        store.display()
                    ));
                }
            }
            if physical_store.starts_with(&physical_root) {
                return Err(format!(
                    "sccache store {} is inside the build root {}; refusing",
                    store.display(),
                    request.root_layout().root().display()
                ));
            }
            // Validated here, before the root is adopted,
            // laid out, or marked, like every other init
            // refusal on this surface.
            buildcrab_core::sccache::validate_archive(&store).map_err(|error| error.to_string())?;
            request = request
                .with_sccache_store(store)
                .map_err(|error| error.to_string())?;
        }
        request = request.with_sccache_create_archive(args.sccache_create_archive);
    }
    // Directory existence and inside-root checks happened in
    // `build` before the root was touched.
    let mut merged_oldpackages = None;
    let oldpackages_dirs = deduped_oldpackages_paths(&context.oldpackages);
    if let Some(first) = oldpackages_dirs.first() {
        // Unchanged detection reads one directory; with several
        // --oldpackages directories the adapter merges them into
        // a temporary directory (held by the caller until the
        // engine run finishes) and points the engine at the merge.
        let dir = if oldpackages_dirs.len() == 1 {
            first.clone()
        } else {
            // The cache archive is excluded from the merge
            // whenever sccache is enabled: copying it would
            // change its identity for unchanged detection,
            // and several directories carrying one would
            // collide instead of merging. It is never an
            // artifact.
            let exclude_archive = buildcrab_core::sccache::enabled(&request);
            let (dir, guard) = merge_oldpackages(
                &oldpackages_dirs,
                exclude_archive,
                request.root_layout().root(),
            )?;
            merged_oldpackages = Some(guard);
            dir
        };
        request = request
            .with_oldpackages_dir(dir)
            .map_err(|error| error.to_string())?;
    }
    if let Some(reason) = &args.reason {
        request = request
            .with_reason(reason.clone())
            .map_err(|error| error.to_string())?;
    }
    if !args.defines.is_empty() {
        request = request
            .with_defines(args.defines.clone())
            .map_err(|error| error.to_string())?;
    }
    if !args.with_features.is_empty() {
        request = request
            .with_with_features(args.with_features.clone())
            .map_err(|error| error.to_string())?;
    }
    if !args.without_features.is_empty() {
        request = request
            .with_without_features(args.without_features.clone())
            .map_err(|error| error.to_string())?;
    }
    if !args.extra_packs.is_empty() {
        request = request
            .with_extra_packages(args.extra_packs.clone())
            .map_err(|error| error.to_string())?;
    }
    if let Some(checks) = args.checks {
        request = request.with_checks(checks);
    }
    if package_summaries(args, env, backend, view)? {
        request = request.with_package_summaries(true);
    }
    request = request.with_staging_mode(args.staging);
    if let Some((uid, gid)) = args.uid {
        let user = BuildUserRef::new(uid, gid).map_err(|error| error.to_string())?;
        request = request.with_build_user(user);
    }
    request = request
        .with_log_path(context.engine_logfile().to_owned())
        .map_err(|error| error.to_string())?;
    Ok((request, merged_oldpackages, warnings))
}

/// Previous cache archive from `--oldpackages`, when exactly
/// one directory carries a plain cache archive file. Several
/// archives are ambiguous and a non-plain entry refuses,
/// naming the construct instead of picking one silently.
fn oldpackages_sccache_archive_dirs(oldpackages: &[PathBuf]) -> Result<Option<PathBuf>, String> {
    let mut found: Vec<PathBuf> = Vec::new();
    for dir in &deduped_oldpackages_paths(oldpackages) {
        let archive = dir.join(buildcrab_core::sccache::ARCHIVE_NAME);
        match fs::symlink_metadata(&archive) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                found.push(archive);
            }
            Ok(_) => {
                return Err(format!(
                    "--oldpackages {} {} is not a plain file; refusing",
                    buildcrab_core::sccache::ARCHIVE_NAME,
                    archive.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "cannot stat --oldpackages {} {}: {error}",
                    buildcrab_core::sccache::ARCHIVE_NAME,
                    archive.display()
                ));
            }
        }
    }
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.into_iter().next()),
        _ => Err(
            "several --oldpackages directories carry a sccache archive; refusing \
             instead of picking one"
                .to_owned(),
        ),
    }
}

fn merge_oldpackages(
    dirs: &[PathBuf],
    exclude_archive: bool,
    root: &Path,
) -> Result<(PathBuf, tempfile::TempDir), String> {
    let temp = private_tempdir("buildcrab-oldpackages-")
        .map_err(|error| format!("cannot create merged oldpackages directory: {error}"))?;
    // A temporary directory inside the build root would
    // be cleaned, collected, or chowned as root content;
    // refuse like staged inputs and the engine log do.
    let physical_temp = physical_path_fallback(temp.path());
    let physical_root = physical_path_fallback(root);
    if physical_temp.starts_with(&physical_root) {
        return Err("temporary directory is inside the build root; refusing".to_owned());
    }
    for dir in dirs {
        copy_tree(dir, temp.path(), exclude_archive)?;
    }
    Ok((temp.path().to_owned(), temp))
}

/// Copy a tree of regular files and directories. A file that
/// would overwrite an existing file refuses naming it, so merging
/// several oldpackages directories cannot silently drop one.
fn copy_tree(from: &Path, to: &Path, exclude_archive: bool) -> Result<(), String> {
    for entry in
        fs::read_dir(from).map_err(|error| format!("cannot read {}: {error}", from.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", from.display()))?;
        if exclude_archive
            && entry.file_name().to_str() == Some(buildcrab_core::sccache::ARCHIVE_NAME)
        {
            continue;
        }
        let target = to.join(entry.file_name());
        let file_type = entry
            .file_type()
            .map_err(|error| format!("cannot stat {}: {error}", entry.path().display()))?;
        if file_type.is_dir() && !file_type.is_symlink() {
            // Merged into an existing directory keeps its
            // restrictive mode; only created ones pin 0o755.
            buildcrab_core::ensure_staged_dir(&target).map_err(|error| {
                format!(
                    "oldpackages entry {} collides with {}: {error}",
                    entry.path().display(),
                    target.display()
                )
            })?;
            copy_tree(&entry.path(), &target, false)?;
        } else if file_type.is_file() && !file_type.is_symlink() {
            if target.exists() {
                return Err(format!(
                    "oldpackages entry {} collides with {}; refusing to overwrite",
                    entry.path().display(),
                    target.display()
                ));
            }
            let mode = buildcrab_core::masked_file_mode(&entry.path())
                .map_err(|error| format!("cannot stat {}: {error}", entry.path().display()))?;
            buildcrab_core::copy_file_masked(&entry.path(), &target, mode)
                .map_err(|error| format!("cannot copy {}: {error}", entry.path().display()))?;
        } else {
            return Err(format!(
                "oldpackages entry {} is not a regular file or directory",
                entry.path().display()
            ));
        }
    }
    Ok(())
}

/// Init refusal after parsing: log only, exit 1. The layout is
/// never created and the marker never planted for a refusal;
/// previous result markers are cleared only inside a marked
/// root, and no statistics are fabricated.
fn init_failure(
    args: &ObsArgs,
    context: &BuildContext,
    recipe_name: &str,
    build_type: Option<BuildType>,
    message: &str,
) -> i32 {
    let recipe = Recipe {
        build_type: build_type.unwrap_or(BuildType::Other("unknown")),
        relative: PathBuf::from(recipe_name),
        file_name: recipe_name.to_owned(),
        sources: PathBuf::new(),
    };
    finish(args, context, &recipe, None, Some(message))
}

/// Render the verdict (or init refusal) as layout, log,
/// statistics, and exit code.
///
/// Exit-code semantics: the code is a function of the verdict
/// (or 1 for an init refusal, converted to 3 when the root
/// filesystem is full) and of layout rendering. A layout
/// failure -- artifact staging included -- on a success verdict
/// is a failure (1, or 3 when the root filesystem is full):
/// the collection bs_worker reads is incomplete or stale, so
/// reporting the verdict's 0/2 would claim a success that was
/// never staged. On a failure verdict the verdict code and its
/// retry hint stand. Either way the layout error is named in
/// the log and on stderr. Log rendering failures are reported
/// on stderr and never mask the code.
fn finish(
    args: &ObsArgs,
    context: &BuildContext,
    recipe: &Recipe,
    verdict: Option<&Verdict>,
    init_error: Option<&str>,
) -> i32 {
    let mut code = match verdict {
        Some(verdict) => exit_code(verdict, args.reason.as_deref()),
        None => 1,
    };
    let mut disk_full = code == 1 && root_filesystem_full(&context.root);
    if disk_full {
        code = 3;
    }
    let mut layout_error: Option<String> = None;
    match verdict {
        Some(verdict) => {
            // The root was taken for this run: clear the
            // previous statistics block before layout rendering,
            // so a layout failure cannot leave stale timings
            // readable as this run's. Layout writes a fresh
            // block when --statistics was given.
            if let Err(message) = clear_statistics(&context.root) {
                eprintln!("{message}");
            }
            if let Err(message) = write_layout(args, context, recipe, verdict) {
                eprintln!("{message}");
                if matches!(code, 0 | 2) {
                    // Success was never staged: fail, as a
                    // retry when the root filesystem is full.
                    if root_filesystem_full(&context.root) {
                        code = 3;
                        disk_full = true;
                    } else {
                        code = 1;
                    }
                }
                layout_error = Some(message);
            }
        }
        None => {
            // Init refusal: clear previous result markers and
            // statistics only inside a marked root; an unmarked
            // root is untouched.
            if context.root_state == RootState::Marked {
                // Marker/statistics clearing must not delete
                // or modify a store archive placed inside the
                // root before the inside-root refusal runs.
                let root_physical = context
                    .root
                    .canonicalize()
                    .unwrap_or_else(|_| context.root.clone());
                let stores = store_physical_paths(args, context);
                let endangered = |rel: &str| stores.contains(&root_physical.join(rel));
                let skip_marker = if endangered(".build/.same_result_marker") {
                    Some(Path::new(".build/.same_result_marker"))
                } else if endangered("usr/src/packages/same_result_marker") {
                    Some(Path::new("usr/src/packages/same_result_marker"))
                } else {
                    None
                };
                if let Err(message) = clear_result_markers_except(&context.root, skip_marker) {
                    eprintln!("{message}");
                }
                if !endangered("usr/src/packages/OTHER/_statistics")
                    && let Err(message) = clear_statistics(&context.root)
                {
                    eprintln!("{message}");
                }
            }
        }
    }
    // Finalize staging and record-copy results before
    // publishing the verdict or rendering the final
    // log: a layout or copy failure demotes a success
    // verdict, so neither record can claim a success
    // that was never staged, and the log's finished
    // line follows the final code.
    let mut verdict_document = match verdict {
        Some(verdict) => verdict.clone(),
        None => Verdict::stable_refusal(
            engine::ENGINE_VERSION,
            ErrorKind::InvalidRequest,
            init_error.unwrap_or("init refusal").to_owned(),
        ),
    };
    let mut record_error: Option<String> = None;
    if let Some(message) = &layout_error {
        verdict_document = verdict_document.demote_to_failure(
            ErrorKind::Engine,
            message.clone(),
            if disk_full {
                RetryHint::Retry
            } else {
                RetryHint::None
            },
        );
    }
    // The rpmcrab copy is gated on this invocation
    // producing the artifact: an init refusal, a failed
    // layout, or a verdict whose manifest lists no
    // rpmcrab document never copies whatever a reused
    // root already carries in OTHER/.
    let produced_rpmcrab = verdict.is_some()
        && layout_error.is_none()
        && verdict_document
            .manifest()
            .artifacts()
            .iter()
            .any(|artifact| artifact.kind() == "rpmcrab");
    if produced_rpmcrab
        && let Err(message) = copy_typed_rpmcrab(&context.typed_records, &context.root)
    {
        eprintln!("{}", sanitize_log_field(&message));
        verdict_document = verdict_document.demote_to_failure(
            ErrorKind::Engine,
            message.clone(),
            if root_filesystem_full(&context.root) {
                RetryHint::Retry
            } else {
                RetryHint::None
            },
        );
        record_error = Some(message);
    }
    if verdict.is_some() {
        code = exit_code(&verdict_document, args.reason.as_deref());
        disk_full = code == 3 && root_filesystem_full(&context.root);
        if code == 1 && root_filesystem_full(&context.root) {
            // A failure verdict on a full root retries,
            // as before; the verdict document itself
            // already records the failure.
            code = 3;
            disk_full = true;
        }
    }
    if let Err(message) = write_typed_verdict(&context.typed_records, &verdict_document) {
        eprintln!("{}", sanitize_log_field(&message));
        if matches!(code, 0 | 2) {
            code = 1;
        }
        if record_error.is_none() {
            record_error = Some(message);
        }
    }
    let mut stdout = std::io::stdout().lock();
    if let Err(message) = write_log(
        args,
        context,
        recipe,
        init_error
            .or(layout_error.as_deref())
            .or(record_error.as_deref()),
        code,
        disk_full,
        &mut stdout,
    ) {
        eprintln!("{message}");
    }
    i32::from(code)
}

/// Collect a directory and everything under it without following
/// symlinks, for chowning copied layout content. An unreadable
/// directory or entry refuses naming it: skipping it would
/// leave that subtree root-owned and fail the build later on
/// permissions with no pointer to the skipped directory.
fn collect_paths(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    out.push(dir.to_owned());
    let entries =
        fs::read_dir(dir).map_err(|error| format!("cannot read {}: {error}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", dir.display()))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|error| format!("cannot stat {}: {error}", path.display()))?;
        if kind.is_dir() && !kind.is_symlink() {
            collect_paths(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

/// Render the TOPDIR layout for a completed engine run. The root
/// is engine-owned at this point (marked, or taken by
/// `prepare_root`); every component write refuses symlinks.
fn write_layout(
    args: &ObsArgs,
    context: &BuildContext,
    recipe: &Recipe,
    verdict: &Verdict,
) -> Result<(), String> {
    let root = &context.root;
    let topdir = root.join(TOPDIR);
    let mut chown: Vec<PathBuf> = Vec::new();
    // Every ensured directory and its intermediate components are
    // chowned, so no layout directory stays root-owned.
    for dir in recipe.build_type.topdir_dirs(&context.host_arch) {
        ensure_dir_recorded(root, &Path::new(TOPDIR).join(&dir), &mut chown)?;
        if recipe.build_type == BuildType::Spec {
            ensure_dir_recorded(root, &Path::new(RPM_TOPDIR).join(&dir), &mut chown)?;
        }
    }
    ensure_dir_recorded(root, Path::new(TOPDIR), &mut chown)?;
    ensure_dir_recorded(root, Path::new("home/abuild"), &mut chown)?;
    // `.build` and the engine marker stay under the
    // invoking identity, never chowned to the build user:
    // marker validity is that ownership, and a build-user
    // owned marker would be plantable by the build.
    ensure_dir_no_symlink(root, Path::new(".build"))?;
    // The marker was planted or validated by prepare_root; the
    // engine may have cleaned the root since, so re-plant a
    // missing marker and refuse an invalid one.
    let marker = root.join(ENGINE_MARKER);
    match fs::symlink_metadata(&marker) {
        Ok(_) => {
            if !marker_valid(root) {
                return Err(format!(
                    "engine marker {} is not valid; refusing",
                    marker.display()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_file_no_symlink(&marker, marker_content().as_bytes())?;
        }
        Err(error) => return Err(format!("cannot stat {}: {error}", marker.display())),
    }
    // .build.packages -> TOPDIR relative path, replaced each
    // build. A real directory there is never deleted.
    let link = root.join(".build.packages");
    remove_file_no_follow(&link)?;
    symlink(Path::new(TOPDIR), &link)
        .map_err(|error| format!("cannot link {}: {error}", link.display()))?;
    chown.push(link);
    write_buildenv(args, root)?;
    chown.push(root.join(".buildenv"));
    if let Some(meta) = &context.build_meta {
        write_file_no_symlink(&root.join(".build.meta"), meta)?;
        chown.push(root.join(".build.meta"));
    }
    for (index, dir) in args.oldpackages.iter().enumerate() {
        let name = if index == 0 {
            ".build.oldpackages".to_owned()
        } else {
            format!(".build.oldpackages{index}")
        };
        let target = root.join(&name);
        match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                // The root is engine-owned and the source was
                // validated outside it, so replacing the previous
                // copy cannot destroy the source. A mount on or
                // inside the previous copy is not root content
                // and refuses, like wipe and adoption.
                refuse_mount_inside(&target, true)?;
                fs::remove_dir_all(&target)
                    .map_err(|error| format!("cannot replace {}: {error}", target.display()))?;
            }
            Ok(_) => remove_file_no_follow(&target)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("cannot stat {}: {error}", target.display()));
            }
        }
        // The helper pins directories it creates and leaves
        // a race-created one intact; no extra pin here.
        buildcrab_core::create_dir_all_pinned_created(&target)
            .map_err(|error| format!("cannot create {}: {error}", target.display()))?;
        copy_tree(&context.oldpackages[index], &target, false)?;
        let _ = dir;
        collect_paths(&target, &mut chown)?;
    }
    if verdict.unchanged() {
        let build_marker = root.join(".build/.same_result_marker");
        write_file_no_symlink(&build_marker, b"")?;
        chown.push(build_marker);
        let topdir_marker = topdir.join("same_result_marker");
        write_file_no_symlink(&topdir_marker, b"")?;
        chown.push(topdir_marker);
    } else {
        clear_result_markers(root)?;
    }
    stage_artifacts(root, verdict, &mut chown)?;
    if args.statistics {
        write_statistics(context, verdict, &mut chown)?;
        chown.push(topdir.join("OTHER/_statistics"));
    }
    let (uid, gid) = args.uid.unwrap_or((DEFAULT_BUILD_UID, DEFAULT_BUILD_GID));
    chown_paths(&chown, uid, gid)
}

/// How one backend's verdict artifacts stage into the
/// collection TOPDIR bs_worker reads. Claiming a backend
/// whose artifacts stage flat adds a `Flat` row; the copy
/// discipline (directory-relative, no-follow, digest- and
/// size-checked, missing source errors naming it) is the
/// shared `stage_artifact_copy` every row uses,
/// already-placed artifacts included: they verify in
/// place under it instead of copying onto themselves.
enum ArtifactStage {
    /// Preserve the suffix below `from` under TOPDIR (rpm:
    /// the stock rpmbuild topdir's RPMS/SRPMS/OTHER shape).
    Suffix { from: &'static str },
    /// Stage artifacts of `kinds` flat by file name into
    /// `TOPDIR/<dest>`. Two artifacts landing on one
    /// destination refuse: the manifest forbids a repeated
    /// artifact path, so a repeated destination is always
    /// a different source, and overwriting would silently
    /// drop one artifact from the collection. An artifact
    /// already at its destination verifies in place under
    /// the shared copy discipline instead.
    Flat {
        label: &'static str,
        kinds: &'static [&'static str],
        dest: &'static str,
    },
}

/// The staging rows, in dispatch order.
const ARTIFACT_STAGES: &[ArtifactStage] = &[
    ArtifactStage::Suffix { from: RPM_TOPDIR },
    // deb artifacts stage flat into DEBS, where bs_worker
    // collects deb results; two sources for one name refuse.
    ArtifactStage::Flat {
        label: "deb",
        kinds: &["deb", "changes", "dsc", "source-tarball", "buildinfo"],
        dest: "DEBS",
    },
    // apk artifacts stage flat into APKS: stock moves
    // APKS/packages/*/*.apk up into APKS and discards the
    // index and ephemeral public key; the engine returns
    // all three, so all three stage flat.
    // kiwi artifacts stage flat into KIWI, the stock
    // recipe result directory bs_worker collects; the
    // backend collects them under OTHER/kiwi.
    ArtifactStage::Flat {
        label: "kiwi",
        kinds: &[
            "kiwi-image",
            "containerinfo",
            "pkgsummaries",
            "sbom-spdx",
            "sbom-cyclonedx",
            "sbom-spdx3",
        ],
        dest: "KIWI",
    },
    ArtifactStage::Flat {
        label: "apk",
        kinds: &["apk", "apk-index", "apk-public-key"],
        dest: "APKS",
    },
];

/// Collision key for a staging destination: exact on
/// case-sensitive filesystems, case-folded where the
/// filesystem folds (macOS/Windows defaults), so two
/// destinations differing only by case collide there
/// instead of overwriting.
fn dest_key(dest_rel: &Path) -> String {
    // Component-wise, so a destination joined from a
    // multi-component suffix keys the same as one joined
    // segment by segment on every platform separator.
    let joined = dest_rel
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    #[cfg(any(target_os = "macos", windows))]
    {
        joined.to_lowercase()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        joined
    }
}

/// Stage every verdict artifact its row claims into the
/// collection TOPDIR. An artifact no row claims stays
/// where the backend collected it.
fn stage_artifacts(root: &Path, verdict: &Verdict, chown: &mut Vec<PathBuf>) -> Result<(), String> {
    // One collision set across every row: a suffix-row
    // destination and a flat-row destination are the same
    // collection file, and staging both would silently
    // overwrite the first.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for stage in ARTIFACT_STAGES {
        match stage {
            ArtifactStage::Suffix { from } => {
                stage_suffix_artifacts(root, verdict, chown, from, &mut seen)?;
            }
            ArtifactStage::Flat { label, kinds, dest } => {
                stage_flat_artifacts(root, verdict, chown, label, kinds, dest, &mut seen)?;
            }
        }
    }
    Ok(())
}

fn stage_suffix_artifacts(
    root: &Path,
    verdict: &Verdict,
    chown: &mut Vec<PathBuf>,
    from: &str,
    seen: &mut std::collections::HashSet<String>,
) -> Result<(), String> {
    for artifact in verdict.manifest().artifacts() {
        let Ok(suffix) = artifact.path().strip_prefix(from) else {
            continue;
        };
        if suffix.file_name().is_none() {
            return Err(format!(
                "artifact {} names no file; refusing to stage an incomplete collection",
                artifact.path().display()
            ));
        }
        let dest_rel = Path::new(TOPDIR).join(suffix);
        if !seen.insert(dest_key(&dest_rel)) {
            return Err(format!(
                "artifacts collide staging into {}",
                dest_rel.display()
            ));
        }
        stage_artifact_copy(root, artifact, &dest_rel, chown)?;
    }
    Ok(())
}

fn stage_flat_artifacts(
    root: &Path,
    verdict: &Verdict,
    chown: &mut Vec<PathBuf>,
    label: &str,
    kinds: &[&str],
    dest: &str,
    seen: &mut std::collections::HashSet<String>,
) -> Result<(), String> {
    for artifact in verdict.manifest().artifacts() {
        if !kinds.contains(&artifact.kind()) {
            continue;
        }
        // A claimed artifact naming no file is an
        // incomplete collection, never a silent skip.
        let Some(name) = artifact.path().file_name() else {
            return Err(format!(
                "{label} artifact {} names no file; refusing to stage an incomplete collection",
                artifact.path().display()
            ));
        };
        let dest_rel = Path::new(TOPDIR).join(dest).join(name);
        // The manifest forbids a repeated artifact path,
        // so a repeated destination is always a different
        // source; refuse instead of overwriting the first
        // artifact out of the collection. An artifact
        // already at its destination is verified in place
        // by `stage_artifact_copy` under the same
        // discipline as a copied row.
        if !seen.insert(dest_key(&dest_rel)) {
            return Err(format!(
                "{label} artifacts collide staging into {}",
                dest_rel.display()
            ));
        }
        stage_artifact_copy(root, artifact, &dest_rel, chown)?;
    }
    Ok(())
}

/// Stage one artifact at its collection destination: the
/// parent is ensured and recorded, and the artifact is
/// copied directory-relative and no-follow on both sides
/// (see `copy_plain_file_relative`), because the build
/// user owns both trees. An artifact already at its
/// destination -- any row -- verifies in place under
/// the same discipline instead
/// (see `verify_plain_file_relative`): already-placed is
/// never a skip past the existence, regular-file,
/// size, and digest checks. A source that disappears
/// between collection and staging errors naming it
/// instead of silently leaving the collection incomplete
/// (or an older destination in place).
fn stage_artifact_copy(
    root: &Path,
    artifact: &buildcrab_core::contract::ArtifactRef,
    dest_rel: &Path,
    chown: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if let Some(parent) = dest_rel.parent() {
        ensure_dir_recorded(root, parent, chown)?;
    }
    if dest_rel == artifact.path() {
        verify_plain_file_relative(root, dest_rel, artifact.size_bytes(), artifact.sha256())?;
    } else {
        copy_plain_file_relative(
            root,
            artifact.path(),
            dest_rel,
            artifact.size_bytes(),
            artifact.sha256(),
        )?;
    }
    chown.push(root.join(dest_rel));
    Ok(())
}

/// Stage rpm artifacts from the stock rpmbuild topdir into
/// the collection TOPDIR, preserving the RPMS/SRPMS/OTHER
/// suffix.
#[cfg(test)]
fn stage_rpm_artifacts(
    root: &Path,
    verdict: &Verdict,
    chown: &mut Vec<PathBuf>,
) -> Result<(), String> {
    stage_suffix_artifacts(
        root,
        verdict,
        chown,
        RPM_TOPDIR,
        &mut std::collections::HashSet::new(),
    )
}

fn symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlinks are not supported on this platform",
        ))
    }
}

fn write_buildenv(args: &ObsArgs, root: &Path) -> Result<(), String> {
    // The shared stock renderer: the same form the rpm plan
    // writes into the root as a config file.
    let mut metadata = BuildMetadata::default();
    if let Some(incarnation) = args.incarnation {
        metadata = metadata.with_incarnation(incarnation);
    }
    if let Some(disturl) = &args.disturl {
        metadata = metadata
            .with_disturl(disturl.clone())
            .map_err(|error| error.to_string())?;
    }
    if let Some(buildtime) = args.buildtime {
        metadata = metadata.with_buildtime(buildtime);
    }
    let text = buildcrab_core::contract::render_buildenv(&metadata, args.release.as_deref());
    atomic_write_no_symlink(&root.join(".buildenv"), text.as_bytes())
}

/// `_statistics` keys this adapter manages; a new block replaces
/// every previous line with one of these keys.
const STATISTICS_KEYS: &[&str] = &[
    "TIME_preinstall",
    "TIME_install",
    "TIME_main_build",
    "TIME_postchecks",
    "TIME_rpmlint",
    "TIME_buildcmp",
    "TIME_deltarpms",
    "TIME_total",
    "TIME_cpusteal",
];

/// `_statistics` content with every managed timing line
/// removed; other lines are preserved byte for byte.
fn strip_statistics_block(existing: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in existing.split_inclusive(|byte| *byte == b'\n') {
        let key = line
            .split(|byte| *byte == b':')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        if STATISTICS_KEYS
            .iter()
            .any(|managed| managed.as_bytes() == key)
        {
            continue;
        }
        out.extend_from_slice(line);
        if !line.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    out
}

/// Clear stale statistics when the root is marked, for run
/// outcomes that return before the verdict rendering in
/// `finish` (unresolvable logfile, log staging failure).
fn clear_statistics_if_marked(root: &Path) {
    if marker_valid(root)
        && let Err(message) = clear_statistics(root)
    {
        eprintln!("{message}");
    }
}

/// Remove the previous managed `_statistics` block from an
/// engine-owned root, preserving other lines. Nothing is
/// created: an absent directory or file is already clear, a
/// symlinked component refuses instead of being followed, and a
/// symlinked `_statistics` itself is removed as a link.
fn clear_statistics(root: &Path) -> Result<(), String> {
    let mut current = root.to_owned();
    for component in Path::new(TOPDIR).join("OTHER").components() {
        let Component::Normal(name) = component else {
            return Ok(());
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to write through symlinked path {}",
                    current.display()
                ));
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(format!("cannot stat {}: {error}", current.display()));
            }
        }
    }
    let path = current.join("_statistics");
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot stat {}: {error}", path.display())),
        Ok(metadata) if metadata.file_type().is_symlink() => {
            remove_plain_file_relative(root, &Path::new(TOPDIR).join("OTHER/_statistics"))
        }
        Ok(metadata) if metadata.is_dir() => Err(format!("{} is a directory", path.display())),
        Ok(_) => {
            let existing = read_plain_file_capped(
                root,
                &Path::new(TOPDIR).join("OTHER/_statistics"),
                1024 * 1024,
            )?
            .unwrap_or_default();
            let remaining = strip_statistics_block(&existing);
            if remaining.is_empty() {
                remove_plain_file_relative(root, &Path::new(TOPDIR).join("OTHER/_statistics"))
            } else if remaining != existing {
                write_plain_file_relative(
                    root,
                    &Path::new(TOPDIR).join("OTHER/_statistics"),
                    &remaining,
                )
            } else {
                Ok(())
            }
        }
    }
}

/// Write measured `_statistics` timing lines, replacing the
/// previous block. Stage times come from verdict timings:
/// preinstall=init, install=install+scriptlet (only when both
/// were measured), main_build=build, postchecks=artifacts.
/// Unmeasured keys are omitted, never fabricated. An existing
/// file that cannot be read is an error, not a silent truncate.
fn write_statistics(
    context: &BuildContext,
    verdict: &Verdict,
    chown: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let stage_secs = |stage: Stage| -> Option<u64> {
        verdict
            .stages()
            .iter()
            .find(|result| result.stage().known() == Some(stage))
            .map(|result| result.duration_ms() / 1000)
    };
    let mut lines: Vec<(&str, u64)> = Vec::new();
    if let Some(secs) = stage_secs(Stage::Init) {
        lines.push(("TIME_preinstall", secs));
    }
    if let (Some(install), Some(scriptlet)) =
        (stage_secs(Stage::Install), stage_secs(Stage::Scriptlet))
    {
        lines.push(("TIME_install", install + scriptlet));
    }
    if let Some(secs) = stage_secs(Stage::Build) {
        lines.push(("TIME_main_build", secs));
    }
    if let Some(secs) = stage_secs(Stage::Artifacts) {
        lines.push(("TIME_postchecks", secs));
    }
    lines.push(("TIME_total", context.started.elapsed().as_secs()));

    let other = ensure_dir_recorded(&context.root, &Path::new(TOPDIR).join("OTHER"), chown)?;
    let path = other.join("_statistics");
    if fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(format!(
            "refusing to write through symlinked path {}",
            path.display()
        ));
    }
    let existing = read_plain_file_capped(
        &context.root,
        &Path::new(TOPDIR).join("OTHER/_statistics"),
        1024 * 1024,
    )?
    .unwrap_or_default();
    let mut text = strip_statistics_block(&existing);
    for (key, value) in lines {
        text.extend_from_slice(format!("{key}: {value}\n").as_bytes());
    }
    let _ = path;
    write_plain_file_relative(
        &context.root,
        &Path::new(TOPDIR).join("OTHER/_statistics"),
        &text,
    )
}

/// Physical store archive paths this run consumes: the
/// explicit store, or the oldpackages-derived archive only
/// when derivation actually applies.
fn physical_path_fallback(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| {
        path.parent()
            .and_then(|parent| parent.canonicalize().ok())
            .map(|parent| parent.join(path.file_name().unwrap_or_default()))
            .unwrap_or_else(|| path.to_owned())
    })
}

fn store_physical_paths(args: &ObsArgs, context: &BuildContext) -> Vec<PathBuf> {
    if !args.sccache {
        return Vec::new();
    }
    let physical = physical_path_fallback;
    if let Some(store) = args.sccache_store() {
        // Relative stores resolve against the injected cwd,
        // the same base build_request used.
        let store = if Path::new(store).is_absolute() {
            PathBuf::from(store)
        } else {
            context.cwd.join(store)
        };
        return vec![physical(&store)];
    }
    if args.no_init > 0 {
        return Vec::new();
    }
    // Preservation set, not selection: every derived archive
    // present is protected from log/statistics/marker writes,
    // including the ambiguous several-archives shape that
    // derivation itself refuses.
    let mut found: Vec<PathBuf> = Vec::new();
    // Staged copies and the original caller directories:
    // staging must not strip protection from the caller's
    // archive.
    let dirs: Vec<PathBuf> = context
        .oldpackages
        .iter()
        .chain(&context.protected_oldpackages)
        .cloned()
        .collect();
    for dir in deduped_oldpackages_paths(&dirs) {
        let archive = dir.join(buildcrab_core::sccache::ARCHIVE_NAME);
        if fs::symlink_metadata(&archive).is_ok() {
            found.push(physical(&archive));
        }
    }
    found
}

fn deduped_oldpackages_paths(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        let canonical = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        if !out
            .iter()
            .any(|seen| seen.canonicalize().unwrap_or_else(|_| seen.clone()) == canonical)
        {
            out.push(dir.clone());
        }
    }
    out
}

fn store_at_statistics_early(args: &ObsArgs, env: &Env, root: &Path) -> bool {
    if !args.sccache {
        return false;
    }
    let Some(store) = args.sccache_store() else {
        return false;
    };
    let store = absolutize(env, Path::new(store));
    let physical = physical_path_fallback(&store);
    let root_physical = root.canonicalize().unwrap_or_else(|_| root.to_owned());
    physical == root_physical.join("usr/src/packages/OTHER/_statistics")
}

fn write_log(
    args: &ObsArgs,
    context: &BuildContext,
    recipe: &Recipe,
    init_error: Option<&str>,
    code: u8,
    disk_full: bool,
    stdout: &mut dyn std::io::Write,
) -> Result<(), String> {
    // The final log write must never destroy the sccache
    // store archive, including on init refusals that return
    // through here: when the physical logfile is the store
    // (explicit or oldpackages-derived), only the file write
    // is suppressed and named. The rendered log still goes
    // to stdout below, so the caller receives the verdict or
    // refusal even when the file cannot be written.
    let logfile_is_store = {
        let logfile = context
            .logfile
            .canonicalize()
            .unwrap_or_else(|_| context.logfile.clone());
        store_physical_paths(args, context).contains(&logfile)
    };
    let mut lines = context.header_lines(args, &recipe.file_name);
    // Engine lines already carry the [%5ds] prefix; the adapter is
    // the one timestamping layer around them and never re-prefixes.
    // The staging file is fresh per run; a missing or non-UTF-8
    // engine log is surfaced in the log, never rendered as empty.
    match fs::read(context.engine_logfile()) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            if matches!(text, std::borrow::Cow::Owned(_)) {
                lines.push(format!(
                    "{}[buildcrab: engine log was not valid UTF-8; shown lossily]",
                    context.prefix(args, context.started.elapsed().as_secs())
                ));
            }
            for line in text.lines() {
                if args.no_timestamps {
                    lines.push(strip_timestamp_prefix(line).to_owned());
                } else {
                    lines.push(line.to_owned());
                }
            }
        }
        Err(error) => {
            lines.push(format!(
                "{}[buildcrab: engine log unavailable: {error}]",
                context.prefix(args, context.started.elapsed().as_secs())
            ));
        }
    }
    if let Some(message) = init_error {
        let prefix = context.prefix(args, context.started.elapsed().as_secs());
        lines.push(format!("{prefix}{}", sanitize_log_field(message)));
    }
    let elapsed = context.started.elapsed().as_secs();
    let prefix = context.prefix(args, elapsed);
    let host = sanitize_log_field(&context.host);
    let recipe_name = sanitize_log_field(&recipe.file_name);
    match code {
        0 | 2 => {
            lines.push(prefix.to_string());
            lines.push(format!(
                "{prefix}{host} finished \"build {recipe_name}\" at {}.",
                utc_date_now()
            ));
            lines.push(prefix.to_string());
        }
        _ => {
            lines.push(prefix.to_string());
            lines.push(format!(
                "{prefix}{host} failed \"build {recipe_name}\" at {}.",
                utc_date_now()
            ));
            lines.push(prefix.to_string());
            if disk_full {
                lines.push(format!(
                    "{prefix}{host} ran out of disk space. Please try again."
                ));
                lines.push(prefix.to_string());
            }
        }
    }
    let text = lines.join("\n") + "\n";
    // The log is printed to stdout even when the file write
    // fails or is suppressed to preserve the store archive;
    // the failure is reported by the caller on stderr.
    let _ = stdout.write_all(text.as_bytes());
    let _ = stdout.flush();
    if logfile_is_store {
        return Err(format!(
            "logfile {} is the sccache store archive; log write suppressed \
             to preserve it",
            context.logfile.display()
        ));
    }
    let mut log_chown: Vec<PathBuf> = Vec::new();
    if let Some(parent) = context
        .logfile
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        // A log inside the root goes through the symlink-checked
        // layout path; an external log's parent is the caller's.
        if context.logfile.starts_with(&context.root) && context.root_state != RootState::Unmarked {
            let rel = context
                .logfile
                .strip_prefix(&context.root)
                .unwrap_or(Path::new(".build.log"));
            if let Some(rel_parent) = rel.parent().filter(|p| !p.as_os_str().is_empty()) {
                ensure_dir_recorded(&context.root, rel_parent, &mut log_chown)?;
            } else {
                ensure_root_dir(&context.root)?;
            }
        } else if context.logfile.starts_with(&context.root) {
            // Unmarked root: write the log only, creating nothing
            // else. The root exists; the log file itself is
            // symlink-checked by the atomic write.
        } else {
            // Caller-owned log directory outside the
            // managed root: honor the caller's umask,
            // never pin staging 0o755.
            buildcrab_core::create_dir_all_caller(parent).map_err(|error| {
                format!("cannot create log directory {}: {error}", parent.display())
            })?;
        }
    }
    // Parent policy follows physical ownership (the
    // root is physical and the CLI resolved the log
    // parent): a log physically inside the root takes
    // the layout write, a caller-owned external log
    // the resolving write; the non-regular target
    // refusal holds for both.
    if context.logfile.starts_with(&context.root) {
        atomic_write_no_symlink(&context.logfile, text.as_bytes())?;
    } else {
        atomic_write_caller_owned(&context.logfile, text.as_bytes())?;
    }
    // Only a logfile inside the engine-owned root layout is
    // chowned to the build user. An external --logfile and a log
    // in an unmarked root keep their caller's ownership.
    if logfile_owned(context) {
        let (uid, gid) = args.uid.unwrap_or((DEFAULT_BUILD_UID, DEFAULT_BUILD_GID));
        log_chown.push(context.logfile.clone());
        chown_paths(&log_chown, uid, gid)
    } else {
        Ok(())
    }
}

/// Whether the final logfile sits inside the engine-owned root:
/// the root is marked, absent, or adoptable (taken by the run,
/// adopted under `--clean`, or created for the log), never
/// unmarked, and the physical logfile path is inside the
/// physical root.
fn logfile_owned(context: &BuildContext) -> bool {
    context.root_state != RootState::Unmarked && context.logfile.starts_with(&context.root)
}

fn strip_timestamp_prefix(line: &str) -> &str {
    // Engine prefix shape: `[` + width-5 seconds + `s] `.
    if let Some(rest) = line.strip_prefix('[')
        && let Some((secs, rest)) = rest.split_once("s] ")
        && secs.trim().chars().all(|c| c.is_ascii_digit())
        && !secs.trim().is_empty()
    {
        rest
    } else {
        line
    }
}

/// Whether the root filesystem has no blocks available to
/// unprivileged users, the obs disk-full retry conversion.
/// Measured with `statvfs` on the root (or its nearest existing
/// ancestor when the root does not exist yet).
fn root_filesystem_full(root: &Path) -> bool {
    #[cfg(unix)]
    {
        let mut path = root;
        loop {
            match rustix::fs::statvfs(path) {
                Ok(vfs) => return vfs.f_bavail == 0 && vfs.f_blocks > 0,
                Err(_) => match path.parent() {
                    Some(parent) => path = parent,
                    None => return false,
                },
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = root;
        false
    }
}

fn hostname() -> String {
    #[cfg(unix)]
    {
        let uname = rustix::system::uname();
        let name = uname.nodename().to_string_lossy().into_owned();
        if !name.is_empty() {
            return name;
        }
    }
    "localhost".to_owned()
}

/// `date --utc` default shape: `Sat Dec 19 22:44:46 UTC 2026`.
fn utc_date_now() -> String {
    utc_date(time::OffsetDateTime::now_utc().unix_timestamp())
}

fn utc_date(secs: i64) -> String {
    let format = time::format_description::parse_borrowed::<2>(
        "[weekday repr:short] [month repr:short] [day padding:space] \
         [hour]:[minute]:[second] UTC [year]",
    )
    .expect("static format description is valid");
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(datetime) => datetime
            .format(&format)
            .unwrap_or_else(|_| "Thu Jan  1 00:00:00 UTC 1970".to_owned()),
        Err(_) => "Thu Jan  1 00:00:00 UTC 1970".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry;
    use buildcrab_core::contract::{ArtifactManifest, ArtifactRef, ErrorKind, StageResult};

    #[test]
    fn declared_url_names_its_source_file() {
        assert_eq!(
            declared_url_file_name("https://example.invalid/v1.2.tar.gz#/demo-1.2.tar.gz")
                .as_deref(),
            Some("demo-1.2.tar.gz")
        );
        assert_eq!(
            declared_url_file_name("https://example.invalid/demo-1.2.tar.gz").as_deref(),
            Some("demo-1.2.tar.gz")
        );
        assert_eq!(declared_url_file_name("https://example.invalid/"), None);
    }

    #[test]
    fn typed_records_read_manifest_and_write_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join(".build.manifest.json");
        fs::write(
            &manifest,
            r#"{"contract_version":1,"kind":"obs-job-manifest","project":"home:x","package":"demo","repository":"standard","arch":"x86_64","hostarch":"x86_64","file":"demo.spec","srcmd5":"abc","verdict_file":".build.verdict.json","lint_file":".build.rpmcrab.json","fallback":"stock-argv"}"#,
        )
        .unwrap();
        let mut test_env = env(dir.path());
        test_env.vars.insert(
            "BUILDCRAB_MANIFEST".to_owned(),
            manifest.to_str().unwrap().to_owned(),
        );
        test_env.vars.insert(
            "BUILDCRAB_VERDICT".to_owned(),
            dir.path()
                .join(".build.verdict.json")
                .to_str()
                .unwrap()
                .to_owned(),
        );
        test_env.vars.insert(
            "BUILDCRAB_RPMCRAB_JSON".to_owned(),
            dir.path()
                .join(".build.rpmcrab.json")
                .to_str()
                .unwrap()
                .to_owned(),
        );
        // Manifest and environment agree: paths resolve.
        let records = typed_records(&test_env).unwrap();
        assert_eq!(
            records.verdict.as_deref(),
            Some(dir.path().join(".build.verdict.json").as_path())
        );
        // A disagreeing environment path refuses.
        let mut disagreeing = env(dir.path());
        disagreeing.vars.clone_from(&test_env.vars);
        disagreeing.vars.insert(
            "BUILDCRAB_VERDICT".to_owned(),
            dir.path().join("other.json").to_str().unwrap().to_owned(),
        );
        assert!(typed_records(&disagreeing).is_err());
        // An init refusal still writes the verdict record,
        // and never copies a previous job's rpmcrab
        // document out of a reused root.
        let root = dir.path().join("root");
        let stale_other = root.join(TOPDIR).join("OTHER");
        fs::create_dir_all(&stale_other).unwrap();
        fs::write(
            stale_other.join("rpmcrab.json"),
            "{\"program\":\"stale\"}\n",
        )
        .unwrap();
        let args: Vec<String> = [
            "--root",
            root.to_str().unwrap(),
            "--arch",
            "x86_64",
            "absent.spec",
        ]
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect();
        let code = run_with_env(&args, &registry().unwrap(), &test_env);
        assert_eq!(code, 1);
        let verdict: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".build.verdict.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(verdict["outcome"], "failure", "{verdict}");
        assert_eq!(verdict["contract_version"], 1, "{verdict}");
        assert!(
            !dir.path().join(".build.rpmcrab.json").exists(),
            "init refusal copied a stale rpmcrab document"
        );
        // The staged rpmcrab document copies to the named
        // path; a symlinked target refuses.
        let other = root.join(TOPDIR).join("OTHER");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("rpmcrab.json"), "{\"program\":\"rpmcrab\"}\n").unwrap();
        copy_typed_rpmcrab(&records, &root).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join(".build.rpmcrab.json")).unwrap(),
            "{\"program\":\"rpmcrab\"}\n"
        );
        #[cfg(unix)]
        {
            let target = dir.path().join(".build.rpmcrab.json");
            fs::remove_file(&target).unwrap();
            std::os::unix::fs::symlink(dir.path().join("elsewhere"), &target).unwrap();
            assert!(copy_typed_rpmcrab(&records, &root).is_err());
            assert!(!dir.path().join("elsewhere").exists());
            // A hardlinked staged document copies nothing
            // from its other name outside the root.
            fs::remove_file(&target).unwrap();
            fs::remove_file(other.join("rpmcrab.json")).unwrap();
            let outside_doc = dir.path().join("outside-rpmcrab.json");
            fs::write(&outside_doc, "{\"program\":\"outside\"}\n").unwrap();
            fs::hard_link(&outside_doc, other.join("rpmcrab.json")).unwrap();
            assert!(copy_typed_rpmcrab(&records, &root).is_err());
            assert!(!target.exists());
            // A symlinked OTHER directory copies nothing
            // from outside the root through a plain
            // final file there.
            fs::remove_dir_all(&other).unwrap();
            let outside = dir.path().join("outside-other");
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join("rpmcrab.json"), "{\"program\":\"outside\"}\n").unwrap();
            std::os::unix::fs::symlink(&outside, &other).unwrap();
            assert!(copy_typed_rpmcrab(&records, &root).is_err());
            assert!(!target.exists());
        }
        // A broken manifest refuses before the root is
        // touched, and the refusal verdict still lands
        // at the worker-named verdict path; the broken
        // manifest itself is never overwritten.
        fs::write(&manifest, "not json\n").unwrap();
        let verdict_path = dir.path().join(".build.verdict.json");
        fs::remove_file(&verdict_path).unwrap();
        let code = run_with_env(&args, &registry().unwrap(), &test_env);
        assert_eq!(code, 1);
        let verdict: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&verdict_path).unwrap()).unwrap();
        assert_eq!(verdict["outcome"], "failure", "{verdict}");
        assert_eq!(fs::read_to_string(&manifest).unwrap(), "not json\n");
    }

    #[test]
    fn parse_and_env_refusals_replace_stale_typed_verdict() {
        // A previous job's success at the worker-named
        // verdict path must not survive an argv parse
        // refusal or an environment validation refusal;
        // help is not a build outcome and leaves it.
        let dir = tempfile::tempdir().unwrap();
        let verdict_path = dir.path().join("verdict.json");
        let stale = "{\"outcome\":\"success\"}\n";
        let mut test_env = env(dir.path());
        test_env.vars.insert(
            "BUILDCRAB_VERDICT".to_owned(),
            verdict_path.to_str().unwrap().to_owned(),
        );
        fs::write(&verdict_path, stale).unwrap();
        let code = run_with_env(
            &["--no-such-flag".to_owned()],
            &registry().unwrap(),
            &test_env,
        );
        assert_eq!(code, 1);
        let verdict: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&verdict_path).unwrap()).unwrap();
        assert_eq!(verdict["outcome"], "failure", "{verdict}");
        fs::write(&verdict_path, stale).unwrap();
        test_env
            .vars
            .insert("BUILD_RPMS".to_owned(), "1".to_owned());
        let code = run_with_env(&["demo.spec".to_owned()], &registry().unwrap(), &test_env);
        assert_eq!(code, 1);
        let verdict: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&verdict_path).unwrap()).unwrap();
        assert_eq!(verdict["outcome"], "failure", "{verdict}");
        fs::write(&verdict_path, stale).unwrap();
        test_env.vars.remove("BUILD_RPMS");
        let code = run_with_env(&["--help".to_owned()], &registry().unwrap(), &test_env);
        assert_eq!(code, 0);
        assert_eq!(fs::read_to_string(&verdict_path).unwrap(), stale);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_refuses_symlinked_parent_and_hardlink_special_bits() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir_all(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let error = atomic_write_no_symlink(&link.join("file"), b"x").unwrap_err();
        assert!(error.contains("symlinked"), "{error}");
        assert!(!real.join("file").exists());
        // The typed verdict resolves a symlinked worker
        // directory instead: a stale verdict must not
        // survive under it. The rpmcrab copy refuses
        // the same shape at either end.
        let records = TypedRecords {
            verdict: Some(link.join("verdict.json")),
            rpmcrab: Some(link.join("rpmcrab.json")),
        };
        write_typed_refusal(&records, "refusing");
        let verdict: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(real.join("verdict.json")).unwrap()).unwrap();
        assert_eq!(verdict["outcome"], "failure", "{verdict}");
        let root = dir.path().join("copy-root");
        let other = root.join(TOPDIR).join("OTHER");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("rpmcrab.json"), "{\"program\":\"rpmcrab\"}\n").unwrap();
        assert!(copy_typed_rpmcrab(&records, &root).is_err());
        assert!(!real.join("rpmcrab.json").exists());
        // A hard-linked artifact carrying setuid refuses
        // instead of stripping the shared inode.
        use std::os::unix::fs::PermissionsExt as _;
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let artifact = root.join("demo.rpm");
        fs::write(&artifact, b"artifact").unwrap();
        fs::hard_link(&artifact, dir.path().join("outside.rpm")).unwrap();
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o4755)).unwrap();
        let error =
            verify_plain_file_relative(&root, Path::new("demo.rpm"), Some(8), None).unwrap_err();
        assert!(error.contains("hard-linked"), "{error}");
        assert_eq!(
            fs::metadata(&artifact).unwrap().permissions().mode() & 0o7000,
            0o4000
        );
    }

    #[cfg(unix)]
    #[test]
    fn physical_store_resolves_final_symlink_and_merge_refuses_temp_in_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let inside = root.join("cache.tar");
        fs::write(&inside, "cache").unwrap();
        let link = dir.path().join("link.tar");
        std::os::unix::fs::symlink(&inside, &link).unwrap();
        assert_eq!(
            physical_path_fallback(&link),
            fs::canonicalize(&inside).unwrap()
        );
        // A merge whose temporary directory lands inside
        // the judged root refuses (root "/" contains
        // every temporary directory).
        let a = dir.path().join("a");
        fs::create_dir_all(&a).unwrap();
        fs::write(a.join("demo.rpm"), "a").unwrap();
        let error = merge_oldpackages(&[a], false, Path::new("/")).unwrap_err();
        assert!(error.contains("inside the build root"), "{error}");
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn stage_flat_case_folded_destinations_collide() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        write_artifact(&root, "usr/src/packages/BUILD/demo.deb");
        write_artifact(&root, "usr/src/packages/BUILD/other/demo.DEB");
        let verdict = verdict_with_artifacts(&[
            ("deb", "usr/src/packages/BUILD/demo.deb"),
            ("deb", "usr/src/packages/BUILD/other/demo.DEB"),
        ]);
        let mut chown = Vec::new();
        let error = stage_artifacts(&root, &verdict, &mut chown).unwrap_err();
        assert!(error.contains("collide"), "{error}");
    }

    #[test]
    fn stage_rows_collide_across_suffix_and_flat() {
        // A suffix-row destination and a flat-row
        // destination are one collection file; staging
        // both refuses instead of overwriting.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        write_artifact(&root, "home/abuild/rpmbuild/DEBS/demo.deb");
        write_artifact(&root, "usr/src/packages/BUILD/demo.deb");
        let verdict = verdict_with_artifacts(&[
            ("rpm", "home/abuild/rpmbuild/DEBS/demo.deb"),
            ("deb", "usr/src/packages/BUILD/demo.deb"),
        ]);
        let mut chown = Vec::new();
        let error = stage_artifacts(&root, &verdict, &mut chown).unwrap_err();
        assert!(error.contains("collide"), "{error}");
    }

    fn env(cwd: &Path) -> Env {
        Env {
            vars: BTreeMap::new(),
            invalid: Vec::new(),
            cwd: cwd.to_owned(),
            scan_scope: ScanScope::Subtree(std::process::id()),
        }
    }

    fn parse_ok(args: &[&str]) -> ObsArgs {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        parse(&args, &env(Path::new("/tmp"))).unwrap()
    }

    fn parse_err(args: &[&str]) -> ParseExit {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        parse(&args, &env(Path::new("/tmp"))).unwrap_err()
    }

    #[test]
    fn parser_accepts_obs_spellings() {
        let parsed = parse_ok(&[
            "-root=/r",
            "--arch",
            "x86_64:i586",
            "-jobs=4",
            "--define",
            "foo bar",
            "-X",
            "extra1 extra2",
            "--noinit",
            "--no-init",
            "demo.spec",
        ]);
        assert_eq!(parsed.root.as_deref(), Some("/r"));
        assert_eq!(parsed.arch.as_deref(), Some("x86_64:i586"));
        assert_eq!(parsed.jobs, Some(4));
        assert_eq!(parsed.defines, ["foo bar"]);
        assert_eq!(parsed.extra_packs, ["extra1", "extra2"]);
        assert_eq!(parsed.no_init, 2);
        assert_eq!(parsed.recipes, ["demo.spec"]);
        // Baselibs forms are one stock setting: last flag wins.
        assert_eq!(
            parse_ok(&["--baselibs", "--baselibs-internal", "demo.spec"]).baselibs,
            Some("baselibs-internal")
        );
        assert_eq!(
            parse_ok(&["--baselibs-internal", "--baselibs", "demo.spec"]).baselibs,
            Some("baselibs")
        );
    }

    #[test]
    fn parser_quirks_exit_1_with_obs_messages() {
        assert_eq!(parse_err(&["--bogus"]).message, "Unknown option. Exit.");
        assert_eq!(parse_err(&["--root"]).message, "--root needs an agrument");
        // A value starting with `-` is not taken as the argument.
        assert_eq!(
            parse_err(&["--root", "--clean"]).message,
            "--root needs an agrument"
        );
        assert_eq!(
            parse_err(&["--clean=yes"]).message,
            "--clean does not take an argument"
        );
        assert_eq!(parse_err(&["---root", "/r"]).code, 1);
        assert_eq!(
            parse_err(&["--uid", "root"]).message,
            "--uid argument must be uid:gid"
        );
    }

    #[test]
    fn refused_flags_name_the_flag() {
        for args in [
            vec!["--vm-type=kvm"],
            vec!["--vm-type=podman:privileged"],
            vec!["--kvm"],
            vec!["--shell"],
            vec!["--shell-cmd", "id"],
            vec!["--repo", "https://example.invalid/repo"],
            vec!["--rpms", "/rpms"],
            vec!["--obs", "https://example.invalid"],
            vec!["--verify"],
            vec!["--nosignature"],
            vec!["--icecream", "2"],
            vec!["--ccache"],
            vec!["--ccache=ccache"],
            vec!["--ccache-type=ccache"],
            vec!["--sccache-uri", "https://example.invalid/cache"],
            vec!["--rsync-src", "/src"],
        ] {
            let exit = parse_err(&args);
            assert_eq!(exit.code, 1, "{args:?}");
            assert!(
                exit.message.contains(args[0].split('=').next().unwrap()),
                "{args:?}: {}",
                exit.message
            );
        }
    }

    #[test]
    fn signdummy_is_the_stock_stub_not_signing() {
        // bs_worker passes --signdummy for product builds:
        // the flag parses as the dummy-sign stub request,
        // takes no argument, and beside a lifecycle verb it
        // refuses like every other build flag instead of
        // being dropped.
        let parsed = parse_ok(&["--signdummy", "demo.productcompose"]);
        assert!(parsed.signdummy);
        assert!(!parse_ok(&["demo.spec"]).signdummy);
        assert_eq!(
            parse_err(&["--signdummy=yes", "demo.spec"]).message,
            "--signdummy does not take an argument"
        );
        let exit = parse_err(&["--wipe", "--signdummy"]);
        assert!(exit.message.contains("--signdummy"), "{}", exit.message);
    }

    #[test]
    fn kiwi_parameter_scheduler_sequence_parses_verbatim() {
        // The scheduler passes each kiwi-ng parameter as
        // its own --kiwi-parameter value, dash-prefixed
        // values included; the adapter takes the next
        // token verbatim for this flag alone.
        let parsed = parse_ok(&[
            "image.kiwi",
            "--kiwi-parameter",
            "--ignore-repos",
            "--kiwi-parameter",
            "--add-repo",
            "--kiwi-parameter",
            "dir:///./repos/buildcrab:/stage2-kiwi/standard",
            "--kiwi-parameter",
            "--add-repotype",
            "--kiwi-parameter",
            "rpm-md",
            "--kiwi-parameter",
            "--add-repoprio",
            "--kiwi-parameter",
            "1",
        ]);
        assert_eq!(parsed.recipes, ["image.kiwi"]);
        assert_eq!(
            parsed.kiwi_parameters,
            [
                "--ignore-repos",
                "--add-repo",
                "dir:///./repos/buildcrab:/stage2-kiwi/standard",
                "--add-repotype",
                "rpm-md",
                "--add-repoprio",
                "1",
            ]
        );
        // The = spelling carries the same value.
        let parsed = parse_ok(&["--kiwi-parameter=--ignore-repos", "image.kiwi"]);
        assert_eq!(parsed.recipes, ["image.kiwi"]);
        assert_eq!(parsed.kiwi_parameters, ["--ignore-repos"]);
        // A lifecycle verb beside the flag refuses naming it.
        assert!(
            parse_err(&["--wipe", "--kiwi-parameter", "--ignore-repos"])
                .message
                .contains("--kiwi-parameter")
        );
        // A missing value refuses naming the flag.
        assert!(
            parse_err(&["image.kiwi", "--kiwi-parameter"])
                .message
                .contains("--kiwi-parameter")
        );
    }

    #[test]
    fn kiwi_parameter_wiring_reaches_the_build() {
        // The scheduler sequence beside a kiwi recipe is
        // modelled, so the build never refuses on
        // the flag; beside a spec recipe it refuses
        // naming the flag before the root is adopted.
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        fs::write(
            sources.join("image.kiwi"),
            "<?xml version=\"1.0\"?>\n<image name=\"demo\" schemaversion=\"7.4\">\
             <preferences><type image=\"oem\" filesystem=\"ext4\"/></preferences>\
             <repository type=\"rpm-md\"><source path=\"obsrepositories:/\"/></repository>\
             <packages type=\"image\"><package name=\"bash\"/></packages></image>\n",
        )
        .unwrap();
        fs::write(
            sources.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\n",
        )
        .unwrap();
        let dist = dir.path().join(".build.config");
        fs::write(
            &dist,
            "Type: kiwi\nMacros:\n%suse_version 1699\n%is_opensuse 1\n\
             %_vendor suse\n:Macros\n",
        )
        .unwrap();
        let parameters = [
            "--kiwi-parameter",
            "--ignore-repos",
            "--kiwi-parameter",
            "--add-repo",
            "--kiwi-parameter",
            "dir:///./repos/buildcrab:/stage2-kiwi/standard",
            "--kiwi-parameter",
            "--add-repotype",
            "--kiwi-parameter",
            "rpm-md",
            "--kiwi-parameter",
            "--add-repoprio",
            "--kiwi-parameter",
            "1",
        ];
        let root = dir.path().join("root");
        let image = sources.join("image.kiwi");
        let mut args = vec![
            "--root",
            root.to_str().unwrap(),
            "--dist",
            dist.to_str().unwrap(),
            "--arch",
            "ppc64le",
            image.to_str().unwrap(),
        ];
        args.extend(parameters);
        assert_eq!(run_args(&args, dir.path()), 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("mode engine-root"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
        assert!(log.contains("backend kiwi"), "{log}");
        assert!(!log.contains("--kiwi-parameter is not supported"), "{log}");
        assert!(!log.contains("only supported for the kiwi"), "{log}");

        // An unmodelled parameter refuses by name.
        let root = dir.path().join("root-profile");
        let args = [
            "--root",
            root.to_str().unwrap(),
            "--dist",
            dist.to_str().unwrap(),
            "--arch",
            "x86_64",
            image.to_str().unwrap(),
            "--kiwi-parameter",
            "--profile",
        ];
        assert_eq!(run_args(&args, dir.path()), 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("--profile"), "{log}");
        assert!(!root.join(ENGINE_MARKER).exists(), "{log}");

        // Beside a spec recipe the flag refuses naming it.
        let root = dir.path().join("root-spec");
        let spec = sources.join("demo.spec");
        let mut args = vec![
            "--root",
            root.to_str().unwrap(),
            "--arch",
            "x86_64",
            spec.to_str().unwrap(),
        ];
        args.extend(parameters);
        assert_eq!(run_args(&args, dir.path()), 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(
            log.contains("--kiwi-parameter is only supported for the kiwi"),
            "{log}"
        );
        assert!(!root.join(ENGINE_MARKER).exists(), "{log}");
    }

    #[test]
    fn bare_ccache_with_sccache_type_is_the_bs_worker_spelling() {
        let parsed = parse_ok(&[
            "--ccache",
            "--ccache-create-archive",
            "--ccache-type=sccache",
            "demo.spec",
        ]);
        assert!(parsed.sccache);
        assert!(parsed.sccache_create_archive);
        // Bare --ccache alone is the ccache default: refused.
        assert!(
            parse_err(&["--ccache", "demo.spec"])
                .message
                .contains("--ccache")
        );
    }

    #[test]
    fn inert_vm_plumbing_is_ignored_and_recorded() {
        let parsed = parse_ok(&[
            "--vm-type=podman",
            "--vm-disk",
            "/disk",
            "--vm-kernel=/kernel",
            "--cachedir",
            "/cache",
            "--verbose",
            "vm",
            "--verbose",
            "bogus",
            "demo.spec",
        ]);
        assert_eq!(
            parsed.ignored,
            [
                "--vm-type=podman",
                "--vm-disk",
                "--vm-kernel",
                "--cachedir",
                "--verbose vm"
            ]
        );
        assert_eq!(parsed.warnings, ["WARNING: unknown verbose option"]);
    }

    #[test]
    fn vm_sizes_map_to_limits() {
        let parsed = parse_ok(&[
            "--vm-memory",
            "2048",
            "--vm-disk-size=1024",
            "--vm-swap-size",
            "512",
        ]);
        assert_eq!(parsed.memory_bytes, Some(2048 * 1024 * 1024));
        assert_eq!(parsed.disk_bytes().unwrap(), Some(1536 * 1024 * 1024));
    }

    #[test]
    fn exit_mapping_is_pure() {
        let manifest = ArtifactManifest::new(
            vec![
                ArtifactRef::new("rpm", "RPMS/x86_64/demo-1-1.x86_64.rpm")
                    .unwrap()
                    .with_size_bytes(3)
                    .with_sha256("0".repeat(64))
                    .unwrap(),
            ],
            true,
        )
        .unwrap();
        let stages = [Stage::Init, Stage::Build, Stage::Artifacts]
            .into_iter()
            .map(|stage| StageResult::succeeded(stage, std::time::Duration::ZERO))
            .collect();
        let success = Verdict::success(
            "0.1.0",
            Some("rpm".to_owned()),
            manifest,
            stages,
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(exit_code(&success, None), 0);
        let unchanged = success.clone().with_unchanged(true).unwrap();
        assert_eq!(
            exit_code(
                &unchanged,
                Some("Building demo for project home:x repository standard srcmd5 abc")
            ),
            2
        );
        assert_eq!(exit_code(&unchanged, Some("manual rebuild")), 0);
        assert_eq!(exit_code(&unchanged, None), 0);
        let failure = Verdict::failure(
            "0.1.0",
            None,
            Stage::Init,
            ErrorKind::Engine,
            "engine failure",
            ArtifactManifest::empty_incomplete(),
            Vec::new(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(exit_code(&failure, None), 1);
        let genbuildreqs = Verdict::failure(
            "0.1.0",
            None,
            Stage::Build,
            ErrorKind::GeneratedBuildRequires,
            "generated build-requires not satisfied",
            ArtifactManifest::empty_incomplete(),
            Vec::new(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(exit_code(&genbuildreqs, None), 9);
        assert_eq!(
            exit_code(&failure.clone().with_retry(RetryHint::Retry).unwrap(), None),
            3
        );
        assert_eq!(
            exit_code(
                &failure.with_retry(RetryHint::RetryOtherHost).unwrap(),
                None
            ),
            4
        );
    }

    #[test]
    fn rpmlist_maps_flags_and_refuses_urls() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("gcc.rpm");
        fs::write(&pkg, b"rpm").unwrap();
        let list = dir.path().join("rpmlist");
        fs::write(
            &list,
            format!(
                "preinstall: filesystem\nrunscripts: gcc\nnoinstall: \ninstallonly: \nfilesystem {}\ngcc {}\nsysroot: glibc {}\n",
                pkg.display(),
                pkg.display(),
                pkg.display()
            ),
        )
        .unwrap();
        let parsed = parse_rpmlist(&list, &env(dir.path())).unwrap();
        let deps: Vec<_> = parsed.dependencies.iter().collect();
        assert_eq!(deps.len(), 3);
        assert!(
            deps.iter()
                .find(|dep| dep.name() == "filesystem")
                .unwrap()
                .is_preinstall()
        );
        assert!(
            deps.iter()
                .find(|dep| dep.name() == "gcc")
                .unwrap()
                .is_runscripts()
        );
        assert!(
            deps.iter()
                .find(|dep| dep.name() == "glibc")
                .unwrap()
                .is_sysroot()
        );

        fs::write(&list, "gcc https://example.invalid/gcc.rpm\n").unwrap();
        assert!(
            parse_rpmlist(&list, &env(dir.path()))
                .unwrap_err()
                .contains("never fetches")
        );
        fs::write(&list, "bogus: gcc\n").unwrap();
        assert!(
            parse_rpmlist(&list, &env(dir.path()))
                .unwrap_err()
                .contains("unsupported rpmlist tag")
        );
        fs::write(&list, "vminstall: kernel\n").unwrap();
        let parsed = parse_rpmlist(&list, &env(dir.path())).unwrap();
        assert!(parsed.dependencies.iter().next().unwrap().is_vminstall());
    }

    #[test]
    fn utc_date_matches_date_command_shape() {
        // A Saturday evening, 22:44:46 UTC.
        assert_eq!(utc_date(1_797_720_286), "Sat Dec 19 22:44:46 UTC 2026");
        assert_eq!(utc_date(0), "Thu Jan  1 00:00:00 UTC 1970");
    }

    #[test]
    fn build_produces_layout_log_and_statistics() {
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        fs::write(
            sources.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n%description\ndemo\n",
        )
        .unwrap();
        let dist = dir.path().join("example.conf");
        fs::write(&dist, "Release: 1.1\nMacros:\n%dist .example\n:Macros\n").unwrap();
        let root = dir.path().join("root");
        let args: Vec<String> = [
            "--root",
            root.to_str().unwrap(),
            "--dist",
            dist.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--statistics",
            "--vm-type=podman",
            "--cachedir",
            "/cache",
            "--reason",
            "Building demo for project home:x repository standard srcmd5 abc",
            sources.join("demo.spec").to_str().unwrap(),
        ]
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect();
        let code = run_with_env(&args, &registry().unwrap(), &env(dir.path()));
        assert_eq!(code, 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        // The log names the physical root (macOS tempdirs sit
        // behind a /var symlink).
        let physical = root.canonicalize().unwrap();
        assert!(
            log.contains(&format!("Using BUILD_ROOT={}", physical.display())),
            "{log}"
        );
        assert!(log.contains("Using BUILD_ARCH=x86_64"), "{log}");
        assert!(log.contains("started \"build demo.spec\" at "), "{log}");
        assert!(log.contains("ignoring --vm-type=podman"), "{log}");
        assert!(log.contains("ignoring --cachedir"), "{log}");
        assert!(
            log.contains("----- building demo.spec (user abuild)"),
            "{log}"
        );
        assert!(log.contains("failed \"build demo.spec\" at "), "{log}");
        assert!(log.contains("mode engine-root"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
        assert!(!log.contains("overlaps build root"), "{log}");
        assert!(!log.contains("finished \"build demo.spec\""), "{log}");
        assert!(log.lines().all(|line| line.starts_with('[')), "{log}");
        let link = root.join(".build.packages");
        assert_eq!(fs::read_link(&link).unwrap(), Path::new(TOPDIR));
        for dir_name in [
            "BUILD",
            "SOURCES",
            "SPECS",
            "SRPMS",
            "BUILDROOT",
            "OTHER",
            "RPMS/noarch",
        ] {
            assert!(root.join(TOPDIR).join(dir_name).is_dir(), "{dir_name}");
        }
        let statistics = fs::read_to_string(root.join(TOPDIR).join("OTHER/_statistics")).unwrap();
        let keys: Vec<&str> = statistics
            .lines()
            .map(|line| line.split(':').next().unwrap())
            .collect();
        // Only measured times are written; unmeasured stages are
        // omitted, never fabricated as zero.
        assert!(keys.contains(&"TIME_total"), "{keys:?}");
        for fabricated in [
            "TIME_rpmlint",
            "TIME_buildcmp",
            "TIME_deltarpms",
            "TIME_cpusteal",
        ] {
            assert!(!keys.contains(&fabricated), "{keys:?}");
        }
        assert_eq!(
            keys.iter().filter(|key| **key == "TIME_total").count(),
            1,
            "{keys:?}"
        );
        assert!(root.join(".buildenv").is_file());
        assert!(root.join(ENGINE_MARKER).is_file());

        // Wipe removes a marked root and refuses afterwards.
        // Non-Linux cannot verify tied processes and refuses,
        // leaving the marked root in place.
        let wipe_args: Vec<String> = ["--wipe", "--root", root.to_str().unwrap()]
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect();
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                run_with_env(&wipe_args, &registry().unwrap(), &env(dir.path())),
                0
            );
            assert!(!root.exists());
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(
                run_with_env(&wipe_args, &registry().unwrap(), &env(dir.path())),
                1
            );
            assert!(root.exists());
        }
        assert_eq!(
            run_with_env(&wipe_args, &registry().unwrap(), &env(dir.path())),
            1
        );
    }

    #[test]
    fn parse_refusal_never_touches_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let args: Vec<String> = ["--root", root.to_str().unwrap(), "--shell", "demo.spec"]
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect();
        assert_eq!(
            run_with_env(&args, &registry().unwrap(), &env(dir.path())),
            1
        );
        assert!(!root.exists());
    }

    #[test]
    fn help_exits_zero_without_root() {
        let dir = tempfile::tempdir().unwrap();
        let args = vec!["--help".to_owned()];
        assert_eq!(
            run_with_env(&args, &registry().unwrap(), &env(dir.path())),
            0
        );
    }

    #[test]
    fn help_lists_modelled_flags_and_reserved_tokens() {
        let text = help_text(&env(Path::new("/tmp")));
        for flag in [
            "--configdir",
            "--hostarch",
            "--uid",
            "--release",
            "--buildflavor",
            "--obs-package",
            "--disturl",
            "--incarnation",
            "--buildtime",
            "--vcs",
            "--reason",
            "--jobs",
            "--threads",
            "--define",
            "--with",
            "--without",
            "--extra-packs",
            "--target",
            "--stage",
            "--buildtool-opt",
            "--debuginfo",
            "--baselibs",
            "--checks",
            "--sccache",
            "--ccache-type",
            "--sccache-uri",
            "--sccache-archive",
            "--ccache-create-archive",
            "--oldpackages",
            "--repos-directory",
            "--kiwi-parameter",
            "--copy-sources-asis",
            "--linksources",
            "--signdummy",
            "--verbose",
            "--vm-type",
            "--vm-memory",
            "--vm-disk-size",
            "--vm-swap-size",
            "--no-timestamps",
            "--containers-directory",
            "--useusedforbuild",
            "--lint",
            "--vm-options",
            "--vm-filesystem",
            "--vm-mount-options",
            "--vm-clean",
            "--ccache-archive",
            "--pkg-ccache",
            "--skip-bundle",
            "--rpm-build-in-place",
            "--rpm-build-in-place-noprep",
            "--rpm-recipe-in-subdir",
            "--rpm-noprep",
        ] {
            assert!(text.contains(flag), "help omits {flag}");
        }
        assert!(text.contains("`info` or `run`"), "{text}");
        assert!(text.contains("-- run"), "{text}");
        assert!(text.contains("last value wins"), "{text}");
        for alias in ["--noinit", "--host-arch", "(alias --debug)"] {
            assert!(text.contains(alias), "help omits alias {alias}");
        }
    }

    #[test]
    fn double_dash_ends_option_parsing() {
        // A recipe literally named like a reserved JSON token
        // or a flag is reachable after `--`, stock GetOptions
        // style; flags before it still parse.
        let parsed = parse_ok(&["--root", "/r", "--arch=x86_64", "--", "run"]);
        assert_eq!(parsed.root.as_deref(), Some("/r"));
        assert_eq!(parsed.recipes, ["run"]);
        assert_eq!(parse_ok(&["--", "info"]).recipes, ["info"]);
        assert_eq!(parse_ok(&["--", "--help"]).recipes, ["--help"]);
        // Duplicate scalar flags are stock GetOptions
        // last-wins, pinned here beside the help text.
        assert_eq!(
            parse_ok(&["--arch=x86_64", "--arch=aarch64", "demo.spec"])
                .arch
                .as_deref(),
            Some("aarch64")
        );
    }

    #[test]
    fn oversized_rpmlist_refuses_naming_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("rpmlist");
        // Literal size, not MAX_RPMLIST_BYTES: a fixture
        // derived from the constant would shrink with it
        // and stop pinning the cap value.
        fs::write(&list, "x".repeat(16 * 1024 * 1024 + 1)).unwrap();
        let error = parse_rpmlist(&list, &env(dir.path())).unwrap_err();
        assert!(error.contains("rpmlist"), "{error}");
        assert!(error.contains("byte cap"), "{error}");
    }

    #[test]
    fn rpmlist_at_the_cap_is_read_not_cap_refused() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("rpmlist");
        // A comment line padded to exactly the literal
        // cap: read whole and parsed, so a cap shrunk
        // below 16 MiB refuses here instead of passing.
        let mut text = "#".to_owned();
        text.push_str(&" ".repeat(16 * 1024 * 1024 - 1));
        fs::write(&list, text).unwrap();
        let parsed = parse_rpmlist(&list, &env(dir.path())).unwrap();
        assert!(parsed.dependencies.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn capped_read_refuses_a_fifo_without_blocking() {
        // Regular files only, deliberately: a FIFO caller
        // file refuses naming it instead of blocking on
        // open or streaming unbounded input.
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("rpmlist");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let error = read_bytes_capped(&fifo, MAX_RPMLIST_BYTES, "rpmlist").unwrap_err();
        assert!(error.contains("not a regular file"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn collect_paths_names_an_unreadable_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("file"), "x").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        // A privileged runner reads through mode 000; the
        // refusal shape is only observable unprivileged.
        if fs::read_dir(&locked).is_ok() {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let mut out = Vec::new();
        let error = collect_paths(dir.path(), &mut out).unwrap_err();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(error.contains("locked"), "{error}");
    }

    #[test]
    fn directory_recipe_must_be_unambiguous() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.spec"), "Name: a\n").unwrap();
        fs::write(dir.path().join("b.spec"), "Name: b\n").unwrap();
        let args = parse_ok(&[]);
        let error = resolve_recipe(&args, &env(dir.path())).unwrap_err();
        assert!(error.contains("ambiguous"), "{error}");
    }

    #[test]
    fn directory_overlay_recipe_wins_over_debian_control() {
        // Stock directory expansion picks `debian.control`
        // before `debian/control` when no `.dsc` is present:
        // a tree carrying both the `debian/` tree and the
        // overlay builds with the overlay recipe instead of
        // refusing the directory as ambiguous.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("debian")).unwrap();
        fs::write(dir.path().join("debian/control"), "Source: tree\n").unwrap();
        fs::write(dir.path().join("debian.control"), "Source: overlay\n").unwrap();
        fs::write(
            dir.path().join("debian.changelog"),
            "demo (1) unstable; urgency=low\n",
        )
        .unwrap();
        let args = parse_ok(&[]);
        let recipe = resolve_recipe(&args, &env(dir.path())).unwrap();
        assert_eq!(recipe.build_type, BuildType::Dsc);
        assert_eq!(recipe.relative, PathBuf::from("debian.control"));
        assert_eq!(recipe.file_name, "debian.control");
        assert_eq!(recipe.sources, dir.path());
    }

    #[test]
    fn directory_dsc_wins_over_overlay_and_control() {
        // Stock directory expansion tries `*.dsc` first; the
        // overlay and the tree control are only fallbacks
        // when no `.dsc` is present.
        for overlay in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join("debian")).unwrap();
            fs::write(dir.path().join("debian/control"), "Source: tree\n").unwrap();
            if overlay {
                fs::write(dir.path().join("debian.control"), "Source: overlay\n").unwrap();
            }
            fs::write(dir.path().join("demo.dsc"), "Source: demo\n").unwrap();
            let args = parse_ok(&[]);
            let recipe = resolve_recipe(&args, &env(dir.path())).unwrap();
            assert_eq!(recipe.build_type, BuildType::Dsc);
            assert_eq!(recipe.relative, PathBuf::from("demo.dsc"));
            assert_eq!(recipe.sources, dir.path());
        }
        // The debtransform shape: overlay beside the `.dsc`
        // with no tree at all also picks the `.dsc`.
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("debian.control"), "Source: overlay\n").unwrap();
        fs::write(dir.path().join("demo.dsc"), "Source: demo\n").unwrap();
        let args = parse_ok(&[]);
        let recipe = resolve_recipe(&args, &env(dir.path())).unwrap();
        assert_eq!(recipe.relative, PathBuf::from("demo.dsc"));
    }

    #[test]
    fn directory_hidden_recipes_are_not_candidates() {
        // Stock directory expansion globs "$f"/*$t with
        // dotglob off, so a leading-dot name is never a
        // recipe candidate for any type: a hidden .dsc
        // beside the overlay and tree does not win, and a
        // hidden recipe alone is no recipe.
        fn pick(files: &[&str]) -> Result<String, String> {
            let dir = tempfile::tempdir().unwrap();
            for file in files {
                let path = dir.path().join(file);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, "Source: demo\n").unwrap();
            }
            let args = parse_ok(&[]);
            resolve_recipe(&args, &env(dir.path())).map(|recipe| recipe.file_name)
        }
        for files in [
            vec![".hidden.dsc", "debian.control", "debian/control"],
            vec![".dsc", "debian.control", "debian/control"],
            vec![".hidden.spec", "debian.control", "debian/control"],
            vec![".hidden.kiwi", "debian.control", "debian/control"],
        ] {
            assert_eq!(pick(&files).unwrap(), "debian.control", "{files:?}");
        }
        assert_eq!(
            pick(&[".hidden.dsc", "debian/control"]).unwrap(),
            "debian/control"
        );
        for files in [
            vec![".hidden.dsc"],
            vec![".hidden.spec"],
            vec![".hidden.kiwi"],
        ] {
            let error = pick(&files).unwrap_err();
            assert!(error.contains("no recipe"), "{files:?}: {error}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn directory_scan_judges_raw_name_for_leading_dot() {
        // The leading-dot judgement is on the raw entry
        // name, not the `_service:`-stripped name: a
        // `_service:`-prefixed hidden `.dsc` does not start
        // with a dot, matches stock `*.dsc`, and wins over
        // the overlay and tree. A hidden name beside a
        // visible recipe of another type does not make the
        // directory ambiguous, and an explicit hidden
        // recipe path is not a directory scan.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("debian")).unwrap();
        fs::write(dir.path().join("debian/control"), "Source: tree\n").unwrap();
        fs::write(dir.path().join("debian.control"), "Source: overlay\n").unwrap();
        fs::write(
            dir.path().join("_service:obs_scm:.hidden.dsc"),
            "Source: hidden\n",
        )
        .unwrap();
        let args = parse_ok(&[]);
        let recipe = resolve_recipe(&args, &env(dir.path())).unwrap();
        assert_eq!(recipe.relative, PathBuf::from(".hidden.dsc"));

        for hidden in [".hidden.spec", ".hidden.kiwi", ".hidden.dsc"] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("demo.spec"), "Name: demo\n").unwrap();
            fs::write(dir.path().join(hidden), "hidden\n").unwrap();
            let args = parse_ok(&[]);
            let recipe = resolve_recipe(&args, &env(dir.path())).unwrap();
            assert_eq!(recipe.relative, PathBuf::from("demo.spec"), "{hidden}");
        }

        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".hidden.dsc"), "Source: hidden\n").unwrap();
        let args = parse_ok(&[".hidden.dsc"]);
        let recipe = resolve_recipe(&args, &env(dir.path())).unwrap();
        assert_eq!(recipe.relative, PathBuf::from(".hidden.dsc"));
    }

    #[test]
    fn directory_deb_precedence_stays_ambiguous_beyond_one_pick() {
        // Several `.dsc` files are several stock builds, and
        // a recipe of another type beside the deb shapes has
        // no claimed precedence: both stay ambiguous.
        for extra in ["other.dsc", "a.spec"] {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join("debian")).unwrap();
            fs::write(dir.path().join("debian/control"), "Source: tree\n").unwrap();
            fs::write(dir.path().join("debian.control"), "Source: overlay\n").unwrap();
            fs::write(dir.path().join("demo.dsc"), "Source: demo\n").unwrap();
            fs::write(dir.path().join(extra), "Source: other\n").unwrap();
            let args = parse_ok(&[]);
            let error = resolve_recipe(&args, &env(dir.path())).unwrap_err();
            assert!(error.contains("ambiguous"), "{extra}: {error}");
        }
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("debian")).unwrap();
        fs::write(dir.path().join("debian/control"), "Source: tree\n").unwrap();
        fs::write(dir.path().join("debian.control"), "Source: overlay\n").unwrap();
        fs::write(dir.path().join("a.spec"), "Name: a\n").unwrap();
        let args = parse_ok(&[]);
        let error = resolve_recipe(&args, &env(dir.path())).unwrap_err();
        assert!(error.contains("ambiguous"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn directory_service_prefixed_overlay_wins_but_duplicate_overlay_refuses() {
        // `_service:` names strip to the overlay spelling in
        // the source view, so a lone prefixed overlay takes
        // the same precedence; plain beside prefixed is two
        // overlay candidates and stays ambiguous.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("debian")).unwrap();
        fs::write(dir.path().join("debian/control"), "Source: tree\n").unwrap();
        fs::write(
            dir.path().join("_service:obs_scm:debian.control"),
            "Source: overlay\n",
        )
        .unwrap();
        let args = parse_ok(&[]);
        let recipe = resolve_recipe(&args, &env(dir.path())).unwrap();
        assert_eq!(recipe.relative, PathBuf::from("debian.control"));

        fs::write(dir.path().join("debian.control"), "Source: overlay\n").unwrap();
        let error = resolve_recipe(&args, &env(dir.path())).unwrap_err();
        assert!(error.contains("ambiguous"), "{error}");
    }

    fn run_args(args: &[&str], cwd: &Path) -> i32 {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        run_with_env(&args, &registry().unwrap(), &env(cwd))
    }

    fn marked_root(dir: &Path) -> PathBuf {
        let root = dir.join("root");
        fs::create_dir_all(root.join(".build")).unwrap();
        fs::write(root.join(ENGINE_MARKER), marker_content()).unwrap();
        root
    }

    fn write_recipe(dir: &Path) -> PathBuf {
        let sources = dir.join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("demo.spec");
        fs::write(&recipe, "Name: demo\nVersion: 1\nRelease: 1\n").unwrap();
        recipe
    }

    #[test]
    fn swap_and_disk_sizes_survive_either_order() {
        for args in [
            vec!["--vm-swap-size", "512", "--vm-disk-size", "1024"],
            vec!["--vm-disk-size", "1024", "--vm-swap-size", "512"],
        ] {
            let parsed = parse_ok(&args);
            assert_eq!(parsed.disk_bytes().unwrap(), Some(1536 * 1024 * 1024));
        }
        let parsed = parse_ok(&["--vm-swap-size", "512"]);
        assert_eq!(parsed.disk_bytes().unwrap(), Some(512 * 1024 * 1024));
    }

    #[cfg(unix)]
    #[test]
    fn planted_marker_with_writable_mode_is_not_engine_owned() {
        // Marker content is public: a planted marker (or a
        // group/world-writable .build holding one) must not
        // make the root engine-owned for --wipe/--kill or a
        // build. Ownership is the invoker identity plus a
        // mode nobody else can write through.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        assert!(marker_valid(&root));
        let marker = root.join(ENGINE_MARKER);
        for mode in [0o666, 0o620, 0o602] {
            fs::set_permissions(&marker, fs::Permissions::from_mode(mode)).unwrap();
            assert!(!marker_valid(&root), "marker mode {mode:o}");
            assert_eq!(root_state(&root).unwrap(), RootState::Unmarked);
        }
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(marker_valid(&root));
        for mode in [0o777, 0o775, 0o757] {
            fs::set_permissions(root.join(".build"), fs::Permissions::from_mode(mode)).unwrap();
            assert!(!marker_valid(&root), ".build mode {mode:o}");
        }
        fs::set_permissions(root.join(".build"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(marker_valid(&root));
        // Wrong owner refuses at the identity predicate
        // (chowning to another uid needs privilege).
        let euid = rustix::process::geteuid().as_raw();
        assert!(engine_owned_identity(euid, 0o644, euid));
        assert!(!engine_owned_identity(euid.wrapping_add(1), 0o644, euid));
        assert!(!engine_owned_identity(0, 0o755, euid.wrapping_add(1)));
        assert!(!engine_owned_identity(euid, 0o666, euid));
    }

    #[test]
    fn env_validation_names_bad_values() {
        let mut env = env(Path::new("/tmp"));
        env.invalid.push("BUILD_ROOT".to_owned());
        assert!(env.validate().unwrap_err().contains("BUILD_ROOT"));
        env.invalid.clear();
        env.vars.insert("BUILD_RPMS".to_owned(), "/rpms".to_owned());
        assert!(env.validate().unwrap_err().contains("BUILD_RPMS"));
        env.vars.remove("BUILD_RPMS");
        for (value, expected) in [
            ("false", false),
            ("0", false),
            ("no", false),
            ("true", true),
            ("1", true),
        ] {
            env.vars.insert("BUILD_DEBUG".to_owned(), value.to_owned());
            assert_eq!(env.build_debug().unwrap(), expected, "{value}");
            assert!(env.validate().is_ok(), "{value}");
        }
        env.vars
            .insert("BUILD_DEBUG".to_owned(), "maybe".to_owned());
        assert!(env.validate().unwrap_err().contains("BUILD_DEBUG"));
        env.vars.remove("BUILD_DEBUG");
        for (value, expected) in [
            ("", PayloadDirOrder::Stock),
            ("stock", PayloadDirOrder::Stock),
        ] {
            env.vars
                .insert("BUILDCRAB_PAYLOAD_DIR_ORDER".to_owned(), value.to_owned());
            assert_eq!(env.payload_dir_order().unwrap(), expected, "{value}");
            assert!(env.validate().is_ok(), "{value}");
        }
        env.vars.insert(
            "BUILDCRAB_PAYLOAD_DIR_ORDER".to_owned(),
            "reverse".to_owned(),
        );
        #[cfg(feature = "obs-harness")]
        {
            assert_eq!(env.payload_dir_order().unwrap(), PayloadDirOrder::Reverse);
            assert!(env.validate().is_ok());
        }
        #[cfg(not(feature = "obs-harness"))]
        assert!(
            env.validate()
                .unwrap_err()
                .contains("BUILDCRAB_PAYLOAD_DIR_ORDER"),
            "reverse must refuse in the default build"
        );
        env.vars.insert(
            "BUILDCRAB_PAYLOAD_DIR_ORDER".to_owned(),
            "shuffled".to_owned(),
        );
        assert!(
            env.validate()
                .unwrap_err()
                .contains("BUILDCRAB_PAYLOAD_DIR_ORDER")
        );
    }

    #[test]
    fn external_logfile_init_failure_never_reemits_previous_log() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let logfile = dir.path().join("build.log");
        fs::write(&logfile, "PREVIOUS_JOB_MARKER\n").unwrap();
        // Missing recipe.
        let code = run_args(
            &[
                "--root",
                root.to_str().unwrap(),
                "--logfile",
                logfile.to_str().unwrap(),
                "missing.spec",
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        let log = fs::read_to_string(&logfile).unwrap();
        assert!(!log.contains("PREVIOUS_JOB_MARKER"), "{log}");
        assert!(log.contains("missing.spec"), "{log}");
        // The refusal did not create the root or its layout.
        assert!(!root.exists());
        // Missing --dist with a real recipe.
        let recipe = write_recipe(dir.path());
        fs::write(&logfile, "PREVIOUS_JOB_MARKER\n").unwrap();
        let code = run_args(
            &[
                "--root",
                root.to_str().unwrap(),
                "--logfile",
                logfile.to_str().unwrap(),
                "--dist",
                "no-such-dist",
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        let log = fs::read_to_string(&logfile).unwrap();
        assert!(!log.contains("PREVIOUS_JOB_MARKER"), "{log}");
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn external_logfile_symlinked_parent_resolves_target_symlink_refuses() {
        // Through the CLI path: a caller-owned external
        // log whose immediate parent is a directory
        // symlink writes through the resolved parent,
        // like the caller directory creation that
        // accepted it; a symlinked log name itself
        // refuses (its target keeps the previous
        // content), because the CLI preserves the final
        // name for the non-regular target check instead
        // of resolving it away. Ownership follows the
        // physical path: a log named through a
        // symlinked parent inside the root that
        // resolves outside it is caller-owned external
        // and writes at the resolved location.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let real = dir.path().join("real-logs");
        fs::create_dir_all(&real).unwrap();
        let link = dir.path().join("logs");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let run = |logfile: &Path| {
            run_args(
                &[
                    "--root",
                    root.to_str().unwrap(),
                    "--logfile",
                    logfile.to_str().unwrap(),
                    "missing.spec",
                ],
                dir.path(),
            )
        };
        fs::write(real.join("build.log"), "PREVIOUS_JOB_MARKER\n").unwrap();
        assert_eq!(run(&link.join("build.log")), 1);
        let log = fs::read_to_string(real.join("build.log")).unwrap();
        assert!(!log.contains("PREVIOUS_JOB_MARKER"), "{log}");
        assert!(log.contains("missing.spec"), "{log}");
        assert!(!root.exists(), "init refusal creates no root");
        // The log name as a symlink refuses: its target
        // keeps the previous content and the link
        // stands, also through a symlinked parent.
        let target = dir.path().join("target.log");
        fs::write(&target, "PREVIOUS_JOB_MARKER\n").unwrap();
        let linked_log = real.join("linked.log");
        std::os::unix::fs::symlink(&target, &linked_log).unwrap();
        assert_eq!(run(&link.join("linked.log")), 1);
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "PREVIOUS_JOB_MARKER\n"
        );
        assert!(
            fs::symlink_metadata(&linked_log)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // A log named through a symlinked parent inside
        // the root that resolves outside it is, by the
        // physical-path ownership rule, a caller-owned
        // external log: through the CLI it writes at
        // the resolved location, and the lexical
        // spelling inside the root does not make it a
        // managed layout log. The caller's link stands
        // and the marked root is otherwise untouched.
        marked_root(dir.path());
        let managed_link = root.join("logs");
        std::os::unix::fs::symlink(&real, &managed_link).unwrap();
        assert_eq!(run(&managed_link.join("managed.log")), 1);
        let log = fs::read_to_string(real.join("managed.log")).unwrap();
        assert!(log.contains("missing.spec"), "{log}");
        assert!(
            fs::symlink_metadata(&managed_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(root.join(ENGINE_MARKER).is_file());
        assert!(!root.join(".build.log").exists());
    }

    #[cfg(unix)]
    #[test]
    fn marker_write_does_not_truncate_hardlinked_file() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, "keep\n").unwrap();
        let marker = dir.path().join("marker");
        fs::hard_link(&outside, &marker).unwrap();
        write_file_no_symlink(&marker, b"").unwrap();
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep\n");
        assert_eq!(fs::read_to_string(&marker).unwrap(), "");
    }

    #[test]
    fn init_failure_clears_result_markers_in_marked_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        fs::write(root.join(".build/.same_result_marker"), "").unwrap();
        fs::create_dir_all(root.join(TOPDIR)).unwrap();
        fs::write(root.join(TOPDIR).join("same_result_marker"), "").unwrap();
        let code = run_args(
            &["--root", root.to_str().unwrap(), "missing.spec"],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(!root.join(".build/.same_result_marker").exists());
        assert!(!root.join(TOPDIR).join("same_result_marker").exists());
    }

    // Layout rendering creates the .build.packages symlink;
    // Windows symlink creation needs a privilege CI lacks.
    #[cfg(unix)]
    #[test]
    fn statistics_second_run_replaces_block() {
        let dir = tempfile::tempdir().unwrap();
        let recipe = write_recipe(dir.path());
        let root = dir.path().join("root");
        for _ in 0..2 {
            let code = run_args(
                &[
                    "--root",
                    root.to_str().unwrap(),
                    "--statistics",
                    recipe.to_str().unwrap(),
                ],
                dir.path(),
            );
            assert_eq!(code, 1);
        }
        let statistics = fs::read_to_string(root.join(TOPDIR).join("OTHER/_statistics")).unwrap();
        assert_eq!(statistics.matches("TIME_total:").count(), 1, "{statistics}");
        assert!(!statistics.contains("TIME_rpmlint"), "{statistics}");
    }

    #[test]
    fn unmarked_root_refusal_deletes_nothing_and_plants_no_marker() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join(".build.packages")).unwrap();
        fs::write(root.join(".build.packages/keep"), "keep").unwrap();
        fs::create_dir_all(root.join(".build.oldpackages")).unwrap();
        fs::write(root.join(".build.oldpackages/keep"), "keep").unwrap();
        fs::write(root.join(".buildenv"), "user content").unwrap();
        // Init failure (missing recipe) and a buildable recipe
        // both refuse without touching user content.
        let recipe = write_recipe(dir.path());
        for recipe_arg in ["missing.spec", recipe.to_str().unwrap()] {
            let code = run_args(&["--root", root.to_str().unwrap(), recipe_arg], dir.path());
            assert_eq!(code, 1);
            assert_eq!(
                fs::read_to_string(root.join(".build.packages/keep")).unwrap(),
                "keep"
            );
            assert_eq!(
                fs::read_to_string(root.join(".build.oldpackages/keep")).unwrap(),
                "keep"
            );
            assert_eq!(
                fs::read_to_string(root.join(".buildenv")).unwrap(),
                "user content"
            );
            assert!(!root.join(ENGINE_MARKER).exists());
        }
        // Wipe still refuses: no marker was planted.
        assert_eq!(
            run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path()),
            1
        );
        assert!(root.join(".build.packages/keep").exists());
    }

    #[test]
    fn clean_adopts_unmarked_worker_root() {
        // A stock-built worker root has no engine marker;
        // --clean is the caller ordering the old root deleted
        // before init, so the engine adopts it instead of
        // refusing.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("usr/src/packages")).unwrap();
        fs::write(root.join("usr/src/packages/stock"), "stock").unwrap();
        fs::write(root.join(".buildenv"), "stock").unwrap();
        fs::create_dir_all(root.join("logs")).unwrap();
        fs::write(root.join("logs/build.log"), "stock").unwrap();
        let recipe = write_recipe(dir.path());
        let logfile = root.join("logs/build.log");
        let code = run_args(
            &[
                "--clean",
                "--root",
                root.to_str().unwrap(),
                "--logfile",
                logfile.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        // Adoption deleted logs/ with the stock root; the
        // adopted root is engine-owned, so the log parent is
        // recreated and the final log written there.
        let log = fs::read_to_string(&logfile).unwrap();
        assert_ne!(log, "stock");
        assert!(!root.join("usr/src/packages/stock").exists());
        // .buildenv is regenerated by the run; the stock
        // content is gone either way.
        assert_ne!(
            fs::read_to_string(root.join(".buildenv")).unwrap_or_default(),
            "stock"
        );
        assert!(root.join(ENGINE_MARKER).is_file());
        // The adopted root is engine-owned now: wipe works on
        // Linux and refuses elsewhere (unverifiable processes).
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path()),
                0
            );
            assert!(!root.exists());
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(
                run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path()),
                1
            );
            assert!(root.exists());
        }
    }

    #[test]
    fn obs_worker_layout_inputs_are_staged_outside_root() {
        // bs_worker layout: sources, dependencies, oldpackages,
        // buildconfig, rpmlist, and log all live inside the
        // unmarked root it orders cleaned. The adapter stages
        // the reserved inputs outside the root before adoption;
        // the build then proceeds, with the
        // oldpackages copy restored in the layout.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root_1");
        let sources = root.join(".build-srcdir");
        fs::create_dir_all(&sources).unwrap();
        fs::write(
            sources.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\n",
        )
        .unwrap();
        let pkgs = root.join(".pkgs");
        fs::create_dir_all(&pkgs).unwrap();
        fs::write(pkgs.join("gcc.rpm"), "rpm").unwrap();
        let oldpackages = root.join(".build.oldpackages");
        fs::create_dir_all(&oldpackages).unwrap();
        fs::write(oldpackages.join("demo.rpm"), "old").unwrap();
        let dist = root.join("example.conf");
        fs::write(&dist, "Release: 1.1\n").unwrap();
        let rpmlist = root.join(".build.rpmlist");
        fs::write(
            &rpmlist,
            format!("gcc {}\n", pkgs.join("gcc.rpm").display()),
        )
        .unwrap();
        let logfile = root.join(".build.log");
        fs::write(&logfile, "previous").unwrap();
        let code = run_args(
            &[
                "--root",
                root.to_str().unwrap(),
                "--clean",
                "--changelog",
                "--baselibs-internal",
                "--dist",
                dist.to_str().unwrap(),
                "--rpmlist",
                rpmlist.to_str().unwrap(),
                "--logfile",
                logfile.to_str().unwrap(),
                "--oldpackages",
                oldpackages.to_str().unwrap(),
                sources.join("demo.spec").to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        let log = fs::read_to_string(&logfile).unwrap();
        assert!(!log.contains("overlaps the build root"), "{log}");
        assert!(!log.contains("inside the build root"), "{log}");
        assert!(log.contains("mode engine-root"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
        assert!(log.contains("backend rpm"), "{log}");
        assert_eq!(
            fs::read_to_string(root.join(".build.oldpackages/demo.rpm")).unwrap(),
            "old"
        );
        assert!(root.join(ENGINE_MARKER).is_file());
    }

    #[test]
    fn obs_worker_layout_arbitrary_overlap_refuses_untouched() {
        // Only the reserved worker names stage. An arbitrary
        // source tree, oldpackages directory, or dependency
        // location inside the root refuses before adoption and
        // deletes nothing, --clean notwithstanding.
        for shape in ["sources", "oldpackages", "dependency"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root_1");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("keep"), "keep").unwrap();
            let recipe = if shape == "sources" {
                let sources = root.join("my-sources");
                fs::create_dir_all(&sources).unwrap();
                let recipe = sources.join("demo.spec");
                fs::write(&recipe, "Name: demo\nVersion: 1\nRelease: 1\n").unwrap();
                recipe
            } else {
                write_recipe(dir.path())
            };
            let mut args = vec![
                "--clean".to_owned(),
                "--root".to_owned(),
                root.to_str().unwrap().to_owned(),
            ];
            if shape == "oldpackages" {
                let inside = root.join("my-oldpackages");
                fs::create_dir_all(&inside).unwrap();
                fs::write(inside.join("demo.rpm"), "old").unwrap();
                args.extend([
                    "--oldpackages".to_owned(),
                    inside.to_str().unwrap().to_owned(),
                ]);
            }
            if shape == "dependency" {
                let pkg = root.join("gcc.rpm");
                fs::write(&pkg, "rpm").unwrap();
                let rpmlist = dir.path().join("rpmlist");
                fs::write(&rpmlist, format!("gcc {}\n", pkg.display())).unwrap();
                args.extend(["--rpmlist".to_owned(), rpmlist.to_str().unwrap().to_owned()]);
            }
            args.push(recipe.to_str().unwrap().to_owned());
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            assert_eq!(run_args(&args, dir.path()), 1, "{shape}");
            assert_eq!(
                fs::read_to_string(root.join("keep")).unwrap(),
                "keep",
                "{shape}"
            );
            assert!(!root.join(ENGINE_MARKER).exists(), "{shape}");
            let log = fs::read_to_string(root.join(".build.log")).unwrap();
            assert!(
                log.contains("inside the build root") || log.contains("overlaps"),
                "{shape}: {log}"
            );
        }
    }

    #[test]
    fn obs_worker_layout_init_refusal_deletes_nothing() {
        // Staging copies/links out; a later init refusal
        // (unhonoured capability) leaves every reserved input
        // in place and plants no marker.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root_1");
        let sources = root.join(".build-srcdir");
        fs::create_dir_all(&sources).unwrap();
        fs::write(
            sources.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\n",
        )
        .unwrap();
        let oldpackages = root.join(".build.oldpackages");
        fs::create_dir_all(&oldpackages).unwrap();
        fs::write(oldpackages.join("demo.rpm"), "old").unwrap();
        let code = run_args(
            &[
                "--clean",
                "--baselibs",
                "--root",
                root.to_str().unwrap(),
                "--oldpackages",
                oldpackages.to_str().unwrap(),
                sources.join("demo.spec").to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(sources.join("demo.spec").is_file());
        assert_eq!(
            fs::read_to_string(oldpackages.join("demo.rpm")).unwrap(),
            "old"
        );
        assert!(!root.join(ENGINE_MARKER).exists());
    }

    #[test]
    fn clean_init_refusal_deletes_nothing() {
        // Adoption happens only once init validation has
        // passed; a refusal before that deletes nothing and
        // plants no marker, --clean notwithstanding.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "keep").unwrap();
        let code = run_args(
            &["--clean", "--root", root.to_str().unwrap(), "missing.spec"],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "keep");
        assert!(!root.join(ENGINE_MARKER).exists());
    }

    #[test]
    fn clean_refused_fields_delete_nothing_and_name_the_field() {
        // Fields and capabilities no layer honours refuse at
        // adapter init, before --clean adoption can delete the
        // unmarked root or the layout is created. The VM
        // memory/disk sizing is caller-owned isolation the
        // in-container executor cannot resize; --uid is
        // honoured and not in this list.
        let cases: Vec<(&str, Vec<&str>)> = vec![
            ("disk_bytes", vec!["--vm-disk-size", "1024"]),
            ("memory_bytes", vec!["--vm-memory", "512"]),
            ("baselibs", vec!["--baselibs"]),
        ];
        for (field, extra) in cases {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("keep"), "keep").unwrap();
            let recipe = write_recipe(dir.path());
            let mut args = vec!["--clean", "--root", root.to_str().unwrap()];
            args.extend(extra);
            args.push(recipe.to_str().unwrap());
            assert_eq!(run_args(&args, dir.path()), 1, "{field}");
            assert_eq!(
                fs::read_to_string(root.join("keep")).unwrap(),
                "keep",
                "{field}: --clean deleted the root before refusing"
            );
            assert!(!root.join(ENGINE_MARKER).exists(), "{field}");
            let log = fs::read_to_string(root.join(".build.log")).unwrap();
            assert!(
                log.contains(field),
                "{field}: log does not name the field: {log}"
            );
            assert!(
                !log.contains("does not claim"),
                "{field}: refusal masked by wrong diagnostic: {log}"
            );
        }
    }

    #[test]
    fn alpine_buildconfig_apk_dispatches_claimed() {
        // APKBUILD dispatch with the stock Alpine worker
        // config: identity, format agreement, and the
        // claimed entry pass; the build then fails on the
        // empty root missing tools, never as unclaimed.
        // The apk TOPDIR shape (APKS
        // beside OTHER) is created for collection.
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("APKBUILD");
        fs::write(&recipe, "pkgname=hello\npkgver=1\npkgrel=0\n").unwrap();
        let dist = dir.path().join(".build.config");
        fs::write(
            &dist,
            "Binarytype: apk\nRequired: build-base\nSupport: abuild>0 abuild-sudo\nRepoURL: https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/\n",
        )
        .unwrap();
        let root = dir.path().join("root");
        let args = [
            "--root",
            root.to_str().unwrap(),
            "--dist",
            dist.to_str().unwrap(),
            "--arch",
            "x86_64",
            recipe.to_str().unwrap(),
        ];
        assert_eq!(run_args(&args, dir.path()), 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(!log.contains("does not claim"), "{log}");
        assert!(!log.contains("identity disagrees"), "{log}");
        assert!(!log.contains("distro identity"), "{log}");
        assert!(!log.contains("Binarytype"), "{log}");
        for dir_name in ["OTHER", "SOURCES", "APKS", "BUILD"] {
            assert!(root.join(TOPDIR).join(dir_name).is_dir(), "{dir_name}");
        }
    }

    #[test]
    fn clean_no_checks_apk_refuses_at_init_and_deletes_nothing() {
        // apk advertises `checks` but cannot honour
        // `checks=false` (abuild has no disable-check flag), so
        // `--clean --no-checks APKBUILD` refuses at init naming
        // the value, before --clean adoption can delete the
        // unmarked root: the sentinel stays intact and the
        // refusal is not masked.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "keep").unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("APKBUILD");
        fs::write(&recipe, "pkgname=hello\n").unwrap();
        let args = [
            "--clean",
            "--no-checks",
            "--root",
            root.to_str().unwrap(),
            recipe.to_str().unwrap(),
        ];
        assert_eq!(run_args(&args, dir.path()), 1);
        assert_eq!(
            fs::read_to_string(root.join("keep")).unwrap(),
            "keep",
            "--clean deleted the root before refusing checks=false"
        );
        assert!(!root.join(ENGINE_MARKER).exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(
            log.contains("checks=false"),
            "log does not name the refused value: {log}"
        );
        assert!(
            !log.contains("does not claim"),
            "refusal masked by wrong diagnostic: {log}"
        );
    }

    #[test]
    fn clean_invalid_host_arch_refuses_at_init_and_deletes_nothing() {
        // HOST travels as the arch packager setting; a quote
        // in it passes with_setting but the plan's packager
        // check refuses it. That refusal is an init refusal
        // now, before --clean adoption can delete the
        // unmarked root: the sentinel stays intact.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "keep").unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("PKGBUILD");
        fs::write(
            &recipe,
            "pkgname=hello\npkgver=1\npkgrel=1\narch=(x86_64)\n",
        )
        .unwrap();
        let mut test_env = env(dir.path());
        test_env
            .vars
            .insert("HOST".to_owned(), "bad\"host".to_owned());
        let args: Vec<String> = [
            "--clean",
            "--arch",
            "x86_64",
            "--root",
            root.to_str().unwrap(),
            recipe.to_str().unwrap(),
        ]
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect();
        assert_eq!(run_with_env(&args, &registry().unwrap(), &test_env), 1);
        assert_eq!(
            fs::read_to_string(root.join("keep")).unwrap(),
            "keep",
            "--clean deleted the root before refusing the packager"
        );
        assert!(!root.join(ENGINE_MARKER).exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(
            log.contains("packager"),
            "log does not name packager: {log}"
        );
    }

    #[test]
    fn clean_root_baselibs_trigger_refuses_and_deletes_nothing() {
        // debian/control sits in debian/, so the recipe
        // directory is not the sources root; stock reads
        // baselibs.conf at the root too, and a root-level
        // trigger refuses before --clean adoption deletes
        // the unmarked root.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "keep").unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(sources.join("debian")).unwrap();
        let recipe = sources.join("debian/control");
        fs::write(&recipe, "Source: hello\n").unwrap();
        fs::write(sources.join("baselibs.conf"), "targettype 32bit\n").unwrap();
        let args = [
            "--clean",
            "--baselibs-internal",
            "--root",
            root.to_str().unwrap(),
            recipe.to_str().unwrap(),
        ];
        assert_eq!(run_args(&args, dir.path()), 1);
        assert_eq!(
            fs::read_to_string(root.join("keep")).unwrap(),
            "keep",
            "--clean deleted the root before refusing the trigger"
        );
        assert!(!root.join(ENGINE_MARKER).exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(
            log.contains("baselibs.conf"),
            "log does not name the trigger: {log}"
        );
    }

    #[test]
    fn trigger_checks_fail_closed() {
        // An unreadable trigger directory and a non-regular
        // baselibs.conf refuse instead of reading as no
        // trigger; only NotFound is absence.
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let error = changes_trigger_present(std::slice::from_ref(&missing)).unwrap_err();
        assert!(error.contains("missing"), "{error}");
        assert!(!baselibs_trigger_present(std::slice::from_ref(&missing)).unwrap());
        fs::create_dir_all(dir.path().join("baselibs.conf")).unwrap();
        let error = baselibs_trigger_present(&[dir.path().to_owned()]).unwrap_err();
        assert!(error.contains("not a regular file"), "{error}");
        assert!(!changes_trigger_present(&[dir.path().to_owned()]).unwrap());
        fs::write(dir.path().join("hello.changes"), "entry\n").unwrap();
        assert!(changes_trigger_present(&[dir.path().to_owned()]).unwrap());
    }

    #[test]
    fn macro_line_name_skips_verbatim_directives() {
        // Conditional and other verbatim directives define
        // no macro; the diagnostic must not name one.
        for line in [
            "%ifarch x86_64",
            "%if 0%{?suse_version}",
            "%elifarch aarch64",
            "%else",
            "%endif",
            "%include /etc/rpm/macros",
            "%load /usr/lib/rpm/macros",
            "%dnl a comment",
        ] {
            assert_eq!(macro_line_name(line), None, "{line}");
        }
        assert_eq!(macro_line_name("%vendor suse"), Some("vendor"));
        assert_eq!(macro_line_name("%define demo_macro 1"), Some("demo_macro"));
        assert_eq!(macro_line_name("%global demo_macro 1"), Some("demo_macro"));
        assert_eq!(macro_line_name("%undefine demo_macro"), Some("demo_macro"));
        assert_eq!(macro_line_name("%undef demo_macro"), Some("demo_macro"));
    }

    #[test]
    fn clean_unhonourable_values_refuse_at_init_and_delete_nothing() {
        // Advertised fields whose values the backend cannot
        // honour refuse at init naming the value, before
        // --clean adoption can delete the unmarked root: the
        // sentinel stays intact and the refusal is not
        // masked. Same pattern
        // as apk checks=false, other backends.
        let cases: Vec<(&str, &str, Vec<&str>, &str)> = vec![
            (
                "flatpak.yaml",
                "app-id: org.example.App\nruntime: org.example.Platform\nsdk: org.example.Sdk\nruntime-version: '1'\ncommand: app\nmodules: []\n",
                vec!["--release", "1-2"],
                "release",
            ),
            (
                "demo.spec",
                "Name: demo\nVersion: 1\nRelease: 1\n",
                vec!["--with", "foo", "--without", "foo"],
                "both --with and --without",
            ),
        ];
        for (name, content, extra, needle) in cases {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("keep"), "keep").unwrap();
            let sources = dir.path().join("sources");
            fs::create_dir_all(&sources).unwrap();
            let recipe = sources.join(name);
            fs::write(&recipe, content).unwrap();
            let mut args = vec!["--clean", "--root", root.to_str().unwrap()];
            args.extend(extra);
            args.push(recipe.to_str().unwrap());
            assert_eq!(run_args(&args, dir.path()), 1, "{name}");
            assert_eq!(
                fs::read_to_string(root.join("keep")).unwrap(),
                "keep",
                "{name}: --clean deleted the root before refusing"
            );
            assert!(!root.join(ENGINE_MARKER).exists(), "{name}");
            let log = fs::read_to_string(root.join(".build.log")).unwrap();
            assert!(
                log.contains(needle),
                "{name}: log does not name the refused value: {log}"
            );
            assert!(
                !log.contains("does not claim"),
                "{name}: refusal masked by wrong diagnostic: {log}"
            );
        }
    }

    #[test]
    fn clean_flagged_flatpak_pair_refuses_at_init_and_deletes_nothing() {
        // A staged .flatpak pair carrying noinstall: the
        // five closure flags are advertised, so only the
        // shape check at init stands between --clean
        // adoption and the unmarked root. The sentinel
        // stays intact and the refusal names the flag.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "keep").unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("flatpak.yaml");
        fs::write(
            &recipe,
            "app-id: org.example.App\nruntime: org.example.Platform\nsdk: org.example.Sdk\nruntime-version: '1'\ncommand: app\nmodules: []\n",
        )
        .unwrap();
        let platform = dir.path().join("platform.flatpak");
        let sdk = dir.path().join("sdk.flatpak");
        fs::write(&platform, "bundle").unwrap();
        fs::write(&sdk, "bundle").unwrap();
        let rpmlist = dir.path().join("rpmlist");
        fs::write(
            &rpmlist,
            format!(
                "noinstall: org.example.Platform-v1\norg.example.Platform-v1 {}\norg.example.Sdk-v1 {}\n",
                platform.display(),
                sdk.display()
            ),
        )
        .unwrap();
        let args = [
            "--clean",
            "--root",
            root.to_str().unwrap(),
            "--rpmlist",
            rpmlist.to_str().unwrap(),
            recipe.to_str().unwrap(),
        ];
        assert_eq!(run_args(&args, dir.path()), 1);
        assert_eq!(
            fs::read_to_string(root.join("keep")).unwrap(),
            "keep",
            "--clean deleted the root before refusing the flagged pair"
        );
        assert!(!root.join(ENGINE_MARKER).exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(
            log.contains("noinstall"),
            "log does not name the flag: {log}"
        );
        assert!(
            !log.contains("does not claim"),
            "refusal masked by wrong diagnostic: {log}"
        );
    }

    #[test]
    fn clean_preinstall_inputs_delete_nothing_and_name_the_field() {
        // A rpmlist preinstall image that is not a readable
        // root archive and the preinstall+noinstall
        // combination are refused at adapter init, before
        // --clean adoption. A buildconfig Preinstall: list is
        // solver input already reflected in rpmlist flags.
        for (field, setup) in [
            ("preinstall_image", "rpmlist"),
            ("noinstall and preinstall", "combo"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("keep"), "keep").unwrap();
            let recipe = write_recipe(dir.path());
            let extra = if setup == "combo" {
                // preinstall:+noinstall: on one name: rpm declares
                // both flags, so only the combination refusal at
                // init stands between --clean and the root.
                let pkg = dir.path().join("gcc.rpm");
                fs::write(&pkg, "rpm").unwrap();
                let rpmlist = dir.path().join("rpmlist");
                fs::write(
                    &rpmlist,
                    format!("preinstall: gcc\nnoinstall: gcc\ngcc {}\n", pkg.display()),
                )
                .unwrap();
                vec!["--rpmlist".to_owned(), rpmlist.to_str().unwrap().to_owned()]
            } else if setup == "rpmlist" {
                let image = dir.path().join("image.tar");
                fs::write(&image, "image").unwrap();
                let rpmlist = dir.path().join("rpmlist");
                fs::write(&rpmlist, format!("preinstallimage: {}\n", image.display())).unwrap();
                vec!["--rpmlist".to_owned(), rpmlist.to_str().unwrap().to_owned()]
            } else {
                unreachable!()
            };
            let mut args = vec![
                "--clean".to_owned(),
                "--root".to_owned(),
                root.to_str().unwrap().to_owned(),
            ];
            args.extend(extra);
            args.push(recipe.to_str().unwrap().to_owned());
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            assert_eq!(run_args(&args, dir.path()), 1, "{field}");
            assert_eq!(
                fs::read_to_string(root.join("keep")).unwrap(),
                "keep",
                "{field}: --clean deleted the root before refusing"
            );
            assert!(!root.join(ENGINE_MARKER).exists(), "{field}");
            let log = fs::read_to_string(root.join(".build.log")).unwrap();
            assert!(
                log.contains(field),
                "{field}: log does not name the field: {log}"
            );
            assert!(
                !log.contains("does not claim"),
                "{field}: refusal masked by wrong diagnostic: {log}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn clean_refuses_symlinked_unmarked_root() {
        // Every spelling of the named link refuses: trailing
        // separators and final dot components must not turn the
        // symlink check into a check of its target.
        for suffix in ["", "/", "//", "/.", "/./", "/./."] {
            let dir = tempfile::tempdir().unwrap();
            let stock = dir.path().join("stock");
            fs::create_dir_all(&stock).unwrap();
            fs::write(stock.join("keep"), "keep").unwrap();
            let link = dir.path().join("root");
            std::os::unix::fs::symlink(&stock, &link).unwrap();
            let root = format!("{}{suffix}", link.display());
            let recipe = write_recipe(dir.path());
            let logfile = stock.join("logs/build.log");
            let code = run_args(
                &[
                    "--clean",
                    "--root",
                    &root,
                    "--logfile",
                    logfile.to_str().unwrap(),
                    recipe.to_str().unwrap(),
                ],
                dir.path(),
            );
            assert_eq!(code, 1, "root spelling {root}");
            assert_eq!(
                fs::read_to_string(stock.join("keep")).unwrap(),
                "keep",
                "root spelling {root}"
            );
            assert!(!stock.join(ENGINE_MARKER).exists(), "root spelling {root}");
            // Adoption refused: the root stays unmarked, so the
            // log parent is not created inside it.
            assert!(!stock.join("logs").exists(), "root spelling {root}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn wipe_refuses_symlinked_root_spellings() {
        // Wipe acts on the directory the caller named, proven
        // by its marker; a symlinked name refuses in every
        // spelling, trailing separators and final dot
        // components included.
        for suffix in ["", "/", "//", "/.", "/./", "/./."] {
            let dir = tempfile::tempdir().unwrap();
            let marked = marked_root(dir.path());
            fs::write(marked.join("keep"), "keep").unwrap();
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&marked, &link).unwrap();
            let root = format!("{}{suffix}", link.display());
            assert_eq!(
                run_args(&["--wipe", "--root", &root], dir.path()),
                1,
                "root spelling {root}"
            );
            assert_eq!(
                fs::read_to_string(marked.join("keep")).unwrap(),
                "keep",
                "root spelling {root}"
            );
            assert!(marked.join(ENGINE_MARKER).exists(), "root spelling {root}");
        }
    }

    #[test]
    fn adopt_refuses_shallow_system_and_home_roots() {
        // Nonexistent shapes: a regressed guard fails on stat
        // naming no shallow refusal, instead of deleting a
        // real system directory to prove the point.
        for root in [
            "/home/buildcrab-no-such-user",
            "/Users/buildcrab-no-such-user",
            "/Volumes/buildcrab-no-such-volume",
        ] {
            let error = adopt_unmarked_root(Path::new(root), Path::new(root)).unwrap_err();
            assert!(error.contains("shallow system or home"), "{root}: {error}");
        }
    }

    #[test]
    fn wipe_validates_marker_content_and_canonical_path() {
        let dir = tempfile::tempdir().unwrap();
        // Planted marker with unknown content proves nothing.
        let root = dir.path().join("root");
        fs::create_dir_all(root.join(".build")).unwrap();
        fs::write(root.join(ENGINE_MARKER), "planted\n").unwrap();
        assert_eq!(
            run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path()),
            1
        );
        assert!(root.exists());
        // A `..` that resolves to the parent of a marked root
        // must not wipe the marked root.
        let marked = marked_root(dir.path());
        let via_parent = marked.join("sub/../..");
        assert_eq!(
            run_args(
                &["--wipe", "--root", via_parent.to_str().unwrap()],
                dir.path()
            ),
            1
        );
        assert!(marked.join(ENGINE_MARKER).exists());
        #[cfg(unix)]
        {
            // Symlinked marker refuses.
            let root2 = dir.path().join("root2");
            fs::create_dir_all(root2.join(".build")).unwrap();
            let elsewhere = dir.path().join("elsewhere");
            fs::write(&elsewhere, marker_content()).unwrap();
            std::os::unix::fs::symlink(&elsewhere, root2.join(ENGINE_MARKER)).unwrap();
            assert_eq!(
                run_args(&["--wipe", "--root", root2.to_str().unwrap()], dir.path()),
                1
            );
            assert!(root2.exists());
        }
    }

    #[test]
    fn email_only_headings_follow_macro_values() {
        let distro = |macros: Vec<&str>, flags: Vec<&str>| {
            DistroConfig::new("default")
                .unwrap()
                .with_setting(
                    "macros",
                    macros.iter().map(|line| (*line).to_owned()).collect(),
                )
                .unwrap()
                .with_setting(
                    "buildflags",
                    flags.iter().map(|flag| (*flag).to_owned()).collect(),
                )
                .unwrap()
        };
        // ALP/SLE shape: is_opensuse defined as 0 is email-only.
        assert!(
            email_only_headings(&distro(
                vec!["%suse_version 1600", "%is_opensuse 0"],
                vec![]
            ))
            .unwrap()
        );
        assert!(email_only_headings(&distro(vec!["%define suse_version 1500"], vec![])).unwrap());
        // openSUSE shape and the fullname opt-out keep names.
        assert!(
            !email_only_headings(&distro(
                vec!["%suse_version 1699", "%is_opensuse 1"],
                vec![]
            ))
            .unwrap()
        );
        assert!(
            !email_only_headings(&distro(
                vec!["%suse_version 1500", "%fullname_in_changelog 0"],
                vec![]
            ))
            .unwrap()
        );
        assert!(!email_only_headings(&distro(vec![], vec![])).unwrap());
        // Last definition wins; %undefine removes one.
        assert!(
            email_only_headings(&distro(
                vec![
                    "%suse_version 1500",
                    "%is_opensuse 1",
                    "%is_opensuse 0",
                    "%fullname_in_changelog 1",
                    "%undefine fullname_in_changelog",
                ],
                vec![]
            ))
            .unwrap()
        );
        // An unexpanded value refuses instead of guessing.
        assert!(
            email_only_headings(&distro(vec!["%suse_version %{?sle_version}"], vec![])).is_err()
        );
        // The canonical empty definition reads as empty, not
        // as an unexpanded value: %{nil} is MacroSet's render
        // of an empty macro.
        assert!(!email_only_headings(&distro(vec!["%suse_version %{nil}"], vec![])).unwrap());
        assert!(
            email_only_headings(&distro(
                vec!["%suse_version 1600", "%is_opensuse %{nil}"],
                vec![]
            ))
            .unwrap()
        );
        // A conditional definition refuses naming the construct.
        assert!(
            email_only_headings(&distro(
                vec!["%if 1", "%suse_version 1600", "%endif"],
                vec![]
            ))
            .is_err()
        );
        // Full timestamps: bare flag and value 1 on, value 0
        // and a later 0 off.
        assert!(changelog_full_timestamps(&distro(
            vec![],
            vec!["changelogfulltimestamps"]
        )));
        assert!(changelog_full_timestamps(&distro(
            vec![],
            vec!["changelogfulltimestamps:1"]
        )));
        assert!(!changelog_full_timestamps(&distro(
            vec![],
            vec!["changelogfulltimestamps:0"]
        )));
        assert!(!changelog_full_timestamps(&distro(
            vec![],
            vec!["changelogfulltimestamps:1", "changelogfulltimestamps:0"]
        )));
    }

    #[test]
    fn changelog_stamps_changes_and_adopts_under_clean() {
        // bs_worker passes --clean --changelog unconditionally:
        // with a .changes beside the spec the capability is
        // honoured, init validation passes, the stock root is
        // adopted, and the build then proceeds.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let recipe = write_recipe(dir.path());
        fs::write(
            recipe.with_file_name("demo.changes"),
            "-------------------------------------------------------------------\n\
             Mon Dec  1 10:00:00 UTC 2025 - a@example.com\n\n- fix thing\n",
        )
        .unwrap();
        let code = run_args(
            &[
                "--clean",
                "--changelog",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(root.join(ENGINE_MARKER).is_file());
        assert!(!root.join("keep").exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(!log.contains("capability"), "{log}");
        assert!(log.contains("mode engine-root"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
        assert!(log.contains("backend rpm"), "{log}");
    }

    #[test]
    fn changelog_selects_among_changes_files() {
        // Several `.changes` files beside the spec (the
        // flavour shape stock selection exists for): the
        // recipe stem selects `demo.changes`, the other
        // flavour's malformed file is not read, and init
        // proceeds to build instead of an
        // ambiguous-`.changes` refusal before adoption.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let recipe = write_recipe(dir.path());
        fs::write(
            recipe.with_file_name("demo.changes"),
            "-------------------------------------------------------------------\n\
             Mon Dec  1 10:00:00 UTC 2025 - a@example.com\n\n- fix thing\n",
        )
        .unwrap();
        fs::write(
            recipe.with_file_name("demo-bar.changes"),
            "not a changelog\n",
        )
        .unwrap();
        let code = run_args(
            &[
                "--clean",
                "--changelog",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(root.join(ENGINE_MARKER).is_file());
        assert!(!root.join("keep").exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(!log.contains("ambiguous"), "{log}");
        assert!(log.contains("mode engine-root"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
        assert!(log.contains("backend rpm"), "{log}");
    }

    #[test]
    fn changelog_refuses_legacy_encoded_changes() {
        // Stock evidence (dual-run probe): `changelog2spec`
        // is byte-transparent, so Latin-1/Windows-1252 bytes
        // reach the stamped `%changelog` verbatim and rpm
        // refuses the spec (`invalid utf-8 encoding in
        // Changelogtext`); UTF-16 stock refuses as `unknown
        // changelog format`. The boundary refusal keeps the
        // stock net outcome and names the file; no guessed
        // transcode is adopted.
        let heading = "-------------------------------------------------------------------\n\
                       Mon Dec  1 10:00:00 UTC 2025 - a@example.com\n\n";
        let utf16: Vec<u8> = format!("{heading}- fix th\u{e9}\n")
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        let cases: Vec<Vec<u8>> = vec![
            format!("{heading}- fix th").into_bytes(),
            format!("{heading}- fix ").into_bytes(),
            utf16,
        ];
        let tails: [&[u8]; 3] = [b"\xe9 \xfcber\n", b"\x93quoted\x94\n", b""];
        for (mut bytes, tail) in cases.into_iter().zip(tails) {
            bytes.extend_from_slice(tail);
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            fs::create_dir_all(&root).unwrap();
            let recipe = write_recipe(dir.path());
            fs::write(recipe.with_file_name("demo.changes"), &bytes).unwrap();
            let code = run_args(
                &[
                    "--clean",
                    "--changelog",
                    "--root",
                    root.to_str().unwrap(),
                    recipe.to_str().unwrap(),
                ],
                dir.path(),
            );
            assert_eq!(code, 1);
            let log = fs::read_to_string(root.join(".build.log")).unwrap();
            assert!(
                log.contains("legacy-encoded .changes is refused, not transcoded"),
                "{log}"
            );
        }
    }

    #[test]
    fn stage_rpm_artifacts_into_collection_topdir() {
        // rpmbuild writes under the stock topdir in the build
        // user's home; bs_worker collects from TOPDIR.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let rpm_path = "home/abuild/rpmbuild/RPMS/x86_64/demo-1-1.x86_64.rpm";
        // An architecture outside the modelled topdir dirs:
        // its collection directory is created by staging and
        // must be recorded for chown like the modelled ones.
        let other_arch_path = "home/abuild/rpmbuild/RPMS/aarch64/demo-1-1.aarch64.rpm";
        let log_path = "home/abuild/rpmbuild/OTHER/rpmlint.log";
        for path in [rpm_path, other_arch_path, log_path] {
            let full = root.join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, b"artifact").unwrap();
        }
        let manifest = ArtifactManifest::new(
            vec![
                ArtifactRef::new("rpm", rpm_path)
                    .unwrap()
                    .with_size_bytes(8)
                    .with_sha256("c7c5c1d70c5dec4416ab6158afd0b223ef40c29b1dc1f97ed9428b94d4cadb1c")
                    .unwrap(),
                ArtifactRef::new("rpm", other_arch_path)
                    .unwrap()
                    .with_size_bytes(8)
                    .with_sha256("c7c5c1d70c5dec4416ab6158afd0b223ef40c29b1dc1f97ed9428b94d4cadb1c")
                    .unwrap(),
                ArtifactRef::new("rpmlint", log_path)
                    .unwrap()
                    .with_size_bytes(8)
                    .with_sha256("c7c5c1d70c5dec4416ab6158afd0b223ef40c29b1dc1f97ed9428b94d4cadb1c")
                    .unwrap(),
            ],
            true,
        )
        .unwrap();
        let stages = [Stage::Init, Stage::Build, Stage::Artifacts]
            .into_iter()
            .map(|stage| StageResult::succeeded(stage, std::time::Duration::ZERO))
            .collect();
        let verdict = Verdict::success(
            "0.1.0",
            Some("rpm".to_owned()),
            manifest,
            stages,
            Vec::new(),
            None,
        )
        .unwrap();
        let mut chown = Vec::new();
        stage_rpm_artifacts(&root, &verdict, &mut chown).unwrap();
        assert_eq!(
            fs::read(root.join(TOPDIR).join("RPMS/x86_64/demo-1-1.x86_64.rpm")).unwrap(),
            b"artifact"
        );
        assert_eq!(
            fs::read(root.join(TOPDIR).join("OTHER/rpmlint.log")).unwrap(),
            b"artifact"
        );
        assert!(
            chown.contains(&root.join(TOPDIR).join("RPMS/aarch64")),
            "additional arch dir not recorded for chown: {chown:?}"
        );
        assert!(
            chown.contains(&root.join(TOPDIR).join("RPMS/aarch64/demo-1-1.aarch64.rpm")),
            "additional arch artifact not recorded for chown: {chown:?}"
        );
    }

    fn verdict_with_artifact(path: &str, size: u64) -> Verdict {
        verdict_with_artifact_digest(path, size, ARTIFACT_SHA256)
    }

    const ARTIFACT_SHA256: &str =
        "c7c5c1d70c5dec4416ab6158afd0b223ef40c29b1dc1f97ed9428b94d4cadb1c";

    fn verdict_with_artifact_digest(path: &str, size: u64, sha256: &str) -> Verdict {
        let manifest = ArtifactManifest::new(
            vec![
                ArtifactRef::new("rpm", path)
                    .unwrap()
                    .with_size_bytes(size)
                    .with_sha256(sha256)
                    .unwrap(),
            ],
            true,
        )
        .unwrap();
        let stages = [Stage::Init, Stage::Build, Stage::Artifacts]
            .into_iter()
            .map(|stage| StageResult::succeeded(stage, std::time::Duration::ZERO))
            .collect();
        Verdict::success(
            "0.1.0",
            Some("rpm".to_owned()),
            manifest,
            stages,
            Vec::new(),
            None,
        )
        .unwrap()
    }

    #[test]
    fn stage_apk_artifacts_flat_into_apks() {
        // abuild writes under OTHER/packages/<arch>/ and the
        // key under the abuild home; bs_worker collects APKS
        // flat. Index and public key stage too (waived
        // engine-only differences).
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let paths = [
            (
                "apk",
                "usr/src/packages/OTHER/packages/x86_64/demo-1.0-r0.apk",
            ),
            (
                "apk-index",
                "usr/src/packages/OTHER/packages/x86_64/APKINDEX.tar.gz",
            ),
            ("apk-public-key", "home/abuild/.config/abuild/key.rsa.pub"),
        ];
        for (_, path) in paths {
            let full = root.join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, b"artifact").unwrap();
        }
        let manifest = ArtifactManifest::new(
            paths
                .iter()
                .map(|(kind, path)| {
                    ArtifactRef::new(*kind, *path)
                        .unwrap()
                        .with_size_bytes(8)
                        .with_sha256(
                            "c7c5c1d70c5dec4416ab6158afd0b223ef40c29b1dc1f97ed9428b94d4cadb1c",
                        )
                        .unwrap()
                })
                .collect(),
            true,
        )
        .unwrap();
        let stages = [Stage::Init, Stage::Build, Stage::Artifacts]
            .into_iter()
            .map(|stage| StageResult::succeeded(stage, std::time::Duration::ZERO))
            .collect();
        let verdict = Verdict::success(
            "0.1.0",
            Some("apk".to_owned()),
            manifest,
            stages,
            Vec::new(),
            None,
        )
        .unwrap();
        let mut chown = Vec::new();
        stage_artifacts(&root, &verdict, &mut chown).unwrap();
        for name in ["demo-1.0-r0.apk", "APKINDEX.tar.gz", "key.rsa.pub"] {
            assert_eq!(
                fs::read(root.join(TOPDIR).join("APKS").join(name)).unwrap(),
                b"artifact",
                "{name}"
            );
        }
    }

    #[test]
    fn stage_rpm_artifacts_missing_source_errors_naming_it() {
        // Collected into the manifest, then removed before
        // staging: an error naming the artifact, never a
        // silent skip leaving the older destination in
        // place as if it were this build's output.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let rpm_path = "home/abuild/rpmbuild/RPMS/x86_64/demo-1-1.x86_64.rpm";
        let dest = root.join(TOPDIR).join("RPMS/x86_64/demo-1-1.x86_64.rpm");
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, b"older").unwrap();
        let verdict = verdict_with_artifact(rpm_path, 8);
        let mut chown = Vec::new();
        let error = stage_rpm_artifacts(&root, &verdict, &mut chown).unwrap_err();
        assert!(error.contains(rpm_path), "{error}");
        assert!(error.contains("missing"), "{error}");
        assert_eq!(fs::read(&dest).unwrap(), b"older");
        // A special-bit older destination does not survive
        // the refusal.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o4755)).unwrap();
            let error = stage_rpm_artifacts(&root, &verdict, &mut chown).unwrap_err();
            assert!(error.contains("missing"), "{error}");
            assert!(!dest.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn stage_rpm_artifacts_refuses_symlinked_source() {
        // The build user owns the rpmbuild tree: a source
        // (or a component of it) swapped for a symlink must
        // not stage a file from outside the topdir.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside.rpm");
        fs::write(&outside, b"artifact").unwrap();
        let rpm_path = "home/abuild/rpmbuild/RPMS/x86_64/demo-1-1.x86_64.rpm";
        let source = root.join(rpm_path);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &source).unwrap();
        let verdict = verdict_with_artifact(rpm_path, 8);
        let mut chown = Vec::new();
        let error = stage_rpm_artifacts(&root, &verdict, &mut chown).unwrap_err();
        assert!(error.contains(rpm_path), "{error}");
        assert!(
            !root
                .join(TOPDIR)
                .join("RPMS/x86_64/demo-1-1.x86_64.rpm")
                .exists()
        );
    }

    #[cfg(unix)]
    #[test]
    fn stage_rpm_artifacts_replaces_symlinked_destination() {
        // A destination symlink is replaced as a link by the
        // atomic publish in the pinned directory; the file
        // it pointed at is never written through.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let rpm_path = "home/abuild/rpmbuild/RPMS/x86_64/demo-1-1.x86_64.rpm";
        let source = root.join(rpm_path);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, b"artifact").unwrap();
        let outside = dir.path().join("outside.rpm");
        fs::write(&outside, b"outside").unwrap();
        let dest = root.join(TOPDIR).join("RPMS/x86_64/demo-1-1.x86_64.rpm");
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &dest).unwrap();
        let verdict = verdict_with_artifact(rpm_path, 8);
        let mut chown = Vec::new();
        stage_rpm_artifacts(&root, &verdict, &mut chown).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"artifact");
        assert!(
            !fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&outside).unwrap(), b"outside");
    }

    #[test]
    fn stage_rpm_artifacts_same_size_replacement_fails_unpublished() {
        // Same length, different bytes after collection: size
        // alone passes, the manifest digest must refuse, and
        // the destination keeps its previous content with no
        // temporary published over it.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let rpm_path = "home/abuild/rpmbuild/RPMS/x86_64/demo-1-1.x86_64.rpm";
        let source = root.join(rpm_path);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, b"artefact").unwrap();
        let dest = root.join(TOPDIR).join("RPMS/x86_64/demo-1-1.x86_64.rpm");
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, b"older").unwrap();
        // Manifest records the digest of "artifact" (8 bytes,
        // the source's length) -- the collected bytes.
        let verdict = verdict_with_artifact(rpm_path, 8);
        let mut chown = Vec::new();
        let error = stage_rpm_artifacts(&root, &verdict, &mut chown).unwrap_err();
        assert!(error.contains(rpm_path), "{error}");
        assert!(error.contains("digest"), "{error}");
        assert_eq!(fs::read(&dest).unwrap(), b"older");
        let leftovers: Vec<_> = fs::read_dir(dest.parent().unwrap())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name())
            .filter(|name| name.to_string_lossy().contains("buildcrab-tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp published/left: {leftovers:?}");
    }

    fn verdict_with_artifacts(artifacts: &[(&str, &str)]) -> Verdict {
        verdict_with_artifact_metadata(
            &artifacts
                .iter()
                .map(|(kind, path)| (*kind, *path, 8, ARTIFACT_SHA256))
                .collect::<Vec<_>>(),
        )
    }

    fn verdict_with_artifact_metadata(artifacts: &[(&str, &str, u64, &str)]) -> Verdict {
        let manifest = ArtifactManifest::new(
            artifacts
                .iter()
                .map(|(kind, path, size, sha256)| {
                    ArtifactRef::new(*kind, *path)
                        .unwrap()
                        .with_size_bytes(*size)
                        .with_sha256(*sha256)
                        .unwrap()
                })
                .collect(),
            true,
        )
        .unwrap();
        let stages = [Stage::Init, Stage::Build, Stage::Artifacts]
            .into_iter()
            .map(|stage| StageResult::succeeded(stage, std::time::Duration::ZERO))
            .collect();
        Verdict::success("0.1.0", None, manifest, stages, Vec::new(), None).unwrap()
    }

    fn write_artifact(root: &Path, path: &str) {
        let full = root.join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, b"artifact").unwrap();
    }

    #[test]
    fn stage_flat_artifacts_deb_and_apk_rows() {
        // The flat rows stage every kind the deb/apk
        // backends produce flat by name into DEBS/APKS,
        // recorded for chown; a kind no row claims stays
        // where the backend collected it.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let artifacts = [
            ("deb", "usr/src/packages/BUILD/demo_1.0_amd64.deb"),
            ("changes", "usr/src/packages/BUILD/demo_1.0_amd64.changes"),
            ("dsc", "usr/src/packages/BUILD/demo_1.0.dsc"),
            ("source-tarball", "usr/src/packages/BUILD/demo_1.0.tar.xz"),
            (
                "buildinfo",
                "usr/src/packages/BUILD/demo_1.0_amd64.buildinfo",
            ),
            ("apk", "usr/src/packages/OTHER/x86_64/demo-1.0-r0.apk"),
            ("apk-index", "usr/src/packages/OTHER/x86_64/APKINDEX.tar.gz"),
            ("apk-public-key", "home/abuild/.config/abuild/demo.rsa.pub"),
            ("other", "usr/src/packages/OTHER/demo.log"),
        ];
        for (_, path) in artifacts {
            write_artifact(&root, path);
        }
        let verdict = verdict_with_artifacts(&artifacts);
        let mut chown = Vec::new();
        stage_artifacts(&root, &verdict, &mut chown).unwrap();
        for dest in [
            "DEBS/demo_1.0_amd64.deb",
            "DEBS/demo_1.0_amd64.changes",
            "DEBS/demo_1.0.dsc",
            "DEBS/demo_1.0.tar.xz",
            "DEBS/demo_1.0_amd64.buildinfo",
            "APKS/demo-1.0-r0.apk",
            "APKS/APKINDEX.tar.gz",
            "APKS/demo.rsa.pub",
        ] {
            let staged = root.join(TOPDIR).join(dest);
            assert_eq!(fs::read(&staged).unwrap(), b"artifact", "{dest}");
            assert!(chown.contains(&staged), "{dest} not in {chown:?}");
        }
        assert!(
            chown.contains(&root.join(TOPDIR).join("DEBS")),
            "DEBS dir not recorded: {chown:?}"
        );
        assert!(
            chown.contains(&root.join(TOPDIR).join("APKS")),
            "APKS dir not recorded: {chown:?}"
        );
        // The unclaimed kind stays where it was collected:
        // neither flat row (DEBS/APKS) claims it.
        assert_eq!(
            fs::read(root.join("usr/src/packages/OTHER/demo.log")).unwrap(),
            b"artifact"
        );
        assert!(!root.join(TOPDIR).join("DEBS/demo.log").exists());
        assert!(!root.join(TOPDIR).join("APKS/demo.log").exists());
        // Staging copies rather than moves, so OTHER intact
        // above does not rule out an extra copy to the
        // collection root.
        assert!(!root.join(TOPDIR).join("demo.log").exists());
    }

    #[test]
    fn stage_flat_deb_collision_refuses_different_source() {
        // Two deb sources for one DEBS name refuse naming
        // the destination.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        write_artifact(&root, "usr/src/packages/BUILD/a/demo.deb");
        write_artifact(&root, "usr/src/packages/BUILD/b/demo.deb");
        let verdict = verdict_with_artifacts(&[
            ("deb", "usr/src/packages/BUILD/a/demo.deb"),
            ("deb", "usr/src/packages/BUILD/b/demo.deb"),
        ]);
        let mut chown = Vec::new();
        let error = stage_artifacts(&root, &verdict, &mut chown).unwrap_err();
        assert!(error.contains("collide"), "{error}");
        assert!(error.contains("DEBS"), "{error}");
    }

    #[test]
    fn stage_flat_apk_already_placed_verified_and_recorded() {
        // An apk artifact already at APKS/<name> is verified
        // in place under the same discipline as a copied row
        // (see the refusal cases below) and, when its bytes
        // match the manifest, left in place with it and its
        // parent recorded for chown. A different source for
        // the same name refuses like the other flat rows.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let placed = format!("{TOPDIR}/APKS/demo-1.0-r0.apk");
        write_artifact(&root, &placed);
        let verdict = verdict_with_artifacts(&[("apk", &placed)]);
        let mut chown = Vec::new();
        stage_artifacts(&root, &verdict, &mut chown).unwrap();
        let full = root.join(&placed);
        assert_eq!(fs::read(&full).unwrap(), b"artifact");
        assert_eq!(chown.iter().filter(|path| *path == &full).count(), 1);
        assert!(
            chown.contains(&root.join(TOPDIR).join("APKS")),
            "APKS dir not recorded: {chown:?}"
        );
        // Different-source collision refuses naming the
        // destination; the first staged bytes stay, the
        // second source never overwrites them. Distinct
        // contents (each with its own manifest
        // size/digest) make an overwrite visible.
        write_artifact(&root, "usr/src/packages/OTHER/b/demo.apk");
        let second = root.join("usr/src/packages/OTHER/a/demo.apk");
        fs::create_dir_all(second.parent().unwrap()).unwrap();
        fs::write(&second, b"second!!").unwrap();
        let verdict = verdict_with_artifact_metadata(&[
            (
                "apk",
                "usr/src/packages/OTHER/b/demo.apk",
                8,
                ARTIFACT_SHA256,
            ),
            (
                "apk",
                "usr/src/packages/OTHER/a/demo.apk",
                8,
                // sha256 of "second!!"
                "6268b3e1917fa52e4dcd9aa74f266dc9a1f82123aa24e400c418d35eccbedbf4",
            ),
        ]);
        let mut chown = Vec::new();
        let error = stage_artifacts(&root, &verdict, &mut chown).unwrap_err();
        assert!(error.contains("collide"), "{error}");
        assert!(error.contains("APKS"), "{error}");
        assert_eq!(
            fs::read(root.join(TOPDIR).join("APKS/demo.apk")).unwrap(),
            b"artifact"
        );
    }

    #[test]
    fn stage_flat_already_placed_refuses_unverified() {
        // Already-placed is not unverified: every flat row
        // refuses an artifact at
        // its destination that is missing, the wrong size,
        // or digest-mismatched against the manifest, naming
        // it -- the same refusal a copied row gives. A
        // refusal neither rewrites nor removes the placed
        // bytes and records no chown for the destination.
        let apk = format!("{TOPDIR}/APKS/demo-1.0-r0.apk");
        let deb = format!("{TOPDIR}/DEBS/demo_1.0_amd64.deb");
        // (kind, placed path, bytes at destination, refusal)
        let cases: &[(&str, &str, Option<&[u8]>, &str)] = &[
            ("apk", &apk, Some(b"placed!!"), "digest"),
            ("apk", &apk, Some(b"short"), "manifest records"),
            ("apk", &apk, None, "missing"),
            ("deb", &deb, Some(b"placed!!"), "digest"),
            ("deb", &deb, Some(b"short"), "manifest records"),
            ("deb", &deb, None, "missing"),
        ];
        for (kind, placed, bytes, refusal) in cases {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            let full = root.join(placed);
            if let Some(bytes) = bytes {
                fs::create_dir_all(full.parent().unwrap()).unwrap();
                fs::write(&full, bytes).unwrap();
            }
            let verdict = verdict_with_artifacts(&[(kind, placed)]);
            let mut chown = Vec::new();
            let error = stage_artifacts(&root, &verdict, &mut chown).unwrap_err();
            // The refusal names the join-built destination, whose
            // display uses backslash separators on Windows; compare
            // separator-normalised against the manifest path.
            assert!(
                error.replace('\\', "/").contains(placed),
                "{kind} {refusal}: {error}"
            );
            assert!(error.contains(refusal), "{kind} {refusal}: {error}");
            assert!(!chown.contains(&full), "{kind} {refusal}: {chown:?}");
            if let Some(bytes) = bytes {
                assert_eq!(fs::read(&full).unwrap(), *bytes, "{kind} {refusal}");
            }
        }
        // A directory at the destination is not a regular
        // file, on either row.
        for (kind, placed) in [("apk", &apk), ("deb", &deb)] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            fs::create_dir_all(root.join(placed)).unwrap();
            let verdict = verdict_with_artifacts(&[(kind, placed)]);
            let mut chown = Vec::new();
            let error = stage_artifacts(&root, &verdict, &mut chown).unwrap_err();
            assert!(error.contains("not a regular file"), "{kind}: {error}");
            assert!(root.join(placed).is_dir(), "{kind}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn stage_flat_already_placed_symlink_refuses() {
        // A symlink at the destination stays a refusal, not
        // a collected symlink, even when its target holds
        // the manifest bytes: copied rows open the source
        // no-follow, and already-placed rows do the same.
        let apk = format!("{TOPDIR}/APKS/demo-1.0-r0.apk");
        let deb = format!("{TOPDIR}/DEBS/demo_1.0_amd64.deb");
        for (kind, placed) in [("apk", &apk), ("deb", &deb)] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            write_artifact(&root, "usr/src/packages/OTHER/target.bin");
            let full = root.join(placed);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(root.join("usr/src/packages/OTHER/target.bin"), &full)
                .unwrap();
            let verdict = verdict_with_artifacts(&[(kind, placed)]);
            let mut chown = Vec::new();
            let error = stage_artifacts(&root, &verdict, &mut chown).unwrap_err();
            assert!(error.contains("not a regular file"), "{kind}: {error}");
            assert!(
                fs::symlink_metadata(&full)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "{kind}"
            );
            assert!(!chown.contains(&full), "{kind}: {chown:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn stage_flat_already_placed_special_bits_stripped() {
        // A copied row publishes the source mode masked to
        // 0o777, so special bits never reach the collection;
        // a verified already-placed artifact ends in the
        // same state instead of keeping a setuid bit into
        // the bs_worker collection.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let placed = format!("{TOPDIR}/APKS/demo-1.0-r0.apk");
        write_artifact(&root, &placed);
        let full = root.join(&placed);
        fs::set_permissions(&full, fs::Permissions::from_mode(0o4755)).unwrap();
        let verdict = verdict_with_artifacts(&[("apk", &placed)]);
        let mut chown = Vec::new();
        stage_artifacts(&root, &verdict, &mut chown).unwrap();
        assert_eq!(
            fs::metadata(&full).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        assert_eq!(fs::read(&full).unwrap(), b"artifact");
    }

    #[test]
    fn stage_flat_missing_source_errors_naming_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let verdict = verdict_with_artifacts(&[("deb", "usr/src/packages/BUILD/demo.deb")]);
        let mut chown = Vec::new();
        let error = stage_artifacts(&root, &verdict, &mut chown).unwrap_err();
        assert!(error.contains("demo.deb"), "{error}");
        assert!(error.contains("missing"), "{error}");
    }

    /// The typed verdict document finish wrote at `path`,
    /// deserialized and judged as a demoted success: a
    /// failure outcome, an incomplete manifest, and a
    /// failed Artifacts stage with no process exit code.
    #[cfg(unix)]
    fn assert_demoted_verdict(path: &Path) -> Verdict {
        let document: Verdict = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(document.outcome(), Outcome::Failure, "{document:?}");
        assert!(!document.manifest().is_complete(), "{document:?}");
        let artifacts = document
            .stages()
            .iter()
            .find(|result| result.stage().known() == Some(Stage::Artifacts))
            .expect("artifacts stage recorded");
        assert_eq!(
            artifacts.outcome(),
            buildcrab_core::contract::StageOutcome::Failed
        );
        assert_eq!(artifacts.exit_code(), None);
        document
    }

    #[cfg(unix)]
    #[test]
    fn finish_staging_failure_fails_success_verdict_and_logs_it() {
        // Through finish, not only the staging helper: a
        // success verdict whose manifest artifact is missing
        // at staging exits 1 (never the verdict's 0), the
        // log names the staging failure as a failed build,
        // and the typed verdict document records the
        // demotion instead of the staged success.
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let logfile = root.join(".build.log");
        let mut context = test_context(root.clone(), logfile.clone(), RootState::Marked);
        let verdict_path = dir.path().join("verdict.json");
        context.typed_records.verdict = Some(verdict_path.clone());
        let args = parse_ok(&["--root", root.to_str().unwrap(), "demo.spec"]);
        let recipe = Recipe {
            build_type: BuildType::Spec,
            relative: PathBuf::from("demo.spec"),
            file_name: "demo.spec".to_owned(),
            sources: dir.path().to_owned(),
        };
        let rpm_path = "home/abuild/rpmbuild/RPMS/x86_64/demo-1-1.x86_64.rpm";
        let verdict = verdict_with_artifact(rpm_path, 8);
        let code = finish(&args, &context, &recipe, Some(&verdict), None);
        assert_eq!(code, 1);
        let log = fs::read_to_string(&logfile).unwrap();
        assert!(log.contains(rpm_path), "{log}");
        assert!(log.contains("missing"), "{log}");
        assert!(log.contains("failed \"build demo.spec\""), "{log}");
        assert!(!log.contains("finished \"build demo.spec\""), "{log}");
        let document = assert_demoted_verdict(&verdict_path);
        assert!(
            document
                .diagnostic()
                .is_some_and(|diagnostic| diagnostic.contains(rpm_path)),
            "{document:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn finish_lint_copy_failure_demotes_success_verdict() {
        // Layout staging succeeds and the manifest lists
        // the rpmcrab document this invocation produced,
        // but copying it to the worker-named path refuses
        // (a planted symlink at the target): finish exits
        // 1 and the typed verdict demotes the success,
        // never publishing it beside a lint record that
        // never landed.
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let logfile = root.join(".build.log");
        let mut context = test_context(root.clone(), logfile.clone(), RootState::Marked);
        let verdict_path = dir.path().join("verdict.json");
        let rpmcrab_path = dir.path().join("rpmcrab.json");
        std::os::unix::fs::symlink(dir.path().join("elsewhere.json"), &rpmcrab_path).unwrap();
        context.typed_records = TypedRecords {
            verdict: Some(verdict_path.clone()),
            rpmcrab: Some(rpmcrab_path),
        };
        let args = parse_ok(&["--root", root.to_str().unwrap(), "demo.spec"]);
        let recipe = Recipe {
            build_type: BuildType::Spec,
            relative: PathBuf::from("demo.spec"),
            file_name: "demo.spec".to_owned(),
            sources: dir.path().to_owned(),
        };
        write_artifact(&root, "usr/src/packages/OTHER/rpmcrab.json");
        let verdict = verdict_with_artifacts(&[("rpmcrab", "usr/src/packages/OTHER/rpmcrab.json")]);
        let code = finish(&args, &context, &recipe, Some(&verdict), None);
        assert_eq!(code, 1);
        assert!(
            !dir.path().join("elsewhere.json").exists(),
            "lint copy wrote through the planted symlink"
        );
        let document = assert_demoted_verdict(&verdict_path);
        assert!(
            document
                .diagnostic()
                .is_some_and(|diagnostic| diagnostic.contains("rpmcrab")),
            "{document:?}"
        );
        let log = fs::read_to_string(&logfile).unwrap();
        assert!(log.contains("failed \"build demo.spec\""), "{log}");
    }

    #[test]
    fn changelog_malformed_changes_refuses_before_adoption() {
        // A .changes outside the accepted grammar refuses at
        // init naming it; --clean deletes nothing, no marker.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let recipe = write_recipe(dir.path());
        fs::write(recipe.with_file_name("demo.changes"), "not a changelog\n").unwrap();
        let code = run_args(
            &[
                "--clean",
                "--changelog",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "stock");
        assert!(!root.join(ENGINE_MARKER).exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("demo.changes"), "{log}");
    }

    #[test]
    fn changelog_malformed_second_entry_refuses_before_adoption() {
        // A separator starts a new entry: a malformed heading
        // after it is not body text of the previous entry, so
        // init refuses and --clean deletes nothing.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let recipe = write_recipe(dir.path());
        fs::write(
            recipe.with_file_name("demo.changes"),
            "-------------------------------------------------------------------\n\
             Mon Dec  1 10:00:00 UTC 2025 - a@example.com\n\n- first\n\n\
             -------------------------------------------------------------------\n\
             Bogus Dec 20 01:00:00 UTC 2026 - B <b@example.org>\n\n- second\n",
        )
        .unwrap();
        let code = run_args(
            &[
                "--clean",
                "--changelog",
                "--baselibs-internal",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "stock");
        assert!(!root.join(ENGINE_MARKER).exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("demo.changes"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
    }

    #[test]
    fn changelog_epoch_out_of_bounds_refuses_naming_changes() {
        // The converter accepts epoch zero and dates beyond
        // 2100-01-01; the request builder refuses both. The
        // refusal names the .changes file, like a malformed
        // heading, and --clean deletes nothing.
        // A 1970 heading derives epoch zero, a real
        // epoch that validates as-is; only the
        // far-future heading refuses.
        let heading = "Sat Jan  2 00:00:00 UTC 2100 - a@example.com";
        {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("keep"), "stock").unwrap();
            let recipe = write_recipe(dir.path());
            fs::write(
                recipe.with_file_name("demo.changes"),
                format!(
                    "-------------------------------------------------------------------\n{heading}\n\n- fix thing\n"
                ),
            )
            .unwrap();
            let code = run_args(
                &[
                    "--clean",
                    "--changelog",
                    "--root",
                    root.to_str().unwrap(),
                    recipe.to_str().unwrap(),
                ],
                dir.path(),
            );
            assert_eq!(code, 1, "{heading}");
            assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "stock");
            assert!(!root.join(ENGINE_MARKER).exists(), "{heading}");
            let log = fs::read_to_string(root.join(".build.log")).unwrap();
            assert!(log.contains("demo.changes"), "{heading}: {log}");
            assert!(log.contains("source_date_epoch"), "{heading}: {log}");
        }
    }

    #[test]
    fn changelog_without_changes_warns_and_builds() {
        // No .changes beside the recipe is the stock
        // no-changelog build: accepted, warned in the log.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let recipe = write_recipe(dir.path());
        let code = run_args(
            &[
                "--clean",
                "--changelog",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(root.join(ENGINE_MARKER).is_file());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("no .changes file beside demo.spec"), "{log}");
    }

    #[test]
    fn changelog_for_deb_with_changes_trigger_is_modelled() {
        // bs_worker passes --changelog unconditionally; a
        // .changes beside a deb recipe is the debtransform
        // generated-changelog shape the deb backend models
        // (and inert in the native/control forms, as stock),
        // so init passes and the root is adopted under
        // --clean; the build proceeds (no distro
        // identity in this fixture).
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("demo.dsc");
        fs::write(&recipe, "Format: 3.0 (native)\nSource: demo\nBinary: demo\nArchitecture: amd64\nVersion: 1.0\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n demo deb misc optional arch=amd64\nChecksums-Sha256:\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 demo_1.0.tar.gz\nFiles:\n 0123456789abcdef0123456789abcdef 1234 demo_1.0.tar.gz\n").unwrap();
        fs::write(sources.join("demo_1.0.tar.gz"), "tar").unwrap();
        fs::write(
            sources.join("demo.changes"),
            "demo (1) unstable; urgency=low\n",
        )
        .unwrap();
        let code = run_args(
            &[
                "--clean",
                "--changelog",
                "--arch",
                "amd64",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(!root.join("keep").exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(!log.contains("not modelled"), "{log}");
    }

    #[test]
    fn changelog_for_deb_is_a_worker_flag_noop() {
        // bs_worker passes --changelog unconditionally; stock
        // ignores it for a deb build, so init passes, the
        // root is adopted under --clean, and the build
        // proceeds (no distro identity in this
        // fixture).
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("demo.dsc");
        fs::write(&recipe, "Format: 3.0 (native)\nSource: demo\nBinary: demo\nArchitecture: amd64\nVersion: 1.0\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n demo deb misc optional arch=amd64\nChecksums-Sha256:\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 demo_1.0.tar.gz\nFiles:\n 0123456789abcdef0123456789abcdef 1234 demo_1.0.tar.gz\n").unwrap();
        fs::write(sources.join("demo_1.0.tar.gz"), "tar").unwrap();
        let code = run_args(
            &[
                "--clean",
                "--changelog",
                "--arch",
                "amd64",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(!root.join("keep").exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("backend deb"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
    }

    #[test]
    fn changelog_and_baselibs_triggers_are_inert_for_apk() {
        // abuild stamps no changelog and generates no
        // baselibs: on apk the scheduler-generic flags are
        // stock no-ops even beside triggering files. The
        // run may still refuse later (no distro identity
        // here); it must not refuse naming either trigger.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("APKBUILD");
        fs::write(&recipe, "pkgname=demo\npkgver=1\npkgrel=0\n").unwrap();
        fs::write(sources.join("demo.changes"), "demo (1) unstable\n").unwrap();
        fs::write(sources.join("baselibs.conf"), "demo\n").unwrap();
        run_args(
            &[
                "--clean",
                "--changelog",
                "--baselibs-internal",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(!log.contains("--changelog with"), "{log}");
        assert!(!log.contains("--baselibs-internal with"), "{log}");
        // Explicit --baselibs is not the scheduler-generic
        // flag: it refuses naming the capability, apk too.
        run_args(
            &[
                "--clean",
                "--baselibs",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("baselibs"), "{log}");
    }

    #[test]
    fn baselibs_internal_without_naming_conf_adopts_under_clean() {
        // bs_worker passes --clean --changelog
        // --baselibs-internal unconditionally: with no
        // baselibs.conf naming a built package the stock run
        // creates nothing, init validation passes, the stock
        // root is adopted, and the build proceeds.
        // A config naming another package is the
        // same no-op.
        for conf in [None, Some("other\n")] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("keep"), "stock").unwrap();
            let recipe = write_recipe(dir.path());
            if let Some(conf) = conf {
                fs::write(recipe.with_file_name("baselibs.conf"), conf).unwrap();
            }
            let code = run_args(
                &[
                    "--clean",
                    "--changelog",
                    "--baselibs-internal",
                    "--arch",
                    "x86_64",
                    "--root",
                    root.to_str().unwrap(),
                    recipe.to_str().unwrap(),
                ],
                dir.path(),
            );
            assert_eq!(code, 1, "{conf:?}");
            assert!(root.join(ENGINE_MARKER).is_file(), "{conf:?}");
            assert!(!root.join("keep").exists(), "{conf:?}");
            let log = fs::read_to_string(root.join(".build.log")).unwrap();
            assert!(!log.contains("baselibs"), "{conf:?}: {log}");
            assert!(log.contains("mode engine-root"), "{conf:?}: {log}");
            assert!(!log.contains("does not claim"), "{conf:?}: {log}");
            assert!(log.contains("backend rpm"), "{conf:?}: {log}");
        }
    }

    #[test]
    fn baselibs_internal_unmodelled_naming_refuses_before_adoption() {
        // A baselibs.conf naming the built package with a
        // generation-shaping directive outside the modelled
        // bound refuses at init naming it and
        // --clean deletes nothing. Modelled naming is covered
        // by the generation plan tests in the rpm backend.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let recipe = write_recipe(dir.path());
        fs::write(
            recipe.with_file_name("baselibs.conf"),
            "targettype 32bit package demo\nprefix relative/path\n",
        )
        .unwrap();
        let code = run_args(
            &[
                "--clean",
                "--baselibs-internal",
                "--arch",
                "i586",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "stock");
        assert!(!root.join(ENGINE_MARKER).exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("baselibs.conf"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
    }

    #[test]
    fn baselibs_internal_modelled_naming_with_debuginfo_adopts() {
        // Modelled naming plus debuginfo is inside the
        // generation core (the empty-debugsource shape;
        // the generation script refuses a surviving
        // debuginfo rpm in the root), however debuginfo
        // is requested: the --debuginfo flag and
        // BUILD_DEBUG alone both plan, so init adopts
        // the root instead of refusing before adoption.
        for debuginfo_flag in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("keep"), "stock").unwrap();
            let recipe = write_recipe(dir.path());
            fs::write(
                recipe.with_file_name("baselibs.conf"),
                "targettype 32bit package demo\n",
            )
            .unwrap();
            let mut args: Vec<String> = [
                "--clean",
                "--baselibs-internal",
                "--arch",
                "i586",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ]
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect();
            if debuginfo_flag {
                args.insert(2, "--debuginfo".to_owned());
            }
            let mut env = env(dir.path());
            if !debuginfo_flag {
                env.vars.insert("BUILD_DEBUG".to_owned(), "1".to_owned());
            }
            let code = run_with_env(&args, &registry().unwrap(), &env);
            assert_eq!(code, 1, "debuginfo_flag={debuginfo_flag}");
            // Adoption happened: --clean removed the stock
            // marker file and the engine marker is present.
            // The build itself then fails on the empty
            // root fixture, which is not this test's shape.
            assert!(
                !root.join("keep").exists(),
                "debuginfo_flag={debuginfo_flag}"
            );
            assert!(
                root.join(ENGINE_MARKER).exists(),
                "debuginfo_flag={debuginfo_flag}"
            );
        }
    }

    #[test]
    fn baselibs_internal_noarch_package_refuses_before_adoption() {
        // BuildArch: noarch under an x86_64 request: the
        // config declares a target for noarch and names the
        // package, so generation would trigger. Init must
        // refuse before adoption, agreeing with planning;
        // --clean deletes nothing.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let recipe = write_recipe(dir.path());
        fs::write(
            &recipe,
            "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n",
        )
        .unwrap();
        fs::write(
            recipe.with_file_name("baselibs.conf"),
            "arch noarch targets i586:32bit\ndemo\n",
        )
        .unwrap();
        let code = run_args(
            &[
                "--clean",
                "--baselibs-internal",
                "--arch",
                "x86_64",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "stock");
        assert!(!root.join(ENGINE_MARKER).exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("baselibs.conf"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
    }

    #[test]
    fn baselibs_internal_for_deb_refuses_naming_the_capability() {
        // bs_worker passes --baselibs-internal unconditionally;
        // stock generates only on the rpm path. A baselibs.conf
        // beside a deb recipe is the unmodelled trigger: init
        // refuses naming it, before --clean adoption deletes
        // anything.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("demo.dsc");
        fs::write(&recipe, "Format: 3.0 (quilt)\nSource: demo\n").unwrap();
        fs::write(sources.join("baselibs.conf"), "demo\n").unwrap();
        let code = run_args(
            &[
                "--clean",
                "--baselibs-internal",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert_eq!(fs::read_to_string(root.join("keep")).unwrap(), "stock");
        assert!(!root.join(ENGINE_MARKER).exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("baselibs"), "{log}");
    }

    #[test]
    fn baselibs_internal_for_deb_is_a_worker_flag_noop() {
        // bs_worker passes --baselibs-internal unconditionally; stock
        // ignores it for a deb build, so init passes, the
        // root is adopted under --clean, and the build
        // proceeds (no distro identity in this
        // fixture).
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("demo.dsc");
        fs::write(&recipe, "Format: 3.0 (native)\nSource: demo\nBinary: demo\nArchitecture: amd64\nVersion: 1.0\nMaintainer: A <a@example.org>\nBuild-Depends: debhelper-compat (= 13)\nPackage-List:\n demo deb misc optional arch=amd64\nChecksums-Sha256:\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1234 demo_1.0.tar.gz\nFiles:\n 0123456789abcdef0123456789abcdef 1234 demo_1.0.tar.gz\n").unwrap();
        fs::write(sources.join("demo_1.0.tar.gz"), "tar").unwrap();
        let code = run_args(
            &[
                "--clean",
                "--baselibs-internal",
                "--arch",
                "amd64",
                "--root",
                root.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(!root.join("keep").exists());
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("backend deb"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unverifiable_needs_fresh_start_not_a_build_uid() {
        // Freshness is the whole identity model: any unreadable
        // process started since the marker is unverifiable,
        // whatever uid it runs as; one started before is not.
        let boot = std::time::SystemTime::UNIX_EPOCH;
        let marker = boot + std::time::Duration::from_secs(1_000);
        let ticks = rustix::param::clock_ticks_per_second();
        assert!(started_since_marker(1_060 * ticks, Some(boot), marker));
        assert!(!started_since_marker(900 * ticks, Some(boot), marker));
        // Unknown boot time cannot prove predating.
        assert!(started_since_marker(900 * ticks, None, marker));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn link_tie_and_mountinfo_parsing() {
        let root = Path::new("/build/root");
        assert!(link_tied(Path::new("/build/root"), root));
        assert!(link_tied(Path::new("/build/root/usr"), root));
        assert!(link_tied(Path::new("/build/root (deleted)"), root));
        assert!(link_tied(Path::new("/build/root/usr (deleted)"), root));
        assert!(!link_tied(Path::new("/build/rootx"), root));
        assert!(!link_tied(Path::new("/build"), root));
        let mountinfo = "22 1 0:21 / /proc rw,nosuid - proc proc rw,hidepid=2,gid=1000\n\
                         23 1 8:1 / /build/root rw - ext4 /dev/sda rw\n\
                         24 23 0:22 / /build/root/proc rw - proc proc rw\n\
                         25 1 0:21 / /proc rw - proc proc rw,hidepid=off\n";
        // The last /proc mount wins; hidepid=off is the kernel spelling of 0.
        assert_eq!(proc_hidepid(mountinfo), Ok((0, None)));
        let hidden = "22 1 0:21 / /proc rw - proc proc rw,hidepid=2,gid=1000\n";
        assert_eq!(proc_hidepid(hidden), Ok((2, Some(1000))));
        assert_eq!(
            mount_under_root(mountinfo, root),
            Ok(Some(PathBuf::from("/build/root/proc")))
        );
        assert_eq!(mount_under_root(hidden, root), Ok(None));
        // A mount at the path itself is named at it,
        // never inside itself.
        assert_eq!(
            mount_refusal_message(root, root),
            "/build/root is a mount point at /build/root; unmount it first"
        );
        assert_eq!(
            mount_refusal_message(Path::new("/build/root/proc"), root),
            "/build/root/proc is a mount point inside /build/root; unmount it first"
        );
    }

    #[test]
    fn lifecycle_combinations_refuse() {
        for args in [
            vec!["--wipe", "--kill"],
            vec!["--kill", "--clean"],
            vec!["--wipe", "demo.spec"],
            vec!["--kill", "--changelog"],
            vec!["--sysrq"],
            vec!["--sysrq", "ab"],
            vec!["--sysrq=s", "--root", "/r", "demo.spec"],
        ] {
            let exit = parse_err(&args);
            assert_eq!(exit.code, 1, "{args:?}");
        }
        assert!(
            parse_err(&["--kill", "--baselibs-internal"])
                .message
                .contains("--baselibs-internal")
        );
        // bs_worker lifecycle shapes parse: root plus inert VM
        // plumbing only.
        parse_ok(&["--root", "/r", "--vm-type", "docker", "--kill"]);
        parse_ok(&["--root", "/r", "--vm-disk", "/disk", "--wipe"]);
        parse_ok(&["--root", "/r", "--sysrq", "s"]);
    }

    #[test]
    fn kill_and_sysrq_are_marker_safe() {
        let dir = tempfile::tempdir().unwrap();
        // Unmarked root: kill refuses, nothing signalled.
        let unmarked = dir.path().join("unmarked");
        fs::create_dir_all(&unmarked).unwrap();
        assert_eq!(
            run_args(
                &["--kill", "--root", unmarked.to_str().unwrap()],
                dir.path()
            ),
            1
        );
        // Marked root with nothing running: already killed on
        // Linux; non-Linux cannot verify tied processes and
        // refuses kill and wipe, leaving the root in place.
        let root = marked_root(dir.path());
        // Sysrq refuses before touching the root.
        assert_eq!(
            run_args(
                &["--sysrq", "s", "--root", root.to_str().unwrap()],
                dir.path()
            ),
            1
        );
        assert!(root.join(ENGINE_MARKER).exists());
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                run_args(&["--kill", "--root", root.to_str().unwrap()], dir.path()),
                0
            );
            assert_eq!(
                run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path()),
                0
            );
            assert!(!root.exists());
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(
                run_args(&["--kill", "--root", root.to_str().unwrap()], dir.path()),
                1
            );
            assert_eq!(
                run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path()),
                1
            );
            assert!(root.join(ENGINE_MARKER).exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kill_signals_only_processes_tied_to_the_marked_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let mut tied = std::process::Command::new("sleep")
            .arg("30")
            .current_dir(&root)
            .spawn()
            .unwrap();
        let mut untied = std::process::Command::new("sleep")
            .arg("30")
            .current_dir(dir.path())
            .spawn()
            .unwrap();
        // Wipe refuses while the tied process runs.
        let wipe_code = run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path());
        let kill_code = run_args(
            &[
                "--kill",
                "--vm-type",
                "docker",
                "--root",
                root.to_str().unwrap(),
            ],
            dir.path(),
        );
        let tied_status = tied.wait().unwrap();
        let untied_alive = untied.try_wait().unwrap().is_none();
        let _ = untied.kill();
        let _ = untied.wait();
        assert_eq!(wipe_code, 1);
        assert!(root.exists());
        assert_eq!(kill_code, 0);
        assert!(!tied_status.success(), "{tied_status}");
        assert!(untied_alive, "untied process was signalled");
        // After the kill, wipe removes the marked root.
        assert_eq!(
            run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path()),
            0
        );
        assert!(!root.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kill_signals_descendants_whose_links_point_outside_the_root() {
        // The child chdir'd out of the root: it is tied only by
        // descent, and signalling must follow the scan's
        // descendant closure, not the child's own links.
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let pid_file = dir.path().join("child-pid");
        let script = format!(
            "cd /tmp && sleep 30 & echo $! > {}; wait",
            pid_file.display()
        );
        let mut parent = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .current_dir(&root)
            .spawn()
            .unwrap();
        let mut child_pid = None;
        for _ in 0..200 {
            if let Ok(text) = fs::read_to_string(&pid_file)
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                child_pid = Some(pid);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let child_pid = child_pid.expect("child pid recorded");
        let kill_code = run_args(&["--kill", "--root", root.to_str().unwrap()], dir.path());
        let _ = parent.kill();
        let _ = parent.wait();
        // The child is not ours to wait on; poll /proc for its
        // exit (a zombie reparented to init is reaped there).
        let mut child_gone = false;
        for _ in 0..200 {
            match fs::read_to_string(format!("/proc/{child_pid}/stat")) {
                Err(_) => {
                    child_gone = true;
                    break;
                }
                Ok(stat)
                    if parse_proc_stat(&stat)
                        .is_some_and(|parsed| matches!(parsed.state, 'Z' | 'X' | 'x')) =>
                {
                    child_gone = true;
                    break;
                }
                Ok(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        if !child_gone
            && let Some(pid) = rustix::process::Pid::from_raw(i32::try_from(child_pid).unwrap_or(0))
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
        assert_eq!(kill_code, 0);
        assert!(child_gone, "descendant {child_pid} survived --kill");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mountinfo_parsing_fails_closed() {
        // No /proc mount listed, an unmodelled hidepid value,
        // and a malformed line are all unverifiable, never
        // read as "no hiding" or "no mount inside the root".
        assert!(proc_hidepid("").is_err());
        assert!(proc_hidepid("1 0 0:1 / /proc rw - proc proc rw,hidepid=banana\n").is_err());
        assert_eq!(
            proc_hidepid("1 0 0:1 / /proc rw - proc proc rw,hidepid=invisible,gid=100\n").unwrap(),
            (2, Some(100))
        );
        assert!(mount_under_root("garbage\n", Path::new("/root")).is_err());
        assert_eq!(
            mount_under_root(
                "1 0 0:1 / /root/sub rw - tmpfs tmpfs rw\n",
                Path::new("/root")
            )
            .unwrap(),
            Some(PathBuf::from("/root/sub"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scan_classification_fails_closed_on_unverifiable() {
        // Fabricated snapshot, no host /proc: an unreadable
        // build-identity process (root) started since the
        // marker is unverifiable and blocks the verbs; an
        // unreadable other-user process does not; descendants
        // inherit both tied and unverifiable; the caller chain
        // is never tied or unverifiable.
        let proc = |pid: u32, ppid: u32, tie: ProcessTie, unverifiable: bool| {
            ScanEntry::Process(ProcSnapshot {
                id: ProcId {
                    pid,
                    start_ticks: 1,
                },
                ppid,
                tie,
                unverifiable,
            })
        };
        let caller: std::collections::BTreeSet<u32> = [100, 90].into_iter().collect();
        let entries = vec![
            // Caller chain: tied ancestor reported separately,
            // unreadable caller never unverifiable.
            proc(100, 90, ProcessTie::Unreadable, true),
            proc(90, 1, ProcessTie::Tied, false),
            // Tied process and its untied descendant.
            proc(200, 90, ProcessTie::Tied, false),
            proc(201, 200, ProcessTie::Untied, false),
            // Unreadable root-identity process since the
            // marker, plus its unreadable descendant.
            proc(300, 1, ProcessTie::Unreadable, true),
            proc(301, 300, ProcessTie::Unreadable, false),
            // Unreadable other-user process: not this build.
            proc(400, 1, ProcessTie::Unreadable, false),
            // Stat-unreadable: build identity counts, other
            // user and caller do not.
            ScanEntry::StatUnverifiable {
                pid: 500,
                build_identity: true,
            },
            ScanEntry::StatUnverifiable {
                pid: 501,
                build_identity: false,
            },
            ScanEntry::StatUnverifiable {
                pid: 100,
                build_identity: true,
            },
        ];
        // Production scope passes every entry through: the
        // host root process counts, fail-closed.
        let all = scope_entries(entries.clone(), &caller, ScanScope::All);
        let scan = classify_processes(&all, &caller);
        let tied: Vec<u32> = scan.tied.iter().map(|proc| proc.pid).collect();
        assert_eq!(tied, [200, 201]);
        let caller_tied: Vec<u32> = scan.caller_tied.iter().map(|proc| proc.pid).collect();
        assert_eq!(caller_tied, [90]);
        // 300 + 301 + stat-unverifiable 500.
        assert_eq!(scan.unverifiable, 3);

        // Subtree scope keeps caller chain + descendants and
        // drops host processes and stat-unverifiable entries;
        // the same snapshot then classifies clean of the
        // host root process.
        let scoped = scope_entries(entries, &caller, ScanScope::Subtree(100));
        let scan = classify_processes(&scoped, &caller);
        assert_eq!(scan.unverifiable, 0);
        assert!(scan.tied.is_empty());
        // The caller chain is retained under subtree scope.
        let caller_tied: Vec<u32> = scan.caller_tied.iter().map(|proc| proc.pid).collect();
        assert_eq!(caller_tied, [90]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kill_signals_respawned_tied_processes() {
        // An untied supervisor respawns a tied child after the
        // first is killed; signalling only the first scan
        // would exit 0 with the respawn alive.
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let count = dir.path().join("respawned");
        let started = dir.path().join("started");
        let script = format!(
            "(cd {} && touch {} && sleep 30); echo x >> {}; (cd {} && sleep 30)",
            root.display(),
            started.display(),
            count.display(),
            root.display()
        );
        // A panic before the kill below (the start
        // deadline, run_args) must not leak the supervisor
        // or its tied child past the test.
        struct SupervisorGuard {
            supervisor: Option<std::process::Child>,
            root: PathBuf,
            dir: PathBuf,
        }
        impl Drop for SupervisorGuard {
            fn drop(&mut self) {
                if let Some(mut supervisor) = self.supervisor.take() {
                    let _ = supervisor.kill();
                    let _ = supervisor.wait();
                    let _ = run_args(
                        &["--kill", "--root", self.root.to_str().unwrap()],
                        &self.dir,
                    );
                }
            }
        }
        let mut guard = SupervisorGuard {
            supervisor: Some(
                std::process::Command::new("sh")
                    .arg("-c")
                    .arg(&script)
                    .current_dir(dir.path())
                    .spawn()
                    .unwrap(),
            ),
            root: root.clone(),
            dir: dir.path().to_path_buf(),
        };
        // Wait for the first tied child to start; a fixed
        // sleep flakes under load when the child has not
        // entered the root yet and kill finds nothing tied.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !started.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "first tied child never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let kill_code = run_args(&["--kill", "--root", root.to_str().unwrap()], dir.path());
        if let Some(mut supervisor) = guard.supervisor.take() {
            let _ = supervisor.kill();
            let _ = supervisor.wait();
        }
        assert_eq!(kill_code, 0);
        assert!(count.exists(), "supervisor never respawned");
        assert_eq!(
            run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path()),
            0
        );
        assert!(!root.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wipe_ignores_zombies_and_kill_takes_stopped_and_exe_tied() {
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        // Zombie tied child: dead, holds nothing, wipe proceeds.
        let mut zombie = std::process::Command::new("sleep")
            .arg("30")
            .current_dir(&root)
            .spawn()
            .unwrap();
        zombie.kill().unwrap();
        for _ in 0..100 {
            let state = fs::read_to_string(format!("/proc/{}/stat", zombie.id()))
                .ok()
                .and_then(|stat| parse_proc_stat(&stat))
                .map(|parsed| parsed.state);
            if state == Some('Z') {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path()),
            0
        );
        let _ = zombie.wait();
        // Stopped tied process: SIGKILL still takes it.
        let root = marked_root(dir.path());
        let mut stopped = std::process::Command::new("sleep")
            .arg("30")
            .current_dir(&root)
            .spawn()
            .unwrap();
        let pid = rustix::process::Pid::from_raw(i32::try_from(stopped.id()).unwrap()).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::STOP).unwrap();
        assert_eq!(
            run_args(&["--kill", "--root", root.to_str().unwrap()], dir.path()),
            0
        );
        assert!(!stopped.wait().unwrap().success());
        assert_eq!(
            run_args(&["--wipe", "--root", root.to_str().unwrap()], dir.path()),
            0
        );
    }

    #[test]
    fn bare_name_validation_refuses_traversal() {
        assert!(
            parse_err(&["--hostarch", "../evil"])
                .message
                .contains("--hostarch")
        );
        assert!(
            parse_err(&["--hostarch", "a/b"])
                .message
                .contains("--hostarch")
        );
        assert!(parse_err(&["--arch=:i586"]).message.contains("--arch"));
        assert!(
            parse_err(&["--arch", "x86_64:../evil"])
                .message
                .contains("--arch")
        );
        // --dist that is not a file must be bare to join configdir.
        let dir = tempfile::tempdir().unwrap();
        let configdir = dir.path().join("config");
        fs::create_dir_all(&configdir).unwrap();
        fs::write(dir.path().join("evil.conf"), "Release: 1\n").unwrap();
        let args = parse_ok(&[
            "--dist",
            "../evil",
            "--configdir",
            configdir.to_str().unwrap(),
        ]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Spec,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("--dist"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_layout_components_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(root.join(TOPDIR)).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(TOPDIR).join("OTHER")).unwrap();
        let recipe = write_recipe(dir.path());
        let code = run_args(
            &[
                "--root",
                root.to_str().unwrap(),
                "--statistics",
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(!outside.join("_statistics").exists());
        // A symlinked default log is not written through.
        let target = dir.path().join("log-target");
        fs::write(&target, "keep").unwrap();
        let _ = fs::remove_file(root.join(".build.log"));
        std::os::unix::fs::symlink(&target, root.join(".build.log")).unwrap();
        let code = run_args(
            &["--root", root.to_str().unwrap(), "missing.spec"],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn repos_directory_marker_carries_package_summaries() {
        // The worker enablement stock stages as
        // repos/.pkgsummaries reaches the request field
        // for docker, whose plan generates the sidecar.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep"), "stock").unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("Dockerfile");
        fs::write(&recipe, "#!BuildTag: example/app:latest\nFROM scratch\n").unwrap();
        let repos = dir.path().join("repos");
        fs::create_dir_all(&repos).unwrap();
        fs::write(repos.join(".pkgsummaries"), "").unwrap();
        let code = run_args(
            &[
                "--clean",
                "--arch",
                "x86_64",
                "--root",
                root.to_str().unwrap(),
                "--repos-directory",
                repos.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(
            !log.contains("generation is not modelled"),
            "generation modelled, no pkgsummaries refusal: {log}"
        );
        // Adoption happened, so restore the sentinel the
        // refusal cases below
        // judge deletion against.
        fs::write(root.join("keep"), "stock").unwrap();
        // The marker reaches the enablement the adapter
        // carries into the request field.
        let args = parse_ok(&["--repos-directory", repos.to_str().unwrap()]);
        assert!(
            package_summaries(
                &args,
                &env(dir.path()),
                "docker",
                &SourceView {
                    path: sources.clone(),
                    _temp: None,
                },
            )
            .unwrap(),
            "repos-directory marker enables package summaries"
        );
        // A repos directory carrying repository
        // definitions refuses naming the entry instead
        // of dropping it.
        fs::write(repos.join("demo.repo"), "[demo]\n").unwrap();
        let code = run_args(
            &[
                "--clean",
                "--arch",
                "x86_64",
                "--root",
                root.to_str().unwrap(),
                "--repos-directory",
                repos.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(root.join("keep").exists(), "refusal deletes nothing");
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("--repos-directory"), "{log}");
        assert!(log.contains("demo.repo"), "{log}");
        assert!(
            parse_ok(&["--repos-directory=-"])
                .repos_directory
                .as_deref()
                == Some("-")
        );
        // A repos directory beside a recipe stock never
        // writes summaries for refuses naming the flag.
        let spec = sources.join("demo.spec");
        fs::write(&spec, "Name: demo\nVersion: 1\nRelease: 1\n").unwrap();
        fs::remove_file(repos.join("demo.repo")).unwrap();
        let code = run_args(
            &[
                "--clean",
                "--arch",
                "x86_64",
                "--root",
                root.to_str().unwrap(),
                "--repos-directory",
                repos.to_str().unwrap(),
                spec.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(root.join("keep").exists(), "refusal deletes nothing");
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("--repos-directory"), "{log}");
    }

    #[test]
    fn silent_drops_refuse_naming_the_flag() {
        for (args, flag) in [
            (
                vec!["--containers-directory", "/containers"],
                "--containers-directory",
            ),
            (vec!["--vm-options", "x"], "--vm-options"),
            (vec!["--vm-filesystem", "ext4"], "--vm-filesystem"),
            (vec!["--vm-mount-options", "x"], "--vm-mount-options"),
            (vec!["--vm-clean"], "--vm-clean"),
            (vec!["--ccache-create-archive"], "--ccache-create-archive"),
            (vec![""], "empty recipe"),
        ] {
            let exit = parse_err(&args);
            assert_eq!(exit.code, 1, "{args:?}");
            assert!(exit.message.contains(flag), "{args:?}: {}", exit.message);
        }
        assert!(
            parse_err(&["--jobs", "4", "--threads", "2"])
                .message
                .contains("--threads")
        );
        assert!(parse_ok(&["--jobs", "4", "--threads", "4"]).jobs == Some(4));
        assert!(
            parse_err(&["--clean", "--no-init"])
                .message
                .contains("--no-init")
        );
        assert!(
            parse_err(&["--sccache-uri", "/a.tar", "--pkg-ccache", "/b.tar"])
                .message
                .contains("--pkg-ccache")
        );
    }

    #[test]
    fn url_forms_refuse_without_echoing_the_value() {
        for value in [
            "redis://localhost:6379",
            "redis:6379",
            "s3:bucket/key",
            "file:/etc/passwd",
            "//host/share/cache.tar",
            "https://user:secret@example.invalid/cache.tar",
        ] {
            let exit = parse_err(&["--sccache-uri", value]);
            assert_eq!(exit.code, 1, "{value}");
            assert!(exit.message.contains("--sccache-uri"), "{}", exit.message);
            assert!(!exit.message.contains("secret"), "{}", exit.message);
            assert!(!exit.message.contains(value), "{}", exit.message);
        }
        // Plain paths pass.
        assert!(parse_ok(&["--sccache-uri", "/var/cache/sccache.tar"]).sccache);
        assert!(parse_ok(&["--sccache-archive", "cache.tar"]).sccache);
        // A Windows drive path is a placed file, not a scheme.
        assert!(!looks_like_url(r"C:\cache\sccache.tar"));
        assert!(!looks_like_url("C:/cache/sccache.tar"));
    }

    #[test]
    fn rpmlist_duplicates_and_constructs_refuse() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("gcc.rpm");
        fs::write(&pkg, b"rpm").unwrap();
        let list = dir.path().join("rpmlist");
        let cases: Vec<String> = vec![
            format!("gcc {0}\ngcc {0}\n", pkg.display()),
            "dist: a\ndist: b\n".to_owned(),
            "preinstallimage:\n".to_owned(),
            "preinstallimage: file:/img.tar\n".to_owned(),
            format!("gcc {} # comment\n", pkg.display()),
            "preinstall: gcc gcc\n".to_owned(),
            "preinstall: gcc\npreinstall: make\n".to_owned(),
            "gcc redis:6379\n".to_owned(),
            "rpmid: gcc:abc\nrpmid: gcc:def\n".to_owned(),
        ];
        for case in cases {
            fs::write(&list, &case).unwrap();
            assert!(
                parse_rpmlist(&list, &env(dir.path())).is_err(),
                "{case:?} must refuse"
            );
        }
        // A BOM is stripped, not treated as part of the first name.
        fs::write(&list, format!("\u{feff}gcc {}\n", pkg.display())).unwrap();
        let parsed = parse_rpmlist(&list, &env(dir.path())).unwrap();
        assert_eq!(parsed.dependencies.len(), 1);
    }

    #[test]
    fn rpmlist_oversized_closure_refuses() {
        // An rpmlist closure past the request dependency
        // bound refuses at parse instead of building a
        // request the contract would reject.
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("rpmlist");
        let mut text = String::new();
        for index in 0..65537 {
            text.push_str(&format!("pkg{index} /deps/pkg{index}.rpm\n"));
        }
        fs::write(&list, text).unwrap();
        let error = parse_rpmlist(&list, &env(dir.path())).unwrap_err();
        assert!(error.contains("dependencies"), "{error}");
    }

    #[test]
    fn build_meta_hdrmd5_attaches_to_rpmlist_dependencies() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("bash.rpm");
        fs::write(&pkg, b"rpm").unwrap();
        let list = dir.path().join("rpmlist");
        fs::write(&list, format!("bash {}\n", pkg.display())).unwrap();
        let digest = "0123456789abcdef0123456789abcdef";
        // The leading source line is skipped; the digest
        // line attaches to the named dependency.
        let mut parsed = parse_rpmlist(&list, &env(dir.path())).unwrap();
        apply_build_meta_hdrmd5(
            &mut parsed,
            format!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  demo\n{digest}  bash\n").as_bytes(),
        )
        .unwrap();
        assert_eq!(
            parsed.dependencies.iter().next().unwrap().hdrmd5(),
            Some(digest)
        );
        // Malformed, duplicate, unknown-name, and
        // conflicting digests refuse.
        for meta in [
            "onlyonefield\n".to_owned(),
            format!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  demo\n{digest}  bash\n{digest}  bash\n"),
            format!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  demo\n{digest}  nosuchpkg\n"),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  demo\nnothex  bash\n".to_owned(),
        ] {
            let mut parsed = parse_rpmlist(&list, &env(dir.path())).unwrap();
            assert!(
                apply_build_meta_hdrmd5(&mut parsed, meta.as_bytes()).is_err(),
                "{meta:?} must refuse"
            );
        }
        fs::write(
            &list,
            format!(
                "bash {}\nrpmid: bash:ffffffffffffffffffffffffffffffff\n",
                pkg.display()
            ),
        )
        .unwrap();
        let mut parsed = parse_rpmlist(&list, &env(dir.path())).unwrap();
        assert!(
            apply_build_meta_hdrmd5(
                &mut parsed,
                format!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  demo\n{digest}  bash\n").as_bytes(),
            )
            .is_err()
        );
    }

    // `_service:` names carry colons, illegal in Windows
    // filenames; the stripping behaviour is a unix property.
    #[cfg(unix)]
    #[test]
    fn source_view_copies_and_strips_top_level_only() {
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(sources.join("sub")).unwrap();
        fs::write(sources.join("_service:obs_scm:demo.spec"), "Name: demo\n").unwrap();
        fs::write(sources.join("sub/_service:x:inner.txt"), "inner").unwrap();
        let view = source_view(&sources).unwrap();
        assert!(view.path.join("demo.spec").is_file());
        assert!(view.path.join("sub/_service:x:inner.txt").is_file());
        // Editing the view does not mutate the caller's source:
        // the view is a copy, not a hard link.
        fs::write(view.path.join("demo.spec"), "changed").unwrap();
        assert_eq!(
            fs::read_to_string(sources.join("_service:obs_scm:demo.spec")).unwrap(),
            "Name: demo\n"
        );
        #[cfg(unix)]
        {
            // Symlinks refuse even when no stripping is needed.
            let plain = dir.path().join("plain");
            fs::create_dir_all(&plain).unwrap();
            fs::write(plain.join("demo.spec"), "Name: demo\n").unwrap();
            std::os::unix::fs::symlink("/etc/passwd", plain.join("link")).unwrap();
            let error = match source_view(&plain) {
                Ok(_) => panic!("symlinked source tree must refuse"),
                Err(error) => error,
            };
            assert!(error.contains("symlink"), "{error}");
            // An internal link materialises as the plain
            // file it names; a dangling link refuses.
            fs::remove_file(plain.join("link")).unwrap();
            std::os::unix::fs::symlink("demo.spec", plain.join("linked.spec")).unwrap();
            let view = source_view(&plain).unwrap();
            let metadata = fs::symlink_metadata(view.path.join("linked.spec")).unwrap();
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            assert_eq!(
                fs::read_to_string(view.path.join("linked.spec")).unwrap(),
                "Name: demo\n"
            );
            std::os::unix::fs::symlink("missing", plain.join("dangling")).unwrap();
            assert!(source_view(&plain).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn staging_normalizes_and_strips_special_bits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let sources = dir.path().join("sources");
        fs::create_dir_all(sources.join("sub")).unwrap();
        fs::write(sources.join("plain.txt"), "x").unwrap();
        fs::write(sources.join("tool.sh"), "x").unwrap();
        fs::set_permissions(
            sources.join("plain.txt"),
            fs::Permissions::from_mode(0o7777),
        )
        .unwrap();
        fs::set_permissions(sources.join("tool.sh"), fs::Permissions::from_mode(0o4755)).unwrap();
        fs::set_permissions(sources.join("sub"), fs::Permissions::from_mode(0o2777)).unwrap();
        let view = source_view(&sources).unwrap();
        // The enclosing temp container stays private whatever
        // the umask: normalized entries inside it are not
        // exposed through a shared temp parent.
        assert_eq!(mode_of(&view.path), 0o700);
        assert_eq!(mode_of(&view.path.join("plain.txt")), 0o755);
        assert_eq!(mode_of(&view.path.join("tool.sh")), 0o755);
        assert_eq!(mode_of(&view.path.join("sub")), 0o755);
        fs::write(sources.join("data.txt"), "x").unwrap();
        fs::set_permissions(sources.join("data.txt"), fs::Permissions::from_mode(0o2600)).unwrap();
        fs::set_permissions(&sources, fs::Permissions::from_mode(0o700)).unwrap();
        let view = source_view(&sources).unwrap();
        assert_eq!(mode_of(&view.path), 0o700);
        assert_eq!(mode_of(&view.path.join("data.txt")), 0o644);
        // A private source root with fully normalized entries
        // needs no copy: the container mode is never
        // propagated, staging walks the entries only.
        let normalized = dir.path().join("normalized");
        fs::create_dir_all(normalized.join("sub")).unwrap();
        fs::write(normalized.join("data.txt"), "x").unwrap();
        fs::write(normalized.join("sub/inner.txt"), "x").unwrap();
        fs::set_permissions(
            normalized.join("data.txt"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        fs::set_permissions(
            normalized.join("sub/inner.txt"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        fs::set_permissions(normalized.join("sub"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&normalized, fs::Permissions::from_mode(0o700)).unwrap();
        let view = source_view(&normalized).unwrap();
        assert_eq!(view.path, normalized);
        assert_eq!(mode_of(&normalized), 0o700);
        // Worker-input staging strips instead of linking a
        // special-bit input; plain rwx bits survive.
        let staged = dir.path().join("pkgs/tool");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o2775)).unwrap();
        stage_file(&sources.join("tool.sh"), &staged).unwrap();
        assert_eq!(mode_of(&dir.path().join("pkgs")), 0o755);
        assert_eq!(mode_of(&staged), 0o755);
        assert_eq!(mode_of(&sources.join("tool.sh")), 0o4755);
        // A pre-existing restrictive staging parent is never
        // widened by staging into it.
        let private_parent = dir.path().join("private-pkgs");
        fs::create_dir(&private_parent).unwrap();
        fs::set_permissions(&private_parent, fs::Permissions::from_mode(0o700)).unwrap();
        stage_file(&sources.join("tool.sh"), &private_parent.join("tool")).unwrap();
        assert_eq!(mode_of(&private_parent), 0o700);
        // A symlink input copies its referent instead of
        // hardlinking the symlink itself (a relative link
        // would dangle in the staging tree).
        fs::write(dir.path().join("real-tool"), "x").unwrap();
        let link_input = dir.path().join("link-tool");
        std::os::unix::fs::symlink("real-tool", &link_input).unwrap();
        let link_staged = dir.path().join("pkgs/link-tool");
        stage_file(&link_input, &link_staged).unwrap();
        let staged_meta = fs::symlink_metadata(&link_staged).unwrap();
        assert!(staged_meta.is_file() && !staged_meta.file_type().is_symlink());
        // A dependency link resolving to a non-regular
        // referent refuses promptly instead of blocking
        // on open; symlink-to-regular above still stages.
        let fifo = dir.path().join("fifo-input");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let fifo_link = dir.path().join("link-fifo");
        std::os::unix::fs::symlink(&fifo, &fifo_link).unwrap();
        assert!(stage_file(&fifo_link, &dir.path().join("pkgs/fifo-tool")).is_err());
        assert!(!dir.path().join("pkgs/fifo-tool").exists());
        // An existing staged name already linking to a
        // special-bit source is not the same input for
        // staging purposes: it copy-replaces stripped
        // instead of keeping the special bits.
        let special_staged = dir.path().join("pkgs/special-tool");
        fs::hard_link(sources.join("tool.sh"), &special_staged).unwrap();
        stage_file(&sources.join("tool.sh"), &special_staged).unwrap();
        assert_eq!(mode_of(&special_staged), 0o755);
        assert_eq!(mode_of(&sources.join("tool.sh")), 0o4755);
        // A staged name that is a symlink to the source
        // refuses instead of standing as a link.
        let symlink_staged = dir.path().join("pkgs/symlink-tool");
        std::os::unix::fs::symlink(sources.join("tool.sh"), &symlink_staged).unwrap();
        assert!(stage_file(&sources.join("tool.sh"), &symlink_staged).is_err());
        assert!(
            fs::symlink_metadata(&symlink_staged)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // Atomic write never destroys a FIFO destination.
        let fifo_dest = dir.path().join("fifo-dest");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo_dest)
                .status()
                .unwrap()
                .success()
        );
        assert!(atomic_write_no_symlink(&fifo_dest, b"x").is_err());
        assert!(!fs::symlink_metadata(&fifo_dest).unwrap().is_file());
        // Oldpackages merge strips too, inside a private
        // temp container.
        let merged = dir.path().join("merged");
        fs::create_dir_all(merged.join("sub")).unwrap();
        fs::set_permissions(merged.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
        copy_tree(&sources, &merged, false).unwrap();
        assert_eq!(mode_of(&merged.join("sub")), 0o700);
        assert_eq!(mode_of(&merged.join("tool.sh")), 0o755);
        assert_eq!(mode_of(&merged.join("data.txt")), 0o600);
        let (merged_temp, _guard) = merge_oldpackages(
            std::slice::from_ref(&sources),
            false,
            &dir.path().join("root"),
        )
        .unwrap();
        assert_eq!(mode_of(&merged_temp), 0o700);
        assert_eq!(mode_of(&merged_temp.join("data.txt")), 0o600);
        // Ensured layout dirs pin 0o755 under a setgid root.
        let layout = dir.path().join("layout");
        fs::create_dir_all(&layout).unwrap();
        fs::set_permissions(&layout, fs::Permissions::from_mode(0o2775)).unwrap();
        let ensured = ensure_dir_no_symlink(&layout, Path::new("usr/src")).unwrap();
        assert_eq!(mode_of(&layout.join("usr")), 0o755);
        assert_eq!(mode_of(&ensured), 0o755);
        // Existing restrictive components stay restrictive:
        // only newly created directories pin 0o755, existing
        // ones keep their mode with unsafe bits stripped.
        fs::set_permissions(layout.join("usr"), fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(&ensured, fs::Permissions::from_mode(0o750)).unwrap();
        let packages = ensure_dir_no_symlink(&layout, Path::new("usr/src/packages")).unwrap();
        assert_eq!(mode_of(&layout.join("usr")), 0o750);
        assert_eq!(mode_of(&ensured), 0o750);
        assert_eq!(mode_of(&packages), 0o755);
        fs::set_permissions(&ensured, fs::Permissions::from_mode(0o2770)).unwrap();
        ensure_dir_no_symlink(&layout, Path::new("usr/src/packages")).unwrap();
        assert_eq!(mode_of(&ensured), 0o750);
        // The root container itself sanitizes: reused special
        // modes strip, restrictive modes survive.
        fs::set_permissions(&layout, fs::Permissions::from_mode(0o7777)).unwrap();
        ensure_root_dir(&layout).unwrap();
        assert_eq!(mode_of(&layout), 0o755);
        fs::set_permissions(&layout, fs::Permissions::from_mode(0o700)).unwrap();
        ensure_root_dir(&layout).unwrap();
        assert_eq!(mode_of(&layout), 0o700);
    }

    #[test]
    fn oldpackages_sccache_archive_single_plain_file_only() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let _args = parse_ok(&[
            "--oldpackages",
            a.to_str().unwrap(),
            "--oldpackages",
            b.to_str().unwrap(),
        ]);
        assert_eq!(
            oldpackages_sccache_archive_dirs(&[a.clone(), b.clone()]).unwrap(),
            None
        );
        fs::write(a.join("_ccache.tar"), "cache").unwrap();
        assert_eq!(
            oldpackages_sccache_archive_dirs(&[a.clone(), b.clone()]).unwrap(),
            Some(a.join("_ccache.tar"))
        );
        fs::write(b.join("_ccache.tar"), "cache").unwrap();
        let error = oldpackages_sccache_archive_dirs(&[a.clone(), b.clone()]).unwrap_err();
        assert!(error.contains("several"), "{error}");
    }

    #[test]
    fn merged_oldpackages_exclude_selected_cache_archive() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("_ccache.tar"), "cache").unwrap();
        fs::write(a.join("demo.rpm"), "a").unwrap();
        fs::write(b.join("other.rpm"), "b").unwrap();
        let (merged, _guard) = merge_oldpackages(&[a, b], true, &dir.path().join("root")).unwrap();
        assert!(!merged.join("_ccache.tar").exists());
        assert!(merged.join("demo.rpm").is_file());
        assert!(merged.join("other.rpm").is_file());
    }

    #[test]
    fn store_preservation_resolves_relative_store_and_all_derived() {
        let dir = tempfile::tempdir().unwrap();
        // Relative explicit store resolves against the
        // injected cwd, not the process cwd.
        let args = parse_ok(&["--sccache-archive", "rel.tar", "demo.spec"]);
        let mut context = test_context(
            dir.path().join("root"),
            dir.path().join("build.log"),
            RootState::Absent,
        );
        context.cwd = dir.path().to_owned();
        assert_eq!(
            store_physical_paths(&args, &context),
            vec![physical_path_fallback(&dir.path().join("rel.tar"))]
        );
        // Every derived archive is preserved, including the
        // ambiguous several-archives shape.
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("_ccache.tar"), "cache").unwrap();
        fs::write(b.join("_ccache.tar"), "cache").unwrap();
        let args = parse_ok(&["--sccache", "demo.spec"]);
        context.oldpackages = vec![a.clone(), b.clone()];
        let stores = store_physical_paths(&args, &context);
        assert_eq!(stores.len(), 2, "{stores:?}");
        assert!(stores.contains(&physical_path_fallback(&a.join("_ccache.tar"))));
        assert!(stores.contains(&physical_path_fallback(&b.join("_ccache.tar"))));
    }

    #[test]
    fn suppressed_log_write_still_prints_log_to_stdout() {
        // The logfile is a derived sccache store archive: the
        // file write is suppressed to preserve it, but the
        // rendered log (here carrying the init refusal) still
        // reaches stdout.
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old");
        fs::create_dir_all(&old).unwrap();
        let archive = old.join("_ccache.tar");
        fs::write(&archive, "cache-bytes").unwrap();
        let args = parse_ok(&["--sccache", "demo.spec"]);
        let mut context = test_context(dir.path().join("root"), archive.clone(), RootState::Absent);
        context.oldpackages = vec![old];
        let recipe = Recipe {
            build_type: BuildType::Spec,
            relative: PathBuf::from("demo.spec"),
            file_name: "demo.spec".to_owned(),
            sources: dir.path().to_owned(),
        };
        let mut stdout: Vec<u8> = Vec::new();
        let error = write_log(
            &args,
            &context,
            &recipe,
            Some("init refusal marker"),
            1,
            false,
            &mut stdout,
        )
        .unwrap_err();
        assert!(error.contains("log write suppressed"), "{error}");
        let printed = String::from_utf8(stdout).unwrap();
        assert!(printed.contains("init refusal marker"), "{printed}");
        assert!(printed.contains("failed \"build demo.spec\""), "{printed}");
        assert_eq!(fs::read_to_string(&archive).unwrap(), "cache-bytes");
    }

    #[test]
    fn staged_oldpackages_archive_survives_logfile_on_init_refusal() {
        // Implicit sccache selection stages the reserved
        // .build.oldpackages outside the root; the original
        // archive stays protected, so a --logfile naming it
        // cannot replace it even when the run refuses at
        // init (here: the archive is not a valid tar).
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let inside = root.join(".build.oldpackages");
        fs::create_dir_all(&inside).unwrap();
        let archive = inside.join("_ccache.tar");
        fs::write(&archive, "cache-bytes").unwrap();
        let recipe = write_recipe(dir.path());
        let code = run_args(
            &[
                "--root",
                root.to_str().unwrap(),
                "--sccache",
                "--oldpackages",
                inside.to_str().unwrap(),
                "--logfile",
                archive.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert_eq!(fs::read_to_string(&archive).unwrap(), "cache-bytes");
    }

    #[test]
    fn clean_invalid_sccache_store_deletes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("keep.txt"), "keep").unwrap();
        let store = dir.path().join("cache.tar");
        fs::write(&store, "not a tar").unwrap();
        let recipe = write_recipe(dir.path());
        let code = run_args(
            &[
                "--clean",
                "--root",
                root.to_str().unwrap(),
                "--sccache-archive",
                store.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert_eq!(fs::read_to_string(root.join("keep.txt")).unwrap(), "keep");
    }

    #[test]
    fn oldpackages_reserved_name_stages_and_merge_collisions_refuse() {
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let inside = root.join(".build.oldpackages");
        fs::create_dir_all(&inside).unwrap();
        fs::write(inside.join("demo.rpm"), "rpm").unwrap();
        let recipe = write_recipe(dir.path());
        let code = run_args(
            &[
                "--root",
                root.to_str().unwrap(),
                "--oldpackages",
                inside.to_str().unwrap(),
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert_eq!(fs::read_to_string(inside.join("demo.rpm")).unwrap(), "rpm");
        // Merging directories with a same-name file refuses.
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("demo.rpm"), "a").unwrap();
        fs::write(b.join("demo.rpm"), "b").unwrap();
        let _args = parse_ok(&[
            "--oldpackages",
            a.to_str().unwrap(),
            "--oldpackages",
            b.to_str().unwrap(),
        ]);
        let error = merge_oldpackages(
            &deduped_oldpackages_paths(&[a.clone(), b.clone()]),
            false,
            &dir.path().join("root"),
        )
        .unwrap_err();
        assert!(error.contains("demo.rpm"), "{error}");
    }

    #[test]
    fn optflags_clearing_entry_wins() {
        // Last entry per arch wins. An empty arch entry
        // clears the arch flags but stock queryconfig still
        // prints the line with the all-arch flags appended
        // (the Leap shape).
        let settings = |text: &str| {
            let config = parse_buildconfig_for_arch(text, "x86_64").unwrap();
            buildconfig_settings(&config, "x86_64", BuildType::Spec).unwrap()
        };
        let macros = |text: &str| {
            settings(text)
                .into_iter()
                .find(|(key, _)| *key == "optflags")
                .map(|(_, values)| values.join("\n"))
        };
        assert_eq!(
            macros("Optflags: x86_64 -O2\nOptflags: * -Wall\n").as_deref(),
            Some("x86_64 -O2 -Wall")
        );
        assert_eq!(macros("Optflags: x86_64 -O2\nOptflags: x86_64\n"), None);
        assert_eq!(
            macros("Optflags: x86_64 -O2\nOptflags: * -Wall\nOptflags: x86_64\n").as_deref(),
            Some("x86_64 -Wall")
        );
        assert_eq!(
            macros("Optflags: x86_64\nOptflags: * -Wall\n").as_deref(),
            Some("x86_64 -Wall")
        );
        assert_eq!(
            macros("Optflags: x86_64 -O2\nOptflags: * -Wall\nOptflags: *\n").as_deref(),
            Some("x86_64 -O2")
        );
    }

    #[cfg(unix)]
    #[test]
    fn build_meta_symlink_is_refused_not_restored() {
        // A .build.meta symlink planted in a marked root must
        // not be read through and restored as a regular file
        // disclosing the target into the layout.
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        fs::write(
            sources.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n%description\ndemo\n",
        )
        .unwrap();
        let dist = dir.path().join("example.conf");
        fs::write(&dist, "Release: 1.1\n").unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join(".build")).unwrap();
        fs::write(root.join(ENGINE_MARKER), marker_content()).unwrap();
        let outside = dir.path().join("outside-secret");
        fs::write(&outside, "SECRET_META").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join(".build.meta")).unwrap();
        let args: Vec<String> = [
            "--root",
            root.to_str().unwrap(),
            "--dist",
            dist.to_str().unwrap(),
            "--arch",
            "x86_64",
            sources.join("demo.spec").to_str().unwrap(),
        ]
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect();
        let code = run_with_env(&args, &registry().unwrap(), &env(dir.path()));
        assert_eq!(code, 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains(".build.meta"), "{log}");
        assert!(!log.contains("SECRET_META"), "{log}");
        #[cfg(unix)]
        assert!(
            fs::symlink_metadata(root.join(".build.meta"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the symlink must not be replaced by its target content"
        );
    }

    #[test]
    fn dist_precedence_is_logged() {
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join("example.conf");
        fs::write(&dist, "Release: 1.1\n").unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let (_, warnings) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Spec,
            Some("other"),
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0].contains("overrides rpmlist dist"),
            "{warnings:?}"
        );
    }

    #[test]
    fn worker_buildconfig_names_tumbleweed_and_carries_only_engine_settings() {
        // bs_worker writes the prjconf to .build.config: the
        // file name carries no distro identity, the macro
        // environment does. Solver directives are already
        // reflected in the rpmlist the worker resolved; only
        // macros, release, and buildflags travel to the engine.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join(".build.config");
        fs::write(
            &dist,
            "%define _project buildcrab:stage2\n\
             %define _repository standard\n\
             Prefer: dummy-release\n\
             Substitute: gcc gcc13\n\
             BuildFlags: genmetaalgo:1\n\
             Optflags: x86_64 -fcf-protection\n\
             Optflags: * -O2 -Wall\n\
             Macros:\n\
             %vendor obs://build.some.where/buildcrab:stage2\n\
             %distribution buildcrab:stage2\n\
             %suse_version 1699\n\
             %is_opensuse 1\n\
             %leap_version 0\n\
             %_vendor suse\n\
             :Macros\n",
        )
        .unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Spec,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "openSUSE:Factory");
        assert_eq!(distro.release(), None);
        let keys: Vec<&str> = distro.settings().keys().map(String::as_str).collect();
        assert_eq!(keys, ["buildflags", "macros", "optflags"]);
        assert_eq!(
            distro.setting("optflags").unwrap(),
            ["x86_64 -fcf-protection -O2 -Wall"]
        );
        // An identity the adapter cannot prove refuses.
        fs::write(&dist, "Macros:\n%suse_version 1500\n:Macros\n").unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Spec,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
    }

    #[test]
    fn worker_buildconfig_names_alpine_for_apk() {
        // Stock alpine.conf carries no Type line: Binarytype
        // apk is the Alpine identity, and the worker spelling
        // .build.config carries none in its name. Solver
        // directives (Required/Support/RepoURL) are reflected
        // in the resolved closure and do not travel as
        // settings. The alpine stem alone proves nothing,
        // like the claimed Factory stem: without the apk
        // Type/Binarytype proof it refuses, and the proof
        // beside a stem naming another distro refuses.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join(".build.config");
        fs::write(
            &dist,
            "Binarytype: apk\n\
             ExpandFlags: preinstallexpand\n\
             VMinstall: busybox coreutils\n\
             Preinstall: apk-tools sed grep perl bash alpine-baselayout\n\
             Runscripts: busybox\n\
             Required: build-base\n\
             Support: abuild>0 abuild-sudo\n\
             Prefer: busybox-binsh\n\
             RepoURL: https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/x86_64/\n",
        )
        .unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "alpine");
        // latest-stable proves no release: unclaimed.
        assert_eq!(distro.release(), None);
        assert!(distro.settings().is_empty(), "{distro:?}");
        // The RepoURL version segment is the release proof.
        fs::write(
            &dist,
            "Binarytype: apk\n\
             RepoURL: https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/\n",
        )
        .unwrap();
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "alpine");
        assert_eq!(distro.release(), Some("3.20"));
        // A second RepoURL outside the modelled release
        // drops it: part of the closure is unproven.
        fs::write(
            &dist,
            "Binarytype: apk\n\
             RepoURL: https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/\n\
             RepoURL: https://dl-cdn.alpinelinux.org/alpine/latest-stable/community/x86_64/\n",
        )
        .unwrap();
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.release(), None);
        // The worker-generated Macros block naming the
        // project rides every prjconf and is rpm config
        // stock apk builds ignore: it neither refuses nor
        // travels as a setting.
        fs::write(
            &dist,
            "Type: apk\nBinaryType: apk\nMacros:\n%vendor obs://build.some.where/buildcrab:stage2-apk\n%_project buildcrab:stage2-apk\n%distribution buildcrab:stage2-apk\n:Macros\n",
        )
        .unwrap();
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "alpine");
        assert!(distro.settings().is_empty(), "{distro:?}");
        // Type apk alone is the same proof.
        fs::write(&dist, "Type: apk\nRequired: build-base\n").unwrap();
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "alpine");
        // A Binarytype naming another format refuses for an
        // APKBUILD recipe, naming the mismatch.
        fs::write(&dist, "Binarytype: deb\n").unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("Binarytype: deb"), "{error}");
        // The alpine stem without the proof refuses; the
        // proof beside another stem refuses.
        let named = dir.path().join("alpine.conf");
        fs::write(&named, "Required: build-base\n").unwrap();
        let args = parse_ok(&["--dist", named.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        let other = dir.path().join("example.conf");
        fs::write(&other, "Binarytype: apk\n").unwrap();
        let args = parse_ok(&["--dist", other.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // The alpine stem with the proof accepts; the proof
        // beside rpm identity macros refuses.
        fs::write(&named, "Binarytype: apk\nRequired: build-base\n").unwrap();
        let args = parse_ok(&["--dist", named.to_str().unwrap()]);
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "alpine");
        fs::write(
            &dist,
            "Binarytype: apk\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
        )
        .unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // An Alpine-naming distribution agrees with the
        // apk proof; a conflicting family naming refuses.
        fs::write(&dist, "Type: apk\nMacros:\n%distribution Alpine\n:Macros\n").unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "alpine");
        fs::write(
            &dist,
            "Type: apk\nMacros:\n%distribution Arch Linux\n:Macros\n",
        )
        .unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // Alpine distribution naming agrees with the apk
        // proof; Arch naming beside it refuses.
        fs::write(
            &dist,
            "Binarytype: apk\nMacros:\n%distribution Alpine\n:Macros\n",
        )
        .unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "alpine");
        fs::write(
            &dist,
            "Binarytype: apk\nMacros:\n%distribution Arch Linux\n:Macros\n",
        )
        .unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // A noncanonical stem beside the proof refuses: only
        // the exact .build.config spelling is the worker.
        let odd = dir.path().join("Ubuntu 24.04.conf");
        fs::write(&odd, "Binarytype: apk\n").unwrap();
        let args = parse_ok(&["--dist", odd.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // Alpine-prefixed forms outside the modelled
        // shape refuse beside the RepoURL proof instead
        // of passing on the prefix; the modelled
        // Alpine Linux form cross-checks its release.
        for (distribution, ok) in [
            ("AlpineLinux 3.19", false),
            ("Alpine-3.19", false),
            ("Alpine Linux 3.19", false),
            ("Alpine Linux 3.20", true),
            ("Alpine Linux", true),
        ] {
            fs::write(
                &dist,
                format!(
                    "Binarytype: apk\nRepoURL: https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/\nMacros:\n%distribution {distribution}\n:Macros\n"
                ),
            )
            .unwrap();
            let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
            let result = resolve_distro(
                &args,
                &env(dir.path()),
                BuildType::Apk,
                None,
                "x86_64",
                None,
            );
            assert_eq!(result.is_ok(), ok, "{distribution}: {result:?}");
        }
        // A Leap-naming distribution alone beside the apk
        // proof is rpm identity too and refuses, like
        // Tumbleweed/other distribution naming.
        fs::write(
            &dist,
            "Binarytype: apk\nMacros:\n%distribution openSUSE Leap 16.0\n:Macros\n",
        )
        .unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Apk,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
    }

    #[test]
    fn worker_buildconfig_names_archlinux_for_arch() {
        // The worker spelling .build.config carries no identity
        // in its name: the Type/Binarytype arch proof names
        // Arch Linux, with the scheduler project macros and
        // the arch_linux define consumed as identity, never
        // travelling as settings. The arch/archlinux stems
        // alone prove nothing, like the claimed Factory stem,
        // and the proof beside another stem or rpm identity
        // macros refuses.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join(".build.config");
        fs::write(
            &dist,
            "%define _project buildcrab:stage2-arch\n\
             Type: arch\n\
             BinaryType: arch\n\
             Repotype: arch\n\
             Release: <CI_CNT>.<B_CNT>\n\
             Required: gcc\n\
             %define arch_linux 1\n\
             Macros:\n\
             %vendor obs://build.some.where/buildcrab:stage2-arch\n\
             %distribution buildcrab:stage2-arch\n\
             %_repository standard\n\
             :Macros\n",
        )
        .unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "archlinux");
        assert_eq!(
            distro.setting("release"),
            Some(&["<CI_CNT>.<B_CNT>".to_owned()][..]),
            "{distro:?}"
        );
        // Binarytype alone is the same proof.
        fs::write(&dist, "Binarytype: arch\nRequired: gcc\n").unwrap();
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "archlinux");
        assert!(distro.settings().is_empty(), "{distro:?}");
        // A Binarytype naming another format refuses for a
        // PKGBUILD recipe, naming the mismatch.
        fs::write(&dist, "Binarytype: deb\n").unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("Binarytype: deb"), "{error}");
        // The arch stem without the proof refuses; the proof
        // beside another stem refuses; the arch stem with the
        // proof accepts.
        let named = dir.path().join("arch.conf");
        fs::write(&named, "Required: gcc\n").unwrap();
        let args = parse_ok(&["--dist", named.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        let other = dir.path().join("example.conf");
        fs::write(&other, "Binarytype: arch\n").unwrap();
        let args = parse_ok(&["--dist", other.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        fs::write(&named, "Binarytype: arch\nRequired: gcc\n").unwrap();
        let args = parse_ok(&["--dist", named.to_str().unwrap()]);
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "archlinux");
        // The proof beside rpm identity macros refuses, and an
        // unmodelled macro definition refuses naming it instead
        // of travelling to a backend that cannot apply it.
        fs::write(
            &dist,
            "Binarytype: arch\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
        )
        .unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // Alpine distribution naming beside the arch proof
        // refuses, and a noncanonical stem is never the
        // worker spelling.
        fs::write(
            &dist,
            "Binarytype: arch\nMacros:\n%distribution Alpine\n:Macros\n",
        )
        .unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        let odd = dir.path().join("Ubuntu 24.04.conf");
        fs::write(&odd, "Binarytype: arch\n").unwrap();
        let odd_args = parse_ok(&["--dist", odd.to_str().unwrap()]);
        let error = resolve_distro(
            &odd_args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // The same refusals under the Type: arch proof
        // spelling, not only Binarytype.
        fs::write(
            &dist,
            "Type: arch\nMacros:\n%distribution Alpine\n:Macros\n",
        )
        .unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        let odd = dir.path().join("Ubuntu 24.04.conf");
        fs::write(&odd, "Type: arch\n").unwrap();
        let odd_args = parse_ok(&["--dist", odd.to_str().unwrap()]);
        let error = resolve_distro(
            &odd_args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // Settings the arch backend does not apply refuse
        // naming the setting keys, never their values.
        // (BuildFlags are judged by the shared validator
        // before this check and refuse naming the flag,
        // never its value: pinned in
        // buildconfig_buildflags_validated_for_non_spec_backends.)
        fs::write(&dist, "Type: arch\nOptflags: x86_64 -O2\n").unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("settings (optflags)"), "{error}");
        assert!(!error.contains("-O2"), "{error}");
        fs::write(&dist, "Binarytype: arch\n%define demo_macro 1\n").unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Arch,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("demo_macro"), "{error}");
    }

    // The service recipe name carries colon filenames; the
    // dispatched shape is a unix property.
    #[cfg(unix)]
    #[test]
    fn flatpak_service_recipe_and_worker_flags_reach_the_build() {
        // The dispatched shape: only the _service:-named
        // manifest in the source tree, bs_worker passing
        // --changelog/--baselibs-internal/--debug
        // unconditionally. Identity reads the stripped
        // manifest from the source view and the worker flags
        // drop as stock, so the build proceeds instead of
        // dying on a missing manifest or a refused capability.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(&sources).unwrap();
        let recipe = sources.join("_service:obs_scm:flatpak.yaml");
        fs::write(
            &recipe,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             sdk: org.example.Sdk\nruntime-version: '1'\ncommand: app\nmodules: []\n",
        )
        .unwrap();
        let dist = dir.path().join(".build.config");
        fs::write(
            &dist,
            "Type: flatpak\nBinaryType: rpm\nMacros:\n\
             %suse_version 1699\n%is_opensuse 1\n:Macros\n",
        )
        .unwrap();
        let args = [
            "--root",
            root.to_str().unwrap(),
            "--dist",
            dist.to_str().unwrap(),
            "--changelog",
            "--baselibs-internal",
            "--debug",
            recipe.to_str().unwrap(),
        ];
        assert_eq!(run_args(&args, dir.path()), 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("mode engine-root"), "{log}");
        assert!(!log.contains("does not claim"), "{log}");
        assert!(log.contains("ignored as stock"), "{log}");
        assert!(!log.contains("cannot read flatpak manifest"), "{log}");
        // Trigger files make the worker flags unmodelled
        // shapes, not silent drops: a .changes or
        // baselibs.conf beside the recipe refuses like the
        // sibling backends, and explicit --baselibs (not a
        // worker flag) refuses naming the capability.
        fs::write(sources.join("pkg.changes"), "* Mon Jan 01 2024 - x\n").unwrap();
        assert_eq!(run_args(&args, dir.path()), 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains(".changes file"), "{log}");
        fs::remove_file(sources.join("pkg.changes")).unwrap();
        fs::write(sources.join("baselibs.conf"), "targettype 32bit\n").unwrap();
        assert_eq!(run_args(&args, dir.path()), 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("baselibs.conf"), "{log}");
        fs::remove_file(sources.join("baselibs.conf")).unwrap();
        let baselibs_args = [
            "--root",
            root.to_str().unwrap(),
            "--dist",
            dist.to_str().unwrap(),
            "--baselibs",
            recipe.to_str().unwrap(),
        ];
        assert_eq!(run_args(&baselibs_args, dir.path()), 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(log.contains("baselibs"), "{log}");
        assert!(!log.contains("ignored as stock"), "{log}");
    }

    #[test]
    fn preinstallimage_buildconfig_carries_tumbleweed_solver_data() {
        // The worker spelling: the maintained Tumbleweed
        // config in an rpm-shaped project, no Type: line.
        // Solver macros (qemu_tools and friends), optflags,
        // and the release template neither travel as
        // settings nor refuse; scheduler buildflags travel
        // to the shared validator and are consumed there,
        // so final settings are empty. The identity tuple
        // proves Tumbleweed. A Type or Binarytype naming
        // another format and excludebuild naming this
        // package still refuse.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join(".build.config");
        fs::write(
            &dist,
            "Release: <CI_CNT>.<B_CNT>\nOptflags: x86_64 -fcf-protection\nOptflags: * -O2 -Wall\n\
             BuildFlags: genmetaalgo:1\nBuildFlags: sbom:spdx\n\
             BuildFlags: excludebuild:openh264\n\
             Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%gcc_version 16\n%distribution buildcrab:stage2-preinstallimage\n%global qemu_tools qemu-tools\n%global qemu_tools %nil\n%global image_package_conflicts !cmake-mini !systemd-mini\n%define lua_pref lua54\n%define primary_python python313\n:Macros\n",
        )
        .unwrap();
        let args = parse_ok(&[
            "--dist",
            dist.to_str().unwrap(),
            "--obs-package",
            "buildcrab-hello",
        ]);
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::PreinstallImage,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert!(distro.settings().is_empty(), "{distro:?}");
        fs::write(
            &dist,
            "Type: kiwi\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
        )
        .unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::PreinstallImage,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("Type: kiwi"), "{error}");
        fs::write(
            &dist,
            "Binarytype: deb\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
        )
        .unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::PreinstallImage,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("Binarytype: deb"), "{error}");
        fs::write(
            &dist,
            "BuildFlags: excludebuild:buildcrab-hello\n\
             Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
        )
        .unwrap();
        let named = parse_ok(&[
            "--dist",
            dist.to_str().unwrap(),
            "--obs-package",
            "buildcrab-hello",
        ]);
        let error = resolve_distro(
            &named,
            &env(dir.path()),
            BuildType::PreinstallImage,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("excludebuild"), "{error}");
    }

    #[test]
    fn flatpak_buildconfig_names_the_manifest_runtime() {
        // The worker spelling: Tumbleweed base-closure macros
        // plus Type: flatpak. The target identity is the
        // manifest runtime id/version; base directives do not
        // travel as settings. Without the Type proof, or with
        // another base identity, it refuses.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join(".build.config");
        let runtime = ("org.freedesktop.Platform".to_owned(), "24.08".to_owned());
        fs::write(
            &dist,
            "Type: flatpak\nBinaryType: rpm\nSupport: flatpak flatpak-builder\n\
             Release: <CI_CNT>.<B_CNT>\nOptflags: x86_64 -O2\n\
             Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%gcc_version 16\n%distribution buildcrab:stage2-flatpak\n%global image_package_conflicts !cmake-mini !systemd-mini\n%define lua_pref lua54\n%define primary_python python313\n%define modern_python %{{primary_python}} \\\ncontinued\n%_buildcrab_corpus 1\n:Macros\n",
        )
        .unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Flatpak,
            None,
            "x86_64",
            Some(&runtime),
        )
        .unwrap();
        assert_eq!(distro.id(), "org.freedesktop.Platform");
        assert_eq!(distro.release(), Some("24.08"));
        assert!(distro.settings().is_empty(), "{distro:?}");
        // Scheduler-decided flags and excludebuild naming
        // another package pass; excludebuild naming this
        // package refuses.
        fs::write(
            &dist,
            "Type: flatpak\nBuildFlags: genmetaalgo:1\nBuildFlags: vmfstype:ext4\n\
             BuildFlags: excludebuild:installation-images:Slowroll\nBuildFlags: sbom:spdx\n\
             BuildFlags: slsaprovenance\n\
             Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
        )
        .unwrap();
        let named = parse_ok(&[
            "--dist",
            dist.to_str().unwrap(),
            "--obs-package",
            "buildcrab-hello",
        ]);
        resolve_distro(
            &named,
            &env(dir.path()),
            BuildType::Flatpak,
            None,
            "x86_64",
            Some(&runtime),
        )
        .unwrap();
        fs::write(
            &dist,
            "Type: flatpak\nBuildFlags: excludebuild:buildcrab-hello\n\
             Macros:\n%suse_version 1699\n%is_opensuse 1\n:Macros\n",
        )
        .unwrap();
        let error = resolve_distro(
            &named,
            &env(dir.path()),
            BuildType::Flatpak,
            None,
            "x86_64",
            Some(&runtime),
        )
        .unwrap_err();
        assert!(error.contains("excludebuild"), "{error}");
        // ccachetype names a type, not a package: sccache
        // passes even for a package named sccache, and
        // useccache naming another package passes beside it.
        fs::write(
            &dist,
            "Type: flatpak\nBuildFlags: ccachetype:sccache\nBuildFlags: useccache:other:flavor\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
        )
        .unwrap();
        let sccache_named =
            parse_ok(&["--dist", dist.to_str().unwrap(), "--obs-package", "sccache"]);
        resolve_distro(
            &sccache_named,
            &env(dir.path()),
            BuildType::Flatpak,
            None,
            "x86_64",
            Some(&runtime),
        )
        .unwrap();
        // Conflicting duplicate ccachetype values refuse,
        // as on the rpm backend.
        fs::write(
            &dist,
            "Type: flatpak\nBuildFlags: ccachetype:sccache\nBuildFlags: ccachetype:ccache\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
        )
        .unwrap();
        let error = resolve_distro(
            &named,
            &env(dir.path()),
            BuildType::Flatpak,
            None,
            "x86_64",
            Some(&runtime),
        )
        .unwrap_err();
        assert!(error.contains("ccachetype"), "{error}");
        // A noncanonical stem beside the flatpak proof
        // refuses: only .build.config is the worker spelling.
        let odd = dir.path().join("Ubuntu 24.04.conf");
        fs::write(
            &odd,
            "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
        )
        .unwrap();
        let odd_args = parse_ok(&["--dist", odd.to_str().unwrap()]);
        let error = resolve_distro(
            &odd_args,
            &env(dir.path()),
            BuildType::Flatpak,
            None,
            "x86_64",
            Some(&runtime),
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // A malformed flag name refuses without echoing the
        // untrusted value.
        fs::write(
            &dist,
            "Type: flatpak\nBuildFlags: bad!flag:secret-value\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
        )
        .unwrap();
        let error = resolve_distro(
            &named,
            &env(dir.path()),
            BuildType::Flatpak,
            None,
            "x86_64",
            Some(&runtime),
        )
        .unwrap_err();
        assert!(error.contains("a buildflag value"), "{error}");
        assert!(!error.contains("secret-value"), "{error}");
        for (label, config) in [
            (
                "no-type",
                "BinaryType: rpm\nMacros:\n%suse_version 1699\n%is_opensuse 1\n:Macros\n",
            ),
            (
                "leap-base",
                "Type: flatpak\nMacros:\n%suse_version 1600\n%is_opensuse 1\n%leap_version 1600\n:Macros\n",
            ),
            ("no-base", "Type: flatpak\nBinaryType: rpm\n"),
            (
                "leap-distribution",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%distribution openSUSE:Leap:16.0\n:Macros\n",
            ),
            (
                "unknown-buildflag",
                "Type: flatpak\nBuildFlags: unknownflag:1\nMacros:\n%suse_version 1699\n%is_opensuse 1\n:Macros\n",
            ),
            (
                "slowroll-distribution",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%distribution openSUSE:Slowroll\n:Macros\n",
            ),
            (
                "contradictory-vendor",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor fedora\n:Macros\n",
            ),
            (
                "continued-sle-version",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%sle_version 150700 \\\ncontinued\n:Macros\n",
            ),
            (
                "continued-leap-version",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%leap_version 1600 \\\ncontinued\n:Macros\n",
            ),
            (
                "arch-identity",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%arch_linux 1\n:Macros\n",
            ),
            (
                "continued-arch-identity",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%arch_linux 1 \\\ncontinued\n:Macros\n",
            ),
            (
                "ccachetype-malformed",
                "Type: flatpak\nBuildFlags: ccachetype:a:b\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
            ),
            (
                "useccache-empty-package",
                "Type: flatpak\nBuildFlags: useccache::flavor\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
            ),
            (
                "excludebuild-unknown-identity",
                "Type: flatpak\nBuildFlags: excludebuild:buildcrab-hello\nMacros:\n%suse_version 1699\n%is_opensuse 1\n:Macros\n",
            ),
            (
                "debian-identity",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%debian 13\n%debian_version 1300\n:Macros\n",
            ),
            (
                "debian-macro-alone",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%debian 13\n:Macros\n",
            ),
            (
                "debian-version-alone",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%debian_version 1300\n:Macros\n",
            ),
            (
                "continued-debian-identity",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%debian 13 \\\ncontinued\n:Macros\n",
            ),
            (
                "continued-debian-version",
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%debian_version 1300 \\\ncontinued\n:Macros\n",
            ),
        ] {
            fs::write(&dist, config).unwrap();
            let error = resolve_distro(
                &args,
                &env(dir.path()),
                BuildType::Flatpak,
                None,
                "x86_64",
                Some(&runtime),
            )
            .unwrap_err();
            assert!(error.contains("refusing"), "{label}: {error}");
        }
    }

    #[test]
    fn buildconfig_buildflags_validated_for_non_spec_backends() {
        // BuildFlags are judged by the shared validator for
        // every non-spec backend, never silently dropped:
        // scheduler flags pass and are consumed (no setting
        // travels), excludebuild naming this package and
        // unknown flags refuse naming the flag.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join(".build.config");
        let runtime = ("org.freedesktop.Platform".to_owned(), "24.08".to_owned());
        for (build_type, proof) in [
            (BuildType::Arch, "Binarytype: arch\n"),
            (BuildType::Apk, "Binarytype: apk\n"),
            (
                BuildType::Dsc,
                "Type: dsc\nBinaryType: deb\nRepotype: debian\n%define debian 13\n%define debian_version 1300\n",
            ),
            (
                BuildType::Flatpak,
                "Type: flatpak\nMacros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
            ),
        ] {
            let flatpak_runtime = (build_type == BuildType::Flatpak).then_some(&runtime);
            fs::write(
                &dist,
                format!(
                    "{proof}BuildFlags: genmetaalgo:1\n\
                     BuildFlags: excludebuild:other\n\
                     BuildFlags: sbom:spdx\n"
                ),
            )
            .unwrap();
            let args = parse_ok(&["--dist", dist.to_str().unwrap(), "--obs-package", "demo"]);
            let (distro, _) = resolve_distro(
                &args,
                &env(dir.path()),
                build_type,
                None,
                "x86_64",
                flatpak_runtime,
            )
            .unwrap();
            assert!(distro.settings().is_empty(), "{build_type:?} {distro:?}");
            for flags in [
                "BuildFlags: excludebuild:demo\n",
                "BuildFlags: excludebuild:demo:flavor\n",
                "BuildFlags: frobnicate:secret-value\n",
                "BuildFlags: useccache:demo\n",
            ] {
                fs::write(&dist, format!("{proof}{flags}")).unwrap();
                let error = resolve_distro(
                    &args,
                    &env(dir.path()),
                    build_type,
                    None,
                    "x86_64",
                    flatpak_runtime,
                )
                .unwrap_err();
                assert!(
                    error.contains("buildflag"),
                    "{build_type:?} {flags}: {error}"
                );
                assert!(!error.contains("secret"), "{error}");
            }
            // Unknown identity cannot prove excludebuild
            // names another package.
            fs::write(&dist, format!("{proof}BuildFlags: excludebuild:other\n")).unwrap();
            let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
            let error = resolve_distro(
                &args,
                &env(dir.path()),
                build_type,
                None,
                "x86_64",
                flatpak_runtime,
            )
            .unwrap_err();
            assert!(error.contains("excludebuild"), "{build_type:?}: {error}");
        }
    }

    #[test]
    fn buildconfig_sbom_buildflag_travels_to_docker_and_kiwi() {
        // Stock build-recipe-docker and build-recipe-kiwi
        // generate the SBOM beside the build artifacts when
        // the project config carries sbom:<format>. Both
        // plans model that generation, so the flag travels
        // as the buildflags setting the plan applies; an
        // unmodelled format refuses naming the flag
        // instead of being consumed and dropped. The
        // publisher-generated shapes (rpm, deb, arch, apk,
        // flatpak) pass in the sibling test above.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join(".build.config");
        let args = parse_ok(&["--dist", dist.to_str().unwrap(), "--obs-package", "demo"]);
        let write = |build_type: BuildType, flags: &str| {
            fs::write(
                &dist,
                format!(
                    "Type: {}\nBuildFlags: {flags}\n\
                     Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
                    build_type.name()
                ),
            )
            .unwrap();
        };
        for build_type in [BuildType::Docker, BuildType::Kiwi] {
            for format in ["spdx", "cyclonedx", "spdx3"] {
                write(build_type, &format!("sbom:{format}"));
                let (distro, _) =
                    resolve_distro(&args, &env(dir.path()), build_type, None, "x86_64", None)
                        .unwrap();
                assert_eq!(
                    distro.settings().get("buildflags").map(Vec::as_slice),
                    Some([format!("sbom:{format}")].as_slice()),
                    "sbom travels to the {build_type:?} plan: {distro:?}"
                );
            }
            write(build_type, "sbom:banana");
            let error = resolve_distro(&args, &env(dir.path()), build_type, None, "x86_64", None)
                .unwrap_err();
            assert!(error.contains("sbom"), "{build_type:?}: {error}");
        }
        // Dockerarg is validated and travels whole for
        // kiwi beside the SBOM flag: stock kiwi does not
        // consume it, and the backend judges the whole
        // retained list (sbom generation and the judged
        // container-timestamp among it) at init, declare,
        // and plan.
        write(BuildType::Kiwi, "dockerarg:TARGETARCH=amd64 sbom:spdx");
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Kiwi,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(
            distro.settings().get("buildflags").map(Vec::as_slice),
            Some(
                [
                    "dockerarg:TARGETARCH=amd64".to_owned(),
                    "sbom:spdx".to_owned()
                ]
                .as_slice()
            ),
            "whole list travels for kiwi: {distro:?}"
        );
        // Scheduler flags beside no SBOM request still
        // pass; docker and kiwi whole buildflags lists
        // travel to the backend that judges them whole.
        for build_type in [BuildType::Docker, BuildType::Kiwi] {
            write(build_type, "genmetaalgo:1");
            let (distro, _) =
                resolve_distro(&args, &env(dir.path()), build_type, None, "x86_64", None).unwrap();
            if matches!(build_type, BuildType::Docker | BuildType::Kiwi) {
                assert_eq!(
                    distro.settings().get("buildflags").map(Vec::as_slice),
                    Some(["genmetaalgo:1".to_owned()].as_slice()),
                    "{build_type:?} {distro:?}"
                );
            } else {
                assert!(distro.settings().is_empty(), "{build_type:?} {distro:?}");
            }
        }
    }

    #[test]
    fn buildconfig_container_timestamp_travels_to_docker_and_kiwi() {
        // Judged container-timestamp values travel to the
        // docker/kiwi backends that stamp them; garbage
        // refuses here instead of stock warn-and-continue.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join(".build.config");
        let args = parse_ok(&["--dist", dist.to_str().unwrap(), "--obs-package", "demo"]);
        for build_type in [BuildType::Docker, BuildType::Kiwi] {
            for flag in [
                "container-timestamp:1767225600",
                "container-timestamp:source_date_epoch",
                "container-timestamp:scm",
            ] {
                fs::write(
                    &dist,
                    format!(
                        "Type: {}\nBuildFlags: {flag}\n\
                         Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
                        build_type.name()
                    ),
                )
                .unwrap();
                let (distro, _) =
                    resolve_distro(&args, &env(dir.path()), build_type, None, "x86_64", None)
                        .unwrap();
                assert_eq!(
                    distro.settings().get("buildflags").map(Vec::as_slice),
                    Some([flag.to_owned()].as_slice()),
                    "{build_type:?} {flag}"
                );
            }
            fs::write(
                &dist,
                format!(
                    "Type: {}\nBuildFlags: container-timestamp:banana\n\
                     Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
                    build_type.name()
                ),
            )
            .unwrap();
            let error = resolve_distro(&args, &env(dir.path()), build_type, None, "x86_64", None)
                .unwrap_err();
            assert!(
                error.contains("container-timestamp"),
                "{build_type:?}: {error}"
            );
        }
    }

    #[test]
    fn container_env_epoch_judged_whole_per_backend() {
        for backend in ["docker", "kiwi"] {
            assert_eq!(
                container_env_epoch(backend, "1767225600").unwrap(),
                Some(1_767_225_600),
                "{backend}"
            );
        }
        // Zero is a real epoch and validates as-is.
        assert_eq!(container_env_epoch("docker", "0").unwrap(), Some(0));
        for epoch in ["banana", "+1767225600", "1767225600 ", "4102444801"] {
            assert!(container_env_epoch("docker", epoch).is_err(), "{epoch}");
            assert_eq!(container_env_epoch("kiwi", epoch).unwrap(), None, "{epoch}");
        }
    }

    #[test]
    fn sbom_config_travels_to_docker_and_kiwi_container_only() {
        // Stock passes --dist/--configdir to the docker
        // generation and the kiwi container generation,
        // never the kiwi non-container generation: the
        // config travels exactly there, judged through
        // the backend parse of the staged recipe.
        let dir = tempfile::tempdir().unwrap();
        let distro = DistroConfig::new("openSUSE:Factory")
            .unwrap()
            .with_setting("buildflags", vec!["sbom:spdx".to_owned()])
            .unwrap();
        let view = SourceView {
            path: dir.path().to_owned(),
            _temp: None,
        };
        let recipe = Recipe {
            build_type: BuildType::Kiwi,
            relative: PathBuf::from("image.kiwi"),
            file_name: "image.kiwi".into(),
            sources: dir.path().to_owned(),
        };
        let kiwi = |image_type: &str| {
            format!(
                "<image name=\"demo\" schemaversion=\"7.4\">\
                 <preferences><type image=\"{image_type}\"/></preferences>\
                 <packages type=\"image\"><package name=\"bash\"/></packages></image>"
            )
        };
        for image_type in ["docker", "oci"] {
            fs::write(dir.path().join("image.kiwi"), kiwi(image_type)).unwrap();
            assert!(
                sbom_config_travels("kiwi", &distro, &view, &recipe, "x86_64").unwrap(),
                "{image_type} container generation carries the config"
            );
        }
        fs::write(dir.path().join("image.kiwi"), kiwi("oem")).unwrap();
        assert!(
            !sbom_config_travels("kiwi", &distro, &view, &recipe, "x86_64").unwrap(),
            "non-container generation passes no dist/configdir"
        );
        assert!(sbom_config_travels("docker", &distro, &view, &recipe, "x86_64").unwrap());
        assert!(!sbom_config_travels("rpm", &distro, &view, &recipe, "x86_64").unwrap());
        // No sbom flag, no config whatever the type.
        let bare = DistroConfig::new("openSUSE:Factory").unwrap();
        fs::write(dir.path().join("image.kiwi"), kiwi("docker")).unwrap();
        assert!(!sbom_config_travels("kiwi", &bare, &view, &recipe, "x86_64").unwrap());
        // A recipe that cannot be read capped refuses
        // naming it instead of silently judging
        // non-container and dropping the config.
        fs::remove_file(dir.path().join("image.kiwi")).unwrap();
        let error = sbom_config_travels("kiwi", &distro, &view, &recipe, "x86_64").unwrap_err();
        assert!(error.contains("kiwi recipe"), "{error}");
        fs::write(
            dir.path().join("image.kiwi"),
            "x".repeat(4 * 1024 * 1024 + 1),
        )
        .unwrap();
        let error = sbom_config_travels("kiwi", &distro, &view, &recipe, "x86_64").unwrap_err();
        assert!(error.contains("kiwi recipe"), "{error}");
        assert!(error.contains("byte cap"), "{error}");
    }

    #[test]
    fn sbom_config_names_resolved_dist_and_configdir() {
        // Docker and kiwi container SBOM generation read
        // the dist config
        // stock generate_sbom is pointed at: the resolved
        // --dist/BUILD_DIST/rpmlist identity (a buildconfig
        // file as its absolute path, a bare name as the
        // name) and --configdir/CONFIG_DIR, defaulting to
        // the stock /usr/lib/build/configs. No dist
        // identity refuses instead of guessing a config.
        let dir = tempfile::tempdir().unwrap();
        let bare = parse_ok(&["--dist", "tumbleweed"]);
        let config = sbom_config(&bare, &env(dir.path()), None).unwrap();
        assert_eq!(config.dist(), "tumbleweed");
        assert_eq!(config.configdir(), Path::new("/usr/lib/build/configs"));

        // A POSIX-absolute dist/configdir is the in-root
        // spelling and travels unchanged on every host,
        // Windows included (host absolutizing would
        // cwd-join it into a spelling the contract
        // refuses).
        let filed = parse_ok(&[
            "--dist",
            "/build/.build.config",
            "--configdir",
            "/build/configs",
        ]);
        let config = sbom_config(&filed, &env(dir.path()), None).unwrap();
        assert_eq!(config.dist(), "/build/.build.config");
        assert_eq!(config.configdir(), Path::new("/build/configs"));

        // A relative dist naming an existing buildconfig
        // file absolutizes against the cwd.
        #[cfg(unix)]
        {
            let file = dir.path().join(".build.config");
            fs::write(&file, "Type: docker\n").unwrap();
            let configdir = dir.path().join("configs");
            fs::create_dir_all(&configdir).unwrap();
            let filed = parse_ok(&[
                "--dist",
                file.to_str().unwrap(),
                "--configdir",
                configdir.to_str().unwrap(),
            ]);
            let config = sbom_config(&filed, &env(dir.path()), None).unwrap();
            assert_eq!(config.dist(), file.to_str().unwrap());
            assert_eq!(config.configdir(), configdir.as_path());
        }

        // Empty BUILD_DIST/CONFIG_DIR fall through to
        // the next source / stock default, never cwd
        // (empty --dist/--configdir values refuse in the
        // argument parser).
        let mut empty_env = env(dir.path());
        empty_env.vars.insert("BUILD_DIST".into(), String::new());
        empty_env.vars.insert("CONFIG_DIR".into(), String::new());
        let config = sbom_config(&parse_ok(&[]), &empty_env, Some("leap-16.0")).unwrap();
        assert_eq!(config.dist(), "leap-16.0");
        assert_eq!(config.configdir(), Path::new("/usr/lib/build/configs"));

        let plain = parse_ok(&[]);
        let config = sbom_config(&plain, &env(dir.path()), Some("leap-16.0")).unwrap();
        assert_eq!(config.dist(), "leap-16.0");
        let error = sbom_config(&plain, &env(dir.path()), None).unwrap_err();
        assert!(error.contains("sbom"), "{error}");
        assert!(error.contains("--dist"), "{error}");
    }

    #[test]
    fn buildconfig_dockerarg_buildflag_travels_whole_list() {
        // Stock build-recipe-docker passes each
        // dockerarg:NAME=value as --build-arg (a stock
        // config default, e.g. TARGETARCH) and the docker
        // plan models build arguments, so a well-formed
        // flag travels as the buildflags setting the plan
        // applies and a malformed shape refuses naming
        // the flag instead of dropping as stock drops it.
        // Stock kiwi does not consume it, so it still
        // passes there and is consumed.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join(".build.config");
        let args = parse_ok(&["--dist", dist.to_str().unwrap(), "--obs-package", "demo"]);
        let write = |build_type: BuildType, flags: &str| {
            fs::write(
                &dist,
                format!(
                    "Type: {}\nBuildFlags: {flags}\n\
                     Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
                    build_type.name()
                ),
            )
            .unwrap();
        };
        write(BuildType::Docker, "dockerarg:TARGETARCH=amd64");
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Docker,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(
            distro.settings().get("buildflags").map(Vec::as_slice),
            Some(["dockerarg:TARGETARCH=amd64".to_owned()].as_slice()),
            "dockerarg travels to the docker plan: {distro:?}"
        );
        for flag in [
            "dockerarg:banana",
            "dockerarg:",
            "dockerarg:=secret",
            "dockerarg",
        ] {
            write(BuildType::Docker, flag);
            let error = resolve_distro(
                &args,
                &env(dir.path()),
                BuildType::Docker,
                None,
                "x86_64",
                None,
            )
            .unwrap_err();
            assert!(error.contains("dockerarg"), "{flag}: {error}");
            assert!(!error.contains("secret"), "{flag}: {error}");
        }
        // Judged container format flags travel to docker;
        // a garbage value refuses instead of stock
        // silently ignoring it.
        write(
            BuildType::Docker,
            "container-build-format:oci container-compression-format:zstd",
        );
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Docker,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(
            distro.settings().get("buildflags").map(Vec::as_slice),
            Some(
                [
                    "container-build-format:oci".to_owned(),
                    "container-compression-format:zstd".to_owned()
                ]
                .as_slice()
            ),
            "{distro:?}"
        );
        write(BuildType::Docker, "container-build-format:banana");
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Docker,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("container-build-format"), "{error}");
        // Plain docker without dockerarg still resolves;
        // its buildflags travel judged whole.
        write(BuildType::Docker, "genmetaalgo:1");
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Docker,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(
            distro.settings().get("buildflags").map(Vec::as_slice),
            Some(["genmetaalgo:1".to_owned()].as_slice()),
            "{distro:?}"
        );
        // Kiwi does not consume dockerarg: unchanged, and
        // the flag travels judged with the rest.
        write(BuildType::Kiwi, "dockerarg:TARGETARCH=amd64");
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Kiwi,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(
            distro.settings().get("buildflags").map(Vec::as_slice),
            Some(["dockerarg:TARGETARCH=amd64".to_owned()].as_slice()),
            "{distro:?}"
        );
    }

    #[test]
    fn worker_buildconfig_names_debian_for_dsc() {
        // Stock Debian prjconf shape: Type dsc, Binarytype
        // deb, Repotype debian, version macros naming the
        // release, Order colon pair. The worker spelling
        // carries no identity in its name; the tuple does.
        // Macros are consumed as identity and do not travel
        // as settings to the deb backend.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join(".build.config");
        let shape = "Type: dsc\nBinaryType: deb\nRepotype: debian\n\
                     Order: user-setup:base-files\n\
                     Preinstall: base-passwd\nRunscripts: base-passwd\n\
                     Required: build-essential\n";
        fs::write(
            &dist,
            format!("{shape}%define debian 13\n%define debian_version 1300\n"),
        )
        .unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Dsc,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "debian");
        assert_eq!(distro.release(), Some("13"));
        assert!(distro.settings().is_empty(), "{distro:?}");
        // No version macros: a deb derivative shape proves
        // no Debian release and refuses.
        fs::write(&dist, shape).unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Dsc,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // Disagreeing version macros refuse.
        fs::write(
            &dist,
            format!("{shape}%define debian 13\n%define debian_version 1200\n"),
        )
        .unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Dsc,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // Repotype debian:<release> agreeing with the
        // macros passes; another release, a distro name,
        // or an empty suffix refuses.
        for (repo, ok) in [
            ("debian:13", true),
            ("debian:12", false),
            ("debian:ubuntu", false),
            ("debian:", false),
            ("debian:13:extra", false),
        ] {
            fs::write(
                &dist,
                format!(
                    "Type: dsc\nBinaryType: deb\nRepotype: {repo}\n\
                     %define debian 13\n%define debian_version 1300\n"
                ),
            )
            .unwrap();
            let result = resolve_distro(
                &args,
                &env(dir.path()),
                BuildType::Dsc,
                None,
                "x86_64",
                None,
            );
            assert_eq!(result.is_ok(), ok, "{repo}: {result:?}");
        }
        // Version macros beside rpm identity refuse.
        fs::write(
            &dist,
            format!(
                "{shape}%define debian 13\n%define debian_version 1300\n\
                 Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n:Macros\n"
            ),
        )
        .unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Dsc,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // The debian stem alone proves nothing; with the
        // tuple it accepts, beside another stem it refuses.
        let named = dir.path().join("debian.conf");
        fs::write(&named, shape).unwrap();
        let args = parse_ok(&["--dist", named.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Dsc,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        fs::write(
            &named,
            format!("{shape}%define debian 13\n%define debian_version 1300\n"),
        )
        .unwrap();
        let (distro, _) = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Dsc,
            None,
            "x86_64",
            None,
        )
        .unwrap();
        assert_eq!(distro.id(), "debian");
        let other = dir.path().join("example.conf");
        fs::write(
            &other,
            format!("{shape}%define debian 13\n%define debian_version 1300\n"),
        )
        .unwrap();
        let args = parse_ok(&["--dist", other.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Dsc,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        // %distribution cross-checks beside the tuple:
        // agreeing Debian naming passes, another release
        // refuses.
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        for (extra, ok) in [
            ("%distribution buildcrab:stage2-deb\n", true),
            ("%distribution Debian 13\n", true),
            ("%distribution Debian:13\n", true),
            ("%distribution Debian 12\n", false),
            ("%distribution Debian:12\n", false),
            // A Debian-prefixed spelling outside the exact
            // agreeing forms is contradictory identity,
            // never a project name.
            ("%distribution Debian-12\n", false),
            ("%distribution Debian-13\n", false),
            ("%distribution Debian13\n", false),
        ] {
            fs::write(
                &dist,
                format!("{shape}%define debian 13\n%define debian_version 1300\n{extra}"),
            )
            .unwrap();
            let result = resolve_distro(
                &args,
                &env(dir.path()),
                BuildType::Dsc,
                None,
                "x86_64",
                None,
            );
            assert_eq!(result.is_ok(), ok, "{extra}: {result:?}");
        }
        // Ubuntu identity macros refuse earlier, in
        // buildconfig_settings, as unmodelled for the dsc
        // backend; the identity proof never sees them.
        for extra in ["%define ubuntu 2404\n", "%define ubuntu_version 2404\n"] {
            fs::write(
                &dist,
                format!("{shape}%define debian 13\n%define debian_version 1300\n{extra}"),
            )
            .unwrap();
            let error = resolve_distro(
                &args,
                &env(dir.path()),
                BuildType::Dsc,
                None,
                "x86_64",
                None,
            )
            .unwrap_err();
            assert!(error.contains("not modelled"), "{extra}: {error}");
        }
    }

    #[test]
    fn distro_identity_cross_checked_against_macros() {
        // A valid file stem does not bypass the macro identity
        // proof: a Leap prjconf under a Factory name (or the
        // reverse) refuses instead of matching the claimed
        // entry on the name alone. The stem is injected as a
        // value: a colon-bearing file name cannot exist on
        // every platform the tests run on.
        let tumbleweed = "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%_vendor suse\n:Macros\n";
        let leap = "Macros:\n%suse_version 1600\n%is_opensuse 1\n%leap_version 1600\n%_vendor suse\n:Macros\n";
        for (stem, text, ok) in [
            ("openSUSE:Factory", tumbleweed, true),
            // `%leap_version %{nil}` is the empty unset
            // spelling, beside the real Leap version below.
            (
                "openSUSE:Factory",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version %{nil}\n%_vendor suse\n:Macros\n",
                true,
            ),
            (
                "openSUSE:Leap:16.0",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version %{nil}\n%_vendor suse\n:Macros\n",
                false,
            ),
            ("openSUSE:Factory", leap, false),
            ("openSUSE:Leap:16.0", leap, true),
            ("openSUSE:Leap:16.0", tumbleweed, false),
            // The claimed Factory stem needs the identity
            // proof; a non-Factory stem with no identity
            // macros stays caller-asserted.
            ("openSUSE:Factory", "Release: 1.1\n", false),
            ("example", "Release: 1.1\n", true),
            // No Debian tuple proof: every Debian stem
            // spelling refuses, bare Debian included.
            ("Debian", "Release: 1.1\n", false),
            ("debian", "Release: 1.1\n", false),
            ("Debian:13", "Release: 1.1\n", false),
            // A noncanonical stem is a named config, never
            // the worker spelling: no proof names a distro
            // for it, Debian tuple included.
            ("Ubuntu 24.04", tumbleweed, false),
            ("Ubuntu 24.04", leap, false),
            ("Ubuntu 24.04", "Binarytype: apk\n", false),
            ("Ubuntu 24.04", "Type: arch\nBinaryType: arch\n", false),
            (
                "Ubuntu 24.04",
                "Type: dsc\nBinaryType: deb\nRepotype: debian\n%define debian 13\n%define debian_version 1300\n",
                false,
            ),
            (
                ".build",
                "Type: dsc\nBinaryType: deb\nRepotype: debian\n%define debian 13\n%define debian_version 1300\n",
                true,
            ),
            // Contradictory identity macros refuse even beside
            // the full Tumbleweed tuple.
            (
                "openSUSE:Factory",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%_vendor suse\n%sle_version 150700\n:Macros\n",
                false,
            ),
            (
                "openSUSE:Factory",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%_vendor suse\n%distribution openSUSE Leap 16.0\n:Macros\n",
                false,
            ),
            (
                "openSUSE:Leap:16.0",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%leap_version 1600\n%_vendor suse\n%distribution openSUSE Tumbleweed\n:Macros\n",
                false,
            ),
            // A distribution name alone is not the tuple proof.
            (
                "openSUSE:Factory",
                "Macros:\n%distribution openSUSE Tumbleweed\n:Macros\n",
                false,
            ),
            // A project-named distribution is not identity.
            (
                "openSUSE:Factory",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%_vendor suse\n%distribution home:Leap:demo\n:Macros\n",
                true,
            ),
            // A plain SLE identity classifies as not Tumbleweed.
            ("example", "Macros:\n%sle_version 150700\n:Macros\n", true),
            (
                "openSUSE:Factory",
                "Macros:\n%sle_version 150700\n:Macros\n",
                false,
            ),
            // A Leap tuple beside another stem disagrees.
            ("example", leap, false),
            // The worker spelling carries no identity in its
            // stem: only a modelled tuple names a distro.
            (".build", tumbleweed, true),
            (".build", leap, true),
            // The Leap 16 worker shape: no leap_version, the
            // project name as distribution. The major is
            // proven, the minor is not.
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n%distribution buildcrab:stage2\n:Macros\n",
                true,
            ),
            // Leap 15 shape: the SLE base identity carries
            // the minor, leap_version agrees.
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150600\n%is_opensuse 1\n%leap_version 1506\n%_vendor suse\n%distribution openSUSE Leap 15.6\n:Macros\n",
                true,
            ),
            // Leap 16.1 shape: suse_version 1610.
            (
                ".build",
                "Macros:\n%suse_version 1610\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
                true,
            ),
            // Malformed or unexpanded identity macros beside
            // either tuple refuse, never pass as noise.
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%leap_version abc\n%_vendor suse\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%leap_version %{?leap_version}\n%_vendor suse\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%sle_version abc\n%_vendor suse\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%sle_version abc\n%_vendor suse\n:Macros\n",
                false,
            ),
            (
                "openSUSE:Factory",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%fedora %{?fedora}\n%_vendor suse\n:Macros\n",
                false,
            ),
            // Distro-naming distribution outside the modelled
            // forms refuses beside either tuple.
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n%distribution openSUSE:Factory\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n%distribution Debian\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%_vendor suse\n%distribution Debian-12\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%_vendor suse\n%distribution openSUSE:Slowroll\n:Macros\n",
                false,
            ),
            // Unbounded or non-canonical releases refuse.
            (
                ".build",
                "Macros:\n%suse_version 9900\n%is_opensuse 1\n%leap_version 9900\n%_vendor suse\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 01600\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n%distribution openSUSE:Leap:016.00\n:Macros\n",
                false,
            ),
            // Agreeing colon/project distribution forms pass
            // beside their own tuple, refuse beside the other.
            (
                ".build",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%_vendor suse\n%distribution openSUSE:Factory\n:Macros\n",
                true,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%_vendor suse\n%distribution openSUSE:Tumbleweed\n:Macros\n",
                true,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n%distribution openSUSE:Leap\n:Macros\n",
                true,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n%distribution openSUSE:Leap:16.0:Update\n:Macros\n",
                true,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%leap_version 0\n%_vendor suse\n%distribution openSUSE:Leap:16.0\n:Macros\n",
                false,
            ),
            ("openSUSE:Leap:16.99.1", leap, false),
            ("openSUSE:Leap:16", leap, false),
            ("openSUSE:Leap:016.00", leap, false),
            // SLFO shape: is_opensuse 0 is not Leap; the
            // 1600 tuple names SUSE:SLFO (asserted below).
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 0\n%_vendor suse\n:Macros\n",
                true,
            ),
            // SLE/SLFO corpus identity fixtures: the worker
            // spelling names the exact tuple from
            // the macro proof alone; a stem naming the tuple
            // requires the same proof, and the tuple beside
            // another stem disagrees.
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n:Macros\n",
                true,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 0\n:Macros\n",
                true,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n%_vendor suse\n%distribution buildcrab:stage2\n:Macros\n",
                true,
            ),
            (
                "SUSE:SLE-15",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n:Macros\n",
                true,
            ),
            (
                "SUSE:SLE-15:SP7",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n:Macros\n",
                true,
            ),
            (
                "SUSE:SLE-15:SP6",
                "Macros:\n%suse_version 1500\n%sle_version 150600\n%is_opensuse 0\n:Macros\n",
                true,
            ),
            (
                "SUSE:SLFO",
                "Macros:\n%suse_version 1600\n%is_opensuse 0\n:Macros\n",
                true,
            ),
            // The stem alone proves nothing, a stem release
            // disagreeing with the tuple refuses, and each
            // tuple beside the other stem or a foreign stem
            // disagrees.
            ("SUSE:SLE-15", "Release: 1.1\n", false),
            ("SUSE:SLE-15:SP7", "Release: 1.1\n", false),
            ("SUSE:SLFO", "Release: 1.1\n", false),
            (
                "SUSE:SLE-15:SP6",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n:Macros\n",
                false,
            ),
            (
                "SUSE:SLE-15",
                "Macros:\n%suse_version 1600\n%is_opensuse 0\n:Macros\n",
                false,
            ),
            (
                "SUSE:SLFO",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n:Macros\n",
                false,
            ),
            (
                "example",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n:Macros\n",
                false,
            ),
            (
                "example",
                "Macros:\n%suse_version 1600\n%is_opensuse 0\n:Macros\n",
                false,
            ),
            // Partial or contradictory SLE/SLFO identity
            // proves nothing: a Leap is_opensuse, a
            // leap_version, a foreign vendor, distro-naming
            // distribution, or an unmodelled service pack
            // spelling all refuse on the worker spelling.
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 1\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n%leap_version 1507\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 0\n%sle_version 150700\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n%_vendor other\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n%distribution SLE 15\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150710\n%is_opensuse 0\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1610\n%is_opensuse 0\n:Macros\n",
                false,
            ),
            // Partial Leap identity proves nothing.
            (
                ".build",
                "Macros:\n%suse_version 1600\n%_vendor suse\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n:Macros\n",
                false,
            ),
            // A Leap distribution naming another major, or a
            // leap_version disagreeing with it, refuses.
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n%distribution openSUSE:Leap:15.6\n:Macros\n",
                false,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%leap_version 1600\n%_vendor suse\n%distribution openSUSE:Leap:16.1\n:Macros\n",
                false,
            ),
            // A Leap stem needs the tuple, and its release
            // major must agree with the tuple.
            ("openSUSE:Leap:16.0", "Release: 1.1\n", false),
            ("openSUSE:Leap:16.0:extra", leap, false),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%leap_version 1699\n%_vendor suse\n:Macros\n",
                false,
            ),
            ("openSUSE:Leap", leap, true),
            (
                "openSUSE:Leap:15.6",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
                false,
            ),
            // Alpine/SLE distribution naming beside a claimed
            // tuple is contradictory identity, and a
            // noncanonical stem beside a proof is a named
            // config, never the worker spelling.
            (
                "openSUSE:Factory",
                "Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%distribution Alpine 3.20\n:Macros\n",
                false,
            ),
            (
                "openSUSE:Leap:16.0",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%leap_version 1600\n%_vendor suse\n%distribution SLE 15\n:Macros\n",
                false,
            ),
            ("Ubuntu 24.04", tumbleweed, false),
            ("Ubuntu 24.04", leap, false),
            // A continued arch_linux definition proves
            // nothing beside the arch proof, unlike the
            // plain define that agrees with it.
            (
                "archlinux",
                "Binarytype: arch\nMacros:\n%arch_linux 1 \\\n2\n:Macros\n",
                false,
            ),
            // Partial identity macros prove nothing either way:
            // a Tumbleweed version alone under a Leap stem, a
            // Leap version alone under a Leap stem, a lone
            // vendor, and an unexpanded version all refuse
            // instead of passing on the stem alone.
            (
                "openSUSE:Leap:16.0",
                "Macros:\n%suse_version 1699\n:Macros\n",
                false,
            ),
            ("example", "Macros:\n%_vendor suse\n:Macros\n", false),
            (
                "example",
                "Macros:\n%suse_version %{?sle_version}\n:Macros\n",
                false,
            ),
            (
                "openSUSE:Leap:16.0",
                "Macros:\n%suse_version 1600\n:Macros\n",
                false,
            ),
        ] {
            let config = parse_buildconfig_for_arch(text, "x86_64").unwrap();
            let path = if stem == ".build" {
                Path::new(".build.config")
            } else {
                Path::new("dist.conf")
            };
            let result = distro_from_buildconfig_identity(stem, path, &config);
            assert_eq!(result.is_ok(), ok, "{stem} {text:?}: {result:?}");
            if !ok {
                let error = result.unwrap_err();
                assert!(error.contains("identity"), "{error}");
                if stem == "Ubuntu 24.04" {
                    // A complete tuple beside an unmodelled
                    // stem disagrees; it is not absent proof.
                    assert!(error.contains("disagrees"), "{error}");
                    assert!(!error.contains("no modelled"), "{error}");
                }
            }
        }
        // The worker spelling is the exact `.build.config`
        // filename: the same `.build` stem under `.build.conf`
        // is a named config, so a complete tuple or an
        // apk/arch proof beside it disagrees instead of
        // naming a distro. `.build.config` is the positive
        // control.
        for text in [
            tumbleweed,
            leap,
            "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n:Macros\n",
            "Macros:\n%suse_version 1600\n%is_opensuse 0\n:Macros\n",
            "Binarytype: apk\n",
            "Binarytype: arch\n",
        ] {
            let config = parse_buildconfig_for_arch(text, "x86_64").unwrap();
            let error =
                distro_from_buildconfig_identity(".build", Path::new(".build.conf"), &config)
                    .unwrap_err();
            assert!(error.contains("disagrees"), "{text:?}: {error}");
            assert!(
                distro_from_buildconfig_identity(".build", Path::new(".build.config"), &config,)
                    .is_ok(),
                "{text:?}"
            );
        }
        // The Leap tuple names the distro, with the release
        // only where proven: leap_version or a Leap-naming
        // distribution proves the minor, the worker shape
        // proves the major alone, and a Leap stem release
        // splits out of the id.
        for (stem, text, release) in [
            (".build", leap, Some("16.0")),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n%distribution buildcrab:stage2\n:Macros\n",
                None,
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n%distribution openSUSE:Leap:16.1\n:Macros\n",
                Some("16.1"),
            ),
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150600\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
                Some("15.6"),
            ),
            (
                ".build",
                "Macros:\n%suse_version 1610\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
                Some("16.1"),
            ),
            ("openSUSE:Leap:16.0", leap, Some("16.0")),
            (
                "openSUSE:Leap:16.0",
                "Macros:\n%suse_version 1600\n%is_opensuse 1\n%_vendor suse\n:Macros\n",
                Some("16.0"),
            ),
        ] {
            let config = parse_buildconfig_for_arch(text, "x86_64").unwrap();
            let path = if stem == ".build" {
                Path::new(".build.config")
            } else {
                Path::new("dist.conf")
            };
            let distro = distro_from_buildconfig_identity(stem, path, &config).unwrap();
            assert_eq!(distro.id(), "openSUSE:Leap", "{stem} {text:?}");
            assert_eq!(distro.release(), release, "{stem} {text:?}");
        }
        // The SLE/SLFO tuples name their exact
        // distro/release: SLE carries the service pack the
        // sle_version proves, SLFO carries no release, and a
        // stem release splits out of the id.
        for (stem, text, id, release) in [
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n:Macros\n",
                "SUSE:SLE-15",
                Some("SP7"),
            ),
            (
                ".build",
                "Macros:\n%suse_version 1500\n%sle_version 150600\n%is_opensuse 0\n%_vendor suse\n:Macros\n",
                "SUSE:SLE-15",
                Some("SP6"),
            ),
            (
                "SUSE:SLE-15:SP7",
                "Macros:\n%suse_version 1500\n%sle_version 150700\n%is_opensuse 0\n:Macros\n",
                "SUSE:SLE-15",
                Some("SP7"),
            ),
            (
                ".build",
                "Macros:\n%suse_version 1600\n%is_opensuse 0\n:Macros\n",
                "SUSE:SLFO",
                None,
            ),
            (
                "SUSE:SLFO",
                "Macros:\n%suse_version 1600\n%is_opensuse 0\n%_vendor suse\n:Macros\n",
                "SUSE:SLFO",
                None,
            ),
        ] {
            let config = parse_buildconfig_for_arch(text, "x86_64").unwrap();
            let path = if stem == ".build" {
                Path::new(".build.config")
            } else {
                Path::new("dist.conf")
            };
            let distro = distro_from_buildconfig_identity(stem, path, &config).unwrap();
            assert_eq!(distro.id(), id, "{stem} {text:?}");
            assert_eq!(distro.release(), release, "{stem} {text:?}");
        }
        // The worker spelling is the exact filename with its
        // stem: either half alone refuses beside a full proof.
        for (stem, path) in [(".build", "dist.conf"), ("Ubuntu 24.04", ".build.config")] {
            let config = parse_buildconfig_for_arch(
                "Type: dsc\nBinaryType: deb\nRepotype: debian\n%define debian 13\n%define debian_version 1300\n",
                "x86_64",
            )
            .unwrap();
            let result = distro_from_buildconfig_identity(stem, Path::new(path), &config);
            assert!(result.is_err(), "{stem} {path}: {result:?}");
        }
        // The file path still feeds the stem through: a
        // colon-free name beside the Leap tuple disagrees
        // (the tuple names Leap, never the stem), and the
        // same name with partial identity macros refuses.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join("example.conf");
        fs::write(&dist, leap).unwrap();
        let args = parse_ok(&["--dist", dist.to_str().unwrap()]);
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Spec,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        fs::write(&dist, "Macros:\n%_vendor suse\n:Macros\n").unwrap();
        let error = resolve_distro(
            &args,
            &env(dir.path()),
            BuildType::Spec,
            None,
            "x86_64",
            None,
        )
        .unwrap_err();
        assert!(error.contains("identity"), "{error}");
    }

    #[test]
    fn optflags_stock_form_arch_then_all_last_wins() {
        // Stock queryconfig prints `optflags: <arch> <arch
        // flags> <all flags>` and nothing when only the
        // all-arch entry exists; duplicate entries are a hash
        // in stock, so the last one wins.
        let settings = |text: &str| {
            let config = parse_buildconfig_for_arch(text, "x86_64").unwrap();
            buildconfig_settings(&config, "x86_64", BuildType::Spec).unwrap()
        };
        let optflags = |text: &str| {
            settings(text)
                .into_iter()
                .find(|(key, _)| *key == "optflags")
                .map(|(_, values)| values.join("\n"))
                .unwrap_or_default()
        };
        assert!(optflags("Optflags: * -O2\n").is_empty());
        assert_eq!(
            optflags(
                "Optflags: x86_64 -O1\nOptflags: x86_64 -O2\nOptflags: * -Wall\nOptflags: * -Wextra\n"
            ),
            "x86_64 -O2 -Wextra"
        );
        // Buildconfig escaping: `%%{?_lto_cflags}` becomes
        // the literal macro reference in the rpmrc line.
        assert_eq!(
            optflags("Optflags: x86_64 -fcf-protection\nOptflags: * -O2 %%{?_lto_cflags}\n"),
            "x86_64 -fcf-protection -O2 %{?_lto_cflags}"
        );
    }

    #[test]
    fn oldpackages_reserved_name_any_index_and_no_name_echo() {
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let inside = root.join(".build.oldpackages");
        fs::create_dir_all(&inside).unwrap();
        fs::write(inside.join("demo.rpm"), "rpm").unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let recipe_path = write_recipe(dir.path());
        let recipe = Recipe {
            build_type: BuildType::Spec,
            relative: PathBuf::from("demo.spec"),
            file_name: "demo.spec".to_owned(),
            sources: recipe_path.parent().unwrap().to_owned(),
        };
        // The reserved name stages at any argument position,
        // not only as the first --oldpackages.
        let args = parse_ok(&[
            "--oldpackages",
            outside.to_str().unwrap(),
            "--oldpackages",
            inside.to_str().unwrap(),
        ]);
        let staged = stage_worker_inputs(&root, &recipe, &args, &env(dir.path()), None).unwrap();
        assert_eq!(staged.oldpackages.len(), 2);
        assert!(!staged.oldpackages[1].starts_with(&root));
        // The worker-input temp container is private: staged
        // copies are not exposed through a shared temp parent.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let temp = staged.temp.as_ref().unwrap().path();
            assert_eq!(
                fs::metadata(temp).unwrap().permissions().mode() & 0o7777,
                0o700
            );
        }
        assert_eq!(
            fs::read_to_string(staged.oldpackages[1].join("demo.rpm")).unwrap(),
            "rpm"
        );
        // Two arguments resolving to the same reserved
        // directory (alias spellings included) stage once:
        // downstream deduplication and cache selection see
        // one directory and one archive, not two copies.
        fs::write(inside.join("_ccache.tar"), "cache").unwrap();
        let alias = root.join("..").join("root").join(".build.oldpackages");
        let args = parse_ok(&[
            "--oldpackages",
            inside.to_str().unwrap(),
            "--oldpackages",
            alias.to_str().unwrap(),
        ]);
        let staged = stage_worker_inputs(&root, &recipe, &args, &env(dir.path()), None).unwrap();
        assert_eq!(staged.oldpackages.len(), 2);
        assert_eq!(staged.oldpackages[0], staged.oldpackages[1]);
        assert_eq!(deduped_oldpackages_paths(&staged.oldpackages).len(), 1);
        assert_eq!(
            oldpackages_sccache_archive_dirs(&staged.oldpackages).unwrap(),
            Some(staged.oldpackages[0].join("_ccache.tar"))
        );
        // The original caller paths stay protected beside
        // the staged copies.
        assert!(
            staged
                .protected_oldpackages
                .contains(&inside.canonicalize().unwrap()),
            "{:?}",
            staged.protected_oldpackages
        );
        // A dependency location inside the root refuses
        // without echoing the dependency name.
        let evil = root.join("evil.rpm");
        fs::write(&evil, "rpm").unwrap();
        let dependency = buildcrab_core::contract::DependencyRef::new("s3cr3tdep")
            .unwrap()
            .with_location(evil)
            .unwrap();
        let rpmlist = Rpmlist {
            dependencies: [dependency].into_iter().collect(),
            preinstall_image: None,
            dist: None,
        };
        let args = parse_ok(&[]);
        // The root arrives in a lexical spelling here; the
        // containment decision compares physical locations, so
        // the spelling (a .. component, a symlinked prefix, a
        // verbatim prefix) cannot hide the dependency.
        let lexical_root = root.join("..").join("root");
        let error = match stage_worker_inputs(
            &lexical_root,
            &recipe,
            &args,
            &env(dir.path()),
            Some(rpmlist),
        ) {
            Ok(_) => panic!("dependency inside the root staged"),
            Err(error) => error,
        };
        assert!(!error.contains("s3cr3tdep"), "{error}");
    }

    #[test]
    #[cfg(unix)]
    fn symlinked_sources_resolve_to_the_external_tree() {
        // A link under the root pointing at an external
        // source tree: the staged sources are the resolved
        // tree, never the link spelling cleaning the root
        // would remove.
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let external = dir.path().join("external-sources");
        fs::create_dir_all(&external).unwrap();
        fs::write(external.join("demo.spec"), "Name: demo\n").unwrap();
        let link = root.join("src-link");
        std::os::unix::fs::symlink(&external, &link).unwrap();
        let recipe = Recipe {
            build_type: BuildType::Spec,
            relative: PathBuf::from("demo.spec"),
            file_name: "demo.spec".to_owned(),
            sources: link,
        };
        let args = parse_ok(&[]);
        let staged = stage_worker_inputs(&root, &recipe, &args, &env(dir.path()), None).unwrap();
        assert_eq!(staged.sources, external.canonicalize().unwrap());
        assert!(!staged.sources.starts_with(&root));
    }

    #[test]
    #[cfg(unix)]
    fn plain_file_read_refuses_symlink_components() {
        // Descriptor-relative, no symlink traversal: a
        // symlinked intermediate or final component refuses
        // instead of reading the target.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        fs::create_dir_all(root.join("usr/src/packages")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("_statistics"), "secret\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("usr/src/packages/OTHER")).unwrap();
        let rel = Path::new("usr/src/packages/OTHER/_statistics");
        assert!(read_plain_file_capped(&root, rel, 1024).is_err());
        fs::remove_file(root.join("usr/src/packages/OTHER")).unwrap();
        fs::create_dir_all(root.join("usr/src/packages/OTHER")).unwrap();
        std::os::unix::fs::symlink(
            outside.join("_statistics"),
            root.join("usr/src/packages/OTHER/_statistics"),
        )
        .unwrap();
        assert!(read_plain_file_capped(&root, rel, 1024).is_err());
        fs::remove_file(root.join("usr/src/packages/OTHER/_statistics")).unwrap();
        fs::write(
            root.join("usr/src/packages/OTHER/_statistics"),
            "TIME_total: 1\n",
        )
        .unwrap();
        assert_eq!(
            read_plain_file_capped(&root, rel, 1024).unwrap().unwrap(),
            b"TIME_total: 1\n"
        );
        assert_eq!(
            read_plain_file_capped(&root, Path::new("absent"), 1024).unwrap(),
            None
        );
    }

    #[test]
    #[cfg(unix)]
    fn statistics_write_and_remove_refuse_symlink_components() {
        // Write/remove are descriptor-relative like the
        // read: a symlinked OTHER component refuses instead
        // of redirecting to the external _statistics.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        fs::create_dir_all(root.join("usr/src/packages")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("_statistics"), "keep\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("usr/src/packages/OTHER")).unwrap();
        let rel = Path::new("usr/src/packages/OTHER/_statistics");
        assert!(write_plain_file_relative(&root, rel, b"TIME_total: 1\n").is_err());
        assert!(remove_plain_file_relative(&root, rel).is_err());
        assert_eq!(
            fs::read_to_string(outside.join("_statistics")).unwrap(),
            "keep\n"
        );
        fs::remove_file(root.join("usr/src/packages/OTHER")).unwrap();
        fs::create_dir_all(root.join("usr/src/packages/OTHER")).unwrap();
        write_plain_file_relative(&root, rel, b"TIME_total: 1\n").unwrap();
        assert_eq!(
            fs::read_to_string(root.join(rel)).unwrap(),
            "TIME_total: 1\n"
        );
        remove_plain_file_relative(&root, rel).unwrap();
        assert!(!root.join(rel).exists());
    }

    #[test]
    fn buildconfig_unrepresentable_constructs_refuse() {
        // Solver directives are reflected in the rpmlist and
        // do not travel; unmodelled build-changing directives
        // refuse naming themselves.
        let config = parse_buildconfig_for_arch(
            "Substitute: gcc gcc13\nSubstitute: make gmake\nFileProvides: /usr/bin/cc gcc\n",
            "x86_64",
        )
        .unwrap();
        assert!(
            buildconfig_settings(&config, "x86_64", BuildType::Spec)
                .unwrap()
                .is_empty()
        );
        for text in [
            "Target: armv7hl-suse-linux\n",
            "Type: kiwi\n",
            "Binarytype: deb\n",
        ] {
            let config = parse_buildconfig_for_arch(text, "x86_64").unwrap();
            assert!(
                buildconfig_settings(&config, "x86_64", BuildType::Spec).is_err(),
                "{text}"
            );
        }
        // Type/Binarytype agreement is per recipe format,
        // not rpm-only: each modelled format accepts its
        // own pair and refuses another format's.
        for (text, build_type, ok) in [
            ("Type: dsc\nBinarytype: deb\n", BuildType::Dsc, true),
            ("Type: arch\nBinarytype: arch\n", BuildType::Arch, true),
            ("Type: apk\nBinarytype: apk\n", BuildType::Apk, true),
            ("Type: flatpak\nBinarytype: rpm\n", BuildType::Flatpak, true),
            ("Binarytype: rpm\n", BuildType::PreinstallImage, true),
            ("Binarytype: deb\n", BuildType::PreinstallImage, false),
            ("Binarytype: apk\n", BuildType::Spec, false),
            ("Type: spec\n", BuildType::Apk, false),
            ("Binarytype: deb\n", BuildType::Arch, false),
        ] {
            let config = parse_buildconfig_for_arch(text, "x86_64").unwrap();
            assert_eq!(
                buildconfig_settings(&config, "x86_64", build_type).is_ok(),
                ok,
                "{text} {build_type:?}"
            );
        }
        // Release/BuildFlags/Optflags travel as settings
        // at this layer for the backends pinned below;
        // preinstallimage drops release/optflags here and
        // keeps buildflags for the shared validator, and
        // resolve_distro consumes or refuses the rest per
        // backend (flatpak's drop there is pinned by its
        // resolve test) -- pinned so the surface is
        // judged.
        let config = parse_buildconfig_for_arch(
            "Release: <CI_CNT>.<B_CNT>\nBuildFlags: vminstall\nOptflags: x86_64 -O2\n",
            "x86_64",
        )
        .unwrap();
        let keys = |build_type| {
            buildconfig_settings(&config, "x86_64", build_type)
                .unwrap()
                .iter()
                .map(|(key, _)| *key)
                .collect::<Vec<_>>()
        };
        for build_type in [
            BuildType::Spec,
            BuildType::Arch,
            BuildType::Dsc,
            BuildType::Apk,
            BuildType::Flatpak,
        ] {
            assert_eq!(
                keys(build_type),
                ["release", "buildflags", "optflags"],
                "{build_type:?}"
            );
        }
        assert_eq!(keys(BuildType::PreinstallImage), ["buildflags"]);
        // A backslash-continued macro stays continued through
        // transport: joining it single-line changes expansion.
        let config = parse_buildconfig_for_arch(
            "Macros:\n# comment\n%multiline first \\\nsecond\n:Macros\n",
            "x86_64",
        )
        .unwrap();
        let settings = buildconfig_settings(&config, "x86_64", BuildType::Spec).unwrap();
        let macros = settings
            .iter()
            .find(|(key, _)| *key == "macros")
            .map(|(_, values)| values.clone())
            .unwrap();
        assert!(
            macros.iter().any(|line| line == "%multiline first \\")
                && macros.iter().any(|line| line == "second"),
            "{macros:?}"
        );
        // Indented comments and whitespace-only lines are
        // preserved verbatim by the macro parser; transport
        // classifies by trimmed text and keeps the comment
        // bytes, and a continued body keeps its indentation.
        let config = parse_buildconfig_for_arch(
            "Macros:\n  # indented comment\n   \n%foo bar\n%multiline first \\\n  second\n:Macros\n",
            "x86_64",
        )
        .unwrap();
        let settings = buildconfig_settings(&config, "x86_64", BuildType::Spec).unwrap();
        let macros = settings
            .iter()
            .find(|(key, _)| *key == "macros")
            .map(|(_, values)| values.clone())
            .unwrap();
        assert!(
            macros.iter().any(|line| line == "  # indented comment")
                && macros.iter().any(|line| line == "  second"),
            "{macros:?}"
        );
    }

    #[cfg(not(feature = "obs-harness"))]
    #[test]
    fn kiwi_corpus_macro_refused_in_default_build() {
        // The corpus auxiliary marker is harness data: the
        // default build does not judge it, so a kiwi
        // buildconfig carrying it refuses naming it like
        // any other unmodelled macro.
        let config = parse_buildconfig_for_arch(
            "Macros:\n%suse_version 1699\n%is_opensuse 1\n%_vendor suse\n%_buildcrab_corpus 1\n:Macros\n",
            "x86_64",
        )
        .unwrap();
        let error = buildconfig_settings(&config, "x86_64", BuildType::Kiwi).unwrap_err();
        assert!(error.contains("_buildcrab_corpus"), "{error}");
    }

    #[test]
    fn kiwi_solver_macros_are_judged_not_dropped() {
        // The kiwi auxiliary config carries the scheduler
        // solver macros %qemu_tools (arch-matched, feeding
        // the kiwi-image:iso Substitute) beside the
        // identity tuple; the harness %_buildcrab_corpus
        // marker joins them under the obs-harness feature.
        // Both are solver data already reflected in the
        // rpmlist: judged exactly, they neither travel nor
        // refuse; any other value, and any other macro,
        // refuses naming it.
        let judged = |qemu_tools: &str| {
            format!(
                "%global qemu_tools {qemu_tools}\n\
                 Macros:\n\
                 %suse_version 1699\n\
                 %is_opensuse 1\n\
                 %_vendor suse\n\
                 %distribution buildcrab:stage2-kiwi\n\
                 %global image_package_conflicts !cmake-mini !systemd-mini\n\
                 %define lua_pref lua54\n\
                 %define primary_python python313\n\
                 %define modern_python %{{primary_python}}\n\
                 %undefine _with_ruby34\n\
                 :Macros\n"
            )
        };
        for arch in ["x86_64", "aarch64", "ppc64le", "s390x", "riscv64"] {
            let config = parse_buildconfig_for_arch(&judged("qemu-tools"), arch).unwrap();
            let settings = buildconfig_settings(&config, arch, BuildType::Kiwi).unwrap();
            assert!(
                settings.iter().all(|(key, _)| *key != "macros"),
                "{arch}: solver macros must not travel: {settings:?}"
            );
        }
        let config = parse_buildconfig_for_arch(&judged("%nil"), "i586").unwrap();
        buildconfig_settings(&config, "i586", BuildType::Kiwi).unwrap();
        // The harness corpus marker is judged exactly
        // under the obs-harness feature; the default build
        // refuses it (kiwi_corpus_macro_refused_in_default_build).
        #[cfg(feature = "obs-harness")]
        {
            let corpus = judged("qemu-tools").replace(
                "%global image_package_conflicts",
                "%_buildcrab_corpus 1\n%global image_package_conflicts",
            );
            let config = parse_buildconfig_for_arch(&corpus, "x86_64").unwrap();
            buildconfig_settings(&config, "x86_64", BuildType::Kiwi).unwrap();
            for bad in ["%_buildcrab_corpus 0", "%undefine _buildcrab_corpus"] {
                let config = parse_buildconfig_for_arch(
                    &corpus.replace("%_buildcrab_corpus 1", bad),
                    "x86_64",
                )
                .unwrap();
                assert!(
                    buildconfig_settings(&config, "x86_64", BuildType::Kiwi).is_err(),
                    "{bad}"
                );
            }
        }
        // Arch-mismatched or unjudged values refuse.
        for (arch, text) in [
            ("x86_64", judged("%nil")),
            ("i586", judged("qemu-tools")),
            ("x86_64", judged("qemu-x86")),
            (
                "x86_64",
                format!("{}%define unjudged_pref lua54\n", judged("qemu-tools")),
            ),
            (
                "x86_64",
                judged("qemu-tools").replace("!cmake-mini !systemd-mini", "cmake-mini"),
            ),
            (
                "x86_64",
                judged("qemu-tools").replace("!cmake-mini !systemd-mini", "!cmake-mini %{_vendor}"),
            ),
            ("x86_64", format!("{}%dnl comment\n", judged("qemu-tools"))),
            (
                "x86_64",
                format!(
                    "{}%global distribution %{{_vendor}}\n",
                    judged("qemu-tools")
                ),
            ),
            // Continued directive heads refuse as they did
            // under the rpmmacros staging validation kiwi
            // skips, even when the body line alone reads as
            // an identity macro (or, under %global, carries
            // the eager reference the head line lacks).
            (
                "x86_64",
                judged("qemu-tools")
                    .replace(":Macros\n", "%define _project \\\n%_vendor suse\n:Macros\n"),
            ),
            (
                "x86_64",
                judged("qemu-tools").replace(
                    ":Macros\n",
                    "%undefine distribution \\\n%_vendor suse\n:Macros\n",
                ),
            ),
            (
                "x86_64",
                judged("qemu-tools")
                    .replace(":Macros\n", "%undef _project \\\n%_vendor suse\n:Macros\n"),
            ),
            (
                "x86_64",
                judged("qemu-tools").replace(
                    ":Macros\n",
                    "%global vendor suse \\\n%_vendor suse\n:Macros\n",
                ),
            ),
            (
                "x86_64",
                judged("qemu-tools").replace(
                    ":Macros\n",
                    "%global gcc_version \\\n%distribution %{{_vendor}}\n:Macros\n",
                ),
            ),
        ] {
            let config = parse_buildconfig_for_arch(&text, arch).unwrap();
            assert!(
                buildconfig_settings(&config, arch, BuildType::Kiwi).is_err(),
                "{arch}: {text}"
            );
        }
        // A plain continued identity definition stays
        // exempt, as under the staging validation: only
        // continued directive heads refuse. The judged
        // solver shape above is the other exemption.
        let config = parse_buildconfig_for_arch(
            &judged("qemu-tools").replace(":Macros\n", "%vendor suse \\\n%_vendor suse\n:Macros\n"),
            "x86_64",
        )
        .unwrap();
        buildconfig_settings(&config, "x86_64", BuildType::Kiwi).unwrap();
        // Docker and productcompose layer over the same
        // auxiliary config, so the judged shape neither
        // travels nor refuses there either, and only
        // BuildFlags travel as settings. Sibling
        // non-spec backends keep refusing both macros:
        // the allowance is the auxiliary solver shape,
        // not a general non-spec pass. Spec still travels
        // them as ordinary macros.
        let layered = format!(
            "Release: <CI_CNT>.<B_CNT>
Optflags: x86_64 -O2
BuildFlags: sbom:spdx
{}",
            judged("qemu-tools")
        );
        let config = parse_buildconfig_for_arch(&layered, "x86_64").unwrap();
        for build_type in [BuildType::Docker, BuildType::ProductCompose] {
            let settings = buildconfig_settings(&config, "x86_64", build_type).unwrap();
            assert!(
                settings.len() == 1 && settings[0].0 == "buildflags",
                "{build_type:?}: solver macros must not travel: {settings:?}"
            );
        }
        for build_type in [
            BuildType::Dsc,
            BuildType::Arch,
            BuildType::Apk,
            BuildType::Other("other"),
        ] {
            assert!(
                buildconfig_settings(&config, "x86_64", build_type).is_err(),
                "{build_type:?}"
            );
        }
        let settings = buildconfig_settings(&config, "x86_64", BuildType::Spec).unwrap();
        assert!(settings.iter().any(|(key, _)| *key == "macros"));
    }

    #[test]
    fn log_fields_cannot_forge_lines() {
        assert_eq!(sanitize_log_field("a\nb\rc"), "a b c");
        let dir = tempfile::tempdir().unwrap();
        let root = marked_root(dir.path());
        let code = run_args(
            &[
                "--root",
                root.to_str().unwrap(),
                "--reason",
                "real\nforged line",
                "missing.spec",
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(!log.lines().any(|line| line == "forged line"), "{log}");
        assert!(log.contains("real forged line"), "{log}");
    }

    fn test_context(root: PathBuf, logfile: PathBuf, root_state: RootState) -> BuildContext {
        BuildContext {
            cwd: root.clone(),
            root,
            logfile,
            engine_log: tempfile::NamedTempFile::new().unwrap(),
            host: "host".to_owned(),
            arch: "x86_64".to_owned(),
            host_arch: "x86_64".to_owned(),
            started: Instant::now(),
            root_state,
            extra_warnings: Vec::new(),
            oldpackages: Vec::new(),
            protected_oldpackages: Vec::new(),
            _staged_inputs: None,
            build_meta: None,
            typed_records: TypedRecords::default(),
        }
    }

    #[test]
    fn norootforbuild_and_uid_must_agree() {
        let error = parse_err(&["--norootforbuild", "--uid", "1000:1000", "demo.spec"]);
        assert!(
            error.message.contains("--norootforbuild"),
            "{}",
            error.message
        );
        assert!(error.message.contains("--uid"), "{}", error.message);
        // The abuild identity itself agrees with --norootforbuild.
        let abuild = format!("{DEFAULT_BUILD_UID}:{DEFAULT_BUILD_GID}");
        assert!(parse_ok(&["--norootforbuild", "--uid", &abuild, "demo.spec"]).norootforbuild);
        let dir = tempfile::tempdir().unwrap();
        let context = test_context(
            dir.path().join("root"),
            dir.path().join("build.log"),
            RootState::Absent,
        );
        let args = parse_ok(&["--norootforbuild", "demo.spec"]);
        let header = context.header_lines(&args, "demo.spec").join("\n");
        assert!(header.contains("building as abuild"), "{header}");
        assert!(header.contains("(user abuild)"), "{header}");
    }

    #[cfg(unix)]
    #[test]
    fn root_through_symlink_parent_names_physical_directory() {
        let dir = tempfile::tempdir().unwrap();
        let marked = |path: &Path| {
            fs::create_dir_all(path.join(".build")).unwrap();
            fs::write(path.join(ENGINE_MARKER), marker_content()).unwrap();
        };
        // $x/link -> $y/inner, so $x/link/../marked is $y/marked,
        // not the lexical $x/marked. Both are marked roots.
        let x_marked = dir.path().join("x/marked");
        let y_marked = dir.path().join("y/marked");
        marked(&x_marked);
        marked(&y_marked);
        fs::create_dir_all(dir.path().join("y/inner")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("y/inner"), dir.path().join("x/link")).unwrap();
        let via_link = dir.path().join("x/link/../marked");
        // Layout lands in the physical root only.
        let recipe = write_recipe(dir.path());
        let code = run_args(
            &[
                "--root",
                via_link.to_str().unwrap(),
                "--statistics",
                recipe.to_str().unwrap(),
            ],
            dir.path(),
        );
        assert_eq!(code, 1);
        assert!(y_marked.join(".build.log").is_file());
        assert!(y_marked.join(TOPDIR).join("OTHER/_statistics").is_file());
        assert!(!x_marked.join(".build.log").exists());
        // Wipe removes the physical root only (Linux; refuses
        // elsewhere, leaving both roots in place).
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                run_args(
                    &["--wipe", "--root", via_link.to_str().unwrap()],
                    dir.path()
                ),
                0
            );
            assert!(!y_marked.exists());
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(
                run_args(
                    &["--wipe", "--root", via_link.to_str().unwrap()],
                    dir.path()
                ),
                1
            );
            assert!(y_marked.exists());
        }
        assert!(x_marked.join(ENGINE_MARKER).is_file());
    }

    // Layout rendering creates the .build.packages symlink;
    // Windows symlink creation needs a privilege CI lacks.
    #[cfg(unix)]
    #[test]
    fn statistics_cleared_on_init_and_layout_failure() {
        let dir = tempfile::tempdir().unwrap();
        let recipe = write_recipe(dir.path());
        let root = dir.path().join("root");
        let statistics = root.join(TOPDIR).join("OTHER/_statistics");
        let run_statistics = |recipe_arg: &str| {
            run_args(
                &["--root", root.to_str().unwrap(), "--statistics", recipe_arg],
                dir.path(),
            )
        };
        assert_eq!(run_statistics(recipe.to_str().unwrap()), 1);
        assert!(
            fs::read_to_string(&statistics)
                .unwrap()
                .contains("TIME_total:")
        );
        // Second run fails at init: no stale timing block remains.
        assert_eq!(run_statistics("missing.spec"), 1);
        assert!(
            !statistics.exists() || !fs::read_to_string(&statistics).unwrap().contains("TIME_"),
            "stale statistics survived init failure"
        );
        // A layout failure after a statistics run clears it too:
        // .buildenv as a directory fails layout rendering.
        assert_eq!(run_statistics(recipe.to_str().unwrap()), 1);
        assert!(
            fs::read_to_string(&statistics)
                .unwrap()
                .contains("TIME_total:")
        );
        fs::remove_file(root.join(".buildenv")).unwrap();
        fs::create_dir_all(root.join(".buildenv")).unwrap();
        assert_eq!(run_statistics(recipe.to_str().unwrap()), 1);
        assert!(
            !statistics.exists() || !fs::read_to_string(&statistics).unwrap().contains("TIME_"),
            "stale statistics survived layout failure"
        );
        // An unresolvable logfile returns before verdict
        // rendering and still clears the marked root.
        fs::remove_dir_all(root.join(".buildenv")).unwrap();
        assert_eq!(run_statistics(recipe.to_str().unwrap()), 1);
        assert!(
            fs::read_to_string(&statistics)
                .unwrap()
                .contains("TIME_total:")
        );
        #[cfg(unix)]
        {
            let loop_log = dir.path().join("loop.log");
            std::os::unix::fs::symlink(&loop_log, &loop_log).unwrap();
            assert_eq!(
                run_args(
                    &[
                        "--root",
                        root.to_str().unwrap(),
                        "--logfile",
                        loop_log.to_str().unwrap(),
                        recipe.to_str().unwrap(),
                    ],
                    dir.path()
                ),
                1
            );
            assert!(
                !statistics.exists() || !fs::read_to_string(&statistics).unwrap().contains("TIME_"),
                "stale statistics survived logfile failure"
            );
        }
        // An unmarked root is untouched, statistics included.
        let unmarked = dir.path().join("unmarked");
        let unmarked_statistics = unmarked.join(TOPDIR).join("OTHER/_statistics");
        fs::create_dir_all(unmarked_statistics.parent().unwrap()).unwrap();
        fs::write(&unmarked_statistics, "TIME_total: 9\n").unwrap();
        assert_eq!(
            run_args(
                &["--root", unmarked.to_str().unwrap(), "missing.spec"],
                dir.path()
            ),
            1
        );
        assert_eq!(
            fs::read_to_string(&unmarked_statistics).unwrap(),
            "TIME_total: 9\n"
        );
    }

    #[test]
    fn buildenv_omits_unset_incarnation() {
        // An unset incarnation renders no line; an explicit 0
        // renders as 0.
        let dir = tempfile::tempdir().unwrap();
        let mut args = ObsArgs::default();
        write_buildenv(&args, dir.path()).unwrap();
        let buildenv = fs::read_to_string(dir.path().join(".buildenv")).unwrap();
        assert!(!buildenv.contains("BUILD_INCARNATION"), "{buildenv}");
        args.incarnation = Some(0);
        write_buildenv(&args, dir.path()).unwrap();
        let buildenv = fs::read_to_string(dir.path().join(".buildenv")).unwrap();
        assert!(buildenv.contains("BUILD_INCARNATION=0"), "{buildenv}");
    }

    #[test]
    fn logfile_chown_only_inside_owned_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        for (logfile, state, owned) in [
            (root.join(".build.log"), RootState::Marked, true),
            (root.join(".build.log"), RootState::Absent, true),
            (root.join(".build.log"), RootState::Unmarked, false),
            (dir.path().join("external.log"), RootState::Marked, false),
        ] {
            let context = test_context(root.clone(), logfile, state);
            assert_eq!(logfile_owned(&context), owned, "{state:?}");
        }
    }

    // APFS rejects non-UTF-8 names outright; the preserved-name
    // behaviour is a Linux filesystem property.
    #[cfg(target_os = "linux")]
    #[test]
    fn source_view_preserves_non_utf8_names() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources");
        fs::create_dir_all(sources.join("sub")).unwrap();
        fs::write(sources.join("_service:obs_scm:demo.spec"), "Name: demo\n").unwrap();
        let bad = OsString::from_vec(b"bad\xff.txt".to_vec());
        let prefixed = OsString::from_vec(b"_service:x:bad\xff.txt".to_vec());
        fs::write(sources.join(&prefixed), "prefixed").unwrap();
        fs::write(sources.join("sub").join(&bad), "nested").unwrap();
        let view = source_view(&sources).unwrap();
        assert!(view.path.join("demo.spec").is_file());
        assert_eq!(
            fs::read_to_string(view.path.join(&bad)).unwrap(),
            "prefixed"
        );
        assert_eq!(
            fs::read_to_string(view.path.join("sub").join(&bad)).unwrap(),
            "nested"
        );
        // A non-UTF-8 recipe name keeps its exact relative path.
        let recipe_name = OsString::from_vec(b"d\xffemo.spec".to_vec());
        fs::write(sources.join(&recipe_name), "Name: demo\n").unwrap();
        let recipe = recipe_from_file(&sources.join(&recipe_name)).unwrap();
        assert_eq!(recipe.relative, PathBuf::from(&recipe_name));
        assert_eq!(recipe.build_type, BuildType::Spec);
    }

    #[cfg(unix)]
    #[test]
    fn log_header_root_and_arch_cannot_forge_lines() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root\nforged");
        fs::create_dir_all(root.join(".build")).unwrap();
        fs::write(root.join(ENGINE_MARKER), marker_content()).unwrap();
        // BUILD_ARCH reaches the header before arch validation;
        // --arch is already refused at parse time.
        let mut env = env(dir.path());
        env.vars
            .insert("BUILD_ARCH".to_owned(), "x86_64\nforged".to_owned());
        let args: Vec<String> = ["--root", root.to_str().unwrap(), "missing.spec"]
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect();
        let code = run_with_env(&args, &registry().unwrap(), &env);
        assert_eq!(code, 1);
        let log = fs::read_to_string(root.join(".build.log")).unwrap();
        assert!(!log.lines().any(|line| line == "forged"), "{log}");
        assert!(log.contains("root forged"), "{log}");
        assert!(log.contains("BUILD_ARCH=x86_64 forged"), "{log}");
    }
}
