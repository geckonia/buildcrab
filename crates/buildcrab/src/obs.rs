//! OBS-compat surface: obs-build argv verbatim, quarantined at the
//! edge. Thin adapter: parse argv into one typed request, call the
//! engine, render the verdict as exit code 0-4, TOPDIR root layout,
//! timestamped log, and `_statistics`. No solving, fetching,
//! signing, scheduling, VM, shell, or kill semantics live here:
//! flags for deleted isolation or caller-owned work refuse at init
//! naming the flag; inert VM plumbing is accepted, ignored, and
//! logged by name.
//!
//! Parser compatibility: `--flag`, `-flag`, `--flag=value`, and
//! `--flag value` are accepted; a value starting with `-` is not
//! taken as the next token's argument; `--flag=value` on a
//! no-argument flag, an unknown option, and a missing argument all
//! exit 1 with the obs-build message shape before the root is
//! touched.

use std::collections::BTreeMap;
use std::fs;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use buildcrab_backends::rpm::buildconfig::parse_buildconfig;
use buildcrab_core::backend::Registry;
use buildcrab_core::contract::{
    BuildMetadata, BuildRequest, BuildUserRef, DepSet, DependencyRef, DistroConfig, Outcome,
    RetryHint, RootLayout, RootPreparation, Stage, StagingMode, Verdict,
};
use buildcrab_core::engine;

use crate::executor::{DEFAULT_BUILD_GID, DEFAULT_BUILD_UID, RootExecutor};

/// Marker file proving a root was created by this engine; `--wipe`
/// refuses a root without it.
const ENGINE_MARKER: &str = ".build/.buildcrab-engine";
/// TOPDIR relative to the root for every backend; the rpm backend
/// asks the root's rpm for `%_topdir` once a claimed entry exists,
/// and the request layout already names this directory.
const TOPDIR: &str = "usr/src/packages";

/// Environment the adapter reads, injected for tests.
#[derive(Debug, Default)]
pub struct Env {
    vars: BTreeMap<String, String>,
    cwd: PathBuf,
}

impl Env {
    fn from_process() -> Self {
        Env {
            vars: std::env::vars().collect(),
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
        }
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.vars
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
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
    sccache_store: Option<String>,
    sccache_create_archive: bool,
    oldpackages: Vec<String>,
    staging: StagingMode,
    repos_directory: Option<String>,
    containers_directory: Option<String>,
    wipe: bool,
    memory_bytes: Option<u64>,
    disk_bytes: Option<u64>,
    /// Inert VM plumbing accepted and ignored; each entry is logged
    /// by name in the build log.
    ignored: Vec<String>,
    /// Non-fatal parser warnings, logged in the build log.
    warnings: Vec<String>,
    recipes: Vec<String>,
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

/// Flags refused at init, naming the flag and the deleted or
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
        | "openstack-flavor"
        | "sysrq" => "VM isolation is deleted; isolation is the container/Pod the caller runs",
        // Interactive and lifecycle verbs with no engine consumer.
        "shell" | "shell-cmd" | "shell-after-fail" => {
            "an interactive shell inside the worker engine is not supported"
        }
        "kill" => "the caller kills the container/Pod; there is no kill verb",
        // Caller-owned work the engine never does.
        "repo" | "repository" | "rpms" | "obs" | "list-state" | "liststate" => {
            "dependency solving and fetching are caller-owned; pass --rpmlist with placed files"
        }
        "verify" | "nosignature" | "signdummy" => {
            "signature verification and signing are caller-owned"
        }
        "useusedforbuild" | "lint" => "obsolete obs-build crust with no consumer",
        // Deleted crust.
        "icecream" => "icecream distributed compilation is deleted",
        "overlay" | "rsync-src" | "rsync-dest" => {
            "copying an untrusted tree into the root is deleted"
        }
        // Recipe-parser flags for formats or modes with no backend
        // slot or no request field.
        "kiwi-parameter"
        | "skip-bundle"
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

/// Parse OBS-compat argv. Help exits 0; every refusal exits 1
/// before the root is touched.
pub fn parse(args: &[String], env: &Env) -> Result<ObsArgs, ParseExit> {
    let mut out = ObsArgs::default();
    let mut index = 0;
    while index < args.len() {
        let token = &args[index];
        index += 1;
        if !token.starts_with('-') {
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
                return Err(refuse(format!("Unknown option '{param}'. Exit.")));
            }
            rest.to_owned()
        } else if let Some(rest) = param.strip_prefix('-') {
            if rest.is_empty() {
                return Err(refuse(format!("Unknown option '{param}'. Exit.")));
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
            "arch" => out.arch = Some(take_value(&mut index)?),
            "hostarch" | "host-arch" => out.hostarch = Some(take_value(&mut index)?),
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
                out.extra_packs
                    .extend(value.split_whitespace().map(str::to_owned));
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
                Some(other) => {
                    return Err(refuse(format!(
                        "--ccache={other} is not supported: sccache only"
                    )));
                }
                None => {
                    return Err(refuse(
                        "bare --ccache is not supported: sccache only (--ccache=sccache)"
                            .to_owned(),
                    ));
                }
            },
            "ccache-type" => {
                let value = take_value(&mut index)?;
                if value == "sccache" {
                    out.sccache = true;
                } else {
                    return Err(refuse(format!(
                        "--ccache-type={value} is not supported: sccache only"
                    )));
                }
            }
            "sccache-uri" | "sccache-archive" | "ccache-archive" | "pkg-ccache" => {
                let value = take_value(&mut index)?;
                if value.contains("://") {
                    return Err(refuse(format!(
                        "--{name} with a network URI is not supported: the engine never \
                         fetches; pass a placed file path"
                    )));
                }
                out.sccache = true;
                out.sccache_store = Some(value);
            }
            "ccache-create-archive" => {
                no_value(&inline)?;
                out.sccache = true;
                out.sccache_create_archive = true;
            }
            "oldpackages" => out.oldpackages.push(take_value(&mut index)?),
            "copy-sources-asis" => {
                no_value(&inline)?;
                out.staging = StagingMode::CopyAsIs;
            }
            "linksources" => {
                no_value(&inline)?;
                out.staging = StagingMode::Link;
            }
            "repos-directory" => out.repos_directory = Some(take_value(&mut index)?),
            "containers-directory" => out.containers_directory = Some(take_value(&mut index)?),
            "wipe" => {
                no_value(&inline)?;
                out.wipe = true;
            }
            "verbose" => {
                let value = take_value(&mut index)?;
                match value.as_str() {
                    "vm" | "all" => out.ignored.push(format!("--verbose {value}")),
                    other => out
                        .warnings
                        .push(format!("WARNING: unknown verbose option {other}")),
                }
            }
            "vm-type" => {
                let value = take_value(&mut index)?;
                match value.as_str() {
                    "none" | "chroot" | "podman" | "docker" | "nspawn" => {
                        out.ignored.push(format!("--vm-type={value}"));
                    }
                    _ => {
                        return Err(refuse(format!(
                            "--vm-type={value} is not supported: VM isolation is deleted; \
                             isolation is the container/Pod the caller runs"
                        )));
                    }
                }
            }
            "vm-memory" | "xenmemory" | "memory" => {
                out.memory_bytes = Some(parse_mib_flag("--vm-memory", &take_value(&mut index)?)?)
            }
            "vm-disk-size" | "vmdisk-rootsize" => {
                out.disk_bytes = Some(parse_mib_flag("--vm-disk-size", &take_value(&mut index)?)?)
            }
            "vm-swap-size" | "vmdisk-swapsize" => {
                let swap = parse_mib_flag("--vm-swap-size", &take_value(&mut index)?)?;
                out.disk_bytes = Some(match out.disk_bytes {
                    Some(disk) => disk.checked_add(swap).ok_or_else(|| {
                        refuse("--vm-disk-size plus --vm-swap-size overflows".to_owned())
                    })?,
                    None => swap,
                });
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
                    return Err(refuse(format!("Unknown option '{param}'. Exit.")));
                }
            }
        }
    }
    Ok(out)
}

fn help_text(env: &Env) -> String {
    let root = env.get("BUILD_ROOT").unwrap_or("/var/tmp/build-root");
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
         \x20 --wipe      Completely removes build environment and exits.\n\n\
         \x20 --no-init   Skip initialization of build root and start with build\n\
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
         VM isolation, --shell, and --kill do not exist: isolation is the\n\
         container/Pod the caller runs, and the caller stops it.\n\n\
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
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.path().is_file() && build_type_of(&name).is_some() {
                candidates.push(entry.path());
            }
        }
        let control = positional.join("debian/control");
        if control.is_file() {
            candidates.push(control);
        }
        candidates.sort();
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
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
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
    let stripped = strip_service_prefix(&file_name);
    let build_type = build_type_of(&file_name)
        .ok_or_else(|| format!("I don't know how to build {file_name}"))?;
    let sources = path
        .parent()
        .map(Path::to_owned)
        .unwrap_or_else(|| PathBuf::from("/"));
    Ok(Recipe {
        build_type,
        relative: PathBuf::from(stripped),
        file_name: stripped.to_owned(),
        sources,
    })
}

/// Source tree view with `_service:` prefixes stripped from
/// top-level names, materialised only when such entries exist.
struct SourceView {
    path: PathBuf,
    cleanup: Option<PathBuf>,
}

impl Drop for SourceView {
    fn drop(&mut self) {
        if let Some(path) = &self.cleanup {
            let _ = fs::remove_dir_all(path);
        }
    }
}

fn source_view(sources: &Path) -> Result<SourceView, String> {
    let entries: Vec<_> = fs::read_dir(sources)
        .map_err(|error| format!("cannot read source tree {}: {error}", sources.display()))?
        .collect::<Result<_, _>>()
        .map_err(|error| format!("cannot read source tree {}: {error}", sources.display()))?;
    let needs_strip = entries.iter().any(|entry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        strip_service_prefix(&name) != name
    });
    if !needs_strip {
        return Ok(SourceView {
            path: sources.to_owned(),
            cleanup: None,
        });
    }
    let view = std::env::temp_dir().join(format!(
        "buildcrab-sources-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default()
    ));
    fs::create_dir_all(&view)
        .map_err(|error| format!("cannot create source view {}: {error}", view.display()))?;
    let result = copy_tree_stripped(sources, &view);
    if let Err(message) = result {
        let _ = fs::remove_dir_all(&view);
        return Err(message);
    }
    Ok(SourceView {
        path: view.clone(),
        cleanup: Some(view),
    })
}

fn copy_tree_stripped(from: &Path, to: &Path) -> Result<(), String> {
    for entry in
        fs::read_dir(from).map_err(|error| format!("cannot read {}: {error}", from.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", from.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let target = to.join(strip_service_prefix(&name));
        if target.exists() {
            return Err(format!(
                "source entry {name} collides with {} after _service: stripping; refusing",
                target.display()
            ));
        }
        let file_type = entry
            .file_type()
            .map_err(|error| format!("cannot stat {}: {error}", entry.path().display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "source tree entry {} is a symlink; refusing to stage it",
                entry.path().display()
            ));
        } else if file_type.is_dir() {
            fs::create_dir_all(&target)
                .map_err(|error| format!("cannot create {}: {error}", target.display()))?;
            copy_tree_stripped(&entry.path(), &target)?;
        } else if file_type.is_file() {
            if fs::hard_link(entry.path(), &target).is_err() {
                fs::copy(entry.path(), &target)
                    .map_err(|error| format!("cannot stage {}: {error}", entry.path().display()))?;
            }
        } else {
            return Err(format!(
                "source tree entry {} is not a regular file or directory",
                entry.path().display()
            ));
        }
    }
    Ok(())
}

/// Resolve `--dist`: an existing file is a buildconfig parsed
/// typed; a bare name resolves to `<configdir>/<name>.conf`;
/// anything else refuses at init naming the dist.
fn resolve_distro(
    args: &ObsArgs,
    env: &Env,
    build_type: BuildType,
    rpmlist_dist: Option<&str>,
) -> Result<DistroConfig, String> {
    let dist = args
        .dist
        .clone()
        .or_else(|| env.get("BUILD_DIST").map(str::to_owned))
        .or_else(|| rpmlist_dist.map(str::to_owned));
    let Some(dist) = dist else {
        return DistroConfig::new("default").map_err(|error| error.to_string());
    };
    if dist.starts_with("obs:/") {
        return Err(format!(
            "--dist {dist} needs config fetching, which is caller-owned; refusing"
        ));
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
        let candidate = absolutize(env, Path::new(configdir)).join(format!("{dist}.conf"));
        if candidate.is_file() {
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
    let mut distro = DistroConfig::new(id).map_err(|error| error.to_string())?;
    if let Some(file) = file {
        let text = fs::read_to_string(&file)
            .map_err(|error| format!("cannot read buildconfig {}: {error}", file.display()))?;
        let config = parse_buildconfig(&text)
            .map_err(|error| format!("buildconfig {}: {error}", file.display()))?;
        if let Some(release) = &config.release {
            distro = distro
                .with_release(release.clone())
                .map_err(|error| error.to_string())?;
        }
        let settings = buildconfig_settings(&config);
        if build_type != BuildType::Spec && !settings.is_empty() {
            return Err(format!(
                "buildconfig {} carries settings the {} backend does not understand; refusing",
                file.display(),
                build_type.name()
            ));
        }
        for (key, values) in settings {
            distro = distro
                .with_setting(key, values)
                .map_err(|error| error.to_string())?;
        }
    }
    Ok(distro)
}

/// Buildconfig directives as distro settings, keyed by the
/// lowercased directive names the rpm backend declares.
fn buildconfig_settings(
    config: &buildcrab_backends::rpm::buildconfig::BuildConfig,
) -> Vec<(&'static str, Vec<String>)> {
    let mut settings: Vec<(&'static str, Vec<String>)> = Vec::new();
    let mut push = |key: &'static str, values: Vec<String>| {
        if !values.is_empty() {
            settings.push((key, values));
        }
    };
    for substitute in &config.substitutes {
        let mut values = vec![substitute.package.clone()];
        values.extend(substitute.replacements.iter().cloned());
        push("substitute", values);
    }
    push("prefer", config.prefer.clone());
    for group in &config.conflicts {
        push("conflict", vec![group.join(" ")]);
    }
    push("support", config.support.clone());
    push("ignore", config.ignore.clone());
    push("vminstall", config.vm_install.clone());
    push("preinstall", config.preinstall.clone());
    push("runscripts", config.runscripts.clone());
    push("expandflags", config.expand_flags.clone());
    push("keep", config.keep.clone());
    if let Some(release) = &config.release {
        push("release", vec![release.clone()]);
    }
    if let Some(pattern_type) = &config.pattern_type {
        push("patterntype", vec![pattern_type.clone()]);
    }
    push("requiredforbuild", config.required_for_build.clone());
    for (path, package) in &config.file_provides {
        push("fileprovides", vec![format!("{path} {package}")]);
    }
    push("exportfilter", config.export_filter.clone());
    push("publishflags", config.publish_flags.clone());
    for group in &config.order {
        push("order", vec![group.join(" ")]);
    }
    if let Some(binary_type) = &config.binary_type {
        push("binarytype", vec![binary_type.clone()]);
    }
    for group in &config.constraints {
        push("constraint", vec![group.join(" ")]);
    }
    if let Some(recipe_type) = &config.recipe_type {
        push("type", vec![recipe_type.clone()]);
    }
    push("buildflags", config.build_flags.clone());
    if !config.macros.is_empty() {
        // One macro line per setting value; setting values carry
        // no control characters, and the plan parses each value
        // as rpmmacros text.
        push(
            "macros",
            config
                .macros
                .render_rpmmacros()
                .lines()
                .map(str::to_owned)
                .collect(),
        );
    }
    // Repeated keys merge in directive order; DistroConfig replaces
    // per key, so fold here first.
    let mut folded: Vec<(&'static str, Vec<String>)> = Vec::new();
    for (key, values) in settings {
        match folded.iter_mut().find(|(existing, _)| *existing == key) {
            Some((_, existing)) => existing.extend(values),
            None => folded.push((key, values)),
        }
    }
    folded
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
/// never fetches. Unknown tags refuse naming the tag.
fn parse_rpmlist(path: &Path, env: &Env) -> Result<Rpmlist, String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("cannot read rpmlist {}: {error}", path.display()))?;
    let mut deps: Vec<DependencyRef> = Vec::new();
    let mut flag_lists: Vec<(&str, Vec<String>)> = Vec::new();
    let mut hdrmd5: Vec<(String, String)> = Vec::new();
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
        let at = format!("rpmlist {} line {}", path.display(), index + 1);
        match head {
            "preinstall:" | "vminstall:" | "runscripts:" | "noinstall:" | "installonly:" => {
                flag_lists.push((
                    head.trim_end_matches(':'),
                    rest.split_whitespace().map(str::to_owned).collect(),
                ));
            }
            "dist:" => dist = Some(rest.to_owned()),
            "rpmid:" => match rest.split_once(':') {
                Some((name, id)) => hdrmd5.push((name.to_owned(), id.to_owned())),
                None => return Err(format!("{at}: rpmid: takes <name>:<id>")),
            },
            "preinstallimage:" => {
                if rest.contains("://") {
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
                deps.push(dep_with_file(name, file.trim(), &at, env)?.with_sysroot(true));
            }
            _ if head.ends_with(':') => {
                return Err(format!("{at}: unsupported rpmlist tag '{head}'; refusing"));
            }
            _ => {
                if rest.is_empty() {
                    return Err(format!("{at}: dependency {head:?} names no file"));
                }
                if rest == "preinstallimage" {
                    // Provided by the preinstall image; no placed file.
                    deps.push(
                        DependencyRef::new(head)
                            .map_err(|error| format!("{at}: {error}"))?
                            .with_noinstall(true),
                    );
                } else {
                    deps.push(dep_with_file(head, rest, &at, env)?);
                }
            }
        }
    }
    for (flag, names) in &flag_lists {
        for name in names {
            match deps.iter_mut().find(|dep| dep.name() == name) {
                Some(dep) => {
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
                        .map_err(|error| format!("rpmlist {}: {error}", path.display()))?;
                    deps.push(match *flag {
                        "preinstall" => dep.with_preinstall(true),
                        "vminstall" => dep.with_vminstall(true),
                        "runscripts" => dep.with_runscripts(true),
                        "noinstall" => dep.with_noinstall(true),
                        _ => dep.with_installonly(true),
                    });
                }
            }
        }
    }
    for (name, id) in hdrmd5 {
        match deps.iter_mut().find(|dep| dep.name() == name) {
            Some(dep) => {
                let updated = std::mem::replace(
                    dep,
                    DependencyRef::new("placeholder").expect("static name is valid"),
                );
                *dep = updated
                    .with_hdrmd5(id)
                    .map_err(|error| format!("rpmlist {}: {error}", path.display()))?;
            }
            None => {
                return Err(format!(
                    "rpmlist {}: rpmid: names unknown dependency {name:?}",
                    path.display()
                ));
            }
        }
    }
    let mut dependencies = DepSet::new();
    for dep in deps {
        dependencies.insert(dep);
    }
    Ok(Rpmlist {
        dependencies,
        preinstall_image,
        dist,
    })
}

fn dep_with_file(name: &str, file: &str, at: &str, env: &Env) -> Result<DependencyRef, String> {
    if file.contains("://") {
        return Err(format!(
            "{at}: dependency {name:?} location is a URL; the engine never fetches, \
             pass a placed file"
        ));
    }
    DependencyRef::new(name)
        .and_then(|dep| dep.with_location(absolutize(env, Path::new(file))))
        .map_err(|error| format!("{at}: {error}"))
}

/// Pure exit-code mapping from a verdict: 0 success, 2 success
/// unchanged under the obs dispatch reason, 3 retry, 4 retry on
/// another host, 1 any other failure. Exit 9 is never emitted.
pub fn exit_code(verdict: &Verdict, reason: Option<&str>) -> u8 {
    match verdict.outcome() {
        Outcome::Success => {
            if verdict.unchanged() && reason.is_some_and(is_dispatch_reason) {
                2
            } else {
                0
            }
        }
        Outcome::Failure => match verdict.retry() {
            RetryHint::Retry => 3,
            RetryHint::RetryOtherHost => 4,
            RetryHint::None => 1,
        },
    }
}

/// The exact obs unchanged hack: `Building * for project *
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

fn root_path(args: &ObsArgs, env: &Env) -> PathBuf {
    let root = args
        .root
        .clone()
        .or_else(|| env.get("BUILD_ROOT").map(str::to_owned))
        .unwrap_or_else(|| "/var/tmp/build-root".to_owned());
    absolutize(env, Path::new(&root))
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
            return exit.code;
        }
    };
    if env.get("BUILD_RPMS").is_some() {
        eprintln!(
            "BUILD_RPMS is not supported: dependency fetching is caller-owned; \
             pass --rpmlist with placed files"
        );
        return 1;
    }
    if parsed.wipe {
        return wipe(&parsed, env);
    }
    build(&parsed, registry, env)
}

fn wipe(args: &ObsArgs, env: &Env) -> i32 {
    let root = root_path(args, env);
    let refuse = |message: String| {
        eprintln!("{message}");
        1
    };
    if root.parent().is_none() {
        return refuse(format!("refusing to wipe {}", root.display()));
    }
    match fs::symlink_metadata(&root) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return refuse(format!(
                "refusing to wipe symlinked build root {}",
                root.display()
            ));
        }
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return refuse(format!("build root {} is not a directory", root.display())),
        Err(error) => {
            return refuse(format!("refusing to wipe {}: {error}", root.display()));
        }
    }
    if !root.join(ENGINE_MARKER).is_file() {
        return refuse(format!(
            "refusing to wipe {}: no engine marker ({ENGINE_MARKER})",
            root.display()
        ));
    }
    match fs::remove_dir_all(&root) {
        Ok(()) => 0,
        Err(error) => refuse(format!("cannot wipe {}: {error}", root.display())),
    }
}

struct BuildContext {
    root: PathBuf,
    /// Final log location the worker reads.
    logfile: PathBuf,
    /// Log path handed to the engine; a staging file outside the
    /// root when the final logfile lives inside it, because the
    /// engine refuses a log path overlapping the root it prepares.
    engine_logfile: PathBuf,
    host: String,
    arch: String,
    host_arch: String,
    started: Instant,
}

impl BuildContext {
    fn prefix(&self, args: &ObsArgs, elapsed_secs: u64) -> String {
        if args.no_timestamps {
            String::new()
        } else {
            format!("[{elapsed_secs:5}s] ")
        }
    }

    fn header_lines(&self, args: &ObsArgs, recipe_name: &str) -> Vec<String> {
        let prefix = self.prefix(args, 0);
        let mut lines = vec![
            format!("{prefix}Using BUILD_ROOT={}", self.root.display()),
            format!("{prefix}Using BUILD_ARCH={}", self.arch),
            prefix.to_string(),
            format!(
                "{prefix}{} started \"build {recipe_name}\" at {}.",
                self.host,
                utc_date_now()
            ),
            prefix.to_string(),
        ];
        if let Some(reason) = &args.reason {
            lines.push(format!("{prefix}{reason}"));
            lines.push(prefix.to_string());
        }
        for ignored in &args.ignored {
            lines.push(format!(
                "{prefix}ignoring {ignored}: inert under container isolation"
            ));
        }
        for warning in &args.warnings {
            lines.push(format!("{prefix}{warning}"));
        }
        if let Some(arch) = &args.arch
            && let Some((_, extra)) = arch.split_once(':')
        {
            lines.push(format!(
                "{prefix}dep-selection arches {extra} ignored: dependencies are caller-resolved"
            ));
        }
        if args.norootforbuild {
            lines.push(format!("{prefix}building as abuild (--norootforbuild)"));
        }
        lines.push(format!(
            "{prefix}----- building {recipe_name} (user abuild)"
        ));
        lines
    }
}

fn build(args: &ObsArgs, registry: &Registry, env: &Env) -> i32 {
    let started = Instant::now();
    let root = root_path(args, env);
    let logfile = match &args.logfile {
        Some(logfile) => absolutize(env, Path::new(logfile)),
        None => root.join(".build.log"),
    };
    let arch = args
        .arch
        .clone()
        .or_else(|| env.get("BUILD_ARCH").map(str::to_owned))
        .unwrap_or_else(|| std::env::consts::ARCH.to_owned());
    let arch = arch.split(':').next().unwrap_or_default().to_owned();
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
    let engine_logfile = if logfile.starts_with(&root) {
        std::env::temp_dir().join(format!(
            "buildcrab-log-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ))
    } else {
        logfile.clone()
    };
    let context = BuildContext {
        root: root.clone(),
        logfile,
        engine_logfile,
        host,
        arch: arch.clone(),
        host_arch,
        started,
    };

    // Init refusals after parsing still produce the root layout and
    // log a worker expects; parse refusals above never touch it.
    let recipe = match resolve_recipe(args, env) {
        Ok(recipe) => recipe,
        Err(message) => return init_failure(args, env, &context, "recipe", None, &message),
    };
    if let Some(flag) = docker_only_flag(args)
        && recipe.build_type != BuildType::Docker
    {
        return init_failure(
            args,
            env,
            &context,
            &recipe.file_name,
            Some(recipe.build_type),
            &format!("{flag} is only supported for docker recipes; refusing"),
        );
    }
    let Some(backend) = recipe.build_type.backend() else {
        return init_failure(
            args,
            env,
            &context,
            &recipe.file_name,
            Some(recipe.build_type),
            &format!(
                "recipe type {} is not claimed by any backend; refusing",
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
            env,
            &context,
            &recipe.file_name,
            Some(recipe.build_type),
            &format!("{flag} is only supported for the rpm backend; refusing"),
        );
    }
    let rpmlist = match &args.rpmlist {
        Some(rpmlist) => match parse_rpmlist(&absolutize(env, Path::new(rpmlist)), env) {
            Ok(rpmlist) => Some(rpmlist),
            Err(message) => {
                return init_failure(
                    args,
                    env,
                    &context,
                    &recipe.file_name,
                    Some(recipe.build_type),
                    &message,
                );
            }
        },
        None => None,
    };
    let distro = match resolve_distro(
        args,
        env,
        recipe.build_type,
        rpmlist.as_ref().and_then(|rpmlist| rpmlist.dist.as_deref()),
    ) {
        Ok(distro) => distro,
        Err(message) => {
            return init_failure(
                args,
                env,
                &context,
                &recipe.file_name,
                Some(recipe.build_type),
                &message,
            );
        }
    };
    let view = match source_view(&recipe.sources) {
        Ok(view) => view,
        Err(message) => {
            return init_failure(
                args,
                env,
                &context,
                &recipe.file_name,
                Some(recipe.build_type),
                &message,
            );
        }
    };
    let request = match build_request(args, env, &context, &recipe, &view, distro, rpmlist) {
        Ok(request) => request,
        Err(message) => {
            return init_failure(
                args,
                env,
                &context,
                &recipe.file_name,
                Some(recipe.build_type),
                &message,
            );
        }
    };
    let (uid, gid) = args.uid.unwrap_or((DEFAULT_BUILD_UID, DEFAULT_BUILD_GID));
    let mut executor = RootExecutor::new(root.clone(), root.join("home/abuild"), uid, gid);
    let verdict = engine::run(&request, registry, &mut executor);
    if args.oldpackages.len() > 1
        && let Some(merged) = request.oldpackages_dir()
    {
        let _ = fs::remove_dir_all(merged);
    }
    finish(args, env, &context, &recipe, Some(&verdict), None)
}

fn docker_only_flag(args: &ObsArgs) -> Option<&'static str> {
    if args.repos_directory.is_some() {
        Some("--repos-directory")
    } else if args.containers_directory.is_some() {
        Some("--containers-directory")
    } else {
        None
    }
}

fn build_request(
    args: &ObsArgs,
    env: &Env,
    context: &BuildContext,
    recipe: &Recipe,
    view: &SourceView,
    distro: DistroConfig,
    rpmlist: Option<Rpmlist>,
) -> Result<BuildRequest, String> {
    let layout = RootLayout::new(context.root.clone())
        .and_then(|layout| layout.with_sources(format!("{TOPDIR}/SOURCES")))
        .and_then(|layout| layout.with_build(format!("{TOPDIR}/BUILD")))
        .and_then(|layout| layout.with_other(format!("{TOPDIR}/OTHER")))
        .and_then(|layout| layout.with_rpms(format!("{TOPDIR}/RPMS")))
        .and_then(|layout| layout.with_srpms(format!("{TOPDIR}/SRPMS")))
        .and_then(|layout| layout.with_home("home/abuild"))
        .map_err(|error| error.to_string())?;
    let backend = recipe.build_type.backend().expect("checked by caller");
    let mut request = BuildRequest::new(
        Some(backend.to_owned()),
        recipe.relative.clone(),
        view.path.clone(),
        context.arch.clone(),
        distro,
        layout,
    )
    .map_err(|error| error.to_string())?;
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
    if let Some(rpmlist) = rpmlist {
        request = request.with_dependencies(rpmlist.dependencies);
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
    if let Some(disk) = args.disk_bytes {
        request = request.with_disk_bytes(NonZeroU64::new(disk).expect("parser checks positive"));
    }
    // Capability-gated flags: the engine refuses at init unless the
    // backend declares the capability, naming it. No request field
    // carries these yet, so nothing is silently dropped.
    let mut capabilities: Vec<String> = Vec::new();
    if args.changelog {
        capabilities.push("changelog".to_owned());
    }
    if args.debuginfo || env.get("BUILD_DEBUG").is_some_and(|value| value != "0") {
        capabilities.push("debuginfo".to_owned());
    }
    if let Some(baselibs) = args.baselibs {
        capabilities.push(baselibs.to_owned());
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
    if args.sccache && args.sccache_store.is_none() && !args.sccache_create_archive {
        capabilities.push("sccache".to_owned());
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
    if let Some(release) = &args.release {
        request = request
            .with_release(release.clone())
            .map_err(|error| error.to_string())?;
    }
    if args.sccache {
        if let Some(store) = &args.sccache_store {
            request = request
                .with_sccache_store(absolutize(env, Path::new(store)))
                .map_err(|error| error.to_string())?;
        }
        request = request.with_sccache_create_archive(args.sccache_create_archive);
    }
    for dir in &args.oldpackages {
        let dir = absolutize(env, Path::new(dir));
        if !dir.is_dir() {
            return Err(format!(
                "--oldpackages {} is not a directory; refusing",
                dir.display()
            ));
        }
    }
    if let Some(first) = args.oldpackages.first() {
        // Unchanged detection reads one directory; the adapter
        // merges every --oldpackages directory into the first
        // one's layout copy below and points the engine at the
        // merged copy when there are several.
        let dir = if args.oldpackages.len() == 1 {
            absolutize(env, Path::new(first))
        } else {
            merge_oldpackages(args, env)?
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
    request = request.with_staging_mode(args.staging);
    if let Some((uid, gid)) = args.uid {
        let user = BuildUserRef::new(uid, gid).map_err(|error| error.to_string())?;
        request = request.with_build_user(user);
    }
    request = request
        .with_log_path(context.engine_logfile.clone())
        .map_err(|error| error.to_string())?;
    Ok(request)
}

fn merge_oldpackages(args: &ObsArgs, env: &Env) -> Result<PathBuf, String> {
    let merged = std::env::temp_dir().join(format!(
        "buildcrab-oldpackages-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default()
    ));
    fs::create_dir_all(&merged)
        .map_err(|error| format!("cannot create {}: {error}", merged.display()))?;
    for dir in &args.oldpackages {
        let dir = absolutize(env, Path::new(dir));
        copy_tree(&dir, &merged)?;
    }
    Ok(merged)
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    for entry in
        fs::read_dir(from).map_err(|error| format!("cannot read {}: {error}", from.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", from.display()))?;
        let target = to.join(entry.file_name());
        let file_type = entry
            .file_type()
            .map_err(|error| format!("cannot stat {}: {error}", entry.path().display()))?;
        if file_type.is_dir() && !file_type.is_symlink() {
            fs::create_dir_all(&target)
                .map_err(|error| format!("cannot create {}: {error}", target.display()))?;
            copy_tree(&entry.path(), &target)?;
        } else if file_type.is_file() && !file_type.is_symlink() {
            fs::copy(entry.path(), &target)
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

/// Init refusal after parsing: layout, log, statistics, exit 1.
fn init_failure(
    args: &ObsArgs,
    env: &Env,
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
    finish(args, env, context, &recipe, None, Some(message))
}

/// Render the verdict (or init refusal) as layout, log, statistics,
/// and exit code.
fn finish(
    args: &ObsArgs,
    env: &Env,
    context: &BuildContext,
    recipe: &Recipe,
    verdict: Option<&Verdict>,
    init_error: Option<&str>,
) -> i32 {
    let layout_result = write_layout(args, env, context, recipe, verdict);
    let mut code = match verdict {
        Some(verdict) => exit_code(verdict, args.reason.as_deref()),
        None => 1,
    };
    let disk_full = code == 1 && root_filesystem_full(&context.root);
    if disk_full {
        code = 3;
    }
    let log_result = write_log(args, context, recipe, init_error, code, disk_full);
    if let Err(message) = layout_result.and(log_result) {
        eprintln!("{message}");
        return 1;
    }
    i32::from(code)
}

fn write_layout(
    args: &ObsArgs,
    env: &Env,
    context: &BuildContext,
    recipe: &Recipe,
    verdict: Option<&Verdict>,
) -> Result<(), String> {
    let root = &context.root;
    let topdir = root.join(TOPDIR);
    for dir in recipe.build_type.topdir_dirs(&context.host_arch) {
        fs::create_dir_all(topdir.join(dir)).map_err(|error| {
            format!(
                "cannot create TOPDIR layout under {}: {error}",
                root.display()
            )
        })?;
    }
    fs::create_dir_all(root.join("home/abuild"))
        .map_err(|error| format!("cannot create {}: {error}", root.display()))?;
    fs::create_dir_all(root.join(".build"))
        .map_err(|error| format!("cannot create {}: {error}", root.display()))?;
    fs::write(
        root.join(ENGINE_MARKER),
        format!("buildcrab {}\n", engine::ENGINE_VERSION),
    )
    .map_err(|error| format!("cannot write engine marker: {error}"))?;
    chown_layout(args, root, &topdir)?;
    // .build.packages -> TOPDIR relative path, replaced each build.
    let link = root.join(".build.packages");
    match fs::symlink_metadata(&link) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            fs::remove_dir_all(&link)
                .map_err(|error| format!("cannot replace {}: {error}", link.display()))?;
        }
        Ok(_) => {
            fs::remove_file(&link)
                .map_err(|error| format!("cannot replace {}: {error}", link.display()))?;
        }
        Err(_) => {}
    }
    symlink(Path::new(TOPDIR), &link)
        .map_err(|error| format!("cannot link {}: {error}", link.display()))?;
    write_buildenv(args, root)?;
    for (index, dir) in args.oldpackages.iter().enumerate() {
        let name = if index == 0 {
            ".build.oldpackages".to_owned()
        } else {
            format!(".build.oldpackages{index}")
        };
        let target = root.join(name);
        match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                fs::remove_dir_all(&target)
                    .map_err(|error| format!("cannot replace {}: {error}", target.display()))?;
            }
            Ok(_) => {
                fs::remove_file(&target)
                    .map_err(|error| format!("cannot replace {}: {error}", target.display()))?;
            }
            Err(_) => {}
        }
        fs::create_dir_all(&target)
            .map_err(|error| format!("cannot create {}: {error}", target.display()))?;
        copy_tree(&absolutize(env, Path::new(dir)), &target)?;
    }
    if verdict.is_some_and(|verdict| verdict.unchanged()) {
        fs::write(root.join(".build/.same_result_marker"), "")
            .map_err(|error| format!("cannot write same_result_marker: {error}"))?;
        fs::write(topdir.join("same_result_marker"), "")
            .map_err(|error| format!("cannot write same_result_marker: {error}"))?;
    }
    if args.statistics {
        write_statistics(context, &topdir, verdict)?;
    }
    Ok(())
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

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn write_buildenv(args: &ObsArgs, root: &Path) -> Result<(), String> {
    let mut text = format!("BUILD_INCARNATION={}\n", args.incarnation.unwrap_or(0));
    if let Some(disturl) = &args.disturl {
        text.push_str(&format!("BUILD_DISTURL={}\n", shell_quote(disturl)));
    }
    if let Some(release) = &args.release {
        text.push_str(&format!("BUILD_RELEASE={}\n", shell_quote(release)));
    }
    if let Some(buildtime) = args.buildtime {
        text.push_str(&format!("BUILD_BUILDTIME={buildtime}\n"));
    }
    fs::write(root.join(".buildenv"), text)
        .map_err(|error| format!("cannot write .buildenv: {error}"))
}

/// `_statistics` keys in deterministic order. Stage times come from
/// verdict timings: preinstall=init, install=install+scriptlet,
/// main_build=build, postchecks=artifacts. Unmeasured keys are
/// omitted, never fabricated.
fn write_statistics(
    context: &BuildContext,
    topdir: &Path,
    verdict: Option<&Verdict>,
) -> Result<(), String> {
    let stage_secs = |stage: Stage| -> u64 {
        verdict
            .and_then(|verdict| {
                verdict
                    .stages()
                    .iter()
                    .find(|result| result.stage().known() == Some(stage))
            })
            .map(|result| result.duration_ms() / 1000)
            .unwrap_or(0)
    };
    let other = topdir.join("OTHER");
    fs::create_dir_all(&other)
        .map_err(|error| format!("cannot create {}: {error}", other.display()))?;
    let lines = [
        ("TIME_preinstall", stage_secs(Stage::Init)),
        (
            "TIME_install",
            stage_secs(Stage::Install) + stage_secs(Stage::Scriptlet),
        ),
        ("TIME_main_build", stage_secs(Stage::Build)),
        ("TIME_postchecks", stage_secs(Stage::Artifacts)),
        ("TIME_rpmlint", 0),
        ("TIME_buildcmp", 0),
        ("TIME_deltarpms", 0),
        ("TIME_total", context.started.elapsed().as_secs()),
        ("TIME_cpusteal", 0),
    ];
    let mut text = String::new();
    for (key, value) in lines {
        text.push_str(&format!("{key}: {value}\n"));
    }
    let path = other.join("_statistics");
    let mut existing = fs::read_to_string(&path).unwrap_or_default();
    existing.push_str(&text);
    fs::write(&path, existing).map_err(|error| format!("cannot write _statistics: {error}"))
}

fn write_log(
    args: &ObsArgs,
    context: &BuildContext,
    recipe: &Recipe,
    init_error: Option<&str>,
    code: u8,
    disk_full: bool,
) -> Result<(), String> {
    let mut lines = context.header_lines(args, &recipe.file_name);
    // Engine lines already carry the [%5ds] prefix; the adapter is
    // the one timestamping layer around them and never re-prefixes.
    let engine_log = fs::read_to_string(&context.engine_logfile).unwrap_or_default();
    if context.engine_logfile != context.logfile {
        let _ = fs::remove_file(&context.engine_logfile);
    }
    for line in engine_log.lines() {
        if args.no_timestamps {
            lines.push(strip_timestamp_prefix(line).to_owned());
        } else {
            lines.push(line.to_owned());
        }
    }
    if let Some(message) = init_error {
        let prefix = context.prefix(args, context.started.elapsed().as_secs());
        lines.push(format!("{prefix}{message}"));
    }
    let elapsed = context.started.elapsed().as_secs();
    let prefix = context.prefix(args, elapsed);
    match code {
        0 | 2 => {
            lines.push(prefix.to_string());
            lines.push(format!(
                "{prefix}{} finished \"build {}\" at {}.",
                context.host,
                recipe.file_name,
                utc_date_now()
            ));
            lines.push(prefix.to_string());
        }
        _ => {
            lines.push(prefix.to_string());
            lines.push(format!(
                "{prefix}{} failed \"build {}\" at {}.",
                context.host,
                recipe.file_name,
                utc_date_now()
            ));
            lines.push(prefix.to_string());
            if disk_full {
                lines.push(format!(
                    "{prefix}{} ran out of disk space. Please try again.",
                    context.host
                ));
                lines.push(prefix.to_string());
            }
        }
    }
    let text = lines.join("\n") + "\n";
    if let Some(parent) = context
        .logfile
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|error| {
            format!("cannot create log directory {}: {error}", parent.display())
        })?;
    }
    fs::write(&context.logfile, &text)
        .map_err(|error| format!("cannot write log {}: {error}", context.logfile.display()))?;
    print!("{text}");
    Ok(())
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

/// Whether the root filesystem is 100% full, the obs disk-full
/// retry conversion.
fn root_filesystem_full(root: &Path) -> bool {
    // The obs conversion reads `df` output for a 100% filesystem.
    let Ok(output) = std::process::Command::new("df")
        .arg("-P")
        .arg(root)
        .output()
    else {
        return false;
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .skip(1)
        .any(|line| line.split_whitespace().any(|field| field == "100%"))
}

fn hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|name| name.trim().to_owned())
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "localhost".to_owned())
}

/// `date --utc` default shape: `Sat Dec 19 22:44:46 UTC 2026`.
fn utc_date_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    utc_date(secs)
}

fn utc_date(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let (hour, minute, second) = (day_secs / 3600, (day_secs % 3600) / 60, day_secs % 60);
    // Civil date from days since epoch (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];
    format!("{weekday} {month_name} {day:2} {hour:02}:{minute:02}:{second:02} UTC {year}")
}

/// TOPDIR directories belong to the build user (`chown -hR`
/// semantics) when the engine runs as root, shown by the marker
/// file it just wrote being root-owned; a non-root engine already
/// owns what it creates.
fn chown_layout(args: &ObsArgs, root: &Path, topdir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let marker_uid = fs::metadata(root.join(ENGINE_MARKER))
            .map(|metadata| metadata.uid())
            .unwrap_or(u32::MAX);
        if marker_uid != 0 {
            return Ok(());
        }
        let (uid, gid) = args.uid.unwrap_or((DEFAULT_BUILD_UID, DEFAULT_BUILD_GID));
        let status = std::process::Command::new("chown")
            .arg("-hR")
            .arg(format!("{uid}:{gid}"))
            .arg(topdir)
            .status()
            .map_err(|error| format!("cannot run chown for {}: {error}", topdir.display()))?;
        if !status.success() {
            return Err(format!(
                "cannot chown {} to the build user",
                topdir.display()
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (args, root, topdir);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry;
    use buildcrab_core::contract::{ArtifactManifest, ErrorKind};

    fn env(cwd: &Path) -> Env {
        Env {
            vars: BTreeMap::new(),
            cwd: cwd.to_owned(),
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
    }

    #[test]
    fn parser_quirks_exit_1_with_obs_messages() {
        assert_eq!(
            parse_err(&["--bogus"]).message,
            "Unknown option '--bogus'. Exit."
        );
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
            vec!["--kill"],
            vec!["--repo", "https://example.invalid/repo"],
            vec!["--rpms", "/rpms"],
            vec!["--obs", "https://example.invalid"],
            vec!["--signdummy"],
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
        assert_eq!(parsed.warnings, ["WARNING: unknown verbose option bogus"]);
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
        assert_eq!(parsed.disk_bytes, Some(1536 * 1024 * 1024));
    }

    #[test]
    fn exit_mapping_is_pure() {
        let success = Verdict::success(
            "0.1.0",
            Some("rpm".to_owned()),
            ArtifactManifest::new(Vec::new(), true).unwrap(),
            Vec::new(),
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
            ErrorKind::Unsupported,
            "unclaimed",
            ArtifactManifest::empty_incomplete(),
            Vec::new(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(exit_code(&failure, None), 1);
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
                "preinstall: filesystem\nrunscripts: gcc\nfilesystem {}\ngcc {}\nsysroot: glibc {}\n",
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
                .contains("bogus:")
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
    fn unclaimed_build_produces_layout_log_and_statistics() {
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
        assert!(
            log.contains(&format!("Using BUILD_ROOT={}", root.display())),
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
        assert!(log.contains("does not claim"), "{log}");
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
        assert_eq!(
            keys,
            [
                "TIME_preinstall",
                "TIME_install",
                "TIME_main_build",
                "TIME_postchecks",
                "TIME_rpmlint",
                "TIME_buildcmp",
                "TIME_deltarpms",
                "TIME_total",
                "TIME_cpusteal"
            ]
        );
        assert!(root.join(".buildenv").is_file());
        assert!(root.join(ENGINE_MARKER).is_file());

        // Wipe removes a marked root and refuses afterwards.
        let wipe_args: Vec<String> = ["--wipe", "--root", root.to_str().unwrap()]
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect();
        assert_eq!(
            run_with_env(&wipe_args, &registry().unwrap(), &env(dir.path())),
            0
        );
        assert!(!root.exists());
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
    fn directory_recipe_must_be_unambiguous() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.spec"), "Name: a\n").unwrap();
        fs::write(dir.path().join("b.spec"), "Name: b\n").unwrap();
        let args = parse_ok(&[]);
        let error = resolve_recipe(&args, &env(dir.path())).unwrap_err();
        assert!(error.contains("ambiguous"), "{error}");
    }
}
