//! sccache compiler-cache capability.
//!
//! One shared model for every backend that declares the
//! `sccache` capability (rpm, deb, arch — the recipe types
//! stock obs-build enables it for): the request must require
//! the capability, the declaration gains the `sccache`
//! dependency, and the plan gains the stock environment,
//! profile script, cache directory, and archive
//! unpack/pack steps. The wrapup step is always-run: stock
//! obs-build still packs the cache archive after a failed
//! build, so a failed build keeps its cache for the retry.
//! Setup and wrapup both stop the sccache server and verify
//! no server responds before touching the cache: a daemon
//! left by an earlier build, or started by this one, must
//! not mutate the cache while it is unpacked or packed, and
//! must not outlive the build.
//! Shapes outside the model — a store or create-archive flag
//! without the capability, a URL/redis store (the engine
//! never fetches and builds have no network), a build step
//! already setting a cache variable to another value, a
//! plan or layout path colliding with the reserved cache
//! paths, a store archive whose entries are not plain
//! files/directories under component-clean relative names —
//! refuse as [`BackendError::Unsupported`] naming the
//! construct.
//!
//! The setup and wrapup steps are embedded shell by
//! justification, counted in the shell allowlist: the
//! sccache daemon, its socket, and the cache directory
//! live inside the prepared root under the build user,
//! in the chroot or container namespace the build ran
//! in, and stopping the daemon, verifying it gone,
//! unpacking and packing the cache with the root's
//! `tar`/`find`, and reading its statistics are
//! in-root acts. A typed op runs in the engine process
//! on the host side of the root, where that daemon and
//! socket do not exist; flipping these would stop
//! nothing and pack a cache the daemon may still be
//! mutating. They flip when a typed in-root operation
//! mechanism exists; until then the scripts stay fixed
//! text with paths as positional parameters, never
//! interpolated. The profile script is the stock
//! login-shell surface itself, inherent shell.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::archive_names::{
    ArchiveNameConflict, ArchiveNameIndex, MAX_ARCHIVE_NAME_COMPONENTS, PaxRefusal, judge_pax_plain,
};
use crate::backend::{
    BackendError, BuildCommand, BuildPlan, ConfigFile, Declaration, Dependency, posix_path,
};
use crate::contract::BuildRequest;
use crate::install::Step;
use crate::runner::{PosixPath, StepText};

/// Capability name a backend declares and a request requires.
pub const CAPABILITY: &str = "sccache";

/// Request field naming the placed store archive.
pub const FIELD_STORE: &str = "sccache_store";
/// Request field asking for the created archive.
pub const FIELD_CREATE_ARCHIVE: &str = "sccache_create_archive";
/// Root-relative cache directory, as stock obs-build uses.
pub const CACHE_DIR: &str = ".sccache";

/// Root-relative staged archive the engine copies the store
/// to before build steps run.
pub const STAGED_ARCHIVE: &str = ".sccache-archive.tar";

/// Archive file name created under the layout other directory.
pub const ARCHIVE_NAME: &str = "_ccache.tar";

/// Cache-directory sentinel the setup step writes only after
/// the cache is proven usable (archive unpacked, type marker
/// verified, or no store requested). The always-run wrapup
/// packs only when the sentinel exists, so a failed setup
/// never repacks an unvalidated or partial cache labelled
/// sccache.
pub const VALID_SENTINEL: &str = ".sccache/.buildcrab-valid";

/// Cache-directory wrapup scratch listing cache entry names
/// for the pack name-length check.
pub const NAMES_TMP: &str = ".sccache/.buildcrab-valid.names";

const PROFILE_PATH: &str = "etc/profile.d/build_sccache.sh";

/// Stock cache size, as obs-build arms it. A declared
/// disk smaller than twice this caps the cache at half
/// the disk, so a small-disk request never arms a cache
/// that crowds out the root it shares the disk with; the
/// floor keeps the size a shape sccache accepts on a disk
/// too small to build on either way.
const STOCK_CACHE_SIZE_MIB: u64 = 1280;
const MIN_CACHE_SIZE_MIB: u64 = 16;

/// The literal exports both surfaces carry: the profile
/// script for login shells and the step environment.
/// One table, so the two cannot drift. The third column
/// is the profile quoting. `SCCACHE_DIR` and
/// `SCCACHE_CACHE_SIZE` follow from the request and are
/// appended by both renderers.
const LITERAL_EXPORTS: &[(&str, &str, bool)] = &[
    ("CARGO_INCREMENTAL", "false", false),
    ("RUSTC_WRAPPER", "sccache", false),
    ("CC", "sccache cc", true),
    ("CXX", "sccache c++", true),
    ("SCCACHE_SERVER_UDS", "/tmp/sccache.sock", true),
];

/// Cache size for one request, in sccache's `NM` form.
fn cache_size(request: &BuildRequest) -> String {
    let mib = match request.disk_bytes() {
        Some(disk) => {
            (disk.get() / (2 * 1024 * 1024)).clamp(MIN_CACHE_SIZE_MIB, STOCK_CACHE_SIZE_MIB)
        }
        None => STOCK_CACHE_SIZE_MIB,
    };
    format!("{mib}M")
}

/// Profile script contents for one request. The cache
/// directory preserves an executor-resolved value (mount
/// prefix included) and only defaults to the
/// root-relative path for a bare login shell.
fn profile_contents(request: &BuildRequest) -> String {
    let mut contents = String::new();
    for (name, value, quoted) in LITERAL_EXPORTS {
        if *quoted {
            contents.push_str(&format!("export {name}=\"{value}\"\n"));
        } else {
            contents.push_str(&format!("export {name}={value}\n"));
        }
    }
    contents.push_str(&format!(
        "export SCCACHE_DIR=\"${{SCCACHE_DIR:-/{CACHE_DIR}}}\"\n"
    ));
    contents.push_str(&format!(
        "export SCCACHE_CACHE_SIZE=\"{}\"\n",
        cache_size(request)
    ));
    contents
}

/// Validated sccache request shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sccache {
    create_archive: bool,
}

/// Whether the request requires the sccache capability.
pub fn enabled(request: &BuildRequest) -> bool {
    request
        .required_capabilities()
        .iter()
        .any(|capability| capability == CAPABILITY)
}

/// Validate the sccache shape of a request. `Ok(None)` means
/// sccache was not requested; a store or create-archive flag
/// without the capability, and a URL store, refuse naming
/// the construct instead of being dropped or fetched.
pub fn validate(request: &BuildRequest) -> Result<Option<Sccache>, BackendError> {
    if !enabled(request) {
        if request.sccache_store().is_some() {
            return Err(BackendError::Unsupported(
                "request field sccache_store without required capability \"sccache\" \
                 is not supported"
                    .into(),
            ));
        }
        if request.sccache_create_archive() {
            return Err(BackendError::Unsupported(
                "request field sccache_create_archive without required capability \
                 \"sccache\" is not supported"
                    .into(),
            ));
        }
        return Ok(None);
    }
    if let Some(store) = request.sccache_store()
        && store.to_str().is_some_and(|text| text.contains("://"))
    {
        return Err(BackendError::Unsupported(
            "sccache_store URL (including redis://) is not supported: the engine \
             never fetches and builds have no network; pass a placed archive file"
                .into(),
        ));
    }
    Ok(Some(Sccache {
        create_archive: request.sccache_create_archive(),
    }))
}

/// Add the `sccache` dependency to a declaration when the
/// capability is requested, as stock obs-build adds the
/// package to the build dependencies. An existing dependency
/// of that name (any constraint) already covers it.
pub fn declare_dependency(
    declaration: &mut Declaration,
    request: &BuildRequest,
) -> Result<(), BackendError> {
    if validate(request)?.is_some()
        && !declaration
            .dependencies
            .iter()
            .any(|dependency| dependency.name == CAPABILITY)
    {
        declaration.dependencies.push(Dependency {
            name: CAPABILITY.into(),
            constraint: None,
        });
    }
    Ok(())
}

/// Profile script config file carrying the stock exports for
/// login shells inside the root.
pub fn profile_file(request: &BuildRequest) -> ConfigFile {
    ConfigFile {
        path: PathBuf::from(PROFILE_PATH),
        contents: profile_contents(request),
        mode: 0o644,
    }
}

fn env(request: &BuildRequest) -> Result<BTreeMap<String, StepText>, BackendError> {
    let cache = PosixPath::new(format!("/{CACHE_DIR}"))
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
    let mut env: BTreeMap<String, StepText> = LITERAL_EXPORTS
        .iter()
        .map(|(name, value, _)| ((*name).into(), StepText::literal(*value)))
        .collect();
    env.insert("SCCACHE_DIR".into(), StepText::root_path(cache));
    env.insert(
        "SCCACHE_CACHE_SIZE".into(),
        StepText::literal(cache_size(request)),
    );
    Ok(env)
}

fn root_path(relative: &Path) -> Result<StepText, BackendError> {
    let posix = posix_path(relative)?;
    PosixPath::new(format!("/{posix}"))
        .map(StepText::root_path)
        .map_err(|error| BackendError::Unsupported(error.to_string()))
}

/// Shell prefix defining `stop_sccache`: request server
/// shutdown, wait out the shutdown drain, then verify a
/// further request finds no server responding. Upstream
/// shutdown closes the listener and replies before
/// draining active requests for up to 10 seconds, so a
/// couldn't-connect reply inside that window proves only
/// the listener closed, not that the daemon exited or
/// flushed its cache (its socket file outlives it, so the
/// file proves nothing either); the wait after each
/// successful stop exceeds the drain bound before the
/// verification request. A server responding again after
/// the wait — a restarted daemon — is stopped and drained
/// the same way, bounded by the attempt limit. No server
/// at all on the first request — the build never
/// compiled, or the daemon already idle-exited — is the
/// same verified state and waits for nothing. Any other
/// stop failure, or a server still responding after the
/// bounded retries, fails: packing or unpacking under a
/// live daemon races its cache writes. The stop output is
/// captured and dropped on success (wrapup already printed
/// statistics; a successful stop would print them again)
/// and shown on failure.
const STOP_SERVER: &str = "set -eu; \
     stop_sccache() { \
       attempts=0; \
       while [ \"$attempts\" -lt 6 ]; do \
         attempts=$((attempts + 1)); \
         if out=$(sccache --stop-server 2>&1); then \
           sleep 11; \
         else \
           case \"$out\" in \
             *\"couldn't connect to server\"*) return 0 ;; \
             *) printf '%s\\n' \"$out\" >&2; return 1 ;; \
           esac; \
         fi; \
       done; \
       echo \"sccache server still responding after stop requests\" >&2; \
       return 1; \
     }; ";

fn setup_step(request: &BuildRequest) -> Result<Step, BackendError> {
    // Fixed script; paths arrive as argv, never interpolated.
    // A server left by an earlier build is stopped and
    // verified gone before the cache is touched, so it
    // cannot mutate the cache while the archive unpacks.
    // A staged archive is unpacked, the cache directory mode
    // normalised (archive-controlled modes must not make the
    // marker check silently skip), and the type marker stock
    // writes into the archive verified by content before the
    // cache is used. The sentinel is written only on success,
    // created exclusively (noclobber) so a planted symlink
    // at its path refuses instead of truncating its target;
    // without a staged archive (reuse/no-init, or no store)
    // the existing cache stands. A ccache archive fed to
    // sccache refuses instead of poisoning the cache dir, and
    // the missing sentinel keeps wrapup from repacking it.
    // The sentinel and names scratch live inside the cache
    // directory, so they are removed only after the cache
    // path symlink check (never through a linked parent),
    // again after unpack (archive content cannot pre-create
    // the proof), and by an exit trap on any failure path.
    // The symlink refusal still stops an earlier daemon
    // first: refusing setup must not leave it running.
    let script = [
        STOP_SERVER,
        "p=\"$2\"; while [ \"$p\" != / ] && [ \"$p\" != . ]; do \
           if [ -L \"$p\" ]; then echo \"sccache cache path is a symlink\" >&2; \
             stop_sccache || :; exit 1; fi; \
           p=$(dirname \"$p\"); done; \
         validated=0; \
         trap 'if [ \"$validated\" != 1 ]; then rm -rf \"$3\" \"$4\" || :; fi' EXIT; \
         stop_sccache; \
         rm -rf \"$3\" \"$4\"; \
         if { [ -e \"$1\" ] || [ -L \"$1\" ]; } && { [ ! -f \"$1\" ] || [ -L \"$1\" ]; }; then \
           echo \"staged sccache archive is not a plain file\" >&2; exit 1; fi; \
         if [ -f \"$1\" ]; then \
           tar --no-same-owner --no-same-permissions -xf \"$1\" -C \"$2\"; \
           chmod 755 \"$2\"; \
           if [ -f \"$2/.build.ccache.type\" ] && [ ! -L \"$2/.build.ccache.type\" ]; then \
             t=$(head -c 64 \"$2/.build.ccache.type\"); \
             if [ \"$t\" != sccache ]; then \
               echo \"sccache archive type is $t, not sccache\" >&2; exit 1; \
             fi; \
             rm -f \"$2/.build.ccache.type\"; \
           elif [ -e \"$2/.build.ccache.type\" ] || [ -L \"$2/.build.ccache.type\" ]; then \
             echo \"sccache archive type marker is not a regular file\" >&2; exit 1; \
           fi; \
           rm -f \"$1\"; \
         elif [ -f \"$2/.build.ccache.type\" ] && [ ! -L \"$2/.build.ccache.type\" ]; then \
           t=$(head -c 64 \"$2/.build.ccache.type\"); \
           if [ \"$t\" != sccache ]; then \
             echo \"existing cache type is $t, not sccache\" >&2; exit 1; \
           fi; \
           rm -f \"$2/.build.ccache.type\"; \
         elif [ -e \"$2/.build.ccache.type\" ] || [ -L \"$2/.build.ccache.type\" ]; then \
           echo \"existing cache type marker is not a regular file\" >&2; exit 1; \
         fi; \
         rm -rf \"$3\" \"$4\"; \
         sccache -s; (set -C; : > \"$3\"); validated=1",
    ]
    .concat();
    Ok(Step::build(
        "sccache-setup",
        BuildCommand::new_typed(
            "sh",
            vec![
                StepText::literal("-c"),
                StepText::literal(script),
                StepText::literal("sccache-setup"),
                root_path(Path::new(STAGED_ARCHIVE))?,
                root_path(Path::new(CACHE_DIR))?,
                root_path(Path::new(VALID_SENTINEL))?,
                root_path(Path::new(NAMES_TMP))?,
            ],
        )?,
    )
    .with_env(env(request)?))
}

fn wrapup_step(request: &BuildRequest, create_archive: bool) -> Result<Step, BackendError> {
    if !create_archive {
        // Statistics for the log, then stop the daemon the
        // build started and verify it exited; it must not
        // outlive the build or mutate the cache afterwards.
        // A symlinked cache path or a statistics failure
        // still stops the daemon, and the step failure is
        // not swallowed: a daemon that never exits fails
        // the build rather than outliving it silently.
        let script = [
            STOP_SERVER,
            "p=\"$1\"; while [ \"$p\" != / ] && [ \"$p\" != . ]; do \
               if [ -L \"$p\" ]; then \
                 echo \"sccache cache path is a symlink\" >&2; \
                 stop_sccache || :; exit 1; fi; \
               p=$(dirname \"$p\"); done; \
             stats=0; sccache -s || stats=1; stop_sccache; \
             if [ \"$stats\" != 0 ]; then \
               echo \"sccache statistics failed\" >&2; exit 1; fi",
        ]
        .concat();
        return Ok(Step::build(
            "sccache-wrapup",
            BuildCommand::new_typed(
                "sh",
                vec![
                    StepText::literal("-c"),
                    StepText::literal(script),
                    StepText::literal("sccache-wrapup"),
                    root_path(Path::new(CACHE_DIR))?,
                ],
            )?,
        )
        .with_env(env(request)?)
        .with_always_run(true));
    }
    let other = request.root_layout().other().to_owned();
    // Pack only a cache setup proved valid (the plain-file
    // sentinel setup wrote; a planted symlink there proves
    // nothing); a failed setup leaves no archive rather than
    // a poisoned one. The daemon is stopped and verified
    // gone before packing, so it cannot mutate the cache
    // mid-archive. Every write to a build-accessible path —
    // names scratch, type marker, archive tmp — is an
    // exclusive noclobber create after removal, so a symlink
    // planted by a still-running build process refuses
    // instead of truncating its target; a planted marker
    // link refuses outright. The archive is written through
    // the exclusively created tmp descriptor and published
    // by hard link, which fails rather than replacing
    // anything planted at the target meanwhile. Refusals
    // before the stop — symlinked paths, an unremovable
    // stale archive, a statistics failure — still stop the
    // daemon: not packing must not leave it running.
    let script = [
        STOP_SERVER,
        "p=$(dirname \"$1\"); while [ \"$p\" != / ] && [ \"$p\" != . ]; do \
           if [ -L \"$p\" ]; then echo \"sccache archive directory is a symlink\" >&2; \
             stop_sccache || :; exit 1; fi; \
           p=$(dirname \"$p\"); done; \
         p=\"$2\"; while [ \"$p\" != / ] && [ \"$p\" != . ]; do \
           if [ -L \"$p\" ]; then echo \"sccache cache path is a symlink\" >&2; \
             stop_sccache || :; exit 1; fi; \
           p=$(dirname \"$p\"); done; \
         if ! rm -f \"$1\" \"$1.tmp\"; then \
           echo \"sccache archive paths could not be removed; not packing\" >&2; \
           stop_sccache || :; exit 1; fi; \
         stats=0; sccache -s || stats=1; stop_sccache; \
         if [ \"$stats\" != 0 ]; then \
           echo \"sccache statistics failed; not packing\" >&2; exit 1; fi; \
         if [ ! -f \"$3\" ] || [ -L \"$3\" ]; then \
           echo \"sccache setup did not validate the cache; not packing archive\" >&2; \
           exit 0; \
         fi; \
         rm -rf \"$3\" \"$4\"; \
         if ! (set -C; find \"$2\" \\( -type l -o -type p -o -type s -o -type b -o -type c \\) -print > \"$4\"); then \
           rm -rf \"$4\"; \
           echo \"sccache cache entry check failed; not packing\" >&2; exit 1; \
         fi; \
         if [ -s \"$4\" ]; then \
           rm -rf \"$4\"; \
           echo \"sccache cache contains a non-regular entry; not packing\" >&2; exit 1; \
         fi; \
         rm -rf \"$4\"; \
         if ! (cd \"$2\" && LC_ALL=C find . -exec sh -c 'm=$1; shift; for f; do n=${f#./}; if [ \"${#n}\" -gt 1024 ] && [ ! -e \"$m\" ] && [ ! -L \"$m\" ]; then (set -C; : > \"$m\") || exit 1; fi; done' sh \"$4\" {} +); then \
           rm -rf \"$4\"; \
           echo \"sccache cache entry name check failed; not packing\" >&2; exit 1; \
         fi; \
         if [ -e \"$4\" ] || [ -L \"$4\" ]; then \
           rm -rf \"$4\"; \
           echo \"sccache cache entry name over 1024 bytes; not packing\" >&2; exit 1; \
         fi; \
         rm -rf \"$3\" \"$4\"; \
         marker=\"$2/.build.ccache.type\"; \
         if [ -L \"$marker\" ] || { [ -e \"$marker\" ] && [ ! -f \"$marker\" ]; }; then \
           echo \"sccache type marker is not a regular file; not packing\" >&2; exit 1; \
         fi; \
         rm -f \"$marker\"; \
         if ! (set -C; echo sccache > \"$marker\"); then \
           echo \"sccache type marker could not be created exclusively; not packing\" >&2; exit 1; \
         fi; \
         if ! (set -C; exec 3>\"$1.tmp\" || exit 1; tar -cf - -C \"$2\" . >&3); then \
           rm -f \"$marker\" \"$1.tmp\" || :; \
           echo \"sccache cache archive creation failed; not packing\" >&2; exit 1; \
         fi; \
         if [ ! -f \"$marker\" ] || [ -L \"$marker\" ] || \
            [ -e \"$3\" ] || [ -L \"$3\" ] || [ -e \"$4\" ] || [ -L \"$4\" ] || \
            [ ! -f \"$1.tmp\" ] || [ -L \"$1.tmp\" ] || \
            [ -e \"$1\" ] || [ -L \"$1\" ]; then \
           rm -f \"$marker\" \"$1.tmp\" || :; \
           echo \"sccache archive paths changed during packing; not publishing\" >&2; exit 1; \
         fi; \
         rm -f \"$marker\"; \
         if ! ln \"$1.tmp\" \"$1\"; then \
           rm -f \"$1.tmp\"; \
           echo \"sccache archive could not be published exclusively\" >&2; exit 1; \
         fi; \
         rm -f \"$1.tmp\"",
    ]
    .concat();
    Ok(Step::build(
        "sccache-wrapup",
        BuildCommand::new_typed(
            "sh",
            vec![
                StepText::literal("-c"),
                StepText::literal(script),
                StepText::literal("sccache-wrapup"),
                root_path(&other.join(ARCHIVE_NAME))?,
                root_path(Path::new(CACHE_DIR))?,
                root_path(Path::new(VALID_SENTINEL))?,
                root_path(Path::new(NAMES_TMP))?,
            ],
        )?,
    )
    .with_env(env(request)?)
    .with_always_run(true))
}

/// Reserved root-relative paths the capability owns. A plan
/// directory, staging/config destination, or root-layout
/// directory overlapping any of these (equal, ancestor, or
/// descendant) refuses: the cache directory, staged archive,
/// and profile script must not alias build content. The
/// layout `other` directory is the one exception by
/// construction — the created archive and its pack tmp live
/// inside it — so only those files are reserved there,
/// checked through the staging/config destinations.
fn reserved_paths(request: &BuildRequest) -> Vec<PathBuf> {
    vec![
        PathBuf::from(CACHE_DIR),
        PathBuf::from(STAGED_ARCHIVE),
        PathBuf::from(VALID_SENTINEL),
        PathBuf::from(NAMES_TMP),
        PathBuf::from(PROFILE_PATH),
        request.root_layout().other().join(ARCHIVE_NAME),
        request
            .root_layout()
            .other()
            .join(format!("{ARCHIVE_NAME}.tmp")),
    ]
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn validate_no_collision(
    plan: &BuildPlan,
    request: &BuildRequest,
    create_archive: bool,
) -> Result<(), BackendError> {
    let reserved = reserved_paths(request);
    let layout = request.root_layout();
    // A pre-existing artifact spec matching the created
    // archive would count it for that spec and could mask a
    // missing real artifact; the archive spec is the
    // capability's own.
    let mut reserved_specs: Vec<PathBuf> = reserved.clone();
    reserved_specs.push(PathBuf::from(CACHE_DIR).join("probe"));
    for spec in plan.artifact_specs() {
        if spec.can_contain(&[std::ffi::OsStr::new(CACHE_DIR)])
            || spec.matches(Path::new(CACHE_DIR))
        {
            return Err(BackendError::Unsupported(format!(
                "artifact spec {:?} pattern {:?} can match sccache cache content",
                spec.kind(),
                spec.pattern()
            )));
        }
        for reserved_path in &reserved_specs {
            let is_archive = reserved_path == &layout.other().join(ARCHIVE_NAME)
                || reserved_path == &layout.other().join(format!("{ARCHIVE_NAME}.tmp"));
            if is_archive && !create_archive {
                continue;
            }
            if spec.matches(reserved_path) {
                return Err(BackendError::Unsupported(format!(
                    "artifact spec {:?} pattern {:?} also matches reserved \
                     sccache path {reserved_path:?}",
                    spec.kind(),
                    spec.pattern()
                )));
            }
        }
    }
    // Source staging onto the reserved archive path through
    // a sources/other ancestor relationship is unchecked by
    // destination lists, so the relationship itself refuses.
    if overlaps(layout.sources(), layout.other()) {
        return Err(BackendError::Unsupported(format!(
            "root layout sources directory {:?} overlaps other directory {:?}; \
             sccache archive staging cannot be proven clean",
            layout.sources(),
            layout.other()
        )));
    }
    // Directories (layout and plan): an ancestor directory of
    // a reserved path is ordinary (etc/, etc/profile.d/);
    // aliasing is equality with a reserved file, or sitting
    // inside a reserved path. The cache directory itself is
    // the one directory a plan may already name.
    let mut directories: Vec<(&str, &Path)> = vec![
        ("root layout sources directory", layout.sources()),
        ("root layout build directory", layout.build()),
        ("root layout other directory", layout.other()),
        ("root layout rpms directory", layout.rpms()),
        ("root layout srpms directory", layout.srpms()),
        ("root layout home directory", layout.home()),
    ];
    for directory in plan.directories() {
        if directory != Path::new(CACHE_DIR) {
            directories.push(("plan directory", directory));
        }
    }
    for (what, path) in directories {
        for reserved_path in &reserved {
            if what == "root layout other directory"
                && reserved_path == &layout.other().join(ARCHIVE_NAME)
            {
                continue;
            }
            if path == reserved_path || path.starts_with(reserved_path) {
                return Err(BackendError::Unsupported(format!(
                    "{what} {path:?} collides with reserved sccache path {reserved_path:?}"
                )));
            }
        }
    }
    // File destinations (staging and config): any overlap in
    // either direction aliases or blocks a reserved path.
    let mut files: Vec<(&str, &Path)> = Vec::new();
    for entry in plan.staging() {
        files.push(("staging destination", &entry.destination));
    }
    for file in plan.config_files() {
        files.push(("config file path", &file.path));
    }
    for (what, path) in files {
        for reserved_path in &reserved {
            if overlaps(path, reserved_path) {
                return Err(BackendError::Unsupported(format!(
                    "{what} {path:?} collides with reserved sccache path {reserved_path:?}"
                )));
            }
        }
    }
    Ok(())
}

/// Entry-count bound for a store archive: headroom over
/// the cache the engine itself packs (the marker and root
/// entries wrapup adds on top of cache content), far past
/// what a real cache carries. Judged through a named
/// predicate so the exact boundary is pinned without a
/// two-million-entry fixture archive.
const MAX_ENTRIES: usize = 2_000_016;

fn entry_count_over_bound(count: usize) -> bool {
    count > MAX_ENTRIES
}

/// Validate a caller-placed store archive before staging:
/// a plain (uncompressed), non-empty tar whose every entry
/// is a regular file or directory under a component-clean
/// relative name, with usable modes, no duplicate or
/// conflicting names, no sparse encoding, bounded total
/// size, entry count, and distinct name components, and a
/// type marker (when present) naming sccache. Link, device,
/// fifo, and other entry
/// types, absolute or `..` names, the reserved sentinel and
/// names-scratch names inside the cache directory, and
/// non-tar/compressed content refuse naming the entry — the
/// setup step extracts with the system tar only after this
/// shape is proven, so
/// extraction can never write outside the cache directory
/// through a link or an escaping name, and a ccache archive
/// refuses at init instead of after extraction. Parsing is
/// the dedicated `tar` crate, never a hand-rolled listing
/// scrape. The store must be a plain file: a FIFO or device
/// refuses instead of hanging the open.
pub fn validate_archive(path: &Path) -> Result<(), BackendError> {
    use std::io::Read as _;
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        BackendError::Unsupported(format!(
            "sccache store archive {path:?} cannot be stat-ed: {error}"
        ))
    })?;
    if !metadata.is_file() {
        return Err(BackendError::Unsupported(format!(
            "sccache store archive {path:?} is not a plain file"
        )));
    }
    // Headroom over the stock cache size: the
    // archive the engine itself produces carries a 512-byte
    // header, longname blocks (entry names are capped at
    // 1024 bytes below), and padding per entry on top of
    // entry bytes, so the file bound covers the entry-byte
    // bound plus per-entry overhead at the entry cap (which
    // itself carries headroom for the marker and root
    // entries wrapup adds), and
    // must validate at the next init. Far beyond that is not
    // a cache this engine produced or honours.
    const MAX_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
    const MAX_ENTRY_BYTES: u64 = 1536 * 1024 * 1024;
    if metadata.len() > MAX_ARCHIVE_BYTES {
        return Err(BackendError::Unsupported(format!(
            "sccache store archive {path:?} is {} bytes, over the {MAX_ARCHIVE_BYTES} byte cache bound",
            metadata.len()
        )));
    }
    let file = std::fs::File::open(path).map_err(|error| {
        BackendError::Unsupported(format!(
            "sccache store archive {path:?} cannot be opened: {error}"
        ))
    })?;
    let mut archive = tar::Archive::new(file);
    let entries = archive.entries().map_err(|error| {
        BackendError::Unsupported(format!(
            "sccache store archive {path:?} is not a plain tar archive: {error}"
        ))
    })?;
    // Reserved names inside the cache directory: the setup
    // sentinel and the wrapup names scratch. Archive content
    // carrying either could forge the setup-valid proof or
    // break the pack step, so both refuse, exact or under-name.
    let reserved_names = [VALID_SENTINEL, NAMES_TMP].map(|path| {
        path.strip_prefix(CACHE_DIR)
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or(path)
    });
    // Duplicate/conflict index over entry names: one trie
    // node per distinct component path, so judging deep
    // names stays linear in the archive's name bytes, and
    // the shared distinct-component bound keeps the index
    // state bounded however deep or numerous the names run.
    let mut seen = ArchiveNameIndex::new();
    let mut total_size: u64 = 0;
    let mut count: usize = 0;
    for entry in entries {
        let mut entry = entry.map_err(|error| {
            BackendError::Unsupported(format!(
                "sccache store archive {path:?} entry cannot be read: {error}"
            ))
        })?;
        count += 1;
        if entry_count_over_bound(count) {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} carries over {MAX_ENTRIES} entries"
            )));
        }
        let header = entry.header().clone();
        let entry_path = entry
            .path()
            .map(|path| path.into_owned())
            .map_err(|error| {
                BackendError::Unsupported(format!(
                    "sccache store archive {path:?} entry name cannot be read: {error}"
                ))
            })?;
        let kind = header.entry_type();
        if !kind.is_file() && !kind.is_dir() {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} entry {entry_path:?} has type {kind:?}; \
                 only regular files and directories are supported"
            )));
        }
        // Sparse encoding amplifies apparent size beyond the
        // archive bound, whatever the spelling (GNU or pax).
        // Malformed or unreadable pax refuses through the
        // shared plain-pax judge, as in the preinstall
        // judge: the setup step extracts with system tar,
        // which may read sparse/path/size records this
        // judge skipped, so an unjudgeable record is never
        // read as plain.
        let sparse = kind == tar::EntryType::GNUSparse
            || match judge_pax_plain(&mut entry) {
                Ok(()) => false,
                Err(PaxRefusal::Sparse) => true,
                Err(refusal) => {
                    return Err(BackendError::Unsupported(format!(
                        "sccache store archive {path:?} entry {entry_path:?} \
                         carries {}, which cannot be judged; refusing",
                        refusal.reason()
                    )));
                }
            };
        if sparse {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} entry {entry_path:?} is sparse-encoded; \
                 only plain entries are supported"
            )));
        }
        // Current-dir components are the stock `tar -cf .`
        // shape (`./`, `./name`) and extract inside the cache
        // directory; parent, root, and prefix components
        // escape it.
        let clean = !entry_path.as_os_str().is_empty()
            && entry_path.components().all(|component| {
                matches!(
                    component,
                    std::path::Component::Normal(_) | std::path::Component::CurDir
                )
            });
        if !clean {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} entry {entry_path:?} is not a \
                 component-clean relative name"
            )));
        }
        // Modes the build user cannot traverse or read would
        // make the marker check and cache access silently
        // skip; setuid/setgid/sticky bits are never cache
        // content.
        let mode = header.mode().unwrap_or(0);
        let usable = if kind.is_dir() {
            mode & 0o700 == 0o700
        } else {
            mode & 0o400 == 0o400
        };
        if !usable || mode & 0o7000 != 0 {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} entry {entry_path:?} mode {mode:o} \
                 is not usable cache content"
            )));
        }
        total_size = total_size.saturating_add(entry.size());
        if total_size > MAX_ENTRY_BYTES {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} entries total over the \
                 {MAX_ENTRY_BYTES} byte cache bound"
            )));
        }
        // Normalised name (current-dir components dropped) for
        // duplicate/conflict detection: the same name twice,
        // or a file where a later entry needs a directory,
        // extracts partially and must refuse up front.
        let normalised: PathBuf = entry_path
            .components()
            .filter_map(|component| match component {
                std::path::Component::Normal(part) => Some(part),
                _ => None,
            })
            .collect();
        // A file entry naming the cache directory itself or
        // ending in a current-dir component extracts as an
        // error or a mode change, never as cache content.
        if normalised
            .components()
            .any(|component| component.as_os_str().len() > 255)
        {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} entry {entry_path:?} has a \
                 component over 255 bytes"
            )));
        }
        if normalised.as_os_str().len() > 1024 {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} entry {entry_path:?} name over 1024 bytes is not \
                 supported cache content"
            )));
        }
        let raw = entry.path_bytes();
        let ends_curdir = raw.ends_with(b"/.") || raw.ends_with(b"/");
        if kind.is_file() && (normalised.as_os_str().is_empty() || ends_curdir) {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} entry {entry_path:?} is a file \
                 naming a directory"
            )));
        }
        if !normalised.as_os_str().is_empty() {
            // Order-symmetric conflicts: a name already seen,
            // a file where an earlier entry needed a directory
            // (implied ancestors are recorded), or an entry
            // under an earlier file all refuse. Explicit
            // directory after its contents is ordinary tar
            // shape and stands.
            let components: Vec<&[u8]> = normalised
                .components()
                .map(|component| component.as_os_str().as_encoded_bytes())
                .collect();
            match seen.record(&components, kind.is_dir()) {
                Ok(()) => {}
                Err(ArchiveNameConflict::UnderFile { depth }) => {
                    let parent: PathBuf = normalised.components().take(depth).collect();
                    return Err(BackendError::Unsupported(format!(
                        "sccache store archive {path:?} entry {entry_path:?} \
                         sits under file entry {parent:?}"
                    )));
                }
                Err(
                    ArchiveNameConflict::Duplicate | ArchiveNameConflict::FileWhereDirectoryNeeded,
                ) => {
                    return Err(BackendError::Unsupported(format!(
                        "sccache store archive {path:?} entry {entry_path:?} repeats a name"
                    )));
                }
                Err(ArchiveNameConflict::ComponentBoundExceeded) => {
                    return Err(BackendError::Unsupported(format!(
                        "sccache store archive {path:?} entry {entry_path:?} names carry over \
                         {MAX_ARCHIVE_NAME_COMPONENTS} distinct name components"
                    )));
                }
            }
        }
        if reserved_names
            .iter()
            .any(|reserved| normalised == Path::new(reserved) || normalised.starts_with(reserved))
        {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} entry {entry_path:?} uses a \
                 reserved sccache scratch name"
            )));
        }
        if normalised.starts_with(".build.ccache.type")
            && normalised != Path::new(".build.ccache.type")
        {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} entry {entry_path:?} sits under \
                 the type marker name"
            )));
        }
        if normalised == Path::new(".build.ccache.type") && kind.is_dir() {
            return Err(BackendError::Unsupported(format!(
                "sccache store archive {path:?} type marker is a directory"
            )));
        }
        if normalised == Path::new(".build.ccache.type") {
            // Bounded read, exact content (optional single
            // trailing newline); setup accepts a superset
            // only in the safe direction.
            let mut marker = Vec::new();
            entry
                .by_ref()
                .take(64)
                .read_to_end(&mut marker)
                .map_err(|error| {
                    BackendError::Unsupported(format!(
                        "sccache store archive {path:?} type marker cannot be read: {error}"
                    ))
                })?;
            if marker != CAPABILITY.as_bytes() && marker != b"sccache\n" {
                return Err(BackendError::Unsupported(format!(
                    "sccache store archive {path:?} type marker is {:?}, not sccache",
                    String::from_utf8_lossy(&marker)
                )));
            }
        }
    }
    if count == 0 {
        return Err(BackendError::Unsupported(format!(
            "sccache store archive {path:?} is empty"
        )));
    }
    Ok(())
}

/// Apply the sccache capability to a backend plan: profile
/// script, cache directory, environment on every build step,
/// archive unpack before and pack after. A plan without the
/// capability requested is returned unchanged. A build step
/// already setting a cache variable to a different value
/// refuses naming the variable; the same value is kept.
pub fn apply(plan: BuildPlan, request: &BuildRequest) -> Result<BuildPlan, BackendError> {
    let Some(sccache) = validate(request)? else {
        return Ok(plan);
    };
    if plan.mode() != crate::contract::ExecutionMode::EngineRoot {
        return Err(BackendError::Unsupported(format!(
            "capability \"sccache\" cannot be honoured in execution mode {}: \
             cache directory and archive staging are engine-root preparation",
            plan.mode().name()
        )));
    }
    validate_no_collision(&plan, request, sccache.create_archive)?;
    let cache_env = env(request)?;
    let mut build_steps = vec![setup_step(request)?];
    for step in plan.build_steps() {
        let mut step = step.clone();
        for (key, value) in &cache_env {
            match step.env.get(key) {
                Some(existing) if existing != value => {
                    return Err(BackendError::Unsupported(format!(
                        "build step {:?} already sets {key} to a different value; \
                         sccache environment cannot both be honoured",
                        step.id
                    )));
                }
                Some(_) => {}
                None => {
                    step.env.insert(key.clone(), value.clone());
                }
            }
        }
        build_steps.push(step);
    }
    build_steps.push(wrapup_step(request, sccache.create_archive)?);

    let mut config_files = plan.config_files().to_vec();
    config_files.push(profile_file(request));
    let mut directories = plan.directories().to_vec();
    if !directories.iter().any(|dir| dir == Path::new(CACHE_DIR)) {
        directories.push(PathBuf::from(CACHE_DIR));
    }
    let mut artifact_specs = plan.artifact_specs().to_vec();
    if sccache.create_archive {
        // The created archive is a returned artifact like any
        // other, so the manifest and artifact-dir copy carry
        // it; optional because a failed setup packs nothing.
        let other = request.root_layout().other();
        // Check the rendered POSIX pattern, not the host
        // spelling: on Windows a nested other directory
        // (out\cache) carries a native separator, which
        // posix_path renders as out/cache; only literal glob
        // characters in the pattern refuse.
        let pattern = posix_path(&other.join(ARCHIVE_NAME))?;
        if pattern
            .chars()
            .any(|ch| matches!(ch, '*' | '?' | '[' | ']' | '{' | '}' | '\\'))
        {
            return Err(BackendError::Unsupported(format!(
                "root layout other directory {other:?} contains glob characters; \
                 the sccache archive artifact pattern cannot name it literally"
            )));
        }
        artifact_specs.push(
            crate::artifacts::ArtifactSpec::new("sccache-archive", pattern)
                .map_err(|error| BackendError::Unsupported(error.to_string()))?
                .optional(),
        );
    }
    let plan = BuildPlan::new(plan.declaration().clone(), plan.mode())
        .with_install(plan.install().clone())
        .with_config_files(config_files)
        .with_staging(plan.staging().to_vec())
        .with_directories(directories)
        .with_build_steps(build_steps)
        .with_artifact_specs(artifact_specs);
    plan.validate()?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::ArtifactSpec;
    use crate::backend::{Declaration, Output, StagingEntry, StagingSource};
    use crate::contract::ExecutionMode;
    use crate::contract::RootLayout;
    use crate::install::Step;

    fn request() -> BuildRequest {
        BuildRequest::new(
            Some("rpm".into()),
            "demo.spec",
            "/sources",
            "x86_64",
            crate::contract::DistroConfig::new("openSUSE:Factory").unwrap(),
            RootLayout::new(if cfg!(windows) {
                r"C:\build\root"
            } else {
                "/build/root"
            })
            .unwrap(),
        )
        .unwrap()
    }

    fn plan() -> BuildPlan {
        BuildPlan::new(
            Declaration {
                inputs: Vec::new(),
                dependencies: Vec::new(),
                outputs: vec![Output {
                    name: "demo".into(),
                    kind: "rpm".into(),
                    name_is_placeholder: false,
                }],
                ..Default::default()
            },
            ExecutionMode::EngineRoot,
        )
        .with_build_steps(vec![Step::build(
            "rpmbuild",
            BuildCommand::new("rpmbuild", vec!["-ba".into()]).unwrap(),
        )])
        .with_artifact_specs(vec![ArtifactSpec::new("rpm", "RPMS/*.rpm").unwrap()])
    }

    #[test]
    fn store_without_capability_refuses() {
        let request = request().with_sccache_store("/cache.tar").unwrap();
        let error = validate(&request).unwrap_err();
        assert!(error.to_string().contains("sccache_store"), "{error}");
    }

    #[test]
    fn create_archive_without_capability_refuses() {
        let request = request().with_sccache_create_archive(true);
        let error = validate(&request).unwrap_err();
        assert!(
            error.to_string().contains("sccache_create_archive"),
            "{error}"
        );
    }

    #[test]
    fn redis_store_refuses() {
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap()
            .with_sccache_store("redis://cache.invalid:6379")
            .unwrap();
        let error = validate(&request).unwrap_err();
        assert!(error.to_string().contains("redis"), "{error}");
    }

    #[test]
    fn bare_capability_wires_env_profile_and_directory() {
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        let plan = apply(plan(), &request).unwrap();
        let ids: Vec<&str> = plan.build_steps().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["sccache-setup", "rpmbuild", "sccache-wrapup"]);
        let build = &plan.build_steps()[1];
        assert_eq!(build.env["RUSTC_WRAPPER"].resolve(""), "sccache");
        assert_eq!(build.env["CC"].resolve(""), "sccache cc");
        assert_eq!(build.env["SCCACHE_DIR"].resolve(""), "/.sccache");
        assert_eq!(
            build.env["SCCACHE_DIR"].resolve("/buildroot"),
            "/buildroot/.sccache"
        );
        assert!(plan.directories().contains(&PathBuf::from(CACHE_DIR)));
        assert_eq!(plan.config_files()[0].path, Path::new(PROFILE_PATH));
        assert!(
            plan.config_files()[0]
                .contents
                .contains("RUSTC_WRAPPER=sccache")
        );
        // The profile preserves the executor-resolved cache
        // directory (mount prefix included) and only defaults
        // to the root-relative path for a bare login shell.
        assert!(
            plan.config_files()[0]
                .contents
                .contains(r#"SCCACHE_DIR="${SCCACHE_DIR:-/.sccache}""#),
            "{}",
            plan.config_files()[0].contents
        );
    }

    #[test]
    fn small_disk_caps_cache_size_in_env_and_profile() {
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap()
            .with_disk_bytes(std::num::NonZeroU64::new(512 * 1024 * 1024).unwrap());
        let plan = apply(plan(), &request).unwrap();
        let build = &plan.build_steps()[1];
        assert_eq!(build.env["SCCACHE_CACHE_SIZE"].resolve(""), "256M");
        // Setup and wrapup arm the same size: the daemon
        // they start or stop reads it from their env too.
        for step in [&plan.build_steps()[0], &plan.build_steps()[2]] {
            assert_eq!(step.env["SCCACHE_CACHE_SIZE"].resolve(""), "256M");
        }
        assert!(
            plan.config_files()[0]
                .contents
                .contains("SCCACHE_CACHE_SIZE=\"256M\""),
            "{}",
            plan.config_files()[0].contents
        );
        // Every profile export matches the step env value,
        // the cache directory default aside.
        for line in plan.config_files()[0].contents.lines() {
            let (name, value) = line
                .strip_prefix("export ")
                .unwrap()
                .split_once('=')
                .unwrap();
            let value = value.trim_matches('"');
            if name != "SCCACHE_DIR" {
                assert_eq!(build.env[name].resolve(""), value, "{name}");
            }
        }
    }

    #[test]
    fn store_and_create_archive_plan_unpack_and_pack() {
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap()
            .with_sccache_store("/cache.tar")
            .unwrap()
            .with_sccache_create_archive(true);
        let plan = apply(plan(), &request).unwrap();
        let setup = plan.build_steps()[0]
            .command
            .resolved_args("/buildroot")
            .unwrap();
        assert!(setup[1].contains(".build.ccache.type"), "{setup:?}");
        assert_eq!(setup[3], "/buildroot/.sccache-archive.tar");
        assert_eq!(setup[4], "/buildroot/.sccache");
        assert_eq!(setup[5], "/buildroot/.sccache/.buildcrab-valid");
        assert_eq!(setup[6], "/buildroot/.sccache/.buildcrab-valid.names");
        assert!(setup[1].contains(".buildcrab-valid") || setup[1].contains("$3"));
        let wrapup = plan.build_steps()[2]
            .command
            .resolved_args("/buildroot")
            .unwrap();
        assert_eq!(wrapup[3], "/buildroot/OTHER/_ccache.tar");
        assert_eq!(wrapup[4], "/buildroot/.sccache");
        assert_eq!(wrapup[5], "/buildroot/.sccache/.buildcrab-valid");
        // Created archive is a returned artifact.
        assert!(
            plan.artifact_specs()
                .iter()
                .any(|spec| spec.kind() == "sccache-archive"
                    && spec.pattern() == "OTHER/_ccache.tar")
        );
    }

    #[test]
    fn nested_other_directory_pattern_is_posix_and_glob_refuses() {
        // Host spelling of a nested other directory: native
        // separator on Windows, forward slash elsewhere. The
        // rendered pattern is out/cache/_ccache.tar either way.
        let layout = RootLayout::new(if cfg!(windows) {
            r"C:\build\root"
        } else {
            "/build/root"
        })
        .unwrap()
        .with_other(PathBuf::from("out").join("cache"))
        .unwrap();
        let request = BuildRequest::new(
            Some("rpm".into()),
            "demo.spec",
            "/sources",
            "x86_64",
            crate::contract::DistroConfig::new("openSUSE:Factory").unwrap(),
            layout,
        )
        .unwrap()
        .with_required_capabilities(vec![CAPABILITY.into()])
        .unwrap()
        .with_sccache_create_archive(true);
        let applied = apply(plan(), &request).unwrap();
        assert!(
            applied
                .artifact_specs()
                .iter()
                .any(|spec| spec.kind() == "sccache-archive"
                    && spec.pattern() == "out/cache/_ccache.tar")
        );
        // Literal glob characters in the rendered pattern refuse.
        let layout = RootLayout::new(if cfg!(windows) {
            r"C:\build\root"
        } else {
            "/build/root"
        })
        .unwrap()
        .with_other("out*")
        .unwrap();
        let request = BuildRequest::new(
            Some("rpm".into()),
            "demo.spec",
            "/sources",
            "x86_64",
            crate::contract::DistroConfig::new("openSUSE:Factory").unwrap(),
            layout,
        )
        .unwrap()
        .with_required_capabilities(vec![CAPABILITY.into()])
        .unwrap()
        .with_sccache_create_archive(true);
        let error = apply(plan(), &request).unwrap_err();
        assert!(error.to_string().contains("glob"), "{error}");
    }

    #[test]
    fn conflicting_step_env_refuses() {
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        let mut plan = plan();
        plan = BuildPlan::new(plan.declaration().clone(), plan.mode())
            .with_build_steps(vec![
                Step::build("rpmbuild", BuildCommand::new("rpmbuild", vec![]).unwrap())
                    .with_env(BTreeMap::from([("CC".into(), StepText::literal("gcc"))])),
            ])
            .with_artifact_specs(plan.artifact_specs().to_vec());
        let error = apply(plan, &request).unwrap_err();
        assert!(error.to_string().contains("CC"), "{error}");
    }

    #[test]
    fn declaration_gains_sccache_dependency_once() {
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        let mut declaration = Declaration::default();
        declare_dependency(&mut declaration, &request).unwrap();
        declare_dependency(&mut declaration, &request).unwrap();
        assert_eq!(declaration.dependencies.len(), 1);
        assert_eq!(declaration.dependencies[0].name, "sccache");
    }

    #[test]
    fn wrapup_is_always_run_so_failed_build_still_archives() {
        let archive_request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap()
            .with_sccache_create_archive(true);
        let archive_plan = apply(plan(), &archive_request).unwrap();
        let wrapup = archive_plan.build_steps().last().unwrap();
        assert_eq!(wrapup.id, "sccache-wrapup");
        assert!(wrapup.always_run);
        assert!(!archive_plan.build_steps()[0].always_run);
        // Without an archive the wrapup still stops the
        // daemon, and its failure is not swallowed: a daemon
        // that never exits must fail the build.
        let plain_request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        let plain_plan = apply(plan(), &plain_request).unwrap();
        let wrapup = plain_plan.build_steps().last().unwrap();
        assert_eq!(wrapup.id, "sccache-wrapup");
        assert!(wrapup.always_run);
        assert_eq!(wrapup.failure_policy, crate::install::FailurePolicy::Fail);
    }

    #[test]
    fn nested_other_archive_pattern_is_posix() {
        // A nested other directory joins with the native
        // separator; the artifact pattern is the POSIX form,
        // and native separators are not glob characters.
        let layout = RootLayout::new(if cfg!(windows) {
            r"C:\build\root"
        } else {
            "/build/root"
        })
        .unwrap()
        .with_other(PathBuf::from("nested").join("other"))
        .unwrap();
        let request = BuildRequest::new(
            Some("rpm".into()),
            "demo.spec",
            "/sources",
            "x86_64",
            crate::contract::DistroConfig::new("openSUSE:Factory").unwrap(),
            layout,
        )
        .unwrap()
        .with_required_capabilities(vec![CAPABILITY.into()])
        .unwrap()
        .with_sccache_create_archive(true);
        let plan = apply(plan(), &request).unwrap();
        let spec = plan
            .artifact_specs()
            .iter()
            .find(|spec| spec.kind() == "sccache-archive")
            .unwrap();
        assert_eq!(spec.pattern(), "nested/other/_ccache.tar");
    }

    #[test]
    fn glob_other_archive_refuses() {
        let layout = RootLayout::new(if cfg!(windows) {
            r"C:\build\root"
        } else {
            "/build/root"
        })
        .unwrap()
        .with_other("oth*er")
        .unwrap();
        let request = BuildRequest::new(
            Some("rpm".into()),
            "demo.spec",
            "/sources",
            "x86_64",
            crate::contract::DistroConfig::new("openSUSE:Factory").unwrap(),
            layout,
        )
        .unwrap()
        .with_required_capabilities(vec![CAPABILITY.into()])
        .unwrap()
        .with_sccache_create_archive(true);
        let error = apply(plan(), &request).unwrap_err();
        assert!(error.to_string().contains("glob"), "{error}");
    }

    #[cfg(not(windows))]
    #[test]
    fn literal_backslash_other_archive_refuses() {
        // On Unix a backslash is a literal component character,
        // preserved by POSIX conversion and refused as a glob
        // escape; on Windows it is a separator (nested test).
        let layout = RootLayout::new("/build/root")
            .unwrap()
            .with_other(r"oth\er")
            .unwrap();
        let request = BuildRequest::new(
            Some("rpm".into()),
            "demo.spec",
            "/sources",
            "x86_64",
            crate::contract::DistroConfig::new("openSUSE:Factory").unwrap(),
            layout,
        )
        .unwrap()
        .with_required_capabilities(vec![CAPABILITY.into()])
        .unwrap()
        .with_sccache_create_archive(true);
        let error = apply(plan(), &request).unwrap_err();
        assert!(error.to_string().contains("glob"), "{error}");
    }

    #[test]
    fn layout_collision_refuses() {
        // Layout build directory inside the cache directory.
        let layout = RootLayout::new(if cfg!(windows) {
            r"C:\build\root"
        } else {
            "/build/root"
        })
        .unwrap()
        .with_build(".sccache/build")
        .unwrap();
        let request = BuildRequest::new(
            Some("rpm".into()),
            "demo.spec",
            "/sources",
            "x86_64",
            crate::contract::DistroConfig::new("openSUSE:Factory").unwrap(),
            layout,
        )
        .unwrap()
        .with_required_capabilities(vec![CAPABILITY.into()])
        .unwrap();
        let error = apply(plan(), &request).unwrap_err();
        assert!(error.to_string().contains(".sccache"), "{error}");
    }

    #[test]
    fn plan_directory_collision_refuses() {
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        let plan = plan().with_directories(vec![PathBuf::from(".sccache/sub")]);
        let error = apply(plan, &request).unwrap_err();
        assert!(error.to_string().contains(".sccache"), "{error}");
    }

    fn write_archive(path: &Path, entries: &[(&str, tar::EntryType, &[u8])]) {
        let file = std::fs::File::create(path).unwrap();
        let mut builder = tar::Builder::new(file);
        for (name, kind, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_uid(0);
            header.set_gid(0);
            header.set_entry_type(*kind);
            header.set_size(data.len() as u64);
            header.set_mode(if *kind == tar::EntryType::Directory {
                0o755
            } else {
                0o644
            });
            if *kind == tar::EntryType::Symlink {
                header.set_link_name("/etc").unwrap();
            }
            // Raw name bytes: the builder API refuses escaping
            // names, which is exactly the shape under test.
            let raw = header.as_old_mut();
            raw.name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.finish().unwrap();
    }

    #[test]
    fn archive_validation_accepts_files_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.tar");
        write_archive(
            &path,
            &[
                ("./", tar::EntryType::Directory, b""),
                (
                    "./.build.ccache.type",
                    tar::EntryType::Regular,
                    b"sccache\n",
                ),
                ("a/b/c", tar::EntryType::Regular, b"data"),
            ],
        );
        // `./` and `./name` carry a current-dir component:
        // stock tar -cf . produces them, and extraction stays
        // inside the cache directory, so they must validate.
        validate_archive(&path).unwrap();
    }

    #[test]
    fn archive_validation_refuses_links_and_escapes() {
        let dir = tempfile::tempdir().unwrap();
        for (name, entries) in [
            (
                "link.tar",
                vec![("link", tar::EntryType::Symlink, &b""[..])],
            ),
            (
                "escape.tar",
                vec![("../evil", tar::EntryType::Regular, &b"x"[..])],
            ),
            (
                "absolute.tar",
                vec![("/etc/passwd", tar::EntryType::Regular, &b"x"[..])],
            ),
        ] {
            let path = dir.path().join(name);
            write_archive(&path, &entries);
            assert!(validate_archive(&path).is_err(), "{name}");
        }
        let not_tar = dir.path().join("not.tar");
        std::fs::write(&not_tar, b"not a tar archive at all, plain text").unwrap();
        assert!(validate_archive(&not_tar).is_err());
    }

    #[test]
    fn other_archive_collision_refuses() {
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap()
            .with_sccache_create_archive(true);
        let plan = plan().with_directories(vec![PathBuf::from("OTHER/_ccache.tar")]);
        assert!(apply(plan, &request).is_err());
    }

    #[test]
    fn archive_validation_refuses_marker_empty_duplicate_and_modes() {
        let dir = tempfile::tempdir().unwrap();
        let ccache = dir.path().join("ccache.tar");
        write_archive(
            &ccache,
            &[("./.build.ccache.type", tar::EntryType::Regular, b"ccache\n")],
        );
        let error = validate_archive(&ccache).unwrap_err();
        assert!(error.to_string().contains("ccache"), "{error}");

        let empty = dir.path().join("empty.tar");
        write_archive(&empty, &[]);
        assert!(validate_archive(&empty).is_err());

        let duplicate = dir.path().join("duplicate.tar");
        write_archive(
            &duplicate,
            &[
                ("a", tar::EntryType::Regular, b"x"),
                ("./a", tar::EntryType::Regular, b"y"),
            ],
        );
        assert!(validate_archive(&duplicate).is_err());

        let conflict = dir.path().join("conflict.tar");
        write_archive(
            &conflict,
            &[
                ("a", tar::EntryType::Regular, b"x"),
                ("a/b", tar::EntryType::Regular, b"y"),
            ],
        );
        assert!(validate_archive(&conflict).is_err());
    }

    #[test]
    fn archive_validation_name_limit_is_normalised() {
        // One byte rule for normalised names in both
        // directions: the generated `./name` shape at exactly
        // 1024 normalised bytes validates (wrapup packs it),
        // 1025 refuses.
        let dir = tempfile::tempdir().unwrap();
        let component = "a".repeat(200);
        let name1024 = format!(
            "{component}/{component}/{component}/{component}/{}",
            "b".repeat(1024 - 4 * 201)
        );
        assert_eq!(name1024.len(), 1024);
        for (file, entry, ok) in [
            ("exact.tar", format!("./{name1024}"), true),
            ("over.tar", format!("./{name1024}c"), false),
        ] {
            let path = dir.path().join(file);
            // Long names ride the GNU longname entry the
            // builder writes; write_archive raw name field is
            // 100 bytes, so build these with the builder API.
            let file_handle = std::fs::File::create(&path).unwrap();
            let mut builder = tar::Builder::new(file_handle);
            let mut header = tar::Header::new_gnu();
            header.set_uid(0);
            header.set_gid(0);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(1);
            header.set_mode(0o644);
            builder.append_data(&mut header, &entry, &b"x"[..]).unwrap();
            builder.finish().unwrap();
            let result = validate_archive(&path);
            assert_eq!(result.is_ok(), ok, "{file}");
            if !ok {
                let error = result.unwrap_err();
                assert!(
                    error.to_string().contains("over 1024 bytes")
                        && error.to_string().contains("c\""),
                    "{error}"
                );
            }
        }
        // A component over 255 bytes and an unwritable
        // directory refuse at validation, not at extraction.
        let path = dir.path().join("component.tar");
        let file_handle = std::fs::File::create(&path).unwrap();
        let mut builder = tar::Builder::new(file_handle);
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(1);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, "a".repeat(256), &b"x"[..])
            .unwrap();
        builder.finish().unwrap();
        assert!(validate_archive(&path).is_err());
        let path = dir.path().join("dir-mode.tar");
        let file_handle = std::fs::File::create(&path).unwrap();
        let mut builder = tar::Builder::new(file_handle);
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o555);
        builder.append_data(&mut header, "sub", &b""[..]).unwrap();
        builder.finish().unwrap();
        assert!(validate_archive(&path).is_err());
    }

    #[test]
    fn archive_validation_deep_names() {
        // Deep names near the 1024-byte cap sharing one
        // ancestor chain: judging cost stays linear in the
        // archive's name bytes, never quadratic in name
        // depth. An explicit directory over a deep implied
        // ancestor still stands after its contents.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deep.tar");
        let deep = "a/".repeat(499) + "a";
        let file = std::fs::File::create(&path).unwrap();
        let mut builder = tar::Builder::new(file);
        for index in 0..256 {
            let mut header = tar::Header::new_gnu();
            header.set_uid(0);
            header.set_gid(0);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(1);
            header.set_mode(0o644);
            builder
                .append_data(&mut header, format!("{deep}/f{index}"), &b"x"[..])
                .unwrap();
        }
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        builder.append_data(&mut header, &deep, &b""[..]).unwrap();
        builder.finish().unwrap();
        validate_archive(&path).unwrap();
    }

    #[test]
    fn archive_validation_component_bound() {
        // Distinct component paths past the shared
        // archive-name bound refuse naming the bound: each
        // entry carries 502 components under its own subtree,
        // so 600 entries need 301200 distinct component
        // paths, past the 262144 bound that keeps the
        // judging index state bounded however deep or
        // numerous the names run.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bound.tar");
        let deep = "a/".repeat(499) + "a";
        let file = std::fs::File::create(&path).unwrap();
        let mut builder = tar::Builder::new(file);
        for index in 0..600 {
            let mut header = tar::Header::new_gnu();
            header.set_uid(0);
            header.set_gid(0);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(1);
            header.set_mode(0o644);
            builder
                .append_data(&mut header, format!("d{index}/{deep}/f"), &b"x"[..])
                .unwrap();
        }
        builder.finish().unwrap();
        let error = validate_archive(&path).unwrap_err();
        assert!(
            error.to_string().contains("262144")
                && error.to_string().contains("component")
                && error.to_string().contains("/f\""),
            "{error}"
        );
    }

    #[test]
    fn archive_validation_accounts_pax_size_override() {
        // A PAX size override is the logical entry size; raw
        // header accounting would undercount it past the
        // entry-byte bound.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pax.tar");
        let record = {
            let body = "size=2000000000\n";
            let mut len = body.len() + 2;
            loop {
                let text = format!("{len} {body}");
                if text.len() == len {
                    break text;
                }
                len = text.len();
            }
        };
        let mut bytes = Vec::new();
        let mut pax = tar::Header::new_ustar();
        pax.set_entry_type(tar::EntryType::XHeader);
        pax.set_size(record.len() as u64);
        pax.set_mode(0o644);
        pax.set_path("pax").unwrap();
        pax.set_cksum();
        bytes.extend_from_slice(pax.as_bytes());
        bytes.extend_from_slice(record.as_bytes());
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_path("a").unwrap();
        header.set_cksum();
        bytes.extend_from_slice(header.as_bytes());
        bytes.resize(bytes.len() + 1024, 0);
        std::fs::write(&path, bytes).unwrap();
        let error = validate_archive(&path).unwrap_err();
        assert!(error.to_string().contains("bound"), "{error}");
    }

    #[test]
    fn setup_marker_check_is_lstat_and_bounded() {
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        let plan = apply(plan(), &request).unwrap();
        let setup = plan.build_steps()[0]
            .command
            .resolved_args("/buildroot")
            .unwrap();
        assert!(setup[1].contains("[ ! -L"), "{setup:?}");
        assert!(setup[1].contains("head -c 64"), "{setup:?}");
    }

    #[cfg(unix)]
    #[test]
    fn setup_script_refuses_dangling_marker_and_symlinked_cache() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("sccache"), "#!/bin/sh\nif [ \"$1\" = --stop-server ]; then echo \"sccache: error: couldn't connect to server\" >&2; exit 2; fi\nexit 0\n").unwrap();
        std::fs::set_permissions(
            bin.join("sccache"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::os::unix::fs::symlink("missing", cache.join(".build.ccache.type")).unwrap();
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        let plan = apply(plan(), &request).unwrap();
        let args = plan.build_steps()[0]
            .command
            .resolved_args(dir.path().to_str().unwrap())
            .unwrap();
        // Point cache/sentinel args at the temp layout.
        let run = |cache_arg: &std::path::Path| {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&args[1])
                .arg("sccache-setup")
                .arg(dir.path().join("staged.tar"))
                .arg(cache_arg)
                .arg(dir.path().join("valid"))
                .arg(dir.path().join("valid.names"))
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        bin.display(),
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .output()
                .unwrap()
        };
        // Canonical: tempdir ancestors may be symlinks (macOS
        // /var), which the component check would refuse first.
        assert!(!run(&cache.canonicalize().unwrap()).status.success());
        let linked = dir.path().join("linked-cache");
        std::os::unix::fs::symlink(&cache, &linked).unwrap();
        assert!(!run(&linked).status.success());
    }

    // Linux only: macOS PATH_MAX (1024) makes a 1024-byte
    // cache entry under any prefix uncreatable there; the
    // wrapup runs in the Linux build root.
    #[cfg(target_os = "linux")]
    #[test]
    fn wrapup_script_packs_1024_byte_name_and_refuses_bad_entries() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let write_bin = |name: &str, body: &str| {
            std::fs::write(bin.join(name), body).unwrap();
            std::fs::set_permissions(
                bin.join(name),
                std::os::unix::fs::PermissionsExt::from_mode(0o755),
            )
            .unwrap();
        };
        write_bin(
            "sccache",
            "#!/bin/sh\nif [ \"$1\" = --stop-server ]; then echo \"sccache: error: couldn't connect to server\" >&2; exit 2; fi\nexit 0\n",
        );
        let cache = dir.path().join("cache");
        let component = "a".repeat(200);
        let deep = cache
            .join(&component)
            .join(&component)
            .join(&component)
            .join(&component);
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("b".repeat(220)), "data").unwrap();
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap()
            .with_sccache_create_archive(true);
        let plan = apply(plan(), &request).unwrap();
        let args = plan.build_steps()[2]
            .command
            .resolved_args(dir.path().to_str().unwrap())
            .unwrap();
        let archive = dir.path().join("OTHER/_ccache.tar");
        std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
        let run = || {
            std::fs::create_dir_all(dir.path().join(CACHE_DIR)).unwrap();
            std::fs::write(dir.path().join(VALID_SENTINEL), "").unwrap();
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&args[1])
                .arg("sccache-wrapup")
                .arg(&archive)
                .arg(&cache)
                .arg(dir.path().join(VALID_SENTINEL))
                .arg(dir.path().join(NAMES_TMP))
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        bin.display(),
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .output()
                .unwrap()
        };
        let output = run();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        validate_archive(&archive).unwrap();
        // A non-regular entry refuses packing.
        std::os::unix::fs::symlink("/etc", cache.join("link")).unwrap();
        std::fs::remove_file(&archive).unwrap();
        let output = run();
        assert!(!output.status.success());
        assert!(!archive.exists());
        std::fs::remove_file(cache.join("link")).unwrap();
        // A name over 1024 normalised bytes containing a
        // newline refuses too; the check is not line-based.
        let long = deep.join(format!("{}\n{}", "c".repeat(200), "d".repeat(30)));
        std::fs::write(&long, "data").unwrap();
        let output = run();
        assert!(!output.status.success());
        assert!(!archive.exists());
    }

    #[cfg(unix)]
    fn write_stub(bin: &Path, name: &str, body: &str) {
        std::fs::create_dir_all(bin).unwrap();
        std::fs::write(bin.join(name), body).unwrap();
        std::fs::set_permissions(
            bin.join(name),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
    }

    #[cfg(unix)]
    fn stub_env_path(bin: &Path) -> String {
        format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        )
    }

    // Stub sccache whose server stops on the first
    // --stop-server (flushing $FLUSH_FILE into the cache, as
    // a draining daemon would) and does not respond after.
    #[cfg(unix)]
    const STOPPING_SCCACHE: &str = "#!/bin/sh\n\
        echo \"$@\" >> \"$STUB_LOG\"\n\
        if [ \"$1\" = --stop-server ]; then\n\
          if [ -e \"$STUB_STATE\" ]; then\n\
            echo \"sccache: error: couldn't connect to server\" >&2; exit 2; fi\n\
          : > \"$STUB_STATE\"\n\
          if [ -n \"${FLUSH_FILE:-}\" ]; then echo flushed > \"$FLUSH_FILE\"; fi\n\
          echo \"Stopping sccache server...\"\n\
        fi\n\
        exit 0\n";

    // Stub sccache whose statistics probe fails but whose
    // server stops like STOPPING_SCCACHE.
    #[cfg(unix)]
    const STATS_FAILING_SCCACHE: &str = "#!/bin/sh\n\
        echo \"$@\" >> \"$STUB_LOG\"\n\
        if [ \"$1\" = -s ]; then exit 1; fi\n\
        if [ \"$1\" = --stop-server ]; then\n\
          if [ -e \"$STUB_STATE\" ]; then\n\
            echo \"sccache: error: couldn't connect to server\" >&2; exit 2; fi\n\
          : > \"$STUB_STATE\"\n\
        fi\n\
        exit 0\n";

    #[cfg(unix)]
    fn wrapup_fixture(
        create_archive: bool,
    ) -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, String) {
        let dir = tempfile::tempdir().unwrap();
        // Canonical: tempdir ancestors may be symlinks (macOS
        // /var), which the component check would refuse first.
        let root = dir.path().canonicalize().unwrap();
        let bin = root.join("bin");
        let cache = root.join(CACHE_DIR);
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("entry"), "data").unwrap();
        let archive = root.join("OTHER/_ccache.tar");
        std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
        let mut request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        if create_archive {
            request = request.with_sccache_create_archive(true);
        }
        let plan = apply(plan(), &request).unwrap();
        let script = plan.build_steps()[2]
            .command
            .resolved_args(root.to_str().unwrap())
            .unwrap()[1]
            .clone();
        (dir, bin, cache, archive, script)
    }

    #[cfg(unix)]
    #[test]
    fn wrapup_stops_server_before_packing_and_verifies_exit() {
        let (dir, bin, cache, archive, script) = wrapup_fixture(true);
        let root = dir.path().canonicalize().unwrap();
        write_stub(&bin, "sccache", STOPPING_SCCACHE);
        write_stub(&bin, "sleep", "#!/bin/sh\nexit 0\n");
        // A regular marker left in the cache is replaced, not
        // trusted or truncated in place.
        std::fs::write(cache.join(".build.ccache.type"), "stale\n").unwrap();
        std::fs::write(root.join(VALID_SENTINEL), "").unwrap();
        let log = root.join("sccache.log");
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .arg("sccache-wrapup")
            .arg(&archive)
            .arg(&cache)
            .arg(root.join(VALID_SENTINEL))
            .arg(root.join(NAMES_TMP))
            .env("PATH", stub_env_path(&bin))
            .env("STUB_LOG", &log)
            .env("STUB_STATE", root.join("stopped"))
            .env("FLUSH_FILE", cache.join("flushed"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // Stats, then stop, then a further stop proving no
        // server responds any more.
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "-s\n--stop-server\n--stop-server\n"
        );
        // The entry the daemon flushed while stopping is in
        // the archive: the stop happened before packing.
        validate_archive(&archive).unwrap();
        let file = std::fs::File::open(&archive).unwrap();
        let names: Vec<String> = tar::Archive::new(file)
            .entries()
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert!(
            names.iter().any(|name| name.ends_with("flushed")),
            "{names:?}"
        );
        assert!(
            names
                .iter()
                .any(|name| name.ends_with(".build.ccache.type")),
            "{names:?}"
        );
        assert!(!cache.join(".build.ccache.type").exists());
        assert!(!archive.with_extension("tar.tmp").exists());
    }

    #[cfg(unix)]
    #[test]
    fn wrapup_waits_out_shutdown_drain_before_packing() {
        // Upstream shutdown closes the listener and replies
        // before draining active requests for up to 10s, so a
        // further stop failing to connect right after a
        // successful stop does not prove the daemon exited or
        // flushed. The stub daemon flushes 3s after its
        // listener stops responding; packing must wait out
        // the drain bound and include the flushed entry.
        let (dir, bin, cache, archive, script) = wrapup_fixture(true);
        let root = dir.path().canonicalize().unwrap();
        write_stub(
            &bin,
            "sccache",
            "#!/bin/sh\n\
             echo \"$@\" >> \"$STUB_LOG\"\n\
             if [ \"$1\" = --stop-server ]; then\n\
               if [ -e \"$STUB_STATE\" ]; then\n\
                 echo \"sccache: error: couldn't connect to server\" >&2; exit 2; fi\n\
               : > \"$STUB_STATE\"\n\
               (sleep 3; echo flushed > \"$FLUSH_FILE\") >/dev/null 2>&1 &\n\
               echo \"Stopping sccache server...\"\n\
             fi\n\
             exit 0\n",
        );
        std::fs::write(root.join(VALID_SENTINEL), "").unwrap();
        let log = root.join("sccache.log");
        let started = std::time::Instant::now();
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .arg("sccache-wrapup")
            .arg(&archive)
            .arg(&cache)
            .arg(root.join(VALID_SENTINEL))
            .arg(root.join(NAMES_TMP))
            .env("PATH", stub_env_path(&bin))
            .env("STUB_LOG", &log)
            .env("STUB_STATE", root.join("stopped"))
            .env("FLUSH_FILE", cache.join("flushed"))
            .output()
            .unwrap();
        let elapsed = started.elapsed();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "-s\n--stop-server\n--stop-server\n"
        );
        assert!(
            elapsed > std::time::Duration::from_secs(10),
            "wrapup packed after {elapsed:?}, inside the shutdown drain"
        );
        let file = std::fs::File::open(&archive).unwrap();
        let names: Vec<String> = tar::Archive::new(file)
            .entries()
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert!(
            names.iter().any(|name| name.ends_with("flushed")),
            "entry flushed during shutdown drain missing: {names:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn wrapup_without_archive_also_stops_server() {
        let (dir, bin, cache, _archive, script) = wrapup_fixture(false);
        let root = dir.path().canonicalize().unwrap();
        write_stub(&bin, "sccache", STOPPING_SCCACHE);
        write_stub(&bin, "sleep", "#!/bin/sh\nexit 0\n");
        let log = root.join("sccache.log");
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .arg("sccache-wrapup")
            .arg(&cache)
            .env("PATH", stub_env_path(&bin))
            .env("STUB_LOG", &log)
            .env("STUB_STATE", root.join("stopped"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "-s\n--stop-server\n--stop-server\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn wrapup_no_server_waits_for_nothing() {
        // No server at all is already the verified state:
        // the first stop finding nothing to connect to must
        // not wait out a drain that never started.
        let (dir, bin, cache, _archive, script) = wrapup_fixture(false);
        let root = dir.path().canonicalize().unwrap();
        write_stub(
            &bin,
            "sccache",
            "#!/bin/sh\n\
             echo \"$@\" >> \"$STUB_LOG\"\n\
             if [ \"$1\" = --stop-server ]; then\n\
               echo \"sccache: error: couldn't connect to server\" >&2; exit 2; fi\n\
             exit 0\n",
        );
        write_stub(&bin, "sleep", "#!/bin/sh\necho \"$@\" >> \"$SLEEP_LOG\"\n");
        let log = root.join("sccache.log");
        let sleep_log = root.join("sleep.log");
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .arg("sccache-wrapup")
            .arg(&cache)
            .env("PATH", stub_env_path(&bin))
            .env("STUB_LOG", &log)
            .env("STUB_STATE", root.join("stopped"))
            .env("SLEEP_LOG", &sleep_log)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "-s\n--stop-server\n"
        );
        assert!(!sleep_log.exists(), "no-server stop waited");
    }

    #[cfg(unix)]
    #[test]
    fn wrapup_refusals_before_stop_still_stop_server() {
        // Refusing to pack must not leave the daemon running:
        // symlinked archive/cache paths, an unremovable stale
        // archive, and a statistics failure all stop and
        // verify the server before failing.
        for case in [
            "archive-dir-symlink",
            "cache-symlink",
            "archive-tmp-directory",
            "stats-failure",
        ] {
            let (dir, bin, cache, archive, script) = wrapup_fixture(true);
            let root = dir.path().canonicalize().unwrap();
            write_stub(
                &bin,
                "sccache",
                if case == "stats-failure" {
                    STATS_FAILING_SCCACHE
                } else {
                    STOPPING_SCCACHE
                },
            );
            write_stub(&bin, "sleep", "#!/bin/sh\nexit 0\n");
            std::fs::write(root.join(VALID_SENTINEL), "").unwrap();
            std::fs::write(&archive, "stale").unwrap();
            let mut archive_arg = archive.clone();
            let mut cache_arg = cache.clone();
            match case {
                "archive-dir-symlink" => {
                    let linked = root.join("linked-other");
                    std::os::unix::fs::symlink(root.join("OTHER"), &linked).unwrap();
                    archive_arg = linked.join("_ccache.tar");
                }
                "cache-symlink" => {
                    let linked = root.join("linked-cache");
                    std::os::unix::fs::symlink(&cache, &linked).unwrap();
                    cache_arg = linked;
                }
                "archive-tmp-directory" => {
                    std::fs::create_dir(root.join("OTHER/_ccache.tar.tmp")).unwrap();
                }
                _ => {}
            }
            let log = root.join("sccache.log");
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .arg("sccache-wrapup")
                .arg(&archive_arg)
                .arg(&cache_arg)
                .arg(root.join(VALID_SENTINEL))
                .arg(root.join(NAMES_TMP))
                .env("PATH", stub_env_path(&bin))
                .env("STUB_LOG", &log)
                .env("STUB_STATE", root.join("stopped"))
                .output()
                .unwrap();
            assert!(!output.status.success(), "{case} must refuse");
            let expected = if case == "stats-failure" {
                "-s\n--stop-server\n--stop-server\n"
            } else {
                "--stop-server\n--stop-server\n"
            };
            assert_eq!(
                std::fs::read_to_string(&log).unwrap(),
                expected,
                "{case} left the daemon running"
            );
            if matches!(case, "archive-tmp-directory" | "stats-failure") {
                assert!(!archive.exists(), "{case}: stale archive must not survive");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn wrapup_without_archive_refusals_still_stop_server() {
        for case in ["cache-symlink", "stats-failure"] {
            let (dir, bin, cache, _archive, script) = wrapup_fixture(false);
            let root = dir.path().canonicalize().unwrap();
            write_stub(
                &bin,
                "sccache",
                if case == "stats-failure" {
                    STATS_FAILING_SCCACHE
                } else {
                    STOPPING_SCCACHE
                },
            );
            write_stub(&bin, "sleep", "#!/bin/sh\nexit 0\n");
            let cache_arg = if case == "cache-symlink" {
                let linked = root.join("linked-cache");
                std::os::unix::fs::symlink(&cache, &linked).unwrap();
                linked
            } else {
                cache.clone()
            };
            let log = root.join("sccache.log");
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .arg("sccache-wrapup")
                .arg(&cache_arg)
                .env("PATH", stub_env_path(&bin))
                .env("STUB_LOG", &log)
                .env("STUB_STATE", root.join("stopped"))
                .output()
                .unwrap();
            assert!(!output.status.success(), "{case} must refuse");
            let expected = if case == "stats-failure" {
                "-s\n--stop-server\n--stop-server\n"
            } else {
                "--stop-server\n--stop-server\n"
            };
            assert_eq!(
                std::fs::read_to_string(&log).unwrap(),
                expected,
                "{case} left the daemon running"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn setup_symlinked_cache_refusal_still_stops_server() {
        // Refusing setup over a symlinked cache path must
        // not leave an earlier build's daemon running.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let bin = root.join("bin");
        write_stub(&bin, "sccache", STOPPING_SCCACHE);
        write_stub(&bin, "sleep", "#!/bin/sh\nexit 0\n");
        let cache = root.join(CACHE_DIR);
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("entry"), "keep").unwrap();
        let linked = root.join("linked-cache");
        std::os::unix::fs::symlink(&cache, &linked).unwrap();
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        let plan = apply(plan(), &request).unwrap();
        let script = plan.build_steps()[0]
            .command
            .resolved_args(root.to_str().unwrap())
            .unwrap()[1]
            .clone();
        let log = root.join("sccache.log");
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .arg("sccache-setup")
            .arg(root.join(STAGED_ARCHIVE))
            .arg(&linked)
            .arg(root.join(VALID_SENTINEL))
            .arg(root.join(NAMES_TMP))
            .env("PATH", stub_env_path(&bin))
            .env("STUB_LOG", &log)
            .env("STUB_STATE", root.join("stopped"))
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "--stop-server\n--stop-server\n"
        );
        assert_eq!(
            std::fs::read_to_string(cache.join("entry")).unwrap(),
            "keep"
        );
        assert!(!root.join(VALID_SENTINEL).exists());
    }

    #[cfg(unix)]
    #[test]
    fn wrapup_refuses_packing_when_server_never_exits() {
        let (dir, bin, cache, archive, script) = wrapup_fixture(true);
        let root = dir.path().canonicalize().unwrap();
        // Every stop request is answered: the daemon never
        // exits, so packing would race it.
        write_stub(
            &bin,
            "sccache",
            "#!/bin/sh\necho \"$@\" >> \"$STUB_LOG\"\nexit 0\n",
        );
        write_stub(&bin, "sleep", "#!/bin/sh\nexit 0\n");
        std::fs::write(root.join(VALID_SENTINEL), "").unwrap();
        std::fs::write(&archive, "stale").unwrap();
        let log = root.join("sccache.log");
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .arg("sccache-wrapup")
            .arg(&archive)
            .arg(&cache)
            .arg(root.join(VALID_SENTINEL))
            .arg(root.join(NAMES_TMP))
            .env("PATH", stub_env_path(&bin))
            .env("STUB_LOG", &log)
            .env("STUB_STATE", root.join("stopped"))
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!archive.exists(), "stale archive must not survive");
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(
            log.matches("--stop-server").count() > 1,
            "stop must be retried and verified: {log}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn wrapup_forged_sentinel_symlink_does_not_pack() {
        let (dir, bin, cache, archive, script) = wrapup_fixture(true);
        let root = dir.path().canonicalize().unwrap();
        write_stub(&bin, "sccache", STOPPING_SCCACHE);
        write_stub(&bin, "sleep", "#!/bin/sh\nexit 0\n");
        // The build plants the setup-valid sentinel as a
        // symlink to an existing file; only the plain file
        // setup wrote proves validation.
        let outside = root.join("outside");
        std::fs::write(&outside, "keep").unwrap();
        std::os::unix::fs::symlink(&outside, root.join(VALID_SENTINEL)).unwrap();
        std::fs::write(&archive, "stale").unwrap();
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .arg("sccache-wrapup")
            .arg(&archive)
            .arg(&cache)
            .arg(root.join(VALID_SENTINEL))
            .arg(root.join(NAMES_TMP))
            .env("PATH", stub_env_path(&bin))
            .env("STUB_LOG", root.join("sccache.log"))
            .env("STUB_STATE", root.join("stopped"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!archive.exists());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
    }

    #[cfg(unix)]
    #[test]
    fn wrapup_planted_marker_and_archive_symlinks_refuse() {
        // A build process still running at wrapup plants a
        // symlink after the cache entry checks (the stub
        // find plants it on the second check): the marker
        // and archive writes must refuse the link instead of
        // truncating its target.
        for plant in ["marker", "archive-tmp"] {
            let (dir, bin, cache, archive, script) = wrapup_fixture(true);
            let root = dir.path().canonicalize().unwrap();
            write_stub(&bin, "sccache", STOPPING_SCCACHE);
            write_stub(&bin, "sleep", "#!/bin/sh\nexit 0\n");
            let real_find = std::env::var_os("PATH")
                .unwrap()
                .to_string_lossy()
                .split(':')
                .map(|dir| Path::new(dir).join("find"))
                .find(|candidate| candidate.is_file())
                .unwrap();
            write_stub(
                &bin,
                "find",
                "#!/bin/sh\n\
                 count=0; [ -f \"$STUB_STATE.finds\" ] && count=$(cat \"$STUB_STATE.finds\")\n\
                 count=$((count + 1)); echo \"$count\" > \"$STUB_STATE.finds\"\n\
                 if [ \"$count\" = 2 ]; then ln -s \"$PLANT_TARGET\" \"$PLANT_LINK\"; fi\n\
                 exec \"$REAL_FIND\" \"$@\"\n",
            );
            let victim = root.join("victim");
            std::fs::write(&victim, "keep").unwrap();
            let link = if plant == "marker" {
                cache.join(".build.ccache.type")
            } else {
                root.join("OTHER/_ccache.tar.tmp")
            };
            std::fs::write(root.join(VALID_SENTINEL), "").unwrap();
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .arg("sccache-wrapup")
                .arg(&archive)
                .arg(&cache)
                .arg(root.join(VALID_SENTINEL))
                .arg(root.join(NAMES_TMP))
                .env("PATH", stub_env_path(&bin))
                .env("STUB_LOG", root.join("sccache.log"))
                .env("STUB_STATE", root.join("stopped"))
                .env("REAL_FIND", &real_find)
                .env("PLANT_LINK", &link)
                .env("PLANT_TARGET", &victim)
                .output()
                .unwrap();
            assert!(!output.status.success(), "{plant} plant must refuse");
            assert_eq!(
                std::fs::read_to_string(&victim).unwrap(),
                "keep",
                "{plant} plant truncated its target"
            );
            assert!(!archive.exists(), "{plant}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn wrapup_planted_archive_tmp_with_inherited_fd3_refuses() {
        // A tmp planted between the stale-archive removal and
        // the exclusive create refuses the `exec 3>` open; with
        // fd3 inherited open, tar must not fall through and
        // write the archive through the stale descriptor.
        let (dir, bin, cache, archive, script) = wrapup_fixture(true);
        let root = dir.path().canonicalize().unwrap();
        write_stub(&bin, "sccache", STOPPING_SCCACHE);
        write_stub(&bin, "sleep", "#!/bin/sh\nexit 0\n");
        let real_find = std::env::var_os("PATH")
            .unwrap()
            .to_string_lossy()
            .split(':')
            .map(|dir| Path::new(dir).join("find"))
            .find(|candidate| candidate.is_file())
            .unwrap();
        write_stub(
            &bin,
            "find",
            "#!/bin/sh\n\
             count=0; [ -f \"$STUB_STATE.finds\" ] && count=$(cat \"$STUB_STATE.finds\")\n\
             count=$((count + 1)); echo \"$count\" > \"$STUB_STATE.finds\"\n\
             if [ \"$count\" = 2 ]; then echo planted > \"$PLANT_LINK\"; fi\n\
             exec \"$REAL_FIND\" \"$@\"\n",
        );
        let victim = root.join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::fs::write(root.join(VALID_SENTINEL), "").unwrap();
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg("victim=$1; shift; exec 3>>\"$victim\"; exec sh -c \"$@\"")
            .arg("fd3-wrapper")
            .arg(&victim)
            .arg(&script)
            .arg("sccache-wrapup")
            .arg(&archive)
            .arg(&cache)
            .arg(root.join(VALID_SENTINEL))
            .arg(root.join(NAMES_TMP))
            .env("PATH", stub_env_path(&bin))
            .env("STUB_LOG", root.join("sccache.log"))
            .env("STUB_STATE", root.join("stopped"))
            .env("REAL_FIND", &real_find)
            .env("PLANT_LINK", root.join("OTHER/_ccache.tar.tmp"))
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "planted archive tmp must refuse: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "keep",
            "tar wrote through the inherited fd3"
        );
        assert!(!archive.exists());
    }

    #[cfg(unix)]
    #[test]
    fn setup_stops_preexisting_server_and_sentinel_is_exclusive() {
        // A daemon left by an earlier build must be stopped
        // and verified gone before the cache is unpacked
        // under it; one that never exits refuses setup
        // before any unpack.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let bin = root.join("bin");
        write_stub(
            &bin,
            "sccache",
            "#!/bin/sh\necho \"$@\" >> \"$STUB_LOG\"\nexit 0\n",
        );
        write_stub(&bin, "sleep", "#!/bin/sh\nexit 0\n");
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        let plan = apply(plan(), &request).unwrap();
        let script = plan.build_steps()[0]
            .command
            .resolved_args(root.to_str().unwrap())
            .unwrap()[1]
            .clone();
        std::fs::create_dir_all(root.join(CACHE_DIR)).unwrap();
        write_archive(
            &root.join(STAGED_ARCHIVE),
            &[
                (
                    "./.build.ccache.type",
                    tar::EntryType::Regular,
                    b"sccache\n",
                ),
                ("cache/entry", tar::EntryType::Regular, b"data"),
            ],
        );
        let run_setup = |bin: &Path| {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .arg("sccache-setup")
                .arg(root.join(STAGED_ARCHIVE))
                .arg(root.join(CACHE_DIR))
                .arg(root.join(VALID_SENTINEL))
                .arg(root.join(NAMES_TMP))
                .env("PATH", stub_env_path(bin))
                .env("STUB_LOG", root.join("sccache.log"))
                .env("STUB_STATE", root.join("stopped"))
                .env("PLANT_LINK", root.join(VALID_SENTINEL))
                .env("PLANT_TARGET", root.join("victim"))
                .output()
                .unwrap()
        };
        let output = run_setup(&bin);
        assert!(!output.status.success());
        assert!(
            !root.join(CACHE_DIR).join("cache/entry").exists(),
            "archive unpacked under a running daemon"
        );
        assert!(!root.join(VALID_SENTINEL).exists());

        // With no server responding, setup proceeds; a
        // sentinel symlink planted between the scratch
        // removal and the sentinel write (the stub plants
        // it from the stats probe) refuses instead of
        // truncating its target.
        std::fs::write(root.join("victim"), "keep").unwrap();
        write_stub(
            &bin,
            "sccache",
            "#!/bin/sh\n\
             if [ \"$1\" = --stop-server ]; then\n\
               echo \"sccache: error: couldn't connect to server\" >&2; exit 2; fi\n\
             ln -s \"$PLANT_TARGET\" \"$PLANT_LINK\"\n\
             exit 0\n",
        );
        let output = run_setup(&bin);
        assert!(!output.status.success());
        assert_eq!(
            std::fs::read_to_string(root.join("victim")).unwrap(),
            "keep"
        );
        assert!(
            std::fs::symlink_metadata(root.join(VALID_SENTINEL)).is_err(),
            "failed setup leaves no sentinel"
        );
    }

    #[test]
    fn archive_validation_refuses_reserved_sentinel_and_names() {
        // The sentinel and names scratch live inside the cache
        // directory; a store archive carrying either name (file,
        // directory, or entries under it) could forge the
        // setup-valid proof or break wrapup, so it refuses.
        let dir = tempfile::tempdir().unwrap();
        for (index, reserved) in [
            (".buildcrab-valid", tar::EntryType::Regular),
            ("./.buildcrab-valid", tar::EntryType::Directory),
            (".buildcrab-valid/keep", tar::EntryType::Regular),
            (".buildcrab-valid.names", tar::EntryType::Regular),
            ("./.buildcrab-valid.names", tar::EntryType::Directory),
            (".buildcrab-valid.names/keep", tar::EntryType::Regular),
        ]
        .iter()
        .enumerate()
        {
            let path = dir.path().join(format!("reserved-{index}.tar"));
            write_archive(
                &path,
                &[
                    (
                        "./.build.ccache.type",
                        tar::EntryType::Regular,
                        b"sccache\n",
                    ),
                    (reserved.0, reserved.1, b"x"),
                    ("cache/entry", tar::EntryType::Regular, b"data"),
                ],
            );
            let error = validate_archive(&path).unwrap_err();
            assert!(
                error.to_string().contains("reserved"),
                "{reserved:?}: {error}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn setup_script_reserved_names_and_symlinked_parent() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let write_stub = |code: i32| {
            std::fs::write(
                bin.join("sccache"),
                format!(
                    "#!/bin/sh\nif [ \"$1\" = --stop-server ]; then echo \"sccache: error: couldn't connect to server\" >&2; exit 2; fi\nexit {code}\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(
                bin.join("sccache"),
                std::os::unix::fs::PermissionsExt::from_mode(0o755),
            )
            .unwrap();
        };
        write_stub(0);
        let request = request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap();
        let plan = apply(plan(), &request).unwrap();
        let args = plan.build_steps()[0]
            .command
            .resolved_args(dir.path().to_str().unwrap())
            .unwrap();
        // Run setup against a root layout: staged archive, cache
        // directory, sentinel and names inside it.
        let run = |root: &std::path::Path| {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&args[1])
                .arg("sccache-setup")
                .arg(root.join(STAGED_ARCHIVE))
                .arg(root.join(CACHE_DIR))
                .arg(root.join(VALID_SENTINEL))
                .arg(root.join(NAMES_TMP))
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        bin.display(),
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .output()
                .unwrap()
        };
        // Canonical base: tempdir ancestors may be symlinks
        // (macOS /var), which the component check refuses.
        let base = dir.path().canonicalize().unwrap();
        let layout = |name: &str, entries: &[(&str, tar::EntryType, &[u8])]| {
            let root = base.join(name);
            std::fs::create_dir_all(root.join(CACHE_DIR)).unwrap();
            if !entries.is_empty() {
                write_archive(&root.join(STAGED_ARCHIVE), entries);
            }
            root
        };
        // Archive-carried sentinel/names directories do not
        // survive setup: the sentinel setup writes is a plain
        // file and the names scratch is gone.
        let root = layout(
            "forged",
            &[
                (
                    "./.build.ccache.type",
                    tar::EntryType::Regular,
                    b"sccache\n",
                ),
                (".buildcrab-valid", tar::EntryType::Directory, b""),
                (".buildcrab-valid.names", tar::EntryType::Directory, b""),
                ("cache/entry", tar::EntryType::Regular, b"data"),
            ],
        );
        let output = run(&root);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(root.join(VALID_SENTINEL).is_file());
        assert!(!root.join(NAMES_TMP).exists());
        assert!(root.join(CACHE_DIR).join("cache/entry").is_file());
        // A post-unpack failure (wrong type marker, then a
        // failing sccache probe) leaves no packable sentinel,
        // even when the archive carried one.
        let root = layout(
            "wrong-type",
            &[
                ("./.build.ccache.type", tar::EntryType::Regular, b"ccache\n"),
                (".buildcrab-valid", tar::EntryType::Regular, b"forged"),
                ("cache/entry", tar::EntryType::Regular, b"data"),
            ],
        );
        assert!(!run(&root).status.success());
        assert!(std::fs::symlink_metadata(root.join(VALID_SENTINEL)).is_err());
        let root = layout(
            "probe-fails",
            &[
                (
                    "./.build.ccache.type",
                    tar::EntryType::Regular,
                    b"sccache\n",
                ),
                (".buildcrab-valid", tar::EntryType::Regular, b"forged"),
                ("cache/entry", tar::EntryType::Regular, b"data"),
            ],
        );
        write_stub(1);
        assert!(!run(&root).status.success());
        assert!(std::fs::symlink_metadata(root.join(VALID_SENTINEL)).is_err());
        write_stub(0);
        // A symlinked cache parent refuses before deleting
        // anything through it.
        let outside = base.join("outside");
        std::fs::create_dir_all(outside.join(".buildcrab-valid")).unwrap();
        std::fs::write(outside.join(".buildcrab-valid/keep"), "keep").unwrap();
        std::fs::write(outside.join(".buildcrab-valid.names"), "keep").unwrap();
        let root = base.join("linked");
        std::fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(CACHE_DIR)).unwrap();
        assert!(!run(&root).status.success());
        assert_eq!(
            std::fs::read_to_string(outside.join(".buildcrab-valid/keep")).unwrap(),
            "keep"
        );
        assert_eq!(
            std::fs::read_to_string(outside.join(".buildcrab-valid.names")).unwrap(),
            "keep"
        );
    }

    #[test]
    fn no_capability_leaves_plan_unchanged() {
        let plan = apply(plan(), &request()).unwrap();
        assert_eq!(plan.build_steps().len(), 1);
        assert!(plan.config_files().is_empty());
    }

    fn capable_request() -> BuildRequest {
        request()
            .with_required_capabilities(vec![CAPABILITY.into()])
            .unwrap()
    }

    fn root_layout() -> RootLayout {
        RootLayout::new(if cfg!(windows) {
            r"C:\build\root"
        } else {
            "/build/root"
        })
        .unwrap()
    }

    fn request_with_layout(layout: RootLayout) -> BuildRequest {
        BuildRequest::new(
            Some("rpm".into()),
            "demo.spec",
            "/sources",
            "x86_64",
            crate::contract::DistroConfig::new("openSUSE:Factory").unwrap(),
            layout,
        )
        .unwrap()
        .with_required_capabilities(vec![CAPABILITY.into()])
        .unwrap()
    }

    #[test]
    fn overlaps_is_componentwise_in_both_directions() {
        assert!(overlaps(Path::new(".sccache"), Path::new(".sccache")));
        assert!(overlaps(Path::new(".sccache/sub"), Path::new(".sccache")));
        assert!(overlaps(Path::new(".sccache"), Path::new(".sccache/sub")));
        assert!(!overlaps(Path::new(".sccache2"), Path::new(".sccache")));
        assert!(!overlaps(Path::new("etc/other"), Path::new(".sccache")));
    }

    #[test]
    fn staging_and_config_destinations_colliding_with_reserved_refuse() {
        // Ancestor of the profile script, descendant of the
        // cache directory, and the profile script itself all
        // alias reserved paths in one direction or the other.
        for destination in ["etc/profile.d", ".sccache/sub/file", PROFILE_PATH] {
            let plan = plan().with_staging(vec![StagingEntry {
                label: "input".into(),
                source: StagingSource::File("input".into()),
                destination: PathBuf::from(destination),
            }]);
            let error = apply(plan, &capable_request()).unwrap_err();
            assert!(
                error.to_string().contains("collides with reserved"),
                "{destination}: {error}"
            );
        }
        let config_plan = plan().with_config_files(vec![ConfigFile {
            path: PathBuf::from(".sccache/sub/config"),
            contents: "x".into(),
            mode: 0o644,
        }]);
        let error = apply(config_plan, &capable_request()).unwrap_err();
        assert!(
            error.to_string().contains("collides with reserved"),
            "{error}"
        );
        // A neighbouring destination stands.
        let neighbouring = plan().with_staging(vec![StagingEntry {
            label: "input".into(),
            source: StagingSource::File("input".into()),
            destination: PathBuf::from("etc/other/file"),
        }]);
        apply(neighbouring, &capable_request()).unwrap();
    }

    #[test]
    fn sources_overlapping_other_refuses() {
        // Sources inside the other directory, and sources as
        // its ancestor, both overlap it. (Exact equality is
        // already refused by layout validation.)
        for layout in [
            root_layout().with_sources("OTHER/sub").unwrap(),
            root_layout()
                .with_other("out/cache")
                .unwrap()
                .with_sources("out")
                .unwrap(),
        ] {
            let error = apply(plan(), &request_with_layout(layout)).unwrap_err();
            assert!(
                error.to_string().contains("overlaps other directory"),
                "{error}"
            );
        }
    }

    #[test]
    fn artifact_spec_matching_cache_content_refuses() {
        // The pattern matches inside the cache directory
        // without matching the directory name itself.
        let plan =
            plan().with_artifact_specs(vec![ArtifactSpec::new("rpm", ".sccache/*.tar").unwrap()]);
        let error = apply(plan, &capable_request()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("can match sccache cache content"),
            "{error}"
        );
    }

    #[test]
    fn archive_artifact_spec_is_reserved_only_when_creating() {
        // Without create-archive the archive and its pack tmp
        // are not reserved against artifact specs; with it
        // both refuse. Other reserved paths refuse either way.
        for pattern in ["OTHER/_ccache.tar", "OTHER/_ccache.tar.tmp"] {
            let spec_plan =
                || plan().with_artifact_specs(vec![ArtifactSpec::new("rpm", pattern).unwrap()]);
            apply(spec_plan(), &capable_request()).unwrap();
            let creating = capable_request().with_sccache_create_archive(true);
            let error = apply(spec_plan(), &creating).unwrap_err();
            assert!(
                error.to_string().contains("also matches reserved"),
                "{pattern}: {error}"
            );
        }
        let plan =
            plan().with_artifact_specs(vec![ArtifactSpec::new("rpm", PROFILE_PATH).unwrap()]);
        let error = apply(plan, &capable_request()).unwrap_err();
        assert!(
            error.to_string().contains("also matches reserved"),
            "{error}"
        );
    }

    #[test]
    fn other_directory_at_cache_directory_refuses() {
        // Only the created archive inside the other directory
        // is exempt from the directory collision check; the
        // other directory naming the cache directory refuses.
        let layout = root_layout().with_other(CACHE_DIR).unwrap();
        let error = apply(plan(), &request_with_layout(layout)).unwrap_err();
        assert!(
            error.to_string().contains("collides with reserved"),
            "{error}"
        );
    }

    #[test]
    fn same_value_step_env_is_kept() {
        let plan = BuildPlan::new(plan().declaration().clone(), ExecutionMode::EngineRoot)
            .with_build_steps(vec![
                Step::build("rpmbuild", BuildCommand::new("rpmbuild", vec![]).unwrap())
                    .with_env(env(&capable_request()).unwrap()),
            ])
            .with_artifact_specs(plan().artifact_specs().to_vec());
        let plan = apply(plan, &capable_request()).unwrap();
        let build = &plan.build_steps()[1];
        assert_eq!(build.env["CC"].resolve(""), "sccache cc");
        assert_eq!(build.env["SCCACHE_DIR"].resolve(""), "/.sccache");
    }

    #[test]
    fn existing_cache_directory_is_not_duplicated() {
        let plan = plan().with_directories(vec![PathBuf::from(CACHE_DIR)]);
        let plan = apply(plan, &capable_request()).unwrap();
        assert_eq!(
            plan.directories()
                .iter()
                .filter(|dir| *dir == Path::new(CACHE_DIR))
                .count(),
            1
        );
    }

    #[test]
    fn archive_validation_sparse_spellings_refuse() {
        let dir = tempfile::tempdir().unwrap();
        let gnu = dir.path().join("gnu-sparse.tar");
        write_archive(&gnu, &[("a", tar::EntryType::GNUSparse, b"x")]);
        let error = validate_archive(&gnu).unwrap_err();
        assert!(error.to_string().contains("sparse"), "{error}");

        // The pax spelling on a plain regular entry.
        let record = {
            let body = "GNU.sparse.major=1\n";
            let mut len = body.len() + 2;
            loop {
                let text = format!("{len} {body}");
                if text.len() == len {
                    break text;
                }
                len = text.len();
            }
        };
        let mut bytes = Vec::new();
        let mut pax = tar::Header::new_ustar();
        pax.set_entry_type(tar::EntryType::XHeader);
        pax.set_size(record.len() as u64);
        pax.set_mode(0o644);
        pax.set_path("pax").unwrap();
        pax.set_cksum();
        bytes.extend_from_slice(pax.as_bytes());
        bytes.extend_from_slice(record.as_bytes());
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(1);
        header.set_mode(0o644);
        header.set_path("a").unwrap();
        header.set_cksum();
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(b"x");
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        bytes.resize(bytes.len() + 1024, 0);
        let pax_path = dir.path().join("pax-sparse.tar");
        std::fs::write(&pax_path, bytes).unwrap();
        let error = validate_archive(&pax_path).unwrap_err();
        assert!(error.to_string().contains("sparse"), "{error}");
    }

    #[test]
    fn archive_validation_malformed_pax_refuses() {
        // A pax record whose length prefix does not parse
        // cannot be judged: system tar may read sparse or
        // path records the Rust judge skipped, so the
        // archive refuses instead of validating as plain.
        let dir = tempfile::tempdir().unwrap();
        let record = "99 GNU.sparse.major=1\n";
        let mut bytes = Vec::new();
        let mut pax = tar::Header::new_ustar();
        pax.set_entry_type(tar::EntryType::XHeader);
        pax.set_size(record.len() as u64);
        pax.set_mode(0o644);
        pax.set_path("pax").unwrap();
        pax.set_cksum();
        bytes.extend_from_slice(pax.as_bytes());
        bytes.extend_from_slice(record.as_bytes());
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(1);
        header.set_mode(0o644);
        header.set_path("a").unwrap();
        header.set_cksum();
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(b"x");
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        bytes.resize(bytes.len() + 1024, 0);
        let path = dir.path().join("malformed-pax.tar");
        std::fs::write(&path, bytes).unwrap();
        let error = validate_archive(&path).unwrap_err();
        assert!(
            error.to_string().contains("malformed pax record"),
            "{error}"
        );
    }

    #[test]
    fn archive_validation_file_naming_a_directory_refuses() {
        let dir = tempfile::tempdir().unwrap();
        for (index, name) in ["a/", "a/.", "."].iter().enumerate() {
            let path = dir.path().join(format!("file-dir-{index}.tar"));
            write_archive(&path, &[(name, tar::EntryType::Regular, b"x")]);
            let error = validate_archive(&path).unwrap_err();
            assert!(
                error.to_string().contains("file naming a directory"),
                "{name}: {error}"
            );
        }
        // The same name as a directory is ordinary tar shape.
        let path = dir.path().join("dir.tar");
        write_archive(
            &path,
            &[
                ("a/", tar::EntryType::Directory, b""),
                ("a/b", tar::EntryType::Regular, b"x"),
            ],
        );
        validate_archive(&path).unwrap();
    }

    #[test]
    fn archive_validation_component_of_exactly_255_bytes_validates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component-255.tar");
        let file = std::fs::File::create(&path).unwrap();
        let mut builder = tar::Builder::new(file);
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(1);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, "a".repeat(255), &b"x"[..])
            .unwrap();
        builder.finish().unwrap();
        validate_archive(&path).unwrap();
    }

    #[test]
    fn archive_validation_entry_bytes_bound() {
        let dir = tempfile::tempdir().unwrap();
        // A multi-megabyte entry is ordinary cache content,
        // far under the entry-byte bound.
        let path = dir.path().join("large-entry.tar");
        let data = vec![0u8; 8 * 1024 * 1024];
        write_archive(&path, &[("a", tar::EntryType::Regular, &data)]);
        validate_archive(&path).unwrap();

        // A header declaring exactly the bound is not over
        // it: the truncated body then refuses on read, not
        // on the bound. One byte over refuses on the bound
        // before any body is read.
        for (size, bound) in [
            (1536 * 1024 * 1024u64, false),
            (1536 * 1024 * 1024 + 1, true),
        ] {
            let path = dir.path().join(format!("declared-{size}.tar"));
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(size);
            header.set_mode(0o644);
            header.set_path("a").unwrap();
            header.set_cksum();
            std::fs::write(&path, header.as_bytes()).unwrap();
            let error = validate_archive(&path).unwrap_err();
            assert_eq!(
                error.to_string().contains("entries total over"),
                bound,
                "{size}: {error}"
            );
        }
    }

    #[test]
    fn archive_validation_archive_bytes_bound() {
        // Sparse files: the size check reads metadata only,
        // and an all-zero body is an empty tar, so exactly
        // the bound refuses as empty while one byte over
        // refuses on the bound.
        let dir = tempfile::tempdir().unwrap();
        for (size, bound) in [
            (8 * 1024 * 1024 * 1024u64, false),
            (8 * 1024 * 1024 * 1024 + 1, true),
        ] {
            let path = dir.path().join(format!("archive-{size}.tar"));
            let file = std::fs::File::create(&path).unwrap();
            file.set_len(size).unwrap();
            drop(file);
            let error = validate_archive(&path).unwrap_err();
            assert_eq!(
                error.to_string().contains("over the"),
                bound,
                "{size}: {error}"
            );
            if !bound {
                assert!(error.to_string().contains("empty"), "{error}");
            }
        }
    }

    #[test]
    fn archive_entry_count_bound_is_exact() {
        assert_eq!(MAX_ENTRIES, 2_000_016);
        assert!(!entry_count_over_bound(0));
        assert!(!entry_count_over_bound(MAX_ENTRIES));
        assert!(entry_count_over_bound(MAX_ENTRIES + 1));
    }
}
