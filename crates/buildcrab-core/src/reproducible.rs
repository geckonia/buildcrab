//! Reproducible-build core surface: canonical environment,
//! `SOURCE_DATE_EPOCH` derivation, and the hash manifest.
//!
//! Hash-exact means identical declared inputs produce
//! byte-identical unsigned artifacts across a rerun under a
//! perturbed outer environment, compared with zero normalization.
//! This module is the shared core every backend profile consumes;
//! it carries no distro assumptions and changes no claimed entry.
//! See `docs/reproducible-builds.md` for the full bound.
//!
//! The bound is canonical identity plus detection: ambient values
//! are faked or scrubbed here, and an escape the chosen
//! perturbations trigger in the compared outputs (a recipe
//! embedding wall time, randomness, or a fresh UUID into
//! payload content) is caught by the perturbed-rerun manifest
//! comparison, never normalized away; a clean rerun does not
//! establish that every escape would be detected. Cryptographic
//! randomness is never faked; it goes through the escape hatch
//! stamped into the manifest.

use std::collections::BTreeMap;

use serde::Serialize;
use sha2::{Digest, Sha256};

/// Repro manifest format version emitted by
/// [`ReproManifest::to_json`].
pub const REPRO_MANIFEST_VERSION: u32 = 1;

/// Canonical UTS hostname inside the build root.
pub const CANONICAL_HOSTNAME: &str = "reproducible";
/// Canonical build user name.
pub const CANONICAL_USER: &str = "abuild";
/// Canonical build uid.
pub const CANONICAL_UID: u32 = 1000;
/// Canonical build gid.
pub const CANONICAL_GID: u32 = 1000;
/// Canonical `HOME` inside the build root.
pub const CANONICAL_HOME: &str = "/home/abuild";
/// Canonical build directory inside the build root.
pub const CANONICAL_BUILD_PATH: &str = "/home/abuild/build";
/// Canonical umask for build steps.
pub const CANONICAL_UMASK: u32 = 0o022;
/// Fixed `SOURCE_DATE_EPOCH` fallback when no declared input
/// carries a source time: 1980-01-01T00:00:00Z.
pub const FALLBACK_SOURCE_DATE_EPOCH: u64 = 315_532_800;
/// Plausibility ceiling for a source date epoch:
/// 2100-01-01T00:00:00Z, matching the request contract.
pub const MAX_SOURCE_DATE_EPOCH: u64 = 4_102_444_800;

/// Refuse a JSON document carrying a duplicate object
/// key at any depth: canonical rendering would
/// silently collapse the pair to whichever value the
/// parser kept last, publishing a document the writer
/// did not declare. The scan judges keys only;
/// malformed JSON stands for the parser to refuse.
pub fn judge_duplicate_json_keys(bytes: &[u8], label: &str) -> Result<(), String> {
    struct Scan<'a> {
        bytes: &'a [u8],
        at: usize,
    }
    impl Scan<'_> {
        fn ws(&mut self) {
            while self
                .bytes
                .get(self.at)
                .is_some_and(|byte| byte.is_ascii_whitespace())
            {
                self.at += 1;
            }
        }
        fn peek(&mut self) -> Option<u8> {
            self.ws();
            self.bytes.get(self.at).copied()
        }
        fn string(&mut self) -> Option<String> {
            if self.peek()? != b'"' {
                return None;
            }
            self.at += 1;
            let mut out = String::new();
            loop {
                let byte = *self.bytes.get(self.at)?;
                self.at += 1;
                match byte {
                    b'"' => return Some(out),
                    b'\\' => {
                        let esc = *self.bytes.get(self.at)?;
                        self.at += 1;
                        match esc {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\u{8}'),
                            b'f' => out.push('\u{c}'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                let hex = |scan: &mut Scan<'_>| -> Option<u32> {
                                    let text = scan.bytes.get(scan.at..scan.at + 4)?;
                                    let value =
                                        u32::from_str_radix(std::str::from_utf8(text).ok()?, 16)
                                            .ok()?;
                                    scan.at += 4;
                                    Some(value)
                                };
                                let mut unit = hex(self)?;
                                if (0xd800..0xdc00).contains(&unit)
                                    && self.bytes.get(self.at..self.at + 2) == Some(b"\\u")
                                {
                                    self.at += 2;
                                    let low = hex(self)?;
                                    if (0xdc00..0xe000).contains(&low) {
                                        unit = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                                    }
                                }
                                out.push(char::from_u32(unit).unwrap_or('\u{fffd}'));
                            }
                            _ => return None,
                        }
                    }
                    _ => {
                        // Copy one UTF-8 scalar whole.
                        let start = self.at - 1;
                        let mut end = self.at;
                        while end < self.bytes.len()
                            && std::str::from_utf8(&self.bytes[start..end]).is_err()
                        {
                            end += 1;
                        }
                        out.push_str(std::str::from_utf8(&self.bytes[start..end]).ok()?);
                        self.at = end;
                    }
                }
            }
        }
        fn value(&mut self, depth: usize, label: &str) -> Result<bool, String> {
            if depth > 256 {
                return Ok(false);
            }
            match self.peek() {
                Some(b'{') => {
                    self.at += 1;
                    let mut keys = std::collections::BTreeSet::new();
                    if self.peek() == Some(b'}') {
                        self.at += 1;
                        return Ok(true);
                    }
                    loop {
                        let Some(key) = self.string() else {
                            return Ok(false);
                        };
                        if keys.contains(&key) {
                            return Err(format!(
                                "{label}: duplicate json key {key:?}; refusing \
                                 instead of collapsing it in canonical rendering"
                            ));
                        }
                        keys.insert(key);
                        if self.peek() != Some(b':') {
                            return Ok(false);
                        }
                        self.at += 1;
                        if !self.value(depth + 1, label)? {
                            return Ok(false);
                        }
                        match self.peek() {
                            Some(b',') => self.at += 1,
                            Some(b'}') => {
                                self.at += 1;
                                return Ok(true);
                            }
                            _ => return Ok(false),
                        }
                    }
                }
                Some(b'[') => {
                    self.at += 1;
                    if self.peek() == Some(b']') {
                        self.at += 1;
                        return Ok(true);
                    }
                    loop {
                        if !self.value(depth + 1, label)? {
                            return Ok(false);
                        }
                        match self.peek() {
                            Some(b',') => self.at += 1,
                            Some(b']') => {
                                self.at += 1;
                                return Ok(true);
                            }
                            _ => return Ok(false),
                        }
                    }
                }
                Some(b'"') => Ok(self.string().is_some()),
                Some(_) => {
                    let start = self.at;
                    while self.bytes.get(self.at).is_some_and(|byte| {
                        !byte.is_ascii_whitespace() && !matches!(byte, b',' | b'}' | b']')
                    }) {
                        self.at += 1;
                    }
                    Ok(self.at > start)
                }
                None => Ok(false),
            }
        }
    }
    let mut scan = Scan { bytes, at: 0 };
    scan.value(0, label)?;
    Ok(())
}

/// Where a derived `SOURCE_DATE_EPOCH` came from. Recorded in
/// the manifest so a hash comparison stays auditable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SdeSource {
    /// Latest changelog entry epoch, parsed by the caller from
    /// the declared source tree.
    Changelog,
    /// Source-control commit time of the declared revision.
    ScmCommit,
    /// Epoch declared directly by the caller.
    Declared,
    /// No declared source time; the fixed fallback.
    FixedFallback,
}

/// Declared inputs a `SOURCE_DATE_EPOCH` derives from. Every
/// field is a declared input; wall clock and checkout mtimes
/// are not inputs and never enter here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SdeInputs {
    /// Latest changelog entry epoch, when the source carries a
    /// changelog.
    pub changelog_epoch: Option<u64>,
    /// Commit time of the declared source revision, when known.
    pub scm_commit_epoch: Option<u64>,
    /// Epoch declared directly by the caller, when given.
    pub declared_epoch: Option<u64>,
    /// Build counter added to the source epoch, when the
    /// backend profile counts rebuilds into the epoch. The
    /// counter is a declared input: identical inputs including
    /// the counter are hash-exact, a counter increment produces
    /// a new epoch by design.
    pub build_counter: Option<u64>,
}

/// A derived `SOURCE_DATE_EPOCH` with its derivation record.
/// Constructed only by [`derive_source_date_epoch`], so the
/// record a manifest stamps cannot be forged by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DerivedSde {
    /// The epoch exported into the build environment.
    epoch: u64,
    /// Which declared input the epoch came from.
    source: SdeSource,
    /// Build counter added to the source epoch, when the
    /// profile counts rebuilds into the epoch.
    #[serde(skip_serializing_if = "Option::is_none")]
    build_counter: Option<u64>,
}

impl DerivedSde {
    /// The epoch exported into the build environment.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Which declared input the epoch came from.
    pub fn source(&self) -> SdeSource {
        self.source
    }

    /// Build counter added to the source epoch, when the
    /// profile counts rebuilds into the epoch.
    pub fn build_counter(&self) -> Option<u64> {
        self.build_counter
    }
}

/// Why a reproducible-build value refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReproError {
    /// A declared epoch is past the plausibility ceiling.
    /// Zero is a real epoch and validates as-is.
    ImplausibleEpoch { field: &'static str, epoch: u64 },
    /// Declared inputs disagree on the source epoch.
    /// Disagreement is an error, not a coin flip.
    EpochDisagreement {
        changelog_epoch: Option<u64>,
        scm_commit_epoch: Option<u64>,
        declared_epoch: Option<u64>,
    },
    /// The derived epoch is in the future at derivation time.
    FutureEpoch { epoch: u64, now_epoch: u64 },
    /// Adding the build counter overflowed the epoch.
    CounterOverflow { epoch: u64, build_counter: u64 },
    /// A manifest field is invalid.
    InvalidManifest { field: &'static str, reason: String },
    /// A backend profile value would break reproducibility
    /// and cannot be pinned to the profile.
    ProfileOverride { field: &'static str, reason: String },
    /// Two manifests differ; the first differing artifact path
    /// in bytewise order, or `None` when only profile fields
    /// differ.
    ManifestMismatch { first_differing: Option<String> },
}

impl std::fmt::Display for ReproError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReproError::ImplausibleEpoch { field, epoch } => {
                write!(
                    f,
                    "{field} epoch {epoch} is not a plausible source date epoch"
                )
            }
            ReproError::EpochDisagreement {
                changelog_epoch,
                scm_commit_epoch,
                declared_epoch,
            } => write!(
                f,
                "declared source epochs disagree (changelog {changelog_epoch:?}, \
                 scm commit {scm_commit_epoch:?}, declared {declared_epoch:?}); refusing"
            ),
            ReproError::FutureEpoch { epoch, now_epoch } => write!(
                f,
                "derived SOURCE_DATE_EPOCH {epoch} is in the future at {now_epoch}; refusing"
            ),
            ReproError::CounterOverflow {
                epoch,
                build_counter,
            } => write!(
                f,
                "build counter {build_counter} overflows SOURCE_DATE_EPOCH {epoch}; refusing"
            ),
            ReproError::InvalidManifest { field, reason } => {
                write!(f, "invalid repro manifest {field}: {reason}")
            }
            ReproError::ProfileOverride { field, reason } => {
                write!(f, "reproducible profile {field}: {reason}")
            }
            ReproError::ManifestMismatch { first_differing } => match first_differing {
                Some(path) => write!(f, "repro manifests differ at artifact {path:?}"),
                None => write!(f, "repro manifests differ in profile fields"),
            },
        }
    }
}

impl std::error::Error for ReproError {}

fn plausible(field: &'static str, epoch: u64) -> Result<u64, ReproError> {
    // Zero is a real epoch and validates as-is; only
    // past the plausible ceiling refuses.
    if epoch > MAX_SOURCE_DATE_EPOCH {
        return Err(ReproError::ImplausibleEpoch { field, epoch });
    }
    Ok(epoch)
}

/// Derive the one `SOURCE_DATE_EPOCH` for a build from declared
/// inputs only. Precedence is changelog, then source-control
/// commit, then a directly declared epoch, then the fixed
/// fallback; present inputs that disagree refuse. The build
/// counter, when the profile carries one, is added to the
/// source epoch. A derived epoch in the future at `now_epoch`
/// refuses. `now_epoch` is a bound for the future check only;
/// it never becomes the epoch.
pub fn derive_source_date_epoch(
    inputs: &SdeInputs,
    now_epoch: u64,
) -> Result<DerivedSde, ReproError> {
    let changelog = inputs
        .changelog_epoch
        .map(|epoch| plausible("changelog", epoch))
        .transpose()?;
    let scm = inputs
        .scm_commit_epoch
        .map(|epoch| plausible("scm_commit", epoch))
        .transpose()?;
    let declared = inputs
        .declared_epoch
        .map(|epoch| plausible("declared", epoch))
        .transpose()?;
    let present: Vec<u64> = [changelog, scm, declared].into_iter().flatten().collect();
    if present.windows(2).any(|pair| pair[0] != pair[1]) {
        return Err(ReproError::EpochDisagreement {
            changelog_epoch: changelog,
            scm_commit_epoch: scm,
            declared_epoch: declared,
        });
    }
    let (base, source) = if let Some(epoch) = changelog {
        (epoch, SdeSource::Changelog)
    } else if let Some(epoch) = scm {
        (epoch, SdeSource::ScmCommit)
    } else if let Some(epoch) = declared {
        (epoch, SdeSource::Declared)
    } else {
        (FALLBACK_SOURCE_DATE_EPOCH, SdeSource::FixedFallback)
    };
    let epoch = match inputs.build_counter {
        Some(counter) => base
            .checked_add(counter)
            .ok_or(ReproError::CounterOverflow {
                epoch: base,
                build_counter: counter,
            })?,
        None => base,
    };
    plausible("derived", epoch)?;
    if epoch > now_epoch {
        return Err(ReproError::FutureEpoch { epoch, now_epoch });
    }
    Ok(DerivedSde {
        epoch,
        source,
        build_counter: inputs.build_counter,
    })
}

/// The canonical build environment for one derived epoch: fixed
/// identity, locale, timezone, and hash seeds, so ambient host
/// values have nothing to leak through. Bytewise sorting under
/// `C.UTF-8` is part of the profile.
pub fn canonical_environment(sde: &DerivedSde) -> BTreeMap<String, String> {
    [
        ("SOURCE_DATE_EPOCH", sde.epoch().to_string()),
        ("TZ", "UTC".to_owned()),
        ("LC_ALL", "C.UTF-8".to_owned()),
        ("LANG", "C.UTF-8".to_owned()),
        ("HOME", CANONICAL_HOME.to_owned()),
        ("USER", CANONICAL_USER.to_owned()),
        ("LOGNAME", CANONICAL_USER.to_owned()),
        ("HOSTNAME", CANONICAL_HOSTNAME.to_owned()),
        ("HOST", CANONICAL_HOSTNAME.to_owned()),
        ("TMPDIR", "/tmp".to_owned()),
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
        ),
        ("PYTHONHASHSEED", "0".to_owned()),
        ("PYTHONDONTWRITEBYTECODE", "1".to_owned()),
        ("PERL_HASH_SEED", "0".to_owned()),
        ("PERL_PERTURB_KEYS", "0".to_owned()),
        ("ZERO_AR_DATE", "1".to_owned()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}

/// Canonical build-step environment for a declared epoch:
/// the subset of [`canonical_environment`] a backend stamps
/// onto its build steps. Identity and path variables
/// (`HOME`, `USER`, `PATH`, `TMPDIR`) stay executor-owned:
/// the root layout decides them, and overriding them here
/// would break the staged macro and tool lookup the executor
/// set up. Everything ambient a recipe commonly captures --
/// timezone, locale, hostname, hash seeds -- is fixed, and
/// the epoch is the declared one, never wall clock.
pub fn canonical_build_environment(epoch: u64) -> Result<BTreeMap<String, String>, ReproError> {
    plausible("declared", epoch)?;
    let mut env = canonical_build_environment_without_epoch();
    env.insert("SOURCE_DATE_EPOCH".to_owned(), epoch.to_string());
    Ok(env)
}

/// The canonical build environment minus the epoch: every
/// remaining value is epoch-independent, so the profile
/// that derives its epoch inside the build root carries
/// exactly this map.
fn canonical_build_environment_without_epoch() -> BTreeMap<String, String> {
    [
        ("TZ", "UTC".to_owned()),
        ("LC_ALL", "C.UTF-8".to_owned()),
        ("LANG", "C.UTF-8".to_owned()),
        ("HOSTNAME", CANONICAL_HOSTNAME.to_owned()),
        ("HOST", CANONICAL_HOSTNAME.to_owned()),
        ("PYTHONHASHSEED", "0".to_owned()),
        ("PYTHONDONTWRITEBYTECODE", "1".to_owned()),
        ("PERL_HASH_SEED", "0".to_owned()),
        ("PERL_PERTURB_KEYS", "0".to_owned()),
        ("ZERO_AR_DATE", "1".to_owned()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}

/// The rpm reproducible profile macros the engine sets
/// itself when an epoch is declared, instead of trusting
/// project configuration to carry them. Both mtime-clamp
/// spellings travel for compatibility across rpm versions.
/// Debuginfo macros are not here: they come from distro
/// configuration, never invented.
pub const RPM_PROFILE_MACROS: &[(&str, &str)] = &[
    ("want_reproducible_builds", "1"),
    ("source_date_epoch_from_changelog", "Y"),
    ("clamp_mtime_to_source_date_epoch", "Y"),
    ("build_mtime_policy", "clamp_to_source_date_epoch"),
    ("use_source_date_epoch_as_buildtime", "Y"),
    ("_buildhost", CANONICAL_HOSTNAME),
];

/// Whether a distro, caller, or recipe value for the rpm
/// profile macro `name` already carries the profile
/// semantics, so it passes judgement instead of refusing as
/// a non-profile value. The canonical value always passes.
/// The boolean profile macros also pass in any rpm-true
/// spelling (`Y`/`yes` in any case, or a nonzero number
/// rpm reads as true): openSUSE configuration spells them
/// `Y`, Fedora-style configuration `1`, and rpm reads both
/// as true, while `true`/`on` read as false and refuse.
/// rpm parses numbers base 0, so a leading zero makes the
/// value octal: `01` reads as true, but `08`/`09`/`018`
/// carry trailing non-octal digits, read as false, and
/// refuse. `build_mtime_policy`
/// also passes as `clamp_to_buildtime`, the stock openSUSE
/// value: it clamps file mtimes to the package build time,
/// and the profile forces that build time to the declared
/// epoch (`use_source_date_epoch_as_buildtime` plus the
/// pinned `source_date_epoch`, with a manual `_buildtime`
/// override judged against the epoch), so both policies
/// clamp to the same threshold. `_buildhost` has no
/// equivalent spelling and passes only exact. Anything else
/// refuses: a deliberate opt-out is never silently
/// overridden, and an exotic spelling is never guessed at.
pub fn rpm_profile_macro_value_accepted(name: &str, value: &str) -> bool {
    let Some((_, canonical)) = RPM_PROFILE_MACROS
        .iter()
        .find(|(macro_name, _)| *macro_name == name)
    else {
        return false;
    };
    let value = value.trim_ascii();
    if value == *canonical {
        return true;
    }
    match name {
        "want_reproducible_builds"
        | "source_date_epoch_from_changelog"
        | "clamp_mtime_to_source_date_epoch"
        | "use_source_date_epoch_as_buildtime" => rpm_boolean_true(value),
        "build_mtime_policy" => value == "clamp_to_buildtime",
        _ => false,
    }
}

/// Whether `value` is an rpm-true boolean spelling: `y` or
/// `yes` in any case, or a nonzero number rpm reads as
/// true. rpm parses numbers base 0 with trailing
/// characters reading as false, so a leading zero makes
/// the value octal: `01` is true, while `08`/`09`/`018`
/// are false. The plausible spellings only; a signed,
/// suffixed, or otherwise exotic value is not guessed at.
fn rpm_boolean_true(value: &str) -> bool {
    if value.eq_ignore_ascii_case("y") || value.eq_ignore_ascii_case("yes") {
        return true;
    }
    let bytes = value.as_bytes();
    match bytes.first() {
        // Decimal: a nonzero leading digit, digits only.
        Some(b'1'..=b'9') => bytes.iter().all(u8::is_ascii_digit),
        // Octal: a leading zero, octal digits only, and a
        // nonzero digit among them.
        Some(b'0') => {
            bytes.iter().all(|b| matches!(b, b'0'..=b'7')) && bytes.iter().any(|b| *b != b'0')
        }
        _ => false,
    }
}

/// Threading of an rpm payload compression value, in the
/// modelled `w<level>[T<threads>].<type>` form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadThreads {
    /// No thread flag: single-threaded compression.
    Unthreaded,
    /// A fixed thread count in the value itself. The
    /// count is a deterministic input: threaded xz/zstd
    /// output depends on the thread count, and a count
    /// pinned by the value does not depend on the host
    /// CPU count.
    Fixed(u32),
    /// `T0`: the compressor picks the host CPU count, so
    /// the output depends on ambient host state.
    Automatic,
    /// A threaded shape outside the modelled form.
    Unmodelled,
}

/// Judge the threading of a payload compression value. A
/// value with no thread flag is unthreaded for rpmbuild
/// to judge; a threaded shape outside the modelled form
/// is unmodelled rather than passed.
pub fn payload_threads(value: &str) -> PayloadThreads {
    if let Some((head, kind)) = value.split_once('.')
        && !kind.is_empty()
        && kind.chars().all(|c| c.is_ascii_alphanumeric())
        && let Some(rest) = head.strip_prefix('w')
    {
        let (level, threads) = match rest.split_once('T') {
            Some((level, threads)) => (level, Some(threads)),
            None => (rest, None),
        };
        if !level.is_empty() && level.chars().all(|c| c.is_ascii_digit()) {
            return match threads {
                None => PayloadThreads::Unthreaded,
                Some(threads) => match threads.parse::<u32>() {
                    Ok(0) => PayloadThreads::Automatic,
                    Ok(count) => PayloadThreads::Fixed(count),
                    Err(_) => PayloadThreads::Unmodelled,
                },
            };
        }
    }
    let threaded = value.char_indices().any(|(index, c)| {
        c == 'T'
            && value[index + c.len_utf8()..]
                .chars()
                .next()
                .is_some_and(|next| next.is_ascii_digit())
    });
    if threaded {
        PayloadThreads::Unmodelled
    } else {
        PayloadThreads::Unthreaded
    }
}

/// Pin an rpm payload compression value to a fixed thread
/// count by stripping its thread flag: threaded xz/zstd
/// output depends on the thread count, so `w19T8.zstdio`
/// becomes `w19.zstdio` at the same type and level. A value
/// with no thread flag passes unchanged for rpmbuild to
/// judge; a threaded shape outside the modelled form
/// refuses rather than passing a thread count the profile
/// cannot pin.
pub fn strip_payload_threads(value: &str) -> Result<String, ReproError> {
    match payload_threads(value) {
        PayloadThreads::Unthreaded => Ok(value.to_owned()),
        PayloadThreads::Fixed(_) | PayloadThreads::Automatic => {
            let (head, kind) = value.split_once('.').unwrap_or((value, ""));
            let level = head
                .strip_prefix('w')
                .and_then(|rest| rest.split_once('T'))
                .map(|(level, _)| level)
                .unwrap_or("");
            Ok(format!("w{level}.{kind}"))
        }
        PayloadThreads::Unmodelled => Err(profile_override(
            "payload_compression",
            "threaded payload compression cannot be pinned",
        )),
    }
}

fn profile_override(field: &'static str, reason: &str) -> ReproError {
    ReproError::ProfileOverride {
        field,
        reason: reason.to_owned(),
    }
}

/// The deb reproducible profile environment for a declared
/// epoch: the canonical build environment plus the
/// dpkg-buildflags reproducible area asserted on
/// (`timeless`, `fixfilepath`, `fixdebugpath` are default-on;
/// naming them keeps a maintainer-options override from
/// silently turning them off) and the dpkg-deb compressor
/// thread count pinned to one, so `.deb` bytes do not depend
/// on the CPU count.
pub fn deb_profile_environment(epoch: u64) -> Result<BTreeMap<String, String>, ReproError> {
    let mut env = canonical_build_environment(epoch)?;
    deb_profile_options(&mut env);
    Ok(env)
}

/// The deb reproducible profile environment when the epoch
/// derives from the source `debian/changelog` latest entry
/// inside the build root, where the final changelog form
/// (control tree, overlay, generated, or archive-carried)
/// is readable by dpkg's own parser: every profile value
/// except `SOURCE_DATE_EPOCH`, which the step derives and
/// exports before building. The profile arms either way; a
/// deb source always carries a changelog, so no epoch-less
/// deb build invents or omits one.
pub fn deb_changelog_profile_environment() -> BTreeMap<String, String> {
    let mut env = canonical_build_environment_without_epoch();
    deb_profile_options(&mut env);
    env
}

fn deb_profile_options(env: &mut BTreeMap<String, String>) {
    env.insert(
        "DEB_BUILD_MAINT_OPTIONS".to_owned(),
        "reproducible=+timeless,+fixfilepath,+fixdebugpath".to_owned(),
    );
    env.insert("DPKG_DEB_THREADS_MAX".to_owned(), "1".to_owned());
}

/// The docker reproducible profile environment for a
/// declared epoch: the canonical build environment plus
/// the Go scheduler pinned to one processor. Podman,
/// buildah, and the containers/image compression writers
/// are Go programs whose layer compression concurrency
/// follows `GOMAXPROCS`, and podman spells no compression
/// thread option, so the environment is the only pin;
/// without it archive bytes can follow the host CPU
/// count. The backend stamps the same map into the
/// recipe `RUN` environment through podman `--env`
/// (the carrier that reaches `RUN` and expansion over
/// base `ENV` and `ARG` defaults), judges declared
/// carriers naming these keys against it, drops
/// `SOURCE_DATE_EPOCH` from the build step environment
/// podman refuses beside `--timestamp`, and retars the
/// OCI archive wrapper whose member mtimes the push
/// stamps with wall time; the docker-archive save
/// already zeroes member mtimes.
pub fn docker_profile_environment(epoch: u64) -> Result<BTreeMap<String, String>, ReproError> {
    let mut env = canonical_build_environment(epoch)?;
    env.insert("GOMAXPROCS".to_owned(), "1".to_owned());
    Ok(env)
}

/// The canonical packager identity stamped by the writer-owned
/// profiles (arch `PACKAGER`, apk `PACKAGER`): a declared
/// identity, never the worker hostname or the ambient user.
pub const CANONICAL_PACKAGER: &str = "buildcrab <abuild@buildcrab>";

/// The apk reproducible profile environment for a declared
/// epoch: the canonical build environment plus the fixed
/// packager identity. `abuild` derives `.PKGINFO` builddate
/// and payload timestamps from `SOURCE_DATE_EPOCH` when it is
/// set (a declared epoch wins over its git-commit and
/// `APKBUILD`-mtime derivations) and stamps `packager` from
/// `PACKAGER`, defaulting to `Unknown` only when neither the
/// environment nor `abuild.conf` carries one. `abuild`
/// reads its configuration files after the step
/// environment and prefers `pigz` over `gzip` when the
/// root carries it, so the backend judges both shapes in
/// the root before abuild runs: a configuration assignment
/// overriding a judged profile value, or a pigz-carrying
/// root, refuses naming the shape instead of building on
/// a different epoch or varying package bytes with the
/// CPU count. `PACKAGER` needs no judging: stock
/// `readconfig` restores the environment value after
/// the configuration sequence, so an assignment there
/// never wins over the stamped identity. The ephemeral
/// signing key stays outside the unsigned boundary.
pub fn apk_profile_environment(epoch: u64) -> Result<BTreeMap<String, String>, ReproError> {
    let mut env = canonical_build_environment(epoch)?;
    env.insert("PACKAGER".to_owned(), CANONICAL_PACKAGER.to_owned());
    Ok(env)
}

/// The arch reproducible profile environment for a declared
/// epoch: the canonical build environment. `makepkg` exports
/// `SOURCE_DATE_EPOCH` to subprocesses and unifies source and
/// package file modification times and package metadata
/// (`.PKGINFO` builddate) on it; without it, it stamps its
/// own start date. The generated `makepkg.conf` carries
/// the packager identity, re-asserts the declared epoch
/// after sourcing the root configuration, and pins
/// compressor thread counts with
/// [`ARCH_PROFILE_COMPRESSORS`] beside it.
pub fn arch_profile_environment(epoch: u64) -> Result<BTreeMap<String, String>, ReproError> {
    canonical_build_environment(epoch)
}

/// The flatpak reproducible profile environment for a
/// declared epoch: the canonical build environment.
/// The backend passes
/// `--override-source-date-epoch=<epoch>` (since 1.3.1;
/// an override of 0 disables the epoch in the build
/// environment, a shape the request contract already
/// refuses), replacing the builder default epoch: the
/// manifest file's modification time before
/// flatpak-builder 1.5, the fixed epoch 1321009871
/// since. The argv override is the epoch carrier into
/// the module sandbox and the stamped `manifest.json`
/// `source-date-epoch`; this environment fixes the
/// builder and bundle steps themselves (timezone,
/// locale, hostname, hash seeds) around it, and the
/// backend stamps it on the rpm-closure install steps
/// in the OBS closure shape, under the canonical umask.
/// The whole profile reaches the module sandbox through
/// the manifest `build-options.env` carrier, the only
/// env carrier flatpak-builder spells: an engine-root
/// plan stages a rewritten manifest injecting this map
/// into the top-level env merged over the entries
/// already there, and provider-owns-root, which stages
/// nothing, refuses under a declared epoch unless the
/// manifest already carries every key there. Sandbox
/// defaults such as `LC_ALL=en_US.utf8` therefore never
/// stand in for the canonical values.
pub fn flatpak_profile_environment(epoch: u64) -> Result<BTreeMap<String, String>, ReproError> {
    canonical_build_environment(epoch)
}

/// The preinstallimage reproducible profile environment
/// for a declared epoch: the canonical build environment.
/// The backend stamps it on the closure install steps
/// (under the canonical umask) and the records, tar,
/// info, and compression steps, clamps tar member mtimes
/// to the epoch (older intentional mtimes preserved),
/// sorts members bytewise, drops owner names, and
/// archives POSIX ACLs with the `user.*` and
/// `security.capability` extended attributes on the GNU
/// tar spelling, pins zstd to one thread, and pins the
/// writer-owned artifacts' mode and mtime. A root without
/// GNU tar refuses under the profile instead of falling
/// back to a spelling whose pax headers and member order
/// carry ambient values. GNU tar archives a member's
/// extended attributes in the root filesystem's
/// listxattr order and spells no sort for them, so the
/// tar step declares the executor-side ordering of the
/// archive's pax extended-attribute records, sorted
/// bytewise by keyword after the tar command succeeds.
pub fn preinstallimage_profile_environment(
    epoch: u64,
) -> Result<BTreeMap<String, String>, ReproError> {
    canonical_build_environment(epoch)
}

/// The productcompose reproducible profile environment
/// for a declared epoch: the canonical build environment.
/// The backend stamps it on the closure install steps
/// and the product-composer step (both under the
/// canonical umask), the output pin step, and the
/// milestone writer step, pins the writer-owned
/// output shape (output mtimes at the epoch, top-level
/// modes) and the modelled internal bytes (repodata
/// timestamps and gzip headers with repomd checksums
/// regenerated, media/content timestamp lines, report
/// date/time stamps, iso volume descriptor, directory
/// record, and Rock Ridge TF dates, checksum sidecars
/// naming a pinned file regenerated), and the
/// writer-owned milestone stamps pin mode 0644 and
/// the epoch mtime. Shapes the pin cannot stamp
/// writer-owned -- a special file, a top-level symlink
/// or hardlinked regular file, an empty output, a
/// hardlinked file needing an internal rewrite, an
/// unmodelled shape in a modelled position -- refuse
/// by name instead of passing with composer-internal
/// bytes unpinned.
pub fn productcompose_profile_environment(
    epoch: u64,
) -> Result<BTreeMap<String, String>, ReproError> {
    canonical_build_environment(epoch)
}

/// The kiwi reproducible profile environment for a
/// judged epoch (declared, or a consumed
/// `container-timestamp` flag epoch): the canonical
/// build environment. The backend stamps it on the
/// closure install steps (under the canonical umask),
/// the kiwi-ng step, and every writer step beside it
/// (container postprocess, package summaries, SBOM
/// generation), and runs kiwi-ng under the canonical
/// umask, so timezone, locale, hostname, and hash
/// seeds travel beside `SOURCE_DATE_EPOCH` instead
/// of leaking ambient host values into the image
/// description build. After kiwi-ng the
/// archive-internal bytes and writer-owned output
/// shape pin pin-or-refuse: docker/oci config and
/// history stamps at the epoch, layer and root tar
/// members clamped to the epoch with owners and
/// modes preserved, digests recomputed over the
/// pinned bytes, the wrapper retarred sorted with
/// zeroed owners and epoch member mtimes, tbz root
/// archives under a fixed bzip2 recompress, and
/// appx/wsl zip members sorted with DOS and UT/NTFS
/// timestamps at the epoch; top-level artifact
/// files pin mode 0644 and epoch mtime. A shape the
/// pin does not model refuses by name with the
/// original bytes standing. The profile arms only
/// on the offline archive types; a declared epoch
/// beside a mount-populated filesystem or disk type
/// refuses by name. Payload content a recipe embeds
/// stays declared content: a wall-clock string in a
/// file or an unknown config field is detected by
/// the perturbed-rerun gate only when the chosen
/// perturbations trigger it in the compared outputs.
pub fn kiwi_profile_environment(epoch: u64) -> Result<BTreeMap<String, String>, ReproError> {
    canonical_build_environment(epoch)
}

/// Compressor lines the arch profile appends to the generated
/// `makepkg.conf` after it sources the root configuration, so
/// package compression cannot depend on the CPU count: stock
/// `COMPRESSZST` carries `-T0` (every physical core) and a
/// root configuration may thread xz the same way. Type and
/// level are the stock Arch values (`zstd --ultra -20`, gzip
/// and xz defaults) with the thread count pinned to one and
/// the gzip header name/timestamp suppressed.
pub const ARCH_PROFILE_COMPRESSORS: &[&str] = &[
    "COMPRESSGZ=(gzip -c -f -n)",
    "COMPRESSXZ=(xz -c -z --threads=1 -)",
    "COMPRESSZST=(zstd -c -T1 --ultra -20 -)",
];

/// Scrub an outer environment down to the canonical one. The
/// outer map is ambient by definition: nothing in it survives,
/// including values that happen to name canonical keys with
/// non-canonical values. Declared backend profile values are
/// recorded in the manifest profile, never merged into the
/// canonical environment.
pub fn scrub_environment(
    _outer: &BTreeMap<String, String>,
    sde: &DerivedSde,
) -> BTreeMap<String, String> {
    canonical_environment(sde)
}

/// Check a proposed build environment against the canonical
/// profile for `sde`. Returns the bytewise-sorted names of
/// variables that are missing, carry a non-canonical value, or
/// are present without being canonical. An empty result is the
/// canonical environment exactly; anything else is a profile
/// override and stamps the result not-reproducible rather than
/// passing silently.
pub fn canonical_environment_violations(
    env: &BTreeMap<String, String>,
    sde: &DerivedSde,
) -> Vec<String> {
    let canonical = canonical_environment(sde);
    let mut violations: Vec<String> = Vec::new();
    for (key, value) in &canonical {
        if env.get(key) != Some(value) {
            violations.push(key.clone());
        }
    }
    for key in env.keys() {
        if !canonical.contains_key(key) {
            violations.push(key.clone());
        }
    }
    violations.sort();
    violations.dedup();
    violations
}

/// Clamp a payload mtime to the source date epoch: newer
/// ambient mtimes become the epoch, older intentional mtimes
/// are preserved.
pub fn clamp_mtime(mtime: u64, sde: &DerivedSde) -> u64 {
    mtime.min(sde.epoch())
}

/// Sort names bytewise, the canonical order for directory
/// entries, archive members, and artifact lists regardless of
/// readdir order or locale.
pub fn sort_bytewise(names: &mut [String]) {
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
}

/// Derive a stable UUID for an artifact role from declared
/// inputs: namespace, source date epoch, label, and input
/// hash. Derived, never zeroed and never random, so identical
/// inputs carry identical identifiers and different inputs do
/// not collide on a zeroed value.
pub fn derived_uuid(
    namespace: &str,
    label: &str,
    sde: &DerivedSde,
    input_hash: &str,
) -> Result<String, ReproError> {
    if namespace.is_empty()
        || label.is_empty()
        || namespace.chars().any(char::is_control)
        || label.chars().any(char::is_control)
    {
        return Err(invalid(
            "derived_uuid",
            "namespace and label must be plain text",
        ));
    }
    if !valid_sha256(input_hash) {
        return Err(invalid(
            "derived_uuid",
            "input hash is not a lowercase hex SHA-256",
        ));
    }
    let mut hasher = Sha256::new();
    for part in [
        namespace.as_bytes(),
        label.as_bytes(),
        input_hash.as_bytes(),
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.update(sde.epoch().to_be_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Version 5 (name-based) and RFC 4122 variant bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    ))
}

/// Reproducibility class of one artifact or one build result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "class")]
pub enum ReproClass {
    /// Byte-identical across perturbed reruns, signed form
    /// included.
    Exact,
    /// Byte-identical unsigned artifact; signing is a post-step
    /// outside the hash boundary.
    ExactUnsigned,
    /// Not reproducible, through the declared escape hatch:
    /// a reason and a linked tracking issue, stamped into the
    /// manifest so consumers can refuse or warn.
    None {
        /// Why the artifact cannot be hash-exact.
        reason: EscapeReason,
        /// Linked tracking issue for the escape.
        issue: String,
    },
}

/// Why an artifact goes through the escape hatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EscapeReason {
    /// Cryptographic randomness that must not be faked.
    CryptoRandom,
    /// A signing key or signature inside the artifact.
    SigningKey,
    /// A filesystem image populated through a mount, whose
    /// on-disk layout carries kernel allocation state.
    MountPopulatedFs,
    /// An upstream tool with nondeterministic output the
    /// profile cannot fake or pin.
    UpstreamToolNondet,
}

/// One artifact in the repro manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReproArtifact {
    /// Path relative to the build root, `/`-separated.
    pub path: String,
    /// Lowercase hex SHA-256 of the artifact in its claimed
    /// form: the unsigned artifact for `exact-unsigned`, the
    /// signed form for `exact`.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
    /// Artifact role, opaque to the core (backend-owned).
    pub role: String,
    /// Reproducibility class of this artifact.
    pub repro_class: ReproClass,
    /// Named parts excluded from the hash claim. Non-empty
    /// exclusions require the escape hatch; an exact class
    /// with exclusions refuses.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<String>,
    /// Sub-hashes (archive members, layers, config) by name.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub sub_hashes: BTreeMap<String, String>,
}

/// The hash manifest for one build: deterministic and
/// canonical, with no ambient timestamps or host values. The
/// run record (ambient detail for debugging) is a separate
/// document and is never hashed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReproManifest {
    /// Manifest schema version.
    pub version: u32,
    /// Backend id the artifacts were built by.
    pub backend: String,
    /// Lowercase hex SHA-256 over the declared inputs.
    pub input_hash: String,
    /// Derived source date epoch and its derivation record.
    pub source_date_epoch: DerivedSde,
    /// Canonical environment the build ran under.
    pub canonical_env: BTreeMap<String, String>,
    /// Tool and compressor versions, by name.
    pub tool_versions: BTreeMap<String, String>,
    /// Backend reproducibility profile values (macros,
    /// compression, thread settings), by name.
    pub profile: BTreeMap<String, String>,
    /// Artifacts, sorted bytewise by path.
    pub artifacts: Vec<ReproArtifact>,
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ReproError {
    ReproError::InvalidManifest {
        field,
        reason: reason.into(),
    }
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_issue_ref(value: &str) -> bool {
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    if let Some(number) = value.strip_prefix('#') {
        return !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit());
    }
    value
        .strip_prefix("https://")
        .is_some_and(|rest| rest.contains('.') && !rest.starts_with('.'))
}

fn valid_token(value: &str) -> bool {
    value
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
}

fn valid_artifact_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && !path.chars().any(char::is_control)
}

fn validate_repro_class(class: &ReproClass, exclusions: &[String]) -> Result<(), ReproError> {
    match class {
        ReproClass::Exact | ReproClass::ExactUnsigned => {
            if exclusions.is_empty() {
                Ok(())
            } else {
                Err(invalid(
                    "exclusions",
                    "an exact repro class carries no exclusions; \
                     declare the escape hatch instead",
                ))
            }
        }
        ReproClass::None { issue, .. } => {
            if !valid_issue_ref(issue) {
                Err(invalid(
                    "issue",
                    "the escape hatch requires a linked tracking issue",
                ))
            } else {
                Ok(())
            }
        }
    }
}

impl ReproManifest {
    /// Build a validated manifest. Artifacts are sorted
    /// bytewise by path; duplicate paths, malformed hashes,
    /// escaping paths, and escape-hatch entries without a
    /// linked issue refuse. The canonical environment must be
    /// the canonical profile for the manifest epoch exactly.
    pub fn new(
        backend: impl Into<String>,
        input_hash: impl Into<String>,
        source_date_epoch: DerivedSde,
        canonical_env: BTreeMap<String, String>,
        tool_versions: BTreeMap<String, String>,
        profile: BTreeMap<String, String>,
        mut artifacts: Vec<ReproArtifact>,
    ) -> Result<Self, ReproError> {
        let backend = backend.into();
        if !valid_token(&backend) {
            return Err(invalid("backend", "not a plain backend id"));
        }
        let input_hash = input_hash.into();
        if !valid_sha256(&input_hash) {
            return Err(invalid("input_hash", "not a lowercase hex SHA-256"));
        }
        plausible("source_date_epoch", source_date_epoch.epoch())?;
        let violations = canonical_environment_violations(&canonical_env, &source_date_epoch);
        if !violations.is_empty() {
            return Err(invalid(
                "canonical_env",
                format!("not the canonical profile: {}", violations.join(", ")),
            ));
        }
        for (name, version) in &tool_versions {
            if !valid_token(name) || version.is_empty() || version.chars().any(char::is_control) {
                return Err(invalid("tool_versions", format!("bad entry {name:?}")));
            }
        }
        for (name, value) in &profile {
            if !valid_token(name) || value.is_empty() || value.chars().any(char::is_control) {
                return Err(invalid("profile", format!("bad entry {name:?}")));
            }
        }
        artifacts.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        for pair in artifacts.windows(2) {
            if pair[0].path == pair[1].path {
                return Err(invalid(
                    "artifacts",
                    format!("duplicate artifact path {:?}", pair[0].path),
                ));
            }
        }
        for artifact in &artifacts {
            if !valid_artifact_path(&artifact.path) {
                return Err(invalid(
                    "path",
                    format!("not a relative artifact path: {:?}", artifact.path),
                ));
            }
            if !valid_sha256(&artifact.sha256) {
                return Err(invalid(
                    "sha256",
                    format!("not a lowercase hex SHA-256 for {:?}", artifact.path),
                ));
            }
            if !valid_token(&artifact.role) {
                return Err(invalid(
                    "role",
                    format!("not a plain role token for {:?}", artifact.path),
                ));
            }
            validate_repro_class(&artifact.repro_class, &artifact.exclusions)?;
            for exclusion in &artifact.exclusions {
                if exclusion.is_empty() || exclusion.chars().any(char::is_control) {
                    return Err(invalid(
                        "exclusions",
                        format!("bad exclusion for {:?}", artifact.path),
                    ));
                }
            }
            for (name, hash) in &artifact.sub_hashes {
                if !valid_token(name) || !valid_sha256(hash) {
                    return Err(invalid(
                        "sub_hashes",
                        format!("bad sub-hash {name:?} for {:?}", artifact.path),
                    ));
                }
            }
        }
        Ok(Self {
            version: REPRO_MANIFEST_VERSION,
            backend,
            input_hash,
            source_date_epoch,
            canonical_env,
            tool_versions,
            profile,
            artifacts,
        })
    }

    /// Deterministic JSON: fixed field order, sorted maps and
    /// artifacts, trailing newline. Identical manifests render
    /// byte-identically under any outer environment.
    pub fn to_json(&self) -> String {
        let mut json =
            serde_json::to_string_pretty(self).expect("manifest fields always serialize");
        json.push('\n');
        json
    }

    /// Compare two manifests with zero normalization: the
    /// perturbed-rerun gate. Any difference refuses, naming
    /// the first differing artifact path in bytewise order.
    /// Parity waivers never apply here.
    pub fn compare(&self, other: &ReproManifest) -> Result<(), ReproError> {
        if self == other {
            return Ok(());
        }
        let mut paths: Vec<&str> = self
            .artifacts
            .iter()
            .chain(other.artifacts.iter())
            .map(|artifact| artifact.path.as_str())
            .collect();
        paths.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        paths.dedup();
        let first_differing = paths.into_iter().find(|path| {
            let mine = self.artifacts.iter().find(|a| a.path == *path);
            let theirs = other.artifacts.iter().find(|a| a.path == *path);
            mine != theirs
        });
        Err(ReproError::ManifestMismatch {
            first_differing: first_differing.map(str::to_owned),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn derived(epoch: u64) -> DerivedSde {
        derive_source_date_epoch(
            &SdeInputs {
                changelog_epoch: Some(epoch),
                ..SdeInputs::default()
            },
            NOW,
        )
        .unwrap()
    }

    fn artifact(path: &str, sha256: &str) -> ReproArtifact {
        ReproArtifact {
            path: path.to_owned(),
            sha256: sha256.to_owned(),
            size: 3,
            role: "package".to_owned(),
            repro_class: ReproClass::ExactUnsigned,
            exclusions: Vec::new(),
            sub_hashes: BTreeMap::new(),
        }
    }

    fn manifest(artifacts: Vec<ReproArtifact>) -> ReproManifest {
        let sde = derived(1_700_000_000);
        ReproManifest::new(
            "demo",
            HASH_A,
            sde,
            canonical_environment(&sde),
            BTreeMap::from([("compressor".to_owned(), "1.0".to_owned())]),
            BTreeMap::from([("compression".to_owned(), "zstd-19".to_owned())]),
            artifacts,
        )
        .unwrap()
    }

    #[test]
    fn sde_precedence_and_fallback() {
        let changelog = derive_source_date_epoch(
            &SdeInputs {
                changelog_epoch: Some(1_700_000_000),
                scm_commit_epoch: Some(1_700_000_000),
                declared_epoch: Some(1_700_000_000),
                build_counter: None,
            },
            NOW,
        )
        .unwrap();
        assert_eq!(changelog.source(), SdeSource::Changelog);
        let scm = derive_source_date_epoch(
            &SdeInputs {
                scm_commit_epoch: Some(1_700_000_000),
                ..SdeInputs::default()
            },
            NOW,
        )
        .unwrap();
        assert_eq!(scm.source(), SdeSource::ScmCommit);
        let fallback = derive_source_date_epoch(&SdeInputs::default(), NOW).unwrap();
        assert_eq!(fallback.epoch(), FALLBACK_SOURCE_DATE_EPOCH);
        assert_eq!(fallback.source(), SdeSource::FixedFallback);
    }

    #[test]
    fn sde_disagreement_future_and_implausible_refuse() {
        let disagree = derive_source_date_epoch(
            &SdeInputs {
                changelog_epoch: Some(1_700_000_000),
                declared_epoch: Some(1_700_000_001),
                ..SdeInputs::default()
            },
            NOW,
        )
        .unwrap_err();
        assert!(matches!(disagree, ReproError::EpochDisagreement { .. }));
        let future = derive_source_date_epoch(
            &SdeInputs {
                changelog_epoch: Some(NOW + 1),
                ..SdeInputs::default()
            },
            NOW,
        )
        .unwrap_err();
        assert!(matches!(future, ReproError::FutureEpoch { .. }));
        // Zero validates as-is; past the ceiling refuses.
        assert_eq!(
            derive_source_date_epoch(
                &SdeInputs {
                    declared_epoch: Some(0),
                    ..SdeInputs::default()
                },
                NOW,
            )
            .unwrap()
            .epoch(),
            0
        );
        let epoch = MAX_SOURCE_DATE_EPOCH + 1;
        let err = derive_source_date_epoch(
            &SdeInputs {
                declared_epoch: Some(epoch),
                ..SdeInputs::default()
            },
            u64::MAX,
        )
        .unwrap_err();
        assert!(
            matches!(err, ReproError::ImplausibleEpoch { .. }),
            "{epoch}"
        );
    }

    #[test]
    fn sde_build_counter_is_a_declared_input() {
        let base = SdeInputs {
            changelog_epoch: Some(1_700_000_000),
            ..SdeInputs::default()
        };
        let counted = derive_source_date_epoch(
            &SdeInputs {
                build_counter: Some(7),
                ..base
            },
            NOW,
        )
        .unwrap();
        assert_eq!(counted.epoch(), 1_700_000_007);
        assert_eq!(counted.build_counter(), Some(7));
        // A counter pushing the epoch into the future refuses
        // like any future epoch.
        let future = derive_source_date_epoch(
            &SdeInputs {
                build_counter: Some(NOW),
                ..base
            },
            NOW,
        )
        .unwrap_err();
        assert!(matches!(future, ReproError::FutureEpoch { .. }));
    }

    #[test]
    fn perturbed_outer_environments_scrub_to_identical_canonical() {
        // Adversarial outer shapes: wall-time, hostname, user,
        // home, locale, timezone, and junk variables all differ
        // between the two runs.
        let sde = derived(1_700_000_000);
        let outer_a: BTreeMap<String, String> = [
            ("HOSTNAME", "worker-a"),
            ("HOST", "worker-a"),
            ("PYTHONDONTWRITEBYTECODE", "0"),
            ("USER", "alice"),
            ("HOME", "/home/alice"),
            ("TZ", "Europe/London"),
            ("LC_ALL", "en_GB.UTF-8"),
            ("SOURCE_DATE_EPOCH", "123"),
            ("RANDOM_SEED", "42"),
            ("JUNK", "a"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let outer_b: BTreeMap<String, String> = [
            ("HOSTNAME", "worker-b"),
            ("USER", "bob"),
            ("HOME", "/srv/bob"),
            ("TZ", "America/New_York"),
            ("LC_ALL", "de_DE.UTF-8"),
            ("SOURCE_DATE_EPOCH", "999999999"),
            ("RANDOM_SEED", "7"),
            ("OTHER_JUNK", "b"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let scrubbed_a = scrub_environment(&outer_a, &sde);
        let scrubbed_b = scrub_environment(&outer_b, &sde);
        assert_eq!(scrubbed_a, scrubbed_b);
        assert_eq!(scrubbed_a["HOSTNAME"], CANONICAL_HOSTNAME);
        assert_eq!(scrubbed_a["HOST"], CANONICAL_HOSTNAME);
        assert_eq!(scrubbed_a["PYTHONDONTWRITEBYTECODE"], "1");
        assert_eq!(scrubbed_a["SOURCE_DATE_EPOCH"], "1700000000");
        assert_eq!(scrubbed_a["TZ"], "UTC");
        assert_eq!(scrubbed_a["LC_ALL"], "C.UTF-8");
        assert!(!scrubbed_a.contains_key("JUNK"));
        assert!(!scrubbed_a.contains_key("RANDOM_SEED"));
        assert!(canonical_environment_violations(&scrubbed_a, &sde).is_empty());
        // The unscrubbed outer environment is a profile
        // override, named variable by variable.
        let violations = canonical_environment_violations(&outer_a, &sde);
        assert!(
            violations.contains(&"HOSTNAME".to_owned()),
            "{violations:?}"
        );
        assert!(violations.contains(&"JUNK".to_owned()), "{violations:?}");
        assert!(
            violations.contains(&"SOURCE_DATE_EPOCH".to_owned()),
            "{violations:?}"
        );
    }

    #[test]
    fn mtime_clamp_and_bytewise_sort_ignore_ambient_order() {
        let sde = derived(1_700_000_000);
        assert_eq!(clamp_mtime(1_800_000_000, &sde), 1_700_000_000);
        assert_eq!(clamp_mtime(1_600_000_000, &sde), 1_600_000_000);
        let mut a = vec!["b".to_owned(), "A".to_owned(), "a".to_owned()];
        let mut b = vec!["a".to_owned(), "b".to_owned(), "A".to_owned()];
        sort_bytewise(&mut a);
        sort_bytewise(&mut b);
        assert_eq!(a, b);
        assert_eq!(a, ["A", "a", "b"]);
    }

    #[test]
    fn derived_uuid_is_stable_and_input_bound() {
        let sde = derived(1_700_000_000);
        let one = derived_uuid("demo", "rootfs", &sde, HASH_A).unwrap();
        assert_eq!(one, derived_uuid("demo", "rootfs", &sde, HASH_A).unwrap());
        assert_ne!(one, derived_uuid("demo", "rootfs", &sde, HASH_B).unwrap());
        assert_ne!(one, derived_uuid("demo", "other", &sde, HASH_A).unwrap());
        assert_ne!(one, "00000000-0000-0000-0000-000000000000");
        assert_eq!(&one[14..15], "5", "version bits");
        assert!(derived_uuid("demo", "rootfs", &sde, "xyz").is_err());
        assert!(derived_uuid("", "rootfs", &sde, HASH_A).is_err());
    }

    #[test]
    fn manifest_json_is_canonical_and_ambient_free() {
        let one = manifest(vec![
            artifact("RPMS/b.rpm", HASH_B),
            artifact("RPMS/a.rpm", HASH_A),
        ]);
        let two = manifest(vec![
            artifact("RPMS/a.rpm", HASH_A),
            artifact("RPMS/b.rpm", HASH_B),
        ]);
        assert_eq!(one.to_json(), two.to_json());
        assert_eq!(one.artifacts[0].path, "RPMS/a.rpm");
        let json = one.to_json();
        assert!(json.ends_with('\n'));
        assert!(json.contains("\"source_date_epoch\""), "{json}");
        assert!(json.contains("\"exact-unsigned\""), "{json}");
        assert!(!json.contains("worker"), "{json}");
        one.compare(&two).unwrap();
    }

    #[test]
    fn manifest_compare_detects_escape_without_normalization() {
        // An artifact embedding wall time or randomness hashes
        // differently on the perturbed rerun; the gate names
        // it instead of normalizing the difference away.
        let first = manifest(vec![artifact("RPMS/a.rpm", HASH_A)]);
        let rerun = manifest(vec![artifact("RPMS/a.rpm", HASH_B)]);
        let err = first.compare(&rerun).unwrap_err();
        assert_eq!(
            err,
            ReproError::ManifestMismatch {
                first_differing: Some("RPMS/a.rpm".to_owned())
            }
        );
        let missing = manifest(Vec::new());
        assert!(matches!(
            first.compare(&missing),
            Err(ReproError::ManifestMismatch {
                first_differing: Some(_)
            })
        ));
    }

    #[test]
    fn manifest_validation_fails_closed() {
        let sde = derived(1_700_000_000);
        let build = |artifacts: Vec<ReproArtifact>| {
            ReproManifest::new(
                "demo",
                HASH_A,
                sde,
                canonical_environment(&sde),
                BTreeMap::new(),
                BTreeMap::new(),
                artifacts,
            )
        };
        // Duplicate and escaping paths refuse.
        assert!(build(vec![artifact("a", HASH_A), artifact("a", HASH_B)]).is_err());
        assert!(build(vec![artifact("../a", HASH_A)]).is_err());
        assert!(build(vec![artifact("/a", HASH_A)]).is_err());
        // Malformed hashes refuse.
        assert!(build(vec![artifact("a", "xyz")]).is_err());
        // An exact class with exclusions refuses; the escape
        // hatch needs a linked issue and then stamps cleanly.
        let mut excluded = artifact("a", HASH_A);
        excluded.exclusions = vec!["signature".to_owned()];
        assert!(build(vec![excluded.clone()]).is_err());
        excluded.repro_class = ReproClass::None {
            reason: EscapeReason::CryptoRandom,
            issue: String::new(),
        };
        assert!(build(vec![excluded.clone()]).is_err());
        // An unlinked token is not a tracking issue.
        excluded.repro_class = ReproClass::None {
            reason: EscapeReason::CryptoRandom,
            issue: "x".to_owned(),
        };
        assert!(build(vec![excluded.clone()]).is_err());
        excluded.repro_class = ReproClass::None {
            reason: EscapeReason::CryptoRandom,
            issue: "#206".to_owned(),
        };
        assert!(build(vec![excluded.clone()]).is_ok());
        excluded.repro_class = ReproClass::None {
            reason: EscapeReason::CryptoRandom,
            issue: "https://example.invalid/issues/1".to_owned(),
        };
        let hatched = build(vec![excluded]).unwrap();
        assert!(hatched.to_json().contains("\"crypto-random\""));
        // A punctuation-only backend id refuses.
        assert!(
            ReproManifest::new(
                "..",
                HASH_A,
                sde,
                canonical_environment(&sde),
                BTreeMap::new(),
                BTreeMap::new(),
                Vec::new()
            )
            .is_err()
        );
        // A non-canonical environment refuses.
        let mut env = canonical_environment(&sde);
        env.insert("TZ".to_owned(), "Europe/London".to_owned());
        assert!(
            ReproManifest::new(
                "demo",
                HASH_A,
                sde,
                env,
                BTreeMap::new(),
                BTreeMap::new(),
                Vec::new()
            )
            .is_err()
        );
    }

    #[test]
    fn canonical_environment_maps_are_pinned_exactly() {
        // Literal maps, not derived from the profile
        // constants: a drift in any key or value fails here
        // once, at the shared layer every backend stamps.
        let literal = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect()
        };
        assert_eq!(
            canonical_environment(&derived(1_700_000_000)),
            literal(&[
                ("SOURCE_DATE_EPOCH", "1700000000"),
                ("TZ", "UTC"),
                ("LC_ALL", "C.UTF-8"),
                ("LANG", "C.UTF-8"),
                ("HOME", "/home/abuild"),
                ("USER", "abuild"),
                ("LOGNAME", "abuild"),
                ("HOSTNAME", "reproducible"),
                ("HOST", "reproducible"),
                ("TMPDIR", "/tmp"),
                (
                    "PATH",
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                ),
                ("PYTHONHASHSEED", "0"),
                ("PYTHONDONTWRITEBYTECODE", "1"),
                ("PERL_HASH_SEED", "0"),
                ("PERL_PERTURB_KEYS", "0"),
                ("ZERO_AR_DATE", "1"),
            ])
        );
        assert_eq!(
            canonical_build_environment(1_700_000_000).unwrap(),
            literal(&[
                ("SOURCE_DATE_EPOCH", "1700000000"),
                ("TZ", "UTC"),
                ("LC_ALL", "C.UTF-8"),
                ("LANG", "C.UTF-8"),
                ("HOSTNAME", "reproducible"),
                ("HOST", "reproducible"),
                ("PYTHONHASHSEED", "0"),
                ("PYTHONDONTWRITEBYTECODE", "1"),
                ("PERL_HASH_SEED", "0"),
                ("PERL_PERTURB_KEYS", "0"),
                ("ZERO_AR_DATE", "1"),
            ])
        );
    }

    #[test]
    fn backend_profile_surface() {
        let env = canonical_build_environment(1_700_000_000).unwrap();
        assert_eq!(env["SOURCE_DATE_EPOCH"], "1700000000");
        assert_eq!(env["TZ"], "UTC");
        assert_eq!(env["LC_ALL"], "C.UTF-8");
        assert_eq!(env["HOSTNAME"], CANONICAL_HOSTNAME);
        assert_eq!(env["HOST"], CANONICAL_HOSTNAME);
        assert_eq!(env["PYTHONDONTWRITEBYTECODE"], "1");
        // Executor-owned identity/path keys are not stamped.
        for key in ["HOME", "USER", "PATH", "TMPDIR"] {
            assert!(!env.contains_key(key), "{key}");
        }
        // Zero is a real epoch and validates as-is.
        assert_eq!(
            canonical_build_environment(0).unwrap()["SOURCE_DATE_EPOCH"],
            "0"
        );
        assert!(canonical_build_environment(MAX_SOURCE_DATE_EPOCH + 1).is_err());

        let deb = deb_profile_environment(1_700_000_000).unwrap();
        assert_eq!(
            deb["DEB_BUILD_MAINT_OPTIONS"],
            "reproducible=+timeless,+fixfilepath,+fixdebugpath"
        );
        assert_eq!(deb["DPKG_DEB_THREADS_MAX"], "1");
        assert_eq!(deb["SOURCE_DATE_EPOCH"], "1700000000");
        // The changelog-derived profile is the same map
        // minus the epoch the step derives in-root.
        let mut derived = deb.clone();
        derived.remove("SOURCE_DATE_EPOCH");
        assert_eq!(deb_changelog_profile_environment(), derived);

        let apk = apk_profile_environment(1_700_000_000).unwrap();
        assert_eq!(apk["SOURCE_DATE_EPOCH"], "1700000000");
        assert_eq!(apk["PACKAGER"], CANONICAL_PACKAGER);
        assert_eq!(apk["TZ"], "UTC");
        assert_eq!(
            apk_profile_environment(0).unwrap()["SOURCE_DATE_EPOCH"],
            "0"
        );

        let arch = arch_profile_environment(1_700_000_000).unwrap();
        assert_eq!(arch["SOURCE_DATE_EPOCH"], "1700000000");
        assert_eq!(arch["HOSTNAME"], CANONICAL_HOSTNAME);
        // The packager travels in makepkg.conf, not the env.
        assert!(!arch.contains_key("PACKAGER"));
        assert!(arch_profile_environment(MAX_SOURCE_DATE_EPOCH + 1).is_err());

        let flatpak = flatpak_profile_environment(1_700_000_000).unwrap();
        assert_eq!(flatpak["SOURCE_DATE_EPOCH"], "1700000000");
        assert_eq!(flatpak["TZ"], "UTC");
        assert_eq!(flatpak["LC_ALL"], "C.UTF-8");
        assert_eq!(
            flatpak_profile_environment(0).unwrap()["SOURCE_DATE_EPOCH"],
            "0"
        );

        let preinstall = preinstallimage_profile_environment(1_700_000_000).unwrap();
        assert_eq!(preinstall["SOURCE_DATE_EPOCH"], "1700000000");
        assert_eq!(preinstall["TZ"], "UTC");
        assert_eq!(preinstall["HOSTNAME"], CANONICAL_HOSTNAME);
        assert_eq!(
            preinstallimage_profile_environment(0).unwrap()["SOURCE_DATE_EPOCH"],
            "0"
        );
        assert!(preinstallimage_profile_environment(MAX_SOURCE_DATE_EPOCH + 1).is_err());

        let productcompose = productcompose_profile_environment(1_700_000_000).unwrap();
        assert_eq!(productcompose["SOURCE_DATE_EPOCH"], "1700000000");
        assert_eq!(productcompose["TZ"], "UTC");
        assert_eq!(productcompose["HOSTNAME"], CANONICAL_HOSTNAME);
        assert_eq!(
            productcompose_profile_environment(0).unwrap()["SOURCE_DATE_EPOCH"],
            "0"
        );
        assert!(productcompose_profile_environment(MAX_SOURCE_DATE_EPOCH + 1).is_err());

        let kiwi = kiwi_profile_environment(1_700_000_000).unwrap();
        assert_eq!(kiwi["SOURCE_DATE_EPOCH"], "1700000000");
        assert_eq!(kiwi["TZ"], "UTC");
        assert_eq!(kiwi["LC_ALL"], "C.UTF-8");
        assert_eq!(kiwi["HOSTNAME"], CANONICAL_HOSTNAME);
        assert_eq!(kiwi["PYTHONHASHSEED"], "0");
        assert_eq!(
            kiwi_profile_environment(0).unwrap()["SOURCE_DATE_EPOCH"],
            "0"
        );
        assert!(kiwi_profile_environment(MAX_SOURCE_DATE_EPOCH + 1).is_err());
        // Every pinned compressor is single-threaded; the
        // stock zstd line's -T0 never survives the profile.
        for line in ARCH_PROFILE_COMPRESSORS {
            assert!(!line.contains("-T0"), "{line}");
            assert!(!line.contains("--threads=0"), "{line}");
        }
        assert!(ARCH_PROFILE_COMPRESSORS.contains(&"COMPRESSZST=(zstd -c -T1 --ultra -20 -)"));
        assert!(ARCH_PROFILE_COMPRESSORS.contains(&"COMPRESSGZ=(gzip -c -f -n)"));

        assert!(RPM_PROFILE_MACROS.contains(&("_buildhost", CANONICAL_HOSTNAME)));
        assert!(RPM_PROFILE_MACROS.contains(&("want_reproducible_builds", "1")));

        // Profile-macro judgement accepts the values that
        // already carry the profile semantics: canonical
        // values, rpm-true boolean spellings, and the stock
        // openSUSE clamp_to_buildtime policy. Opt-outs,
        // rpm-false spellings, and exotics refuse.
        for (name, value) in RPM_PROFILE_MACROS {
            assert!(rpm_profile_macro_value_accepted(name, value), "{name}");
        }
        for name in [
            "want_reproducible_builds",
            "source_date_epoch_from_changelog",
            "clamp_mtime_to_source_date_epoch",
            "use_source_date_epoch_as_buildtime",
        ] {
            for value in ["Y", "y", "yes", "YES", "1", "01", "010", "2"] {
                assert!(
                    rpm_profile_macro_value_accepted(name, value),
                    "{name}={value}"
                );
            }
            // rpm parses numbers base 0: a leading zero
            // makes the value octal, so 08/09/018 carry
            // trailing non-octal digits and read as false.
            for value in [
                "N", "n", "no", "0", "00", "08", "09", "018", "true", "on", "", "-1", "1foo",
                "%{?x}",
            ] {
                assert!(
                    !rpm_profile_macro_value_accepted(name, value),
                    "{name}={value}"
                );
            }
        }
        assert!(rpm_profile_macro_value_accepted(
            "build_mtime_policy",
            "clamp_to_buildtime"
        ));
        for value in ["none", "clamp_to_build_time", "Y", "1", ""] {
            assert!(
                !rpm_profile_macro_value_accepted("build_mtime_policy", value),
                "build_mtime_policy={value}"
            );
        }
        for value in ["otherhost", "Y", "1", ""] {
            assert!(
                !rpm_profile_macro_value_accepted("_buildhost", value),
                "_buildhost={value}"
            );
        }
        assert!(!rpm_profile_macro_value_accepted("optflags", "1"));

        // Thread flags strip at the same type and level;
        // unthreaded values pass; threaded exotics refuse.
        assert_eq!(strip_payload_threads("w19T8.zstdio").unwrap(), "w19.zstdio");
        assert_eq!(strip_payload_threads("w6T0.xzdio").unwrap(), "w6.xzdio");
        assert_eq!(strip_payload_threads("w9.gzdio").unwrap(), "w9.gzdio");
        assert_eq!(strip_payload_threads("w19.zstdio").unwrap(), "w19.zstdio");
        // A fixed count is a deterministic input; T0 picks
        // the host CPU count and is not.
        assert_eq!(payload_threads("w19T4.zstdio"), PayloadThreads::Fixed(4));
        assert_eq!(payload_threads("w6T0.xzdio"), PayloadThreads::Automatic);
        assert_eq!(payload_threads("w19.zstdio"), PayloadThreads::Unthreaded);
        assert_eq!(payload_threads("w19T.zstdio"), PayloadThreads::Unmodelled);
        for bad in [
            "w19T.zstdio",
            "wT8.zstdio",
            "T8.zstdio",
            "w19T8",
            "w19Tx.zstdio",
        ] {
            assert!(strip_payload_threads(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn duplicate_json_keys_judge_escape_equivalence() {
        for document in [
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"{"a":1,"\u0061":2}"#.as_slice(),
            br#"{"a\nb":1,"a\u000ab":2}"#.as_slice(),
            br#"{"a\/b":1,"a/b":2}"#.as_slice(),
            br#"{"a\"b":1,"a\u0022b":2}"#.as_slice(),
            r#"{"\ud83d\ude00":1,"😀":2}"#.as_bytes(),
            br#"{"a":1,"a":}"#.as_slice(),
        ] {
            let error = judge_duplicate_json_keys(document, "manifest.json").unwrap_err();
            assert!(
                error.contains("manifest.json: duplicate json key"),
                "{error}"
            );
        }
        // Distinct keys that merely share a prefix, and
        // key-shaped text inside a string value, stand.
        for document in [
            br#"{"a":1,"ab":2,"b":3}"#.as_slice(),
            br#"{"a":"{\"a\":1,\"a\":2}"}"#.as_slice(),
            br#"{"a":true,"b":null,"c":-1.5e10}"#.as_slice(),
            br#"{}"#.as_slice(),
            br#"[]"#.as_slice(),
        ] {
            judge_duplicate_json_keys(document, "manifest.json").unwrap();
        }
    }

    #[test]
    fn duplicate_json_keys_scope_per_object() {
        // The same name in sibling or nested objects is
        // not a duplicate; only one object repeating a
        // name refuses, at any nesting depth judged.
        judge_duplicate_json_keys(
            br#"{"a":{"a":1},"b":[{"a":2},{"a":3}],"c":{"b":{"a":4}}}"#,
            "manifest.json",
        )
        .unwrap();
        for document in [
            br#"{"a":{"b":1,"b":2}}"#.as_slice(),
            br#"[{"a":1},{"b":2,"b":3}]"#.as_slice(),
            br#"{"a":[{"b":{"c":1,"c":2}}]}"#.as_slice(),
        ] {
            assert!(
                judge_duplicate_json_keys(document, "manifest.json").is_err(),
                "{}",
                String::from_utf8_lossy(document)
            );
        }
    }

    #[test]
    fn duplicate_json_keys_leave_malformed_to_the_parser() {
        // The scan judges keys only: malformed JSON
        // stands here and refuses at the parser, never
        // as a duplicate-key error.
        for document in [
            br#"{"a":}"#.as_slice(),
            br#"{"a" 1}"#.as_slice(),
            br#"{"a":1"#.as_slice(),
            br#"{"a":"unterminated}"#.as_slice(),
            br#"{"a\xb":1}"#.as_slice(),
            b"not json".as_slice(),
            b"".as_slice(),
            b"  ".as_slice(),
        ] {
            judge_duplicate_json_keys(document, "manifest.json").unwrap();
        }
    }

    #[test]
    fn duplicate_json_keys_depth_cutoff() {
        // A duplicate inside the judged depth refuses;
        // past the depth cutoff the scan stands down
        // instead of recursing without bound, and the
        // parser's own nesting limit refuses the shape.
        let nested = |depth: usize| {
            format!(
                "{}{}{}",
                "[".repeat(depth),
                r#"{"a":1,"a":2}"#,
                "]".repeat(depth)
            )
        };
        assert!(judge_duplicate_json_keys(nested(100).as_bytes(), "deep.json").is_err());
        assert!(judge_duplicate_json_keys(nested(255).as_bytes(), "deep.json").is_err());
        judge_duplicate_json_keys(nested(256).as_bytes(), "deep.json").unwrap();
        judge_duplicate_json_keys(nested(300).as_bytes(), "deep.json").unwrap();
    }
}
