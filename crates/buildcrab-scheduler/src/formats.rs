//! Repository-format metadata writers beyond rpmmd: zypp (the
//! YaST2/susetags repository `content` index), susetags (the
//! `packages` and `packages.DU` description files the content
//! index points at), debrepo (`Packages` plus the `Release`
//! indexing it), archrepo (per-package `desc` and `files`
//! database entries), apkrepo (`APKINDEX`), and modulemd (the
//! `modules.yaml` document stream).
//!
//! Every writer follows the rpmmd pattern: a [`PublishSet`] plus
//! the format's own typed inputs, bound to artifacts by file
//! name. Artifact identity, size, and checksum come from the
//! publish set and are never restated in a typed input, except
//! where a format's checksum is not the artifact checksum at
//! all: the APKINDEX `C:` field is the control-segment checksum,
//! so the apk input carries that one value explicitly. A typed
//! input naming no artifact, an artifact with no typed input, a
//! duplicated file name or package identity, an artifact of the
//! wrong kind or file-name suffix, and a package arch outside
//! the publish target (other than the format's arch-independent
//! spelling: `noarch`, `all`, or `any`) are all refused, so the
//! metadata can never describe a different set than the one
//! being published. The identity fields must also spell the
//! canonical file name of the artifact they locate
//! (`name-version-release.arch.rpm`, `name_version_arch.deb`,
//! `name-version-arch.pkg.tar.*`, `name-version.apk`, with the
//! epoch omitted where the format omits it from file names):
//! the file name is the locator a client downloads by, so an
//! identity that spells a different file would describe a
//! different package than the one located. That agreement is
//! judged in every writer, not only where the index carries
//! no file name of its own.
//!
//! Output is uncompressed and deterministic: packages sorted by
//! file name, dependency and file lists sorted and deduplicated,
//! fixed field order, no clock reads. Where a format carries a
//! date or timestamp the caller supplies it. The caller owns
//! placement, compression, tar packing, and signing;
//! compressing a document after the fact would invalidate any
//! checksum an index document carries over it, so a compressed
//! variant is a writer change, not a caller step. Placement
//! expectations are stated on each writer.

use std::collections::{BTreeMap, BTreeSet};

use opensuse_spec_model::capability::{Capability, RichDependency};
use opensuse_spec_model::rpm_file_name::RpmFileName;
use opensuse_spec_model::version::Evr;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Artifact, PublishSet, SchedulerError, boolean_shape, validate_name};

// ---------------------------------------------------------------------
// Shared judgement
// ---------------------------------------------------------------------

fn invalid(field: &'static str, reason: &'static str) -> SchedulerError {
    SchedulerError::InvalidField { field, reason }
}

/// Exact agreement between typed inputs and the publish set:
/// every input file name names one artifact of an accepted kind
/// and suffix, no file name is named twice, and every artifact
/// is named. Returns artifacts keyed by file name, sorted.
fn agree<'a>(
    set: &'a PublishSet,
    format: &'static str,
    kinds: &[&str],
    suffixes: &[&str],
    file_names: impl Iterator<Item = &'a str>,
) -> Result<BTreeMap<&'a str, &'a Artifact>, SchedulerError> {
    set.validate()?;
    let artifacts: BTreeMap<&str, &Artifact> = set
        .artifacts
        .iter()
        .map(|a| (a.file_name.as_str(), a))
        .collect();
    let mut named: BTreeSet<&str> = BTreeSet::new();
    for file_name in file_names {
        validate_bare_file_name(file_name)?;
        if !named.insert(file_name) {
            return Err(SchedulerError::DuplicateArtifact {
                file_name: file_name.to_owned(),
            });
        }
        let Some(artifact) = artifacts.get(file_name) else {
            return Err(invalid(format, "names no artifact in the publish set"));
        };
        if !kinds.contains(&artifact.kind.as_str()) {
            return Err(invalid(
                format,
                "artifact kind does not match the repository format",
            ));
        }
        if !suffixes.iter().any(|suffix| file_name.ends_with(suffix)) {
            return Err(invalid(
                format,
                "artifact file name suffix does not match the repository format",
            ));
        }
    }
    for artifact in &set.artifacts {
        if !named.contains(artifact.file_name.as_str()) {
            return Err(invalid(format, "artifact has no package input"));
        }
    }
    Ok(artifacts)
}

fn validate_bare_file_name(file_name: &str) -> Result<(), SchedulerError> {
    validate_name("file_name", file_name)?;
    if file_name.contains(['/', '\\']) || file_name == "." || file_name == ".." {
        return Err(invalid("file_name", "must be a bare file name"));
    }
    Ok(())
}

fn check_arch(
    format: &'static str,
    set: &PublishSet,
    arch: &str,
    arch_independent: &str,
) -> Result<(), SchedulerError> {
    if arch != set.arch && arch != arch_independent {
        return Err(invalid(
            format,
            "package arch does not match the publish target",
        ));
    }
    Ok(())
}

fn duplicate_identity(name: &str, evr: String, arch: &str) -> SchedulerError {
    SchedulerError::DuplicatePackage {
        name: name.to_owned(),
        evr,
        arch: arch.to_owned(),
    }
}

/// Single-line free text: non-empty, no control characters, no
/// leading or trailing whitespace. Every format here renders
/// such a field on one line, so anything else is refused rather
/// than escaped into a different value.
fn single_line(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    if value.is_empty() {
        return Err(SchedulerError::EmptyField { field });
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(invalid(
            field,
            "must be one line without leading or trailing whitespace",
        ));
    }
    Ok(())
}

/// Whether a rendered line itself spells a susetags
/// structural marker: a `+`, `-`, or `=` tag of three letters
/// and a colon (`+Aut:`, `-Req:`, `=Pkg: ...`). A value line
/// in that shape closes its section early and forges the
/// fields after it, so section-rendered values refuse it
/// whatever tag it names, known or not.
fn is_susetags_marker(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 5
        && matches!(bytes[0], b'+' | b'-' | b'=')
        && bytes[1..4].iter().all(u8::is_ascii_alphabetic)
        && bytes[4] == b':'
}

/// Whether a rendered line itself spells an archrepo section
/// header: a whole-line `%NAME%` (`%DESC%`, `%SHA256SUM%`,
/// `%FILES%`). A value line in that shape starts a forged
/// section inside the one being rendered.
fn is_arch_marker(value: &str) -> bool {
    let Some(name) = value
        .strip_prefix('%')
        .and_then(|rest| rest.strip_suffix('%'))
    else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Refuse a section-rendered value line that spells the
/// format's structural marker. The shared judgement every
/// raw line between section markers goes through, so free
/// text and list entries can never describe a different set
/// of fields than the one judged.
fn refuse_section_marker(
    field: &'static str,
    value: &str,
    is_marker: fn(&str) -> bool,
) -> Result<(), SchedulerError> {
    if is_marker(value) {
        return Err(invalid(
            field,
            "must not spell a section marker of the format",
        ));
    }
    Ok(())
}

/// Single-line free text rendered between section markers:
/// [`single_line`] plus the marker refusal.
fn section_single_line(
    field: &'static str,
    value: &str,
    is_marker: fn(&str) -> bool,
) -> Result<(), SchedulerError> {
    single_line(field, value)?;
    refuse_section_marker(field, value, is_marker)
}

/// Multi-line free text: non-empty first and last lines, no
/// control characters other than newline and tab, no carriage
/// returns, and no trailing whitespace on any line.
fn multi_line(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    if value.is_empty() {
        return Err(SchedulerError::EmptyField { field });
    }
    let illegal = value
        .chars()
        .any(|c| c == '\r' || (c.is_control() && c != '\n' && c != '\t'));
    if illegal
        || value.starts_with('\n')
        || value.ends_with('\n')
        || value.lines().any(|line| line.trim_end() != line)
    {
        return Err(invalid(
            field,
            "must not contain control characters, carriage returns, \
             or trailing whitespace",
        ));
    }
    Ok(())
}

/// Opaque token over an explicit charset: ASCII alphanumerics
/// plus `extra`.
fn token(field: &'static str, value: &str, extra: &str) -> Result<(), SchedulerError> {
    if value.is_empty() {
        return Err(SchedulerError::EmptyField { field });
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
    {
        return Err(invalid(field, "contains characters the format refuses"));
    }
    Ok(())
}

/// Sorted, deduplicated rendering of a string list.
fn sorted_dedup(values: impl Iterator<Item = String>) -> Vec<String> {
    values.collect::<BTreeSet<_>>().into_iter().collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Base64 shape judgement: standard alphabet, length a multiple
/// of four, padding only at the end and at most two characters,
/// and canonical pad bits — the unused low bits of the final
/// body character are zero, so one byte string has one
/// spelling.
fn validate_base64(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    let padding = value.bytes().rev().take_while(|b| *b == b'=').count();
    let body = &value[..value.len().saturating_sub(padding)];
    let alphabet = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let pad_bits_canonical = match (padding, body.bytes().next_back()) {
        (0, _) => true,
        (1, Some(last)) => alphabet(last).is_some_and(|value| value & 0b11 == 0),
        (2, Some(last)) => alphabet(last).is_some_and(|value| value & 0b1111 == 0),
        _ => false,
    };
    if value.is_empty()
        || !value.len().is_multiple_of(4)
        || padding > 2
        || !body.bytes().all(|b| alphabet(b).is_some())
        || !pad_bits_canonical
    {
        return Err(invalid(field, "must be base64"));
    }
    Ok(())
}

fn is_leap_year(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// RPM version/release component: no whitespace, `-`, or `:`.
fn validate_rpm_component(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    validate_name(field, value)?;
    if value.contains(['-', ':']) {
        return Err(invalid(field, "must not contain '-' or ':'"));
    }
    Ok(())
}

fn epoch_version(epoch: Option<u64>, version: &str) -> String {
    match epoch {
        Some(epoch) if epoch != 0 => format!("{epoch}:{version}"),
        _ => version.to_owned(),
    }
}

/// The version as file names spell it: a leading numeric epoch
/// is dropped. Callers validate the version grammar first, so a
/// `:` here is the epoch separator and nothing else.
fn version_without_epoch(version: &str) -> &str {
    version.split_once(':').map_or(version, |(_, rest)| rest)
}

/// Identity/locator agreement: the typed identity must spell
/// exactly the canonical file name of the artifact it binds.
fn check_identity_file_name(file_name: &str, expected: &str) -> Result<(), SchedulerError> {
    if file_name != expected {
        return Err(invalid(
            "file_name",
            "must be the canonical file name the package identity spells",
        ));
    }
    Ok(())
}

/// RPM identity judgement: name, version, release, and arch
/// must be the components the shared rpm file-name grammar
/// reads back from the canonical spelling (epoch omitted), so
/// a component outside that grammar is refused rather than
/// rendered into metadata no rpm file could carry. Returns
/// the canonical file name.
fn rpm_identity_file_name(
    name: &str,
    version: &str,
    release: &str,
    arch: &str,
) -> Result<String, SchedulerError> {
    let file_name = format!("{name}-{version}-{release}.{arch}.rpm");
    let parsed = RpmFileName::parse(&file_name);
    if !parsed.is_some_and(|parsed| {
        parsed.name == name
            && parsed.version == version
            && parsed.release == release
            && parsed.arch == arch
    }) {
        return Err(invalid(
            "name",
            "package identity must spell a canonical rpm file name",
        ));
    }
    Ok(file_name)
}

// ---------------------------------------------------------------------
// susetags
// ---------------------------------------------------------------------

/// Dependency comparison operator, as rendered between a
/// susetags dependency name and its EVR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SusetagsOperator {
    /// Less than (`<`).
    #[serde(rename = "<")]
    LessThan,
    /// Less than or equal (`<=`).
    #[serde(rename = "<=")]
    LessOrEqual,
    /// Equal (`=`).
    #[serde(rename = "=")]
    Equal,
    /// Not equal (`!=`).
    #[serde(rename = "!=")]
    NotEqual,
    /// Greater than or equal (`>=`).
    #[serde(rename = ">=")]
    GreaterOrEqual,
    /// Greater than (`>`).
    #[serde(rename = ">")]
    GreaterThan,
}

impl SusetagsOperator {
    fn as_str(self) -> &'static str {
        match self {
            SusetagsOperator::LessThan => "<",
            SusetagsOperator::LessOrEqual => "<=",
            SusetagsOperator::Equal => "=",
            SusetagsOperator::NotEqual => "!=",
            SusetagsOperator::GreaterOrEqual => ">=",
            SusetagsOperator::GreaterThan => ">",
        }
    }
}

/// One susetags dependency entry. Where rpm allows boolean
/// dependencies the name may be a whole boolean expression such
/// as `(foo or bar)`, carried verbatim in its canonical spelling
/// and carrying no operator or EVR of its own; the expression
/// shape and every EVR are judged by the shared spec-model
/// grammar. A plain name is a spec-model capability, or a zypp
/// namespaced capability (`pattern:base`) whose remainder is
/// one: the namespace spelling is zypp's, not rpm's, so the
/// shared grammar does not carry it. The `!=` operator is
/// likewise a zypp spelling the rpm grammar lacks; its EVR is
/// still judged by that grammar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SusetagsDependency {
    /// Dependency name, or a boolean expression in the lists
    /// that allow one.
    pub name: String,
    /// Comparison operator; requires `evr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<SusetagsOperator>,
    /// Compared EVR (`[epoch:]version[-release]`); requires
    /// `operator`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evr: Option<String>,
}

impl SusetagsDependency {
    fn validate(&self, section: &'static str) -> Result<(), SchedulerError> {
        // The rendered entry is a raw line inside its
        // `+Xxx:` section; it must not spell a marker line.
        refuse_section_marker("dependency name", &self.render(), is_susetags_marker)?;
        if self.name.is_empty() {
            return Err(SchedulerError::EmptyField {
                field: "dependency name",
            });
        }
        if self
            .name
            .chars()
            .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
        {
            return Err(invalid(
                "dependency name",
                "must not contain control characters or whitespace \
                 other than plain spaces",
            ));
        }
        let boolean_section = matches!(
            section,
            "Req" | "Prq" | "Con" | "Rec" | "Sug" | "Fre" | "Sup" | "Enh"
        );
        if self.name.contains(' ') || self.name.starts_with('(') {
            if !boolean_section {
                return Err(invalid(
                    "dependency name",
                    "must be a plain capability name in this dependency list",
                ));
            }
            if self.operator.is_some() || self.evr.is_some() {
                return Err(invalid(
                    "dependency name",
                    "is a boolean expression and must not carry an operator or EVR",
                ));
            }
            // The shared rich-dependency grammar judges the
            // shape, leaves and their EVR bounds included; the
            // canonical rendering must be the name as carried,
            // so padded or respaced expressions are refused
            // rather than rendered as a second spelling.
            return match RichDependency::parse(&self.name) {
                Some(parsed) if boolean_shape(&parsed) && parsed.to_string() == self.name => Ok(()),
                _ => Err(invalid(
                    "dependency name",
                    "must be a boolean dependency expression in canonical spelling",
                )),
            };
        }
        if !valid_plain_capability(&self.name) {
            return Err(invalid(
                "dependency name",
                "must be a plain capability name",
            ));
        }
        match (&self.operator, &self.evr) {
            (Some(_), Some(evr)) => {
                if Evr::parse(evr).is_none() {
                    return Err(invalid(
                        "dependency evr",
                        "must be an EVR ([epoch:]version[-release])",
                    ));
                }
                Ok(())
            }
            (None, None) => Ok(()),
            _ => Err(invalid(
                "dependency evr",
                "operator and EVR are required together",
            )),
        }
    }

    fn render(&self) -> String {
        match (&self.operator, &self.evr) {
            (Some(operator), Some(evr)) => {
                format!("{} {} {evr}", self.name, operator.as_str())
            }
            _ => self.name.clone(),
        }
    }
}

/// A plain susetags capability name: a spec-model capability,
/// or a zypp namespaced capability (`pattern:base`,
/// `namespace:language(en)`) whose remainder is one. The
/// namespace is a lowercase token; anything else the shared
/// grammar refuses is refused here too.
fn valid_plain_capability(name: &str) -> bool {
    fn capability(text: &str) -> bool {
        Capability::parse(text).is_some_and(|parsed| parsed.name == text && parsed.op.is_none())
    }
    if capability(name) {
        return true;
    }
    let Some((namespace, rest)) = name.split_once(':') else {
        return false;
    };
    namespace
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase())
        && namespace
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-._+".contains(c))
        && capability(rest)
}

/// Source package identity for a susetags `=Src:` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SusetagsSource {
    /// Source package name.
    pub name: String,
    /// Epoch; zero is the absent epoch and renders as absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// Source version.
    pub version: String,
    /// Source release.
    pub release: String,
    /// `src` or `nosrc`.
    pub arch: String,
}

impl SusetagsSource {
    fn validate(&self) -> Result<(), SchedulerError> {
        validate_name("source name", &self.name)?;
        validate_rpm_component("source version", &self.version)?;
        validate_rpm_component("source release", &self.release)?;
        if self.arch != "src" && self.arch != "nosrc" {
            return Err(invalid("source arch", "must be src or nosrc"));
        }
        rpm_identity_file_name(&self.name, &self.version, &self.release, &self.arch)?;
        Ok(())
    }
}

/// One `packages.DU` directory row: KiB and file counts in the
/// directory itself and in its subtree below it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SusetagsDiskUsage {
    /// Directory: `/` for the root, otherwise a relative path
    /// ending in `/` such as `usr/bin/`.
    pub directory: String,
    /// KiB of files directly in the directory.
    pub size_kib: u64,
    /// KiB of files in subdirectories.
    pub subtree_size_kib: u64,
    /// Files directly in the directory.
    pub file_count: u64,
    /// Files in subdirectories.
    pub subtree_file_count: u64,
}

impl SusetagsDiskUsage {
    fn validate(&self) -> Result<(), SchedulerError> {
        let dir = &self.directory;
        let shape_ok = dir == "/"
            || (!dir.starts_with('/')
                && dir.ends_with('/')
                && !dir.contains("//")
                && !dir.split('/').any(|part| part == "." || part == ".."));
        if !shape_ok {
            return Err(invalid(
                "disk usage directory",
                "must be / or a relative path ending in / without dot components",
            ));
        }
        if dir.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(invalid(
                "disk usage directory",
                "must not contain whitespace or control characters",
            ));
        }
        // The rendered row is a raw line inside `+Dir:`; it
        // must not spell a marker line.
        refuse_section_marker(
            "disk usage directory",
            &format!(
                "{} {} {} {} {}",
                self.directory,
                self.size_kib,
                self.subtree_size_kib,
                self.file_count,
                self.subtree_file_count
            ),
            is_susetags_marker,
        )?;
        Ok(())
    }
}

/// The header inputs susetags metadata needs for one rpm
/// artifact. `file_name` binds the input to its [`Artifact`];
/// size and checksum are read from the artifact, never restated
/// here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SusetagsPackage {
    /// Bare file name of the artifact this entry describes.
    pub file_name: String,
    /// Package name.
    pub name: String,
    /// Package architecture; the publish target arch or `noarch`.
    pub arch: String,
    /// Epoch; absent and zero render as absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// Package version.
    pub version: String,
    /// Package release.
    pub release: String,
    /// Package group (`=Grp:`), when the header carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// License expression (`=Lic:`).
    pub license: String,
    /// Vendor (`=Vnd:`), when the header carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// Source package (`=Src:`), when the header carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SusetagsSource>,
    /// Package build time, seconds since the epoch (`=Tim:`).
    pub build_time: u64,
    /// Installed size in bytes (second `=Siz:` value).
    pub installed_size_bytes: u64,
    /// Requires entries (`+Req:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<SusetagsDependency>,
    /// Pre-requires entries (`+Prq:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_requires: Vec<SusetagsDependency>,
    /// Provides entries (`+Prv:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<SusetagsDependency>,
    /// Conflicts entries (`+Con:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<SusetagsDependency>,
    /// Obsoletes entries (`+Obs:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obsoletes: Vec<SusetagsDependency>,
    /// Recommends entries (`+Rec:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommends: Vec<SusetagsDependency>,
    /// Suggests entries (`+Sug:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggests: Vec<SusetagsDependency>,
    /// Freshens entries (`+Fre:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub freshens: Vec<SusetagsDependency>,
    /// Supplements entries (`+Sup:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supplements: Vec<SusetagsDependency>,
    /// Enhances entries (`+Enh:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enhances: Vec<SusetagsDependency>,
    /// Authors (`+Aut:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authors: Vec<String>,
    /// Keywords (`+Kwd:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    /// Disk-usage rows for `packages.DU`; exactly one row names
    /// the root directory `/`.
    pub disk_usage: Vec<SusetagsDiskUsage>,
}

impl SusetagsPackage {
    fn dependency_sections(&self) -> [(&'static str, &Vec<SusetagsDependency>); 10] {
        [
            ("Req", &self.requires),
            ("Prq", &self.pre_requires),
            ("Prv", &self.provides),
            ("Con", &self.conflicts),
            ("Obs", &self.obsoletes),
            ("Rec", &self.recommends),
            ("Sug", &self.suggests),
            ("Fre", &self.freshens),
            ("Sup", &self.supplements),
            ("Enh", &self.enhances),
        ]
    }

    fn validate(&self) -> Result<(), SchedulerError> {
        validate_bare_file_name(&self.file_name)?;
        validate_name("name", &self.name)?;
        if self.name.contains('/') {
            return Err(invalid("name", "must not contain a path separator"));
        }
        validate_name("arch", &self.arch)?;
        validate_rpm_component("version", &self.version)?;
        validate_rpm_component("release", &self.release)?;
        check_identity_file_name(
            &self.file_name,
            &rpm_identity_file_name(&self.name, &self.version, &self.release, &self.arch)?,
        )?;
        if let Some(group) = &self.group {
            single_line("group", group)?;
        }
        single_line("license", &self.license)?;
        if let Some(vendor) = &self.vendor {
            single_line("vendor", vendor)?;
        }
        if let Some(source) = &self.source {
            source.validate()?;
        }
        for (section, entries) in self.dependency_sections() {
            for entry in entries {
                entry.validate(section)?;
            }
        }
        for author in &self.authors {
            section_single_line("authors", author, is_susetags_marker)?;
        }
        for keyword in &self.keywords {
            section_single_line("keywords", keyword, is_susetags_marker)?;
        }
        if self.disk_usage.is_empty() {
            return Err(SchedulerError::EmptyField {
                field: "disk_usage",
            });
        }
        let mut directories = BTreeSet::new();
        for row in &self.disk_usage {
            row.validate()?;
            if !directories.insert(row.directory.as_str()) {
                return Err(invalid("disk_usage", "names one directory twice"));
            }
        }
        if !directories.contains("/") {
            return Err(invalid("disk_usage", "must carry a root directory row"));
        }
        Ok(())
    }

    fn identity(&self) -> (String, String, String) {
        (
            self.name.clone(),
            format!(
                "{}-{}",
                epoch_version(self.epoch, &self.version),
                self.release
            ),
            self.arch.clone(),
        )
    }
}

/// Everything the susetags writer needs beyond the publish set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SusetagsInput {
    /// One package input per artifact in the publish set; order
    /// carries no meaning.
    pub packages: Vec<SusetagsPackage>,
}

/// Generated susetags metadata: the `packages` and
/// `packages.DU` documents with their checksums and sizes, for
/// callers that index or record them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SusetagsMetadata {
    /// `packages` contents, uncompressed.
    pub packages: String,
    /// `packages.DU` contents, uncompressed.
    pub packages_du: String,
    /// Lowercase hex SHA-256 of `packages`.
    pub packages_sha256: String,
    /// Size of `packages` in bytes.
    pub packages_size_bytes: u64,
    /// Lowercase hex SHA-256 of `packages_du`.
    pub packages_du_sha256: String,
    /// Size of `packages_du` in bytes.
    pub packages_du_size_bytes: u64,
}

fn susetags_packages<'a>(
    set: &'a PublishSet,
    packages: &'a [SusetagsPackage],
    format: &'static str,
) -> Result<BTreeMap<&'a str, (&'a Artifact, &'a SusetagsPackage)>, SchedulerError> {
    for package in packages {
        package.validate()?;
    }
    let artifacts = agree(
        set,
        format,
        &["rpm"],
        &[".rpm"],
        packages.iter().map(|p| p.file_name.as_str()),
    )?;
    let mut by_name = BTreeMap::new();
    let mut identities = BTreeSet::new();
    for package in packages {
        check_arch(format, set, &package.arch, "noarch")?;
        if !identities.insert(package.identity()) {
            let (name, evr, arch) = package.identity();
            return Err(duplicate_identity(&name, evr, &arch));
        }
        by_name.insert(
            package.file_name.as_str(),
            (artifacts[package.file_name.as_str()], package),
        );
    }
    Ok(by_name)
}

fn render_susetags(by_name: &BTreeMap<&str, (&Artifact, &SusetagsPackage)>) -> (String, String) {
    let mut packages = String::from("=Ver: 2.0\n");
    let mut packages_du = String::from("=Ver: 2.0\n");
    for (file_name, (artifact, package)) in by_name {
        let pkg_line = format!(
            "=Pkg: {} {} {} {}\n",
            package.name,
            epoch_version(package.epoch, &package.version),
            package.release,
            package.arch
        );
        packages.push_str("\n##----------------------------------------\n");
        packages.push_str(&pkg_line);
        packages.push_str(&format!("=Cks: SHA256 {}\n", artifact.sha256));
        for (section, entries) in package.dependency_sections() {
            let lines = sorted_dedup(entries.iter().map(SusetagsDependency::render));
            if lines.is_empty() {
                continue;
            }
            packages.push_str(&format!("+{section}:\n"));
            for line in lines {
                packages.push_str(&line);
                packages.push('\n');
            }
            packages.push_str(&format!("-{section}:\n"));
        }
        if let Some(group) = &package.group {
            packages.push_str(&format!("=Grp: {group}\n"));
        }
        packages.push_str(&format!("=Lic: {}\n", package.license));
        if let Some(vendor) = &package.vendor {
            packages.push_str(&format!("=Vnd: {vendor}\n"));
        }
        if let Some(source) = &package.source {
            packages.push_str(&format!(
                "=Src: {} {} {} {}\n",
                source.name,
                epoch_version(source.epoch, &source.version),
                source.release,
                source.arch
            ));
        }
        packages.push_str(&format!("=Tim: {}\n", package.build_time));
        packages.push_str(&format!("=Loc: 1 {file_name}\n"));
        packages.push_str(&format!(
            "=Siz: {} {}\n",
            artifact.size_bytes, package.installed_size_bytes
        ));
        for (section, values) in [("Aut", &package.authors), ("Kwd", &package.keywords)] {
            let lines = sorted_dedup(values.iter().cloned());
            if lines.is_empty() {
                continue;
            }
            packages.push_str(&format!("+{section}:\n"));
            for line in lines {
                packages.push_str(&line);
                packages.push('\n');
            }
            packages.push_str(&format!("-{section}:\n"));
        }

        packages_du.push_str("\n##----------------------------------------\n");
        packages_du.push_str(&pkg_line);
        packages_du.push_str("+Dir:\n");
        let mut rows: Vec<&SusetagsDiskUsage> = package.disk_usage.iter().collect();
        rows.sort_by(|a, b| a.directory.cmp(&b.directory));
        for row in rows {
            packages_du.push_str(&format!(
                "{} {} {} {} {}\n",
                row.directory,
                row.size_kib,
                row.subtree_size_kib,
                row.file_count,
                row.subtree_file_count
            ));
        }
        packages_du.push_str("-Dir:\n");
    }
    (packages, packages_du)
}

fn susetags_metadata(packages: String, packages_du: String) -> SusetagsMetadata {
    SusetagsMetadata {
        packages_sha256: sha256_hex(packages.as_bytes()),
        packages_size_bytes: packages.len() as u64,
        packages_du_sha256: sha256_hex(packages_du.as_bytes()),
        packages_du_size_bytes: packages_du.len() as u64,
        packages,
        packages_du,
    }
}

/// Generate susetags `packages` and `packages.DU` for one
/// publish set. The caller places both under the repository
/// description directory (`suse/setup/descr/` in the zypp
/// layout) and the artifacts where `=Loc:` resolves them:
/// `<DATADIR>/<arch>/<file_name>` on media 1.
pub fn write_susetags(
    set: &PublishSet,
    input: &SusetagsInput,
) -> Result<SusetagsMetadata, SchedulerError> {
    let by_name = susetags_packages(set, &input.packages, "susetags package")?;
    let (packages, packages_du) = render_susetags(&by_name);
    Ok(susetags_metadata(packages, packages_du))
}

// ---------------------------------------------------------------------
// zypp
// ---------------------------------------------------------------------

/// Product identification for a zypp `content` `DISTRO` line:
/// a CPE id and the human-readable label after the comma.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZyppDistro {
    /// CPE id, such as `cpe:/o:example:example:1`.
    pub cpe: String,
    /// Human-readable product label.
    pub label: String,
}

/// One signing key the zypp `content` index names (`KEY`
/// line): the key file beside the index and its SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZyppKey {
    /// Bare key file name, such as `gpg-pubkey-12345678-abcdef01.asc`.
    pub file_name: String,
    /// Lowercase hex SHA-256 of the key file.
    pub sha256: String,
}

/// Everything the zypp writer needs beyond the publish set: the
/// `content` index fields plus the susetags package inputs the
/// index describes. At least one of `distro` and `product` must
/// identify the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZyppInput {
    /// Product name (`PRODUCT`), when the repository is a product.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Product version (`VERSION`); requires `product`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Distribution identification (`DISTRO`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro: Option<ZyppDistro>,
    /// Repository vendor (`VENDOR`).
    pub vendor: String,
    /// Repository id (`REPOID`), when the caller assigns one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    /// Languages the description files cover (`LINGUAS`); order
    /// carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linguas: Vec<String>,
    /// Repository keywords (`KEYWORDS`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    /// Repository flags (`FLAGS`), such as `update`; order
    /// carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
    /// Product requires (`REQUIRES`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<SusetagsDependency>,
    /// Product conflicts (`CONFLICTS`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<SusetagsDependency>,
    /// Product obsoletes (`OBSOLETES`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obsoletes: Vec<SusetagsDependency>,
    /// Product enhances (`ENHANCES`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enhances: Vec<SusetagsDependency>,
    /// Signing keys (`KEY` lines); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<ZyppKey>,
    /// One package input per artifact in the publish set; order
    /// carries no meaning.
    pub packages: Vec<SusetagsPackage>,
}

/// Generated zypp metadata: the `content` index and the
/// susetags documents it checksums, with the document
/// checksums and sizes for callers that record them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZyppMetadata {
    /// `content` contents.
    pub content: String,
    /// `suse/setup/descr/packages` contents, uncompressed.
    pub packages: String,
    /// `suse/setup/descr/packages.DU` contents, uncompressed.
    pub packages_du: String,
    /// Lowercase hex SHA-256 of `packages`, as the `META` line
    /// carries it.
    pub packages_sha256: String,
    /// Size of `packages` in bytes.
    pub packages_size_bytes: u64,
    /// Lowercase hex SHA-256 of `packages_du`, as the `META`
    /// line carries it.
    pub packages_du_sha256: String,
    /// Size of `packages_du` in bytes.
    pub packages_du_size_bytes: u64,
}

/// Generate a zypp YaST2 repository index: `content` plus the
/// susetags `packages` and `packages.DU` it checksums with
/// `META SHA256` lines. This is the repository form libzypp
/// reads as type `yast2`/`susetags`, distinct from the rpmmd
/// form `write_rpmmd` emits. The caller places `content` at
/// the repository root, the description files under
/// `suse/setup/descr/`, the artifacts under `suse/<arch>/`,
/// and any named key files beside `content`; signing the
/// index stays with the caller.
pub fn write_zypp(set: &PublishSet, input: &ZyppInput) -> Result<ZyppMetadata, SchedulerError> {
    if input.product.is_none() && input.distro.is_none() {
        return Err(invalid(
            "zypp repository",
            "must carry a product or distro identification",
        ));
    }
    if input.version.is_some() && input.product.is_none() {
        return Err(invalid("version", "requires a product"));
    }
    if let Some(product) = &input.product {
        single_line("product", product)?;
    }
    if let Some(version) = &input.version {
        validate_name("version", version)?;
    }
    if let Some(distro) = &input.distro {
        validate_name("distro cpe", &distro.cpe)?;
        if distro.cpe.contains(',') {
            return Err(invalid("distro cpe", "must not contain a comma"));
        }
        single_line("distro label", &distro.label)?;
    }
    single_line("vendor", &input.vendor)?;
    if let Some(repo_id) = &input.repo_id {
        validate_name("repo_id", repo_id)?;
    }
    for lingua in &input.linguas {
        token("linguas", lingua, "_")?;
    }
    for keyword in &input.keywords {
        validate_name("keywords", keyword)?;
    }
    for flag in &input.flags {
        token("flags", flag, "-")?;
    }
    for (section, entries) in [
        ("Req", &input.requires),
        ("Con", &input.conflicts),
        ("Obs", &input.obsoletes),
        ("Enh", &input.enhances),
    ] {
        for entry in entries {
            entry.validate(section)?;
        }
    }
    let mut key_names = BTreeSet::new();
    for key in &input.keys {
        validate_bare_file_name(&key.file_name)?;
        // A key file sits beside `content`; naming it for the
        // index or a description document would collide with
        // the repository files the caller places there.
        if matches!(
            key.file_name.as_str(),
            "content" | "packages" | "packages.DU"
        ) {
            return Err(invalid(
                "key file_name",
                "must not name a reserved repository file",
            ));
        }
        if !is_lower_hex(&key.sha256, 64) {
            return Err(invalid("key sha256", "must be 64 lowercase hex characters"));
        }
        if !key_names.insert(key.file_name.as_str()) {
            return Err(invalid("keys", "names one key file twice"));
        }
    }

    let by_name = susetags_packages(set, &input.packages, "zypp package")?;
    let (packages, packages_du) = render_susetags(&by_name);
    let meta = susetags_metadata(packages, packages_du);

    let mut content = String::new();
    let mut keyword_line = |keyword: &str, value: &str| {
        content.push_str(&format!("{keyword:<14}{value}\n"));
    };
    keyword_line("CONTENTSTYLE", "11");
    keyword_line("DATADIR", "suse");
    keyword_line("DESCRDIR", "suse/setup/descr");
    if let Some(distro) = &input.distro {
        keyword_line("DISTRO", &format!("{},{}", distro.cpe, distro.label));
    }
    let flags = sorted_dedup(input.flags.iter().cloned());
    if !flags.is_empty() {
        keyword_line("FLAGS", &flags.join(" "));
    }
    let keywords = sorted_dedup(input.keywords.iter().cloned());
    if !keywords.is_empty() {
        keyword_line("KEYWORDS", &keywords.join(" "));
    }
    let linguas = sorted_dedup(input.linguas.iter().cloned());
    if !linguas.is_empty() {
        keyword_line("LINGUAS", &linguas.join(" "));
    }
    if let Some(product) = &input.product {
        keyword_line("PRODUCT", product);
    }
    if let Some(repo_id) = &input.repo_id {
        keyword_line("REPOID", repo_id);
    }
    keyword_line("VENDOR", &input.vendor);
    if let Some(version) = &input.version {
        keyword_line("VERSION", version);
    }
    for (keyword, entries) in [
        ("REQUIRES", &input.requires),
        ("CONFLICTS", &input.conflicts),
        ("OBSOLETES", &input.obsoletes),
        ("ENHANCES", &input.enhances),
    ] {
        for line in sorted_dedup(entries.iter().map(SusetagsDependency::render)) {
            keyword_line(keyword, &line);
        }
    }
    content.push_str(&format!("META SHA256 {}  packages\n", meta.packages_sha256));
    content.push_str(&format!(
        "META SHA256 {}  packages.DU\n",
        meta.packages_du_sha256
    ));
    let mut keys: Vec<&ZyppKey> = input.keys.iter().collect();
    keys.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    for key in keys {
        content.push_str(&format!("KEY SHA256  {}  {}\n", key.sha256, key.file_name));
    }

    Ok(ZyppMetadata {
        content,
        packages: meta.packages,
        packages_du: meta.packages_du,
        packages_sha256: meta.packages_sha256,
        packages_size_bytes: meta.packages_size_bytes,
        packages_du_sha256: meta.packages_du_sha256,
        packages_du_size_bytes: meta.packages_du_size_bytes,
    })
}

// ---------------------------------------------------------------------
// debrepo
// ---------------------------------------------------------------------

/// Dependency comparison operator, as rendered in a Debian
/// relationship field. The legacy single-character spellings
/// are not offered: in Debian grammar `<` and `>` mean `<=`
/// and `>=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DebOperator {
    /// Strictly earlier (`<<`).
    #[serde(rename = "<<")]
    LessThan,
    /// Earlier or equal (`<=`).
    #[serde(rename = "<=")]
    LessOrEqual,
    /// Exactly equal (`=`).
    #[serde(rename = "=")]
    Equal,
    /// Later or equal (`>=`).
    #[serde(rename = ">=")]
    GreaterOrEqual,
    /// Strictly later (`>>`).
    #[serde(rename = ">>")]
    GreaterThan,
}

impl DebOperator {
    fn as_str(self) -> &'static str {
        match self {
            DebOperator::LessThan => "<<",
            DebOperator::LessOrEqual => "<=",
            DebOperator::Equal => "=",
            DebOperator::GreaterOrEqual => ">=",
            DebOperator::GreaterThan => ">>",
        }
    }
}

/// One alternative of a Debian dependency in a binary
/// `Packages` relationship: a package name with an optional
/// architecture qualifier (`name:arch`) and version relation.
/// Architecture restriction lists (`[amd64 !arm64]`) are
/// source-template (`debian/control`) syntax only and are
/// refused here; resolve them before building this model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebPackageRef {
    /// Package name.
    pub name: String,
    /// Architecture qualifier, rendered as `name:arch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Comparison operator; requires `version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<DebOperator>,
    /// Compared version; requires `operator`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Architecture restrictions. Must be empty: the bracket
    /// syntax is permitted only in the source template, never
    /// in a binary relationship. The field is retained so a
    /// caller carrying restrictions is refused explicitly
    /// instead of having them silently dropped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arch_restrictions: Vec<String>,
}

impl DebPackageRef {
    fn validate(&self, section: &'static str) -> Result<(), SchedulerError> {
        validate_deb_name("dependency name", &self.name)?;
        if let Some(arch) = &self.arch {
            token("dependency arch", arch, "-")?;
        }
        match (&self.operator, &self.version) {
            (Some(operator), Some(version)) => {
                validate_deb_version("dependency version", version)?;
                if section == "Provides" && *operator != DebOperator::Equal {
                    return Err(invalid(
                        "dependency operator",
                        "Provides carries only an equal relation",
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(invalid(
                    "dependency version",
                    "operator and version are required together",
                ));
            }
        }
        if !self.arch_restrictions.is_empty() {
            return Err(invalid(
                "arch restrictions",
                "not permitted in a binary relationship; resolve source-template restrictions before rendering",
            ));
        }
        Ok(())
    }

    fn render(&self) -> String {
        let mut rendered = self.name.clone();
        if let Some(arch) = &self.arch {
            rendered.push(':');
            rendered.push_str(arch);
        }
        if let (Some(operator), Some(version)) = (&self.operator, &self.version) {
            rendered.push_str(&format!(" ({} {version})", operator.as_str()));
        }
        rendered
    }
}

/// One Debian dependency: one or more alternatives joined by
/// ` | ` in the relationship field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebDependency {
    /// Alternatives, at least one; order carries no meaning.
    pub alternatives: Vec<DebPackageRef>,
}

impl DebDependency {
    fn validate(&self, section: &'static str) -> Result<(), SchedulerError> {
        if self.alternatives.is_empty() {
            return Err(SchedulerError::EmptyField {
                field: "dependency alternatives",
            });
        }
        for alternative in &self.alternatives {
            alternative.validate(section)?;
        }
        Ok(())
    }

    fn render(&self) -> String {
        sorted_dedup(self.alternatives.iter().map(DebPackageRef::render)).join(" | ")
    }
}

/// Debian package priority (`Priority:`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DebPriority {
    /// Required.
    Required,
    /// Important.
    Important,
    /// Standard.
    Standard,
    /// Optional.
    Optional,
    /// Extra (legacy spelling of optional).
    Extra,
}

impl DebPriority {
    fn as_str(self) -> &'static str {
        match self {
            DebPriority::Required => "required",
            DebPriority::Important => "important",
            DebPriority::Standard => "standard",
            DebPriority::Optional => "optional",
            DebPriority::Extra => "extra",
        }
    }
}

/// Debian multi-arch declaration (`Multi-Arch:`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DebMultiArch {
    /// Same version co-installable across architectures.
    Same,
    /// Satisfies dependencies of other architectures.
    Foreign,
    /// Allows `name:arch` dependencies from other architectures.
    Allowed,
    /// No multi-arch behaviour.
    No,
}

impl DebMultiArch {
    fn as_str(self) -> &'static str {
        match self {
            DebMultiArch::Same => "same",
            DebMultiArch::Foreign => "foreign",
            DebMultiArch::Allowed => "allowed",
            DebMultiArch::No => "no",
        }
    }
}

/// Debian package name judgement: at least two characters,
/// lowercase letters, digits, `-`, `+`, and `.`, starting with
/// a letter or digit.
fn validate_deb_name(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    let shape_ok = value.len() >= 2
        && value
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-+.".contains(c));
    if !shape_ok {
        return Err(invalid(
            field,
            "must be a Debian package name (lowercase, at least two characters)",
        ));
    }
    Ok(())
}

/// Debian version judgement: optional numeric epoch, upstream
/// version starting with a digit over alphanumerics and
/// `. + - ~`, and an optional Debian revision after the last
/// `-` over alphanumerics and `. + ~`.
fn validate_deb_version(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    let invalid_version = || {
        invalid(
            field,
            "must be a Debian version ([epoch:]upstream[-revision])",
        )
    };
    if value.is_empty() {
        return Err(SchedulerError::EmptyField { field });
    }
    let rest = match value.split_once(':') {
        Some((epoch, rest)) => {
            if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid_version());
            }
            rest
        }
        None => value,
    };
    if rest.contains(':') {
        return Err(invalid_version());
    }
    let (upstream, revision) = match rest.rsplit_once('-') {
        Some((upstream, revision)) => (upstream, Some(revision)),
        None => (rest, None),
    };
    if !upstream.chars().next().is_some_and(|c| c.is_ascii_digit())
        || !upstream
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".+-~".contains(c))
    {
        return Err(invalid_version());
    }
    if let Some(revision) = revision
        && (revision.is_empty()
            || !revision
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".+~".contains(c)))
    {
        return Err(invalid_version());
    }
    Ok(())
}

/// The header inputs a `Packages` stanza needs for one deb
/// artifact. `file_name` binds the input to its [`Artifact`];
/// size and checksum are read from the artifact, never restated
/// here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebPackage {
    /// Bare file name of the artifact this stanza describes.
    pub file_name: String,
    /// Package name.
    pub name: String,
    /// Source package name (`Source:`), when it differs or a
    /// source version is carried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Source version, rendered as `Source: name (version)`;
    /// requires `source`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    /// Package version.
    pub version: String,
    /// Package architecture; the publish target arch or `all`.
    pub arch: String,
    /// Maintainer identity.
    pub maintainer: String,
    /// Installed size in KiB (`Installed-Size:`).
    pub installed_size_kib: u64,
    /// Depends entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends: Vec<DebDependency>,
    /// Pre-Depends entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_depends: Vec<DebDependency>,
    /// Recommends entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommends: Vec<DebDependency>,
    /// Suggests entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggests: Vec<DebDependency>,
    /// Enhances entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enhances: Vec<DebDependency>,
    /// Conflicts entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<DebDependency>,
    /// Breaks entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub breaks: Vec<DebDependency>,
    /// Replaces entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaces: Vec<DebDependency>,
    /// Provides entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<DebDependency>,
    /// Section, such as `utils` or `contrib/utils`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// Priority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<DebPriority>,
    /// Multi-arch declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi_arch: Option<DebMultiArch>,
    /// Essential package (`Essential: yes`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub essential: bool,
    /// Upstream homepage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Description: synopsis on the first line, long text on
    /// the following lines, blank lines between paragraphs.
    pub description: String,
}

impl DebPackage {
    fn dependency_sections(&self) -> [(&'static str, &Vec<DebDependency>); 9] {
        [
            ("Depends", &self.depends),
            ("Pre-Depends", &self.pre_depends),
            ("Recommends", &self.recommends),
            ("Suggests", &self.suggests),
            ("Enhances", &self.enhances),
            ("Conflicts", &self.conflicts),
            ("Breaks", &self.breaks),
            ("Replaces", &self.replaces),
            ("Provides", &self.provides),
        ]
    }

    fn validate(&self) -> Result<(), SchedulerError> {
        validate_bare_file_name(&self.file_name)?;
        validate_deb_name("name", &self.name)?;
        if let Some(source) = &self.source {
            validate_deb_name("source", source)?;
        }
        if let Some(source_version) = &self.source_version {
            if self.source.is_none() {
                return Err(invalid("source_version", "requires a source"));
            }
            validate_deb_version("source_version", source_version)?;
        }
        validate_deb_version("version", &self.version)?;
        token("arch", &self.arch, "-")?;
        check_identity_file_name(
            &self.file_name,
            &format!(
                "{}_{}_{}.deb",
                self.name,
                version_without_epoch(&self.version),
                self.arch
            ),
        )?;
        single_line("maintainer", &self.maintainer)?;
        for (section, entries) in self.dependency_sections() {
            for entry in entries {
                entry.validate(section)?;
            }
        }
        if let Some(section) = &self.section {
            let shape_ok = !section.starts_with('/')
                && !section.ends_with('/')
                && section
                    .split('/')
                    .all(|part| !part.is_empty() && part != "." && part != "..");
            if !shape_ok {
                return Err(invalid("section", "must be a section path"));
            }
            for part in section.split('/') {
                token("section", part, "-")?;
            }
        }
        if let Some(homepage) = &self.homepage {
            validate_name("homepage", homepage)?;
        }
        multi_line("description", &self.description)?;
        let synopsis = self.description.lines().next().unwrap_or_default();
        if synopsis.trim() != synopsis || synopsis.is_empty() {
            return Err(invalid(
                "description",
                "synopsis line must not be empty or padded",
            ));
        }
        Ok(())
    }
}

/// Everything the debrepo writer needs beyond the publish set:
/// the `Release` fields plus one package input per artifact.
/// The writer emits one component's `Packages` for the publish
/// target arch, so `architectures` names exactly that arch,
/// optionally beside `all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebrepoInput {
    /// Release origin (`Origin:`).
    pub origin: String,
    /// Release label (`Label:`).
    pub label: String,
    /// Suite name (`Suite:`).
    pub suite: String,
    /// Codename (`Codename:`).
    pub codename: String,
    /// Release version (`Version:`), when the suite carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Release date (`Date:`) in UTC, spelled
    /// `Fri, 01 Jan 2027 00:00:00 UTC`; the weekday must match
    /// the date.
    pub date: String,
    /// Expiry (`Valid-Until:`), same spelling, not before `date`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    /// Architectures (`Architectures:`): the publish target
    /// arch, optionally beside `all`; order carries no meaning.
    pub architectures: Vec<String>,
    /// The one component (`Components:`) the `Packages` file
    /// belongs to.
    pub component: String,
    /// Release description (`Description:`), one line.
    pub description: String,
    /// Acquire-by-hash (`Acquire-By-Hash: yes`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub acquire_by_hash: bool,
    /// One package input per artifact in the publish set; order
    /// carries no meaning.
    pub packages: Vec<DebPackage>,
}

/// Generated debrepo metadata: the `Packages` document and the
/// `Release` document indexing it, with the `Packages`
/// checksum, size, and path the `Release` carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebrepoMetadata {
    /// `Packages` contents, uncompressed.
    pub packages: String,
    /// `Release` contents.
    pub release: String,
    /// Path of `Packages` relative to the `Release` location,
    /// as the `SHA256:` entry names it.
    pub packages_path: String,
    /// Lowercase hex SHA-256 of `packages`.
    pub packages_sha256: String,
    /// Size of `packages` in bytes.
    pub packages_size_bytes: u64,
}

/// Parse the one accepted `Release` date spelling, returning a
/// comparable tuple. The weekday is judged against the date,
/// so a caller-supplied date cannot disagree with itself.
fn parse_deb_date(
    field: &'static str,
    value: &str,
) -> Result<(u64, u64, u64, u64, u64, u64), SchedulerError> {
    let invalid_date = || invalid(field, "must be spelled like Fri, 01 Jan 2027 00:00:00 UTC");
    let bytes = value.as_bytes();
    // ASCII first: the fixed-offset slices below are only char
    // boundaries in an ASCII spelling, and a multibyte value of
    // the same byte length must be refused, never sliced.
    if !value.is_ascii()
        || bytes.len() != 29
        || &value[3..5] != ", "
        || &value[7..8] != " "
        || &value[11..12] != " "
        || &value[16..17] != " "
        || &value[19..20] != ":"
        || &value[22..23] != ":"
        || &value[25..29] != " UTC"
    {
        return Err(invalid_date());
    }
    let number = |range: std::ops::Range<usize>| -> Result<u64, SchedulerError> {
        let text = &value[range];
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid_date());
        }
        text.parse().map_err(|_| invalid_date())
    };
    let day = number(5..7)?;
    let year = number(12..16)?;
    let hour = number(17..19)?;
    let minute = number(20..22)?;
    let second = number(23..25)?;
    let month = match &value[8..11] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return Err(invalid_date()),
    };
    if year == 0
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(invalid_date());
    }
    // Days since 1970-01-01 (a Thursday) by the civil calendar.
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = adjusted_year / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era;
    // 1970-01-01 is day 719468 in this count and was a Thursday.
    let weekday = (days + 3) % 7;
    let expected = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][weekday as usize];
    if &value[0..3] != expected {
        return Err(invalid(field, "weekday does not match the date"));
    }
    Ok((year, month, day, hour, minute, second))
}

/// Generate `Packages` and `Release` for one publish set. The
/// caller places `Release` under `dists/<suite>/`, `Packages`
/// at the returned path below it, and the artifacts at the
/// archive root the `Filename:` fields are relative to;
/// signing the release stays with the caller.
pub fn write_debrepo(
    set: &PublishSet,
    input: &DebrepoInput,
) -> Result<DebrepoMetadata, SchedulerError> {
    single_line("origin", &input.origin)?;
    single_line("label", &input.label)?;
    // Suite and codename each name one path component under
    // `dists/`; an empty dot component (`.`, `..`, a leading,
    // trailing, or doubled dot) names no component at all.
    for (field, value) in [("suite", &input.suite), ("codename", &input.codename)] {
        token(field, value, "-._")?;
        if value.split('.').any(|part| part.is_empty()) {
            return Err(invalid(field, "must not contain empty dot components"));
        }
    }
    if let Some(version) = &input.version {
        validate_name("version", version)?;
    }
    let date = parse_deb_date("date", &input.date)?;
    if let Some(valid_until) = &input.valid_until
        && parse_deb_date("valid_until", valid_until)? < date
    {
        return Err(invalid("valid_until", "must not be before date"));
    }
    token("component", &input.component, "-")?;
    single_line("description", &input.description)?;
    for package in &input.packages {
        package.validate()?;
    }
    let artifacts = agree(
        set,
        "debrepo package",
        &["deb"],
        &[".deb"],
        input.packages.iter().map(|p| p.file_name.as_str()),
    )?;
    let architectures = sorted_dedup(input.architectures.iter().cloned());
    let expected_architectures: Vec<String> = if set.arch == "all" {
        vec!["all".to_owned()]
    } else {
        sorted_dedup([set.arch.clone(), "all".to_owned()].into_iter())
    };
    if architectures != expected_architectures && architectures != vec![set.arch.clone()] {
        return Err(invalid(
            "architectures",
            "must name the publish target arch, optionally beside all",
        ));
    }

    let mut by_name = BTreeMap::new();
    let mut identities = BTreeSet::new();
    for package in &input.packages {
        check_arch("debrepo package", set, &package.arch, "all")?;
        let identity = (
            package.name.clone(),
            package.version.clone(),
            package.arch.clone(),
        );
        if !identities.insert(identity) {
            return Err(duplicate_identity(
                &package.name,
                package.version.clone(),
                &package.arch,
            ));
        }
        by_name.insert(
            package.file_name.as_str(),
            (artifacts[package.file_name.as_str()], package),
        );
    }

    let mut packages = String::new();
    for (file_name, (artifact, package)) in &by_name {
        packages.push_str(&format!("Package: {}\n", package.name));
        if let Some(source) = &package.source {
            match &package.source_version {
                Some(source_version) => {
                    packages.push_str(&format!("Source: {source} ({source_version})\n"));
                }
                None => packages.push_str(&format!("Source: {source}\n")),
            }
        }
        packages.push_str(&format!("Version: {}\n", package.version));
        packages.push_str(&format!("Architecture: {}\n", package.arch));
        packages.push_str(&format!("Maintainer: {}\n", package.maintainer));
        packages.push_str(&format!("Installed-Size: {}\n", package.installed_size_kib));
        for (section, entries) in package.dependency_sections() {
            let lines = sorted_dedup(entries.iter().map(DebDependency::render));
            if !lines.is_empty() {
                packages.push_str(&format!("{section}: {}\n", lines.join(", ")));
            }
        }
        if let Some(section) = &package.section {
            packages.push_str(&format!("Section: {section}\n"));
        }
        if let Some(priority) = &package.priority {
            packages.push_str(&format!("Priority: {}\n", priority.as_str()));
        }
        if let Some(multi_arch) = &package.multi_arch {
            packages.push_str(&format!("Multi-Arch: {}\n", multi_arch.as_str()));
        }
        if package.essential {
            packages.push_str("Essential: yes\n");
        }
        if let Some(homepage) = &package.homepage {
            packages.push_str(&format!("Homepage: {homepage}\n"));
        }
        packages.push_str(&format!("Filename: {file_name}\n"));
        packages.push_str(&format!("Size: {}\n", artifact.size_bytes));
        packages.push_str(&format!("SHA256: {}\n", artifact.sha256));
        let mut description_lines = package.description.lines();
        let synopsis = description_lines.next().unwrap_or_default();
        packages.push_str(&format!("Description: {synopsis}\n"));
        for line in description_lines {
            if line.is_empty() {
                packages.push_str(" .\n");
            } else {
                packages.push_str(&format!(" {line}\n"));
            }
        }
        packages.push('\n');
    }

    let packages_path = format!("{}/binary-{}/Packages", input.component, set.arch);
    let packages_sha256 = sha256_hex(packages.as_bytes());
    let packages_size_bytes = packages.len() as u64;
    let mut release = String::new();
    release.push_str(&format!("Origin: {}\n", input.origin));
    release.push_str(&format!("Label: {}\n", input.label));
    release.push_str(&format!("Suite: {}\n", input.suite));
    release.push_str(&format!("Codename: {}\n", input.codename));
    if let Some(version) = &input.version {
        release.push_str(&format!("Version: {version}\n"));
    }
    release.push_str(&format!("Date: {}\n", input.date));
    if let Some(valid_until) = &input.valid_until {
        release.push_str(&format!("Valid-Until: {valid_until}\n"));
    }
    release.push_str(&format!("Architectures: {}\n", architectures.join(" ")));
    release.push_str(&format!("Components: {}\n", input.component));
    release.push_str(&format!("Description: {}\n", input.description));
    if input.acquire_by_hash {
        release.push_str("Acquire-By-Hash: yes\n");
    }
    release.push_str("SHA256:\n");
    release.push_str(&format!(
        " {packages_sha256} {packages_size_bytes} {packages_path}\n"
    ));

    Ok(DebrepoMetadata {
        packages,
        release,
        packages_path,
        packages_sha256,
        packages_size_bytes,
    })
}

// ---------------------------------------------------------------------
// archrepo
// ---------------------------------------------------------------------

/// Dependency comparison operator, as rendered in an Arch
/// relation such as `glibc>=2.38`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ArchOperator {
    /// Less than (`<`).
    #[serde(rename = "<")]
    LessThan,
    /// Less than or equal (`<=`).
    #[serde(rename = "<=")]
    LessOrEqual,
    /// Equal (`=`).
    #[serde(rename = "=")]
    Equal,
    /// Greater than or equal (`>=`).
    #[serde(rename = ">=")]
    GreaterOrEqual,
    /// Greater than (`>`).
    #[serde(rename = ">")]
    GreaterThan,
}

impl ArchOperator {
    fn as_str(self) -> &'static str {
        match self {
            ArchOperator::LessThan => "<",
            ArchOperator::LessOrEqual => "<=",
            ArchOperator::Equal => "=",
            ArchOperator::GreaterOrEqual => ">=",
            ArchOperator::GreaterThan => ">",
        }
    }
}

/// One Arch relation entry. `description` is the optional
/// dependency explanation (`name: why it is needed`) and is
/// only valid in the optdepends list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchDependency {
    /// Package or soname name.
    pub name: String,
    /// Comparison operator; requires `version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<ArchOperator>,
    /// Compared version; requires `operator`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional-dependency description; optdepends only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl ArchDependency {
    fn validate(&self, section: &'static str) -> Result<(), SchedulerError> {
        // The rendered entry is a raw line inside its
        // `%SECTION%`; it must not spell a section header.
        refuse_section_marker("dependency name", &self.render(), is_arch_marker)?;
        validate_name("dependency name", &self.name)?;
        if self.name.contains(['<', '>', '=', ':']) {
            return Err(invalid(
                "dependency name",
                "must not contain a comparison operator or colon",
            ));
        }
        match (&self.operator, &self.version) {
            (Some(_), Some(version)) => {
                validate_arch_dependency_version("dependency version", version)?
            }
            (None, None) => {}
            _ => {
                return Err(invalid(
                    "dependency version",
                    "operator and version are required together",
                ));
            }
        }
        if let Some(description) = &self.description {
            if section != "OPTDEPENDS" {
                return Err(invalid(
                    "dependency description",
                    "is only valid in the optdepends list",
                ));
            }
            single_line("dependency description", description)?;
        }
        Ok(())
    }

    fn render(&self) -> String {
        let mut rendered = self.name.clone();
        if let (Some(operator), Some(version)) = (&self.operator, &self.version) {
            rendered.push_str(operator.as_str());
            rendered.push_str(version);
        }
        if let Some(description) = &self.description {
            rendered.push_str(": ");
            rendered.push_str(description);
        }
        rendered
    }
}

/// Arch full version judgement: optional numeric epoch, a
/// pkgver without `-`, `:`, `/`, or whitespace, and a pkgrel
/// after the last `-`.
fn validate_arch_version(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    let invalid_version = || invalid(field, "must be an Arch version ([epoch:]pkgver-pkgrel)");
    let rest = match value.split_once(':') {
        Some((epoch, rest)) => {
            if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid_version());
            }
            rest
        }
        None => value,
    };
    let Some((pkgver, pkgrel)) = rest.rsplit_once('-') else {
        return Err(invalid_version());
    };
    if pkgver.is_empty()
        || pkgver.contains(['-', ':', '/'])
        || pkgver.chars().any(char::is_whitespace)
        || pkgrel.is_empty()
        || !pkgrel
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.')
    {
        return Err(invalid_version());
    }
    Ok(())
}

/// Arch dependency version judgement: like a full version,
/// but the pkgrel may be omitted (`glibc>=2.38`).
fn validate_arch_dependency_version(
    field: &'static str,
    value: &str,
) -> Result<(), SchedulerError> {
    if value.contains('-') {
        return validate_arch_version(field, value);
    }
    let rest = match value.split_once(':') {
        Some((epoch, rest)) => {
            if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid(field, "must be an Arch version"));
            }
            rest
        }
        None => value,
    };
    if rest.is_empty() || rest.contains([':', '/']) || rest.chars().any(char::is_whitespace) {
        return Err(invalid(field, "must be an Arch version"));
    }
    Ok(())
}

/// The header inputs a `desc` entry needs for one Arch package
/// artifact. `file_name` binds the input to its [`Artifact`];
/// compressed size and checksum are read from the artifact,
/// never restated here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchPackage {
    /// Bare file name of the artifact this entry describes.
    pub file_name: String,
    /// Package name.
    pub name: String,
    /// Package base; absent renders as the package name, the
    /// PKGBUILD default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Full version (`[epoch:]pkgver-pkgrel`).
    pub version: String,
    /// One-line description, when the package carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Package groups; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Installed size in bytes (`%ISIZE%`).
    pub installed_size_bytes: u64,
    /// Base64 detached OpenPGP signature (`%PGPSIG%`), when the
    /// package is signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgp_signature: Option<String>,
    /// Upstream URL, when the package carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Licenses; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub licenses: Vec<String>,
    /// Package architecture; the publish target arch or `any`.
    pub arch: String,
    /// Build date, seconds since the epoch.
    pub build_date: u64,
    /// Packager identity.
    pub packager: String,
    /// Replaces entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaces: Vec<ArchDependency>,
    /// Conflicts entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ArchDependency>,
    /// Provides entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<ArchDependency>,
    /// Depends entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends: Vec<ArchDependency>,
    /// Optdepends entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub optdepends: Vec<ArchDependency>,
    /// Makedepends entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub makedepends: Vec<ArchDependency>,
    /// Checkdepends entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checkdepends: Vec<ArchDependency>,
    /// Installed paths for the `files` entry, relative without
    /// a leading slash, directories ending in `/`; order
    /// carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

impl ArchPackage {
    fn dependency_sections(&self) -> [(&'static str, &Vec<ArchDependency>); 7] {
        [
            ("REPLACES", &self.replaces),
            ("CONFLICTS", &self.conflicts),
            ("PROVIDES", &self.provides),
            ("DEPENDS", &self.depends),
            ("OPTDEPENDS", &self.optdepends),
            ("MAKEDEPENDS", &self.makedepends),
            ("CHECKDEPENDS", &self.checkdepends),
        ]
    }

    fn validate(&self) -> Result<(), SchedulerError> {
        validate_bare_file_name(&self.file_name)?;
        token("name", &self.name, "-._+@")?;
        if let Some(base) = &self.base {
            token("base", base, "-._+@")?;
        }
        validate_arch_version("version", &self.version)?;
        if let Some(description) = &self.description {
            section_single_line("description", description, is_arch_marker)?;
        }
        for group in &self.groups {
            token("groups", group, "-._+")?;
        }
        if let Some(signature) = &self.pgp_signature {
            validate_base64("pgp_signature", signature)?;
        }
        if let Some(url) = &self.url {
            validate_name("url", url)?;
            refuse_section_marker("url", url, is_arch_marker)?;
        }
        for license in &self.licenses {
            section_single_line("licenses", license, is_arch_marker)?;
        }
        token("arch", &self.arch, "_")?;
        section_single_line("packager", &self.packager, is_arch_marker)?;
        for (section, entries) in self.dependency_sections() {
            for entry in entries {
                entry.validate(section)?;
            }
        }
        for file in &self.files {
            let shape_ok = !file.is_empty()
                && !file.starts_with('/')
                && file.trim() == file
                && !file.chars().any(char::is_control)
                && !file
                    .strip_suffix('/')
                    .unwrap_or(file)
                    .split('/')
                    .any(|part| part.is_empty() || part == "." || part == "..");
            if !shape_ok {
                return Err(invalid(
                    "files",
                    "must be relative paths without dot components",
                ));
            }
            // Each entry is a raw line under `%FILES%`; it
            // must not spell a section header.
            refuse_section_marker("files", file, is_arch_marker)?;
        }
        Ok(())
    }
}

/// Everything the archrepo writer needs beyond the publish set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchrepoInput {
    /// One package input per artifact in the publish set; order
    /// carries no meaning. A sync database carries one entry
    /// per package name, so a repeated name is refused.
    pub packages: Vec<ArchPackage>,
}

/// One archrepo database entry: the `<name>-<version>`
/// directory and its `desc` and `files` members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchrepoEntry {
    /// Entry directory name inside the database tar.
    pub directory: String,
    /// `desc` contents.
    pub desc: String,
    /// `files` contents.
    pub files: String,
}

/// Generated archrepo metadata: database entries sorted by
/// directory. The caller packs `desc` members into the sync
/// database tar and `desc` plus `files` members into the files
/// database tar, and owns compression and signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchrepoMetadata {
    /// Database entries, sorted by directory.
    pub entries: Vec<ArchrepoEntry>,
}

fn arch_section(desc: &mut String, section: &str, values: &[impl AsRef<str>]) {
    if values.is_empty() {
        return;
    }
    desc.push_str(&format!("%{section}%\n"));
    for value in values {
        desc.push_str(value.as_ref());
        desc.push('\n');
    }
    desc.push('\n');
}

/// Generate archrepo `desc` and `files` database entries for
/// one publish set, in the current (v2) desc shape: no
/// `%MD5SUM%`, `%PGPSIG%` only when the package is signed.
pub fn write_archrepo(
    set: &PublishSet,
    input: &ArchrepoInput,
) -> Result<ArchrepoMetadata, SchedulerError> {
    for package in &input.packages {
        package.validate()?;
    }
    let artifacts = agree(
        set,
        "archrepo package",
        &[
            "pkg.tar.zst",
            "pkg.tar.xz",
            "pkg.tar.gz",
            "pkg.tar.bz2",
            "pkg.tar.lz4",
            "pkg.tar.lzo",
            "pkg.tar",
        ],
        &[
            ".pkg.tar.zst",
            ".pkg.tar.xz",
            ".pkg.tar.gz",
            ".pkg.tar.bz2",
            ".pkg.tar.lz4",
            ".pkg.tar.lzo",
            ".pkg.tar",
        ],
        input.packages.iter().map(|p| p.file_name.as_str()),
    )?;
    // Kind and suffix must name the same compression: a
    // pkg.tar.zst artifact in a .pkg.tar.xz file name would
    // send pacman to the wrong decompressor.
    for package in &input.packages {
        let artifact = artifacts[package.file_name.as_str()];
        if !package.file_name.ends_with(&format!(".{}", artifact.kind)) {
            return Err(invalid(
                "archrepo package",
                "artifact kind and file name suffix disagree",
            ));
        }
        // The identity spells the file name, epoch omitted and
        // the compression suffix taken from the artifact kind.
        check_identity_file_name(
            &package.file_name,
            &format!(
                "{}-{}-{}.{}",
                package.name,
                version_without_epoch(&package.version),
                package.arch,
                artifact.kind
            ),
        )?;
    }

    let mut names = BTreeSet::new();
    let mut entries = Vec::new();
    for package in &input.packages {
        check_arch("archrepo package", set, &package.arch, "any")?;
        if !names.insert(package.name.as_str()) {
            return Err(duplicate_identity(
                &package.name,
                package.version.clone(),
                &package.arch,
            ));
        }
        let artifact = artifacts[package.file_name.as_str()];
        let mut desc = String::new();
        arch_section(&mut desc, "FILENAME", &[&package.file_name]);
        arch_section(&mut desc, "NAME", &[&package.name]);
        let base = package.base.as_deref().unwrap_or(&package.name);
        arch_section(&mut desc, "BASE", &[base]);
        arch_section(&mut desc, "VERSION", &[&package.version]);
        if let Some(description) = &package.description {
            arch_section(&mut desc, "DESC", &[description]);
        }
        arch_section(
            &mut desc,
            "GROUPS",
            &sorted_dedup(package.groups.iter().cloned()),
        );
        arch_section(&mut desc, "CSIZE", &[artifact.size_bytes.to_string()]);
        arch_section(
            &mut desc,
            "ISIZE",
            &[package.installed_size_bytes.to_string()],
        );
        arch_section(&mut desc, "SHA256SUM", &[&artifact.sha256]);
        if let Some(signature) = &package.pgp_signature {
            arch_section(&mut desc, "PGPSIG", &[signature]);
        }
        if let Some(url) = &package.url {
            arch_section(&mut desc, "URL", &[url]);
        }
        arch_section(
            &mut desc,
            "LICENSE",
            &sorted_dedup(package.licenses.iter().cloned()),
        );
        arch_section(&mut desc, "ARCH", &[&package.arch]);
        arch_section(&mut desc, "BUILDDATE", &[package.build_date.to_string()]);
        arch_section(&mut desc, "PACKAGER", &[&package.packager]);
        for (section, entries_list) in package.dependency_sections() {
            arch_section(
                &mut desc,
                section,
                &sorted_dedup(entries_list.iter().map(ArchDependency::render)),
            );
        }

        let mut files = String::from("%FILES%\n");
        for file in sorted_dedup(package.files.iter().cloned()) {
            files.push_str(&file);
            files.push('\n');
        }

        entries.push(ArchrepoEntry {
            directory: format!("{}-{}", package.name, package.version),
            desc,
            files,
        });
    }
    entries.sort_by(|a, b| a.directory.cmp(&b.directory));
    Ok(ArchrepoMetadata { entries })
}

// ---------------------------------------------------------------------
// apkrepo
// ---------------------------------------------------------------------

/// The header inputs an `APKINDEX` record needs for one apk
/// artifact. `file_name` binds the input to its [`Artifact`]
/// and the record size is read from the artifact. The `C:`
/// checksum is the one value restated here: it is the SHA-1 of
/// the package control segment, not of the artifact bytes, so
/// the publish set cannot supply it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApkPackage {
    /// Bare file name of the artifact this record describes.
    pub file_name: String,
    /// Control-segment checksum (`C:`): `Q1` followed by the
    /// base64 SHA-1 of the control segment.
    pub control_checksum: String,
    /// Package name (`P:`).
    pub name: String,
    /// Package version (`V:`), ending in `-r<release>`.
    pub version: String,
    /// Package architecture (`A:`); the publish target arch or
    /// `noarch`.
    pub arch: String,
    /// Installed size in bytes (`I:`).
    pub installed_size_bytes: u64,
    /// One-line description (`T:`).
    pub description: String,
    /// Upstream URL (`U:`), when the package carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// License (`L:`), when the package carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// Origin package (`o:`), when it differs from the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Maintainer (`m:`), when the package carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainer: Option<String>,
    /// Build time, seconds since the epoch (`t:`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_time: Option<u64>,
    /// Source commit (`c:`), when the package carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// Dependencies (`D:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends: Vec<String>,
    /// Provides (`p:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
    /// Install-if conditions (`i:`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub install_if: Vec<String>,
    /// Provider priority (`k:`), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_priority: Option<u64>,
}

impl ApkPackage {
    fn validate(&self) -> Result<(), SchedulerError> {
        validate_bare_file_name(&self.file_name)?;
        let checksum = &self.control_checksum;
        // Exactly one padding character: 28 base64 characters
        // with one pad decode to the 20-byte SHA-1; two pads
        // would decode to 19 bytes at the same encoded length.
        if checksum.len() != 30
            || !checksum.starts_with("Q1")
            || !checksum.ends_with('=')
            || checksum.ends_with("==")
        {
            return Err(invalid(
                "control_checksum",
                "must be Q1 followed by the base64 SHA-1 of the control segment",
            ));
        }
        validate_base64("control_checksum", &checksum[2..])?;
        token("name", &self.name, "-._+")?;
        // apk versions end in -r<digits>; the rest is alphanumerics
        // and . _ - separators.
        let version_shape = self
            .version
            .rsplit_once("-r")
            .is_some_and(|(base, release)| {
                !base.is_empty()
                    && base
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
                    && !release.is_empty()
                    && release.bytes().all(|b| b.is_ascii_digit())
            });
        if !version_shape {
            return Err(invalid(
                "version",
                "must be an apk version ending in -r<release>",
            ));
        }
        token("arch", &self.arch, "_")?;
        // APKINDEX carries no file name: a client locates the
        // artifact as `{name}-{version}.apk`, so that spelling
        // is the only locator the identity may bind.
        check_identity_file_name(
            &self.file_name,
            &format!("{}-{}.apk", self.name, self.version),
        )?;
        single_line("description", &self.description)?;
        if let Some(url) = &self.url {
            validate_name("url", url)?;
        }
        if let Some(license) = &self.license {
            single_line("license", license)?;
        }
        if let Some(origin) = &self.origin {
            token("origin", origin, "-._+")?;
        }
        if let Some(maintainer) = &self.maintainer {
            single_line("maintainer", maintainer)?;
        }
        if let Some(commit) = &self.commit {
            validate_name("commit", commit)?;
        }
        for (field, entries) in [
            ("depends", &self.depends),
            ("provides", &self.provides),
            ("install_if", &self.install_if),
        ] {
            for entry in entries {
                validate_name(field, entry)?;
            }
        }
        Ok(())
    }
}

/// Everything the apkrepo writer needs beyond the publish set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApkrepoInput {
    /// One package input per artifact in the publish set; order
    /// carries no meaning.
    pub packages: Vec<ApkPackage>,
}

/// Generated apkrepo metadata: the `APKINDEX` document with
/// its checksum and size. The caller packs it into
/// `APKINDEX.tar.gz` and owns signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApkrepoMetadata {
    /// `APKINDEX` contents, uncompressed.
    pub apkindex: String,
    /// Lowercase hex SHA-256 of `apkindex`.
    pub apkindex_sha256: String,
    /// Size of `apkindex` in bytes.
    pub apkindex_size_bytes: u64,
}

/// Generate `APKINDEX` for one publish set. Records render in
/// the stock field order, each terminated by a blank line.
pub fn write_apkrepo(
    set: &PublishSet,
    input: &ApkrepoInput,
) -> Result<ApkrepoMetadata, SchedulerError> {
    for package in &input.packages {
        package.validate()?;
    }
    let artifacts = agree(
        set,
        "apkrepo package",
        &["apk"],
        &[".apk"],
        input.packages.iter().map(|p| p.file_name.as_str()),
    )?;
    let mut by_name = BTreeMap::new();
    let mut identities = BTreeSet::new();
    for package in &input.packages {
        check_arch("apkrepo package", set, &package.arch, "noarch")?;
        let identity = (
            package.name.clone(),
            package.version.clone(),
            package.arch.clone(),
        );
        if !identities.insert(identity) {
            return Err(duplicate_identity(
                &package.name,
                package.version.clone(),
                &package.arch,
            ));
        }
        by_name.insert(
            package.file_name.as_str(),
            (artifacts[package.file_name.as_str()], package),
        );
    }

    let mut apkindex = String::new();
    for (artifact, package) in by_name.values() {
        apkindex.push_str(&format!("C:{}\n", package.control_checksum));
        apkindex.push_str(&format!("P:{}\n", package.name));
        apkindex.push_str(&format!("V:{}\n", package.version));
        apkindex.push_str(&format!("A:{}\n", package.arch));
        apkindex.push_str(&format!("S:{}\n", artifact.size_bytes));
        apkindex.push_str(&format!("I:{}\n", package.installed_size_bytes));
        apkindex.push_str(&format!("T:{}\n", package.description));
        if let Some(url) = &package.url {
            apkindex.push_str(&format!("U:{url}\n"));
        }
        if let Some(license) = &package.license {
            apkindex.push_str(&format!("L:{license}\n"));
        }
        if let Some(origin) = &package.origin {
            apkindex.push_str(&format!("o:{origin}\n"));
        }
        if let Some(maintainer) = &package.maintainer {
            apkindex.push_str(&format!("m:{maintainer}\n"));
        }
        if let Some(build_time) = package.build_time {
            apkindex.push_str(&format!("t:{build_time}\n"));
        }
        if let Some(commit) = &package.commit {
            apkindex.push_str(&format!("c:{commit}\n"));
        }
        for (key, entries) in [
            ("D", &package.depends),
            ("p", &package.provides),
            ("i", &package.install_if),
        ] {
            let values = sorted_dedup(entries.iter().cloned());
            if !values.is_empty() {
                apkindex.push_str(&format!("{key}:{}\n", values.join(" ")));
            }
        }
        if let Some(priority) = package.provider_priority {
            apkindex.push_str(&format!("k:{priority}\n"));
        }
        apkindex.push('\n');
    }

    Ok(ApkrepoMetadata {
        apkindex_sha256: sha256_hex(apkindex.as_bytes()),
        apkindex_size_bytes: apkindex.len() as u64,
        apkindex,
    })
}

// ---------------------------------------------------------------------
// modulemd
// ---------------------------------------------------------------------

/// One module dependency target: a module name and the streams
/// of it that satisfy the dependency. An empty stream list is
/// the stream-expansion spelling (`platform: []`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdStreamRef {
    /// Module name.
    pub name: String,
    /// Acceptable streams; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<String>,
}

/// One modulemd dependency set: the build-time and runtime
/// module requirements that hold together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdDependencySet {
    /// Build requirements (`buildrequires`); order carries no
    /// meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_requires: Vec<ModulemdStreamRef>,
    /// Runtime requirements (`requires`); order carries no
    /// meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<ModulemdStreamRef>,
}

/// Module reference links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdReferences {
    /// Community page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community: Option<String>,
    /// Documentation page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
    /// Issue tracker page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracker: Option<String>,
}

/// One module profile: the packages installed when the profile
/// is selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdProfile {
    /// Profile name.
    pub name: String,
    /// Profile description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Package names; order carries no meaning.
    pub rpms: Vec<String>,
}

/// One module component: a source package the module builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdComponent {
    /// Component (source package) name.
    pub name: String,
    /// Why the component is in the module.
    pub rationale: String,
    /// Source reference (branch or commit).
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub ref_: Option<String>,
    /// Build order within the module.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buildorder: Option<u64>,
    /// Architectures the component builds for; order carries
    /// no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arches: Vec<String>,
}

/// One rpm artifact a module claims. `file_name` binds the
/// input to its [`Artifact`]; the NEVRA rendered under
/// `artifacts.rpms` comes from the identity fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdArtifact {
    /// Bare file name of the artifact.
    pub file_name: String,
    /// Package name.
    pub name: String,
    /// Epoch; absent and zero render as `0` in the NEVRA, the
    /// modulemd spelling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// Package version.
    pub version: String,
    /// Package release.
    pub release: String,
    /// Package architecture; the publish target arch or `noarch`.
    pub arch: String,
}

impl ModulemdArtifact {
    fn nevra(&self) -> String {
        format!(
            "{}-{}:{}-{}.{}",
            self.name,
            self.epoch.unwrap_or(0),
            self.version,
            self.release,
            self.arch
        )
    }

    fn validate(&self) -> Result<(), SchedulerError> {
        validate_bare_file_name(&self.file_name)?;
        validate_name("artifact name", &self.name)?;
        if self.name.contains('/') {
            return Err(invalid(
                "artifact name",
                "must not contain a path separator",
            ));
        }
        validate_rpm_component("artifact version", &self.version)?;
        validate_rpm_component("artifact release", &self.release)?;
        validate_name("artifact arch", &self.arch)?;
        // The claimed NEVRA spells the artifact file name with
        // the epoch omitted, as rpm file names spell it.
        check_identity_file_name(
            &self.file_name,
            &rpm_identity_file_name(&self.name, &self.version, &self.release, &self.arch)?,
        )?;
        Ok(())
    }
}

/// One module service level with its end-of-life date.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdServiceLevel {
    /// Service level name, such as `stable_api`.
    pub name: String,
    /// End-of-life date, spelled `YYYY-MM-DD`.
    pub eol: String,
}

/// One `modulemd` document (version 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdModule {
    /// Module name.
    pub name: String,
    /// Module stream.
    pub stream: String,
    /// Module version, the build-system timestamp integer.
    pub version: u64,
    /// Build context.
    pub context: String,
    /// Module architecture; must be the publish target arch.
    pub arch: String,
    /// One-line summary.
    pub summary: String,
    /// Long description; may span lines.
    pub description: String,
    /// Module licenses (`license.module`), at least one; order
    /// carries no meaning.
    pub licenses_module: Vec<String>,
    /// Content licenses (`license.content`); order carries no
    /// meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub licenses_content: Vec<String>,
    /// Dependency sets; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<ModulemdDependencySet>,
    /// Reference links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub references: Option<ModulemdReferences>,
    /// Profiles; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<ModulemdProfile>,
    /// API package names (`api.rpms`); order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_rpms: Vec<String>,
    /// Filtered package names (`filter.rpms`); order carries
    /// no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filter_rpms: Vec<String>,
    /// Build macros (`buildopts.rpms.macros`); may span lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buildopts_macros: Option<String>,
    /// Components; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<ModulemdComponent>,
    /// Rpm artifacts the module claims, at least one; together
    /// with the other modules they must name the publish set
    /// exactly, each artifact claimed by one module.
    pub artifacts: Vec<ModulemdArtifact>,
    /// Service levels; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servicelevels: Vec<ModulemdServiceLevel>,
}

/// Default profiles for one stream of a module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdDefaultProfiles {
    /// Stream name.
    pub stream: String,
    /// Default profile names; order carries no meaning.
    pub profiles: Vec<String>,
}

/// One `modulemd-defaults` document (version 1). The module
/// must be one of the modules in the same input, and every
/// stream and profile named must be one that module carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdDefaults {
    /// Module name.
    pub module: String,
    /// Default stream, when one is designated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    /// Default profiles per stream; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<ModulemdDefaultProfiles>,
}

/// Translated profile description within one language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdProfileTranslation {
    /// Profile name.
    pub profile: String,
    /// Translated description.
    pub description: String,
}

/// One language of a `modulemd-translations` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdTranslation {
    /// Language code, such as `cs` or `pt_BR`.
    pub language: String,
    /// Translated summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Translated description; may span lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Translated profile descriptions; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_descriptions: Vec<ModulemdProfileTranslation>,
}

/// One `modulemd-translations` document (version 1). The
/// module must be one of the modules in the same input, and
/// every translated profile must be one that module defines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdTranslations {
    /// Module name.
    pub module: String,
    /// Modification time, seconds since the epoch.
    pub modified: u64,
    /// Translations by language; order carries no meaning.
    pub translations: Vec<ModulemdTranslation>,
}

/// Everything the modulemd writer needs beyond the publish
/// set: the module documents plus their defaults and
/// translations documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdInput {
    /// Module documents; order carries no meaning.
    pub modules: Vec<ModulemdModule>,
    /// Defaults documents; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defaults: Vec<ModulemdDefaults>,
    /// Translations documents; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub translations: Vec<ModulemdTranslations>,
}

/// Generated modulemd metadata: the `modules.yaml` document
/// stream with its checksum and size, for callers that index
/// it into repomd or record it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulemdMetadata {
    /// `modules.yaml` contents: defaults documents, then
    /// module documents, then translations documents, each
    /// sorted by identity. Empty when the input is empty.
    pub modules_yaml: String,
    /// Lowercase hex SHA-256 of `modules_yaml`.
    pub modules_yaml_sha256: String,
    /// Size of `modules_yaml` in bytes.
    pub modules_yaml_size_bytes: u64,
}

/// YAML double-quoted scalar. Every string scalar renders
/// quoted, so a value that looks like a number, boolean, or
/// null can never be read back as one; escaping is the YAML
/// double-quoted rule set. Control characters other than
/// newline and tab are refused by the field validators before
/// rendering.
fn yaml_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for c in value.chars() {
        match c {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\t' => quoted.push_str("\\t"),
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

fn yaml_scalar(yaml: &mut String, indent: usize, key: &str, value: &str) {
    yaml.push_str(&" ".repeat(indent));
    yaml.push_str(&format!("{key}: {}\n", yaml_quote(value)));
}

fn yaml_list(yaml: &mut String, indent: usize, key: &str, values: &[String]) {
    if values.is_empty() {
        return;
    }
    yaml.push_str(&" ".repeat(indent));
    yaml.push_str(&format!("{key}:\n"));
    for value in values {
        yaml.push_str(&" ".repeat(indent + 2));
        yaml.push_str(&format!("- {}\n", yaml_quote(value)));
    }
}

fn validate_module_name(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    token(field, value, "-._")
}

fn validate_stream(field: &'static str, value: &str) -> Result<(), SchedulerError> {
    token(field, value, "-._+")
}

fn validate_package_names(field: &'static str, values: &[String]) -> Result<(), SchedulerError> {
    for value in values {
        validate_name(field, value)?;
        if value.contains('/') {
            return Err(invalid(field, "must not contain a path separator"));
        }
    }
    Ok(())
}

fn validate_eol_date(value: &str) -> Result<(), SchedulerError> {
    let invalid_date = || invalid("eol", "must be a date spelled YYYY-MM-DD");
    let bytes = value.as_bytes();
    if !value.is_ascii() || bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(invalid_date());
    }
    let number = |range: std::ops::Range<usize>| -> Result<u64, SchedulerError> {
        let text = &value[range];
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid_date());
        }
        text.parse().map_err(|_| invalid_date())
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    if year == 0 || month == 0 || month > 12 || day == 0 || day > days_in_month(year, month) {
        return Err(invalid_date());
    }
    Ok(())
}

impl ModulemdModule {
    fn validate(&self) -> Result<(), SchedulerError> {
        validate_module_name("module name", &self.name)?;
        validate_stream("stream", &self.stream)?;
        validate_stream("context", &self.context)?;
        validate_name("arch", &self.arch)?;
        single_line("summary", &self.summary)?;
        multi_line("description", &self.description)?;
        if self.licenses_module.is_empty() {
            return Err(SchedulerError::EmptyField {
                field: "licenses_module",
            });
        }
        for license in self.licenses_module.iter().chain(&self.licenses_content) {
            single_line("licenses", license)?;
        }
        for set in &self.dependencies {
            if set.build_requires.is_empty() && set.requires.is_empty() {
                return Err(invalid(
                    "dependencies",
                    "a dependency set must name a build or runtime requirement",
                ));
            }
            for target in set.build_requires.iter().chain(&set.requires) {
                validate_module_name("dependency module", &target.name)?;
                for stream in &target.streams {
                    validate_stream("dependency stream", stream)?;
                }
            }
            for targets in [&set.build_requires, &set.requires] {
                let mut names = BTreeSet::new();
                for target in targets {
                    if !names.insert(target.name.as_str()) {
                        return Err(invalid(
                            "dependencies",
                            "names one module twice in one requirement list",
                        ));
                    }
                }
            }
        }
        if let Some(references) = &self.references {
            if references.community.is_none()
                && references.documentation.is_none()
                && references.tracker.is_none()
            {
                return Err(invalid("references", "must carry at least one link"));
            }
            for link in [
                &references.community,
                &references.documentation,
                &references.tracker,
            ]
            .into_iter()
            .flatten()
            {
                validate_name("references", link)?;
            }
        }
        let mut profile_names = BTreeSet::new();
        for profile in &self.profiles {
            validate_stream("profile name", &profile.name)?;
            if !profile_names.insert(profile.name.as_str()) {
                return Err(invalid("profiles", "names one profile twice"));
            }
            if let Some(description) = &profile.description {
                single_line("profile description", description)?;
            }
            if profile.rpms.is_empty() {
                return Err(SchedulerError::EmptyField {
                    field: "profile rpms",
                });
            }
            validate_package_names("profile rpms", &profile.rpms)?;
        }
        validate_package_names("api_rpms", &self.api_rpms)?;
        validate_package_names("filter_rpms", &self.filter_rpms)?;
        if let Some(macros) = &self.buildopts_macros {
            multi_line("buildopts_macros", macros)?;
        }
        let mut component_names = BTreeSet::new();
        for component in &self.components {
            validate_package_names("component name", std::slice::from_ref(&component.name))?;
            if !component_names.insert(component.name.as_str()) {
                return Err(invalid("components", "names one component twice"));
            }
            single_line("component rationale", &component.rationale)?;
            if let Some(ref_) = &component.ref_ {
                validate_name("component ref", ref_)?;
            }
            for arch in &component.arches {
                validate_name("component arches", arch)?;
            }
        }
        if self.artifacts.is_empty() {
            return Err(SchedulerError::EmptyField { field: "artifacts" });
        }
        for artifact in &self.artifacts {
            artifact.validate()?;
        }
        let mut level_names = BTreeSet::new();
        for level in &self.servicelevels {
            validate_stream("servicelevel name", &level.name)?;
            if !level_names.insert(level.name.as_str()) {
                return Err(invalid("servicelevels", "names one level twice"));
            }
            validate_eol_date(&level.eol)?;
        }
        Ok(())
    }
}

fn render_stream_refs(yaml: &mut String, indent: usize, key: &str, targets: &[ModulemdStreamRef]) {
    if targets.is_empty() {
        return;
    }
    yaml.push_str(&" ".repeat(indent));
    yaml.push_str(&format!("{key}:\n"));
    let mut sorted: Vec<&ModulemdStreamRef> = targets.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    for target in sorted {
        let streams = sorted_dedup(target.streams.iter().cloned());
        yaml.push_str(&" ".repeat(indent + 2));
        if streams.is_empty() {
            yaml.push_str(&format!("{}: []\n", yaml_quote(&target.name)));
        } else {
            yaml.push_str(&format!("{}:\n", yaml_quote(&target.name)));
            for stream in streams {
                yaml.push_str(&" ".repeat(indent + 4));
                yaml.push_str(&format!("- {}\n", yaml_quote(&stream)));
            }
        }
    }
}

fn render_module(yaml: &mut String, module: &ModulemdModule) {
    yaml.push_str("---\ndocument: modulemd\nversion: 2\ndata:\n");
    yaml_scalar(yaml, 2, "name", &module.name);
    yaml_scalar(yaml, 2, "stream", &module.stream);
    yaml.push_str(&format!("  version: {}\n", module.version));
    yaml_scalar(yaml, 2, "context", &module.context);
    yaml_scalar(yaml, 2, "arch", &module.arch);
    yaml_scalar(yaml, 2, "summary", &module.summary);
    yaml_scalar(yaml, 2, "description", &module.description);
    yaml.push_str("  license:\n");
    yaml_list(
        yaml,
        4,
        "module",
        &sorted_dedup(module.licenses_module.iter().cloned()),
    );
    yaml_list(
        yaml,
        4,
        "content",
        &sorted_dedup(module.licenses_content.iter().cloned()),
    );
    if !module.dependencies.is_empty() {
        // Dependency sets render sorted by their rendered form,
        // so input order never changes the document.
        let mut sets: Vec<String> = module
            .dependencies
            .iter()
            .map(|set| {
                let mut rendered = String::new();
                render_stream_refs(&mut rendered, 6, "buildrequires", &set.build_requires);
                render_stream_refs(&mut rendered, 6, "requires", &set.requires);
                rendered
            })
            .collect();
        sets.sort();
        sets.dedup();
        yaml.push_str("  dependencies:\n");
        for set in sets {
            // The first key of a set rides on the list marker.
            let mut lines = set.lines();
            if let Some(first) = lines.next() {
                yaml.push_str(&format!("    - {}\n", first.trim_start()));
            }
            for line in lines {
                yaml.push_str(line);
                yaml.push('\n');
            }
        }
    }
    if let Some(references) = &module.references {
        yaml.push_str("  references:\n");
        if let Some(community) = &references.community {
            yaml_scalar(yaml, 4, "community", community);
        }
        if let Some(documentation) = &references.documentation {
            yaml_scalar(yaml, 4, "documentation", documentation);
        }
        if let Some(tracker) = &references.tracker {
            yaml_scalar(yaml, 4, "tracker", tracker);
        }
    }
    if !module.profiles.is_empty() {
        yaml.push_str("  profiles:\n");
        let mut profiles: Vec<&ModulemdProfile> = module.profiles.iter().collect();
        profiles.sort_by(|a, b| a.name.cmp(&b.name));
        for profile in profiles {
            yaml.push_str(&format!("    {}:\n", yaml_quote(&profile.name)));
            if let Some(description) = &profile.description {
                yaml_scalar(yaml, 6, "description", description);
            }
            yaml_list(yaml, 6, "rpms", &sorted_dedup(profile.rpms.iter().cloned()));
        }
    }
    if !module.api_rpms.is_empty() {
        yaml.push_str("  api:\n");
        yaml_list(
            yaml,
            4,
            "rpms",
            &sorted_dedup(module.api_rpms.iter().cloned()),
        );
    }
    if !module.filter_rpms.is_empty() {
        yaml.push_str("  filter:\n");
        yaml_list(
            yaml,
            4,
            "rpms",
            &sorted_dedup(module.filter_rpms.iter().cloned()),
        );
    }
    if let Some(macros) = &module.buildopts_macros {
        yaml.push_str("  buildopts:\n    rpms:\n");
        yaml_scalar(yaml, 6, "macros", macros);
    }
    if !module.components.is_empty() {
        yaml.push_str("  components:\n    rpms:\n");
        let mut components: Vec<&ModulemdComponent> = module.components.iter().collect();
        components.sort_by(|a, b| a.name.cmp(&b.name));
        for component in components {
            yaml.push_str(&format!("      {}:\n", yaml_quote(&component.name)));
            yaml_scalar(yaml, 8, "rationale", &component.rationale);
            if let Some(ref_) = &component.ref_ {
                yaml_scalar(yaml, 8, "ref", ref_);
            }
            if let Some(buildorder) = component.buildorder {
                yaml.push_str(&format!("        buildorder: {buildorder}\n"));
            }
            yaml_list(
                yaml,
                8,
                "arches",
                &sorted_dedup(component.arches.iter().cloned()),
            );
        }
    }
    yaml.push_str("  artifacts:\n");
    yaml_list(
        yaml,
        4,
        "rpms",
        &sorted_dedup(module.artifacts.iter().map(ModulemdArtifact::nevra)),
    );
    if !module.servicelevels.is_empty() {
        yaml.push_str("  servicelevels:\n");
        let mut levels: Vec<&ModulemdServiceLevel> = module.servicelevels.iter().collect();
        levels.sort_by(|a, b| a.name.cmp(&b.name));
        for level in levels {
            yaml.push_str(&format!("    {}:\n", yaml_quote(&level.name)));
            yaml_scalar(yaml, 6, "eol", &level.eol);
        }
    }
    yaml.push_str("...\n");
}

/// Generate the `modules.yaml` document stream for one publish
/// set: defaults documents, module documents, and translations
/// documents, each sorted by identity, every string scalar
/// double-quoted. The modules' claimed artifacts together must
/// name the publish set exactly. The caller places the stream
/// where repomd indexes it as `modules` and owns compression
/// and signing.
pub fn write_modulemd(
    set: &PublishSet,
    input: &ModulemdInput,
) -> Result<ModulemdMetadata, SchedulerError> {
    for module in &input.modules {
        module.validate()?;
        if module.arch != set.arch {
            return Err(invalid(
                "modulemd module",
                "module arch does not match the publish target",
            ));
        }
    }
    let mut module_identities = BTreeSet::new();
    let mut module_names = BTreeSet::new();
    for module in &input.modules {
        module_names.insert(module.name.as_str());
        let identity = (
            module.name.clone(),
            module.stream.clone(),
            module.version,
            module.context.clone(),
            module.arch.clone(),
        );
        if !module_identities.insert(identity) {
            return Err(invalid(
                "modulemd module",
                "duplicates another module name/stream/version/context/arch",
            ));
        }
    }
    agree(
        set,
        "modulemd artifact",
        &["rpm"],
        &[".rpm"],
        input
            .modules
            .iter()
            .flat_map(|m| m.artifacts.iter().map(|a| a.file_name.as_str())),
    )?;
    let mut nevras = BTreeSet::new();
    for module in &input.modules {
        for artifact in &module.artifacts {
            check_arch("modulemd artifact", set, &artifact.arch, "noarch")?;
            if !nevras.insert(artifact.nevra()) {
                return Err(duplicate_identity(
                    &artifact.name,
                    format!(
                        "{}:{}-{}",
                        artifact.epoch.unwrap_or(0),
                        artifact.version,
                        artifact.release
                    ),
                    &artifact.arch,
                ));
            }
        }
    }

    // Profiles by module and stream, for cross-checking the
    // defaults and translations documents against the module
    // documents they describe: a default stream, default
    // profile, or translated profile the module does not carry
    // would index a selection nothing defines.
    let mut profiles_by_stream: BTreeMap<&str, BTreeMap<&str, BTreeSet<&str>>> = BTreeMap::new();
    let mut profiles_by_module: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for module in &input.modules {
        let by_stream = profiles_by_stream
            .entry(module.name.as_str())
            .or_default()
            .entry(module.stream.as_str())
            .or_default();
        let by_module = profiles_by_module.entry(module.name.as_str()).or_default();
        for profile in &module.profiles {
            by_stream.insert(profile.name.as_str());
            by_module.insert(profile.name.as_str());
        }
    }

    let mut defaults_modules = BTreeSet::new();
    for defaults in &input.defaults {
        validate_module_name("defaults module", &defaults.module)?;
        if !module_names.contains(defaults.module.as_str()) {
            return Err(invalid(
                "modulemd defaults",
                "names a module that is not in the input",
            ));
        }
        if !defaults_modules.insert(defaults.module.as_str()) {
            return Err(invalid("modulemd defaults", "names one module twice"));
        }
        if defaults.stream.is_none() && defaults.profiles.is_empty() {
            return Err(invalid(
                "modulemd defaults",
                "must designate a default stream or default profiles",
            ));
        }
        let module_streams = &profiles_by_stream[defaults.module.as_str()];
        if let Some(stream) = &defaults.stream {
            validate_stream("defaults stream", stream)?;
            if !module_streams.contains_key(stream.as_str()) {
                return Err(invalid(
                    "modulemd defaults",
                    "names a stream the module does not carry",
                ));
            }
        }
        let mut streams = BTreeSet::new();
        for entry in &defaults.profiles {
            validate_stream("defaults stream", &entry.stream)?;
            if !streams.insert(entry.stream.as_str()) {
                return Err(invalid("modulemd defaults", "names one stream twice"));
            }
            let Some(stream_profiles) = module_streams.get(entry.stream.as_str()) else {
                return Err(invalid(
                    "modulemd defaults",
                    "names a stream the module does not carry",
                ));
            };
            if entry.profiles.is_empty() {
                return Err(SchedulerError::EmptyField {
                    field: "defaults profiles",
                });
            }
            for profile in &entry.profiles {
                validate_stream("defaults profile", profile)?;
                if !stream_profiles.contains(profile.as_str()) {
                    return Err(invalid(
                        "modulemd defaults",
                        "names a profile the stream does not define",
                    ));
                }
            }
        }
    }

    let mut translations_modules = BTreeSet::new();
    for document in &input.translations {
        validate_module_name("translations module", &document.module)?;
        if !module_names.contains(document.module.as_str()) {
            return Err(invalid(
                "modulemd translations",
                "names a module that is not in the input",
            ));
        }
        if !translations_modules.insert(document.module.as_str()) {
            return Err(invalid("modulemd translations", "names one module twice"));
        }
        if document.translations.is_empty() {
            return Err(SchedulerError::EmptyField {
                field: "translations",
            });
        }
        let mut languages = BTreeSet::new();
        for translation in &document.translations {
            token("language", &translation.language, "_-")?;
            if !languages.insert(translation.language.as_str()) {
                return Err(invalid("modulemd translations", "names one language twice"));
            }
            if translation.summary.is_none()
                && translation.description.is_none()
                && translation.profile_descriptions.is_empty()
            {
                return Err(invalid(
                    "modulemd translations",
                    "a language must translate a summary, description, \
                     or profile description",
                ));
            }
            if let Some(summary) = &translation.summary {
                single_line("translation summary", summary)?;
            }
            if let Some(description) = &translation.description {
                multi_line("translation description", description)?;
            }
            let mut profiles = BTreeSet::new();
            for entry in &translation.profile_descriptions {
                validate_stream("translation profile", &entry.profile)?;
                if !profiles.insert(entry.profile.as_str()) {
                    return Err(invalid(
                        "modulemd translations",
                        "names one profile twice in one language",
                    ));
                }
                if !profiles_by_module[document.module.as_str()].contains(entry.profile.as_str()) {
                    return Err(invalid(
                        "modulemd translations",
                        "names a profile the module does not define",
                    ));
                }
                single_line("translation profile description", &entry.description)?;
            }
        }
    }

    let mut yaml = String::new();
    let mut defaults: Vec<&ModulemdDefaults> = input.defaults.iter().collect();
    defaults.sort_by(|a, b| a.module.cmp(&b.module));
    for document in defaults {
        yaml.push_str("---\ndocument: modulemd-defaults\nversion: 1\ndata:\n");
        yaml_scalar(&mut yaml, 2, "module", &document.module);
        if let Some(stream) = &document.stream {
            yaml_scalar(&mut yaml, 2, "stream", stream);
        }
        if !document.profiles.is_empty() {
            yaml.push_str("  profiles:\n");
            let mut entries: Vec<&ModulemdDefaultProfiles> = document.profiles.iter().collect();
            entries.sort_by(|a, b| a.stream.cmp(&b.stream));
            for entry in entries {
                yaml.push_str(&format!("    {}:\n", yaml_quote(&entry.stream)));
                for profile in sorted_dedup(entry.profiles.iter().cloned()) {
                    yaml.push_str(&format!("      - {}\n", yaml_quote(&profile)));
                }
            }
        }
        yaml.push_str("...\n");
    }

    let mut modules: Vec<&ModulemdModule> = input.modules.iter().collect();
    modules.sort_by(|a, b| {
        (&a.name, &a.stream, a.version, &a.context, &a.arch)
            .cmp(&(&b.name, &b.stream, b.version, &b.context, &b.arch))
    });
    for module in modules {
        render_module(&mut yaml, module);
    }

    let mut translations: Vec<&ModulemdTranslations> = input.translations.iter().collect();
    translations.sort_by(|a, b| a.module.cmp(&b.module));
    for document in translations {
        yaml.push_str("---\ndocument: modulemd-translations\nversion: 1\ndata:\n");
        yaml_scalar(&mut yaml, 2, "module", &document.module);
        yaml.push_str(&format!("  modified: {}\n", document.modified));
        yaml.push_str("  translations:\n");
        let mut languages: Vec<&ModulemdTranslation> = document.translations.iter().collect();
        languages.sort_by(|a, b| a.language.cmp(&b.language));
        for translation in languages {
            yaml.push_str(&format!("    {}:\n", yaml_quote(&translation.language)));
            if let Some(summary) = &translation.summary {
                yaml_scalar(&mut yaml, 6, "summary", summary);
            }
            if let Some(description) = &translation.description {
                yaml_scalar(&mut yaml, 6, "description", description);
            }
            if !translation.profile_descriptions.is_empty() {
                yaml.push_str("      profiles:\n");
                let mut entries: Vec<&ModulemdProfileTranslation> =
                    translation.profile_descriptions.iter().collect();
                entries.sort_by(|a, b| a.profile.cmp(&b.profile));
                for entry in entries {
                    yaml.push_str(&format!("        {}:\n", yaml_quote(&entry.profile)));
                    yaml_scalar(&mut yaml, 10, "description", &entry.description);
                }
            }
        }
        yaml.push_str("...\n");
    }

    Ok(ModulemdMetadata {
        modules_yaml_sha256: sha256_hex(yaml.as_bytes()),
        modules_yaml_size_bytes: yaml.len() as u64,
        modules_yaml: yaml,
    })
}
