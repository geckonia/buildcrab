//! rpmmd repository metadata writer: `repomd.xml` plus the
//! `primary.xml` it indexes, generated from a [`PublishSet`] and the
//! per-package header inputs primary metadata carries.
//!
//! The header inputs are this format's own typed surface. They live
//! beside the publish model, not in it: [`PublishSet`] stays
//! format-agnostic, and each format writer declares the extra inputs
//! it needs. Artifact identity, size, and checksum come from the
//! publish set; a header input that names no artifact, an artifact
//! with no header input, a non-rpm artifact, a package identity
//! that does not spell its artifact file name as
//! `name-version-release.arch.rpm` (the epoch is never part of a
//! file name), a package arch outside the publish target (other
//! than `noarch`), and a header range ending past its artifact are
//! all refused, so the metadata can never describe a different set
//! than the one being published. Identity components, dependency
//! names, and compared EVRs are judged by the shared spec-model
//! grammar, never a charset hand-rolled here.
//!
//! Output is uncompressed and deterministic: packages sorted by file
//! name, dependency entries and file lists sorted and deduplicated,
//! fixed element and attribute order, no clock reads. The caller
//! supplies the repomd revision and timestamp, places `primary.xml`
//! under `repodata/` and the artifacts at the repository root (the
//! `location` hrefs are bare file names), and owns compression and
//! signing; compressing `primary.xml` after the fact would invalidate
//! the repomd checksum, so a compressed variant is a writer change,
//! not a caller step.

use std::collections::{BTreeMap, BTreeSet};

use opensuse_spec_model::capability::{Capability, RichDependency};
use opensuse_spec_model::rpm_file_name::RpmFileName;
use opensuse_spec_model::version::Evr;
use quick_xml::escape::escape;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Artifact, PublishSet, SchedulerError, validate_name};

/// Dependency comparison operator, as rendered in `rpm:entry`
/// `flags` attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RpmmdDependencyFlags {
    /// Less than.
    #[serde(rename = "LT")]
    LessThan,
    /// Less than or equal.
    #[serde(rename = "LE")]
    LessOrEqual,
    /// Equal.
    #[serde(rename = "EQ")]
    Equal,
    /// Greater than or equal.
    #[serde(rename = "GE")]
    GreaterOrEqual,
    /// Greater than.
    #[serde(rename = "GT")]
    GreaterThan,
}

impl RpmmdDependencyFlags {
    fn as_str(self) -> &'static str {
        match self {
            RpmmdDependencyFlags::LessThan => "LT",
            RpmmdDependencyFlags::LessOrEqual => "LE",
            RpmmdDependencyFlags::Equal => "EQ",
            RpmmdDependencyFlags::GreaterOrEqual => "GE",
            RpmmdDependencyFlags::GreaterThan => "GT",
        }
    }
}

/// One dependency entry from a package header, in any of the
/// provides/requires/conflicts/obsoletes, weak
/// recommends/suggests/supplements/enhances, or orderwithrequires
/// lists.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpmmdDependency {
    /// Dependency name, as in the header. Where rpm allows boolean
    /// dependencies this may be a whole boolean expression such as
    /// `(foo or bar)` in its canonical spelling; elsewhere it is a
    /// plain capability name, and a comparison bound always rides
    /// in `flags`/`epoch`/`version`/`release`, never in the name.
    pub name: String,
    /// Comparison operator; requires `version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<RpmmdDependencyFlags>,
    /// Epoch of the compared version; requires `version`. Zero is
    /// the absent epoch and renders as absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// Compared version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Compared release; requires `version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    /// Pre-transaction requirement (`pre="1"`); only meaningful in
    /// the requires list, refused elsewhere.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pre: bool,
}

impl RpmmdDependency {
    fn validate(&self, section: &'static str) -> Result<(), SchedulerError> {
        let boolean = validate_dependency_name(section, &self.name)?;
        if boolean
            && (self.flags.is_some()
                || self.epoch.is_some()
                || self.version.is_some()
                || self.release.is_some())
        {
            return Err(SchedulerError::InvalidField {
                field: "dependency name",
                reason: "is a boolean expression and must not carry \
                         flags, epoch, version, or release",
            });
        }
        if self.version.is_none()
            && (self.flags.is_some() || self.epoch.is_some() || self.release.is_some())
        {
            return Err(SchedulerError::InvalidField {
                field: "dependency version",
                reason: "is required when flags, epoch, or release is set",
            });
        }
        if self.version.is_some() && self.flags.is_none() {
            return Err(SchedulerError::InvalidField {
                field: "dependency flags",
                reason: "is required when a version is set",
            });
        }
        if let Some(version) = &self.version {
            validate_dependency_evr(self.epoch, version, self.release.as_deref())?;
        }
        if self.pre && section != "requires" {
            return Err(SchedulerError::InvalidField {
                field: "dependency pre",
                reason: "is only valid in the requires list",
            });
        }
        Ok(())
    }
}

/// Byte range of the package header inside the rpm file, as rendered
/// in `rpm:header-range`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpmmdHeaderRange {
    /// First header byte.
    pub start: u64,
    /// Byte after the header.
    pub end: u64,
}

/// The header inputs primary metadata needs for one rpm artifact.
/// `file_name` binds the input to its [`Artifact`]; size and
/// checksum are read from the artifact, never restated here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpmmdPackage {
    /// Bare file name of the artifact this header describes.
    pub file_name: String,
    /// Package name.
    pub name: String,
    /// Package architecture; the publish target arch or `noarch`.
    pub arch: String,
    /// Epoch; absent renders as `0`, matching createrepo output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// Package version.
    pub version: String,
    /// Package release.
    pub release: String,
    /// One-line summary.
    pub summary: String,
    /// Long description; may be empty and may span lines.
    pub description: String,
    /// Packager identity, when the header carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packager: Option<String>,
    /// Upstream URL, when the header carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Rpm file modification time, seconds since the epoch.
    pub file_time: u64,
    /// Package build time, seconds since the epoch.
    pub build_time: u64,
    /// Installed size in bytes.
    pub installed_size_bytes: u64,
    /// Payload archive size in bytes.
    pub archive_size_bytes: u64,
    /// License expression.
    pub license: String,
    /// Vendor, when the header carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// Package group, when the header carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Build host, when the header carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_host: Option<String>,
    /// Source rpm file name, when the header carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_rpm: Option<String>,
    /// Header byte range, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_range: Option<RpmmdHeaderRange>,
    /// Provides entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<RpmmdDependency>,
    /// Requires entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<RpmmdDependency>,
    /// Conflicts entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<RpmmdDependency>,
    /// Obsoletes entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obsoletes: Vec<RpmmdDependency>,
    /// Recommends entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommends: Vec<RpmmdDependency>,
    /// Suggests entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggests: Vec<RpmmdDependency>,
    /// Supplements entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supplements: Vec<RpmmdDependency>,
    /// Enhances entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enhances: Vec<RpmmdDependency>,
    /// OrderWithRequires entries; order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order_with_requires: Vec<RpmmdDependency>,
    /// Absolute file paths primary metadata lists for the package;
    /// order carries no meaning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

impl RpmmdPackage {
    /// Dependency lists in primary render order, matching
    /// createrepo's section order with orderwithrequires last.
    /// Validation and rendering share this table so a section can
    /// never be judged but not rendered, or the reverse.
    fn dependency_sections(&self) -> [(&'static str, &Vec<RpmmdDependency>); 9] {
        [
            ("provides", &self.provides),
            ("conflicts", &self.conflicts),
            ("obsoletes", &self.obsoletes),
            ("requires", &self.requires),
            ("suggests", &self.suggests),
            ("enhances", &self.enhances),
            ("recommends", &self.recommends),
            ("supplements", &self.supplements),
            ("orderwithrequires", &self.order_with_requires),
        ]
    }

    fn validate(&self) -> Result<(), SchedulerError> {
        validate_name("file_name", &self.file_name)?;
        if self.file_name.contains(['/', '\\']) || self.file_name == "." || self.file_name == ".." {
            return Err(SchedulerError::InvalidField {
                field: "file_name",
                reason: "must be a bare file name",
            });
        }
        // The identity is bound to the artifact file name: the
        // file name must read back through the shared rpm
        // file-name grammar as exactly this name, version,
        // release, and arch, the epoch omitted as file names
        // always omit it. The read-back judges every component
        // spelling at the same time, so no component charset is
        // hand-rolled here.
        match RpmFileName::parse(&self.file_name) {
            Some(parsed)
                if parsed.name == self.name
                    && parsed.version == self.version
                    && parsed.release == self.release
                    && parsed.arch == self.arch => {}
            _ => {
                return Err(mismatch(
                    &self.file_name,
                    "identity does not spell the artifact file name as \
                     name-version-release.arch.rpm with the epoch omitted",
                ));
            }
        }
        validate_text("summary", &self.summary, false)?;
        validate_text_allow_empty("description", &self.description, true)?;
        if let Some(packager) = &self.packager {
            validate_text("packager", packager, false)?;
        }
        if let Some(url) = &self.url {
            validate_name("url", url)?;
        }
        validate_text("license", &self.license, false)?;
        if let Some(vendor) = &self.vendor {
            validate_text("vendor", vendor, false)?;
        }
        if let Some(group) = &self.group {
            validate_text("group", group, false)?;
        }
        if let Some(build_host) = &self.build_host {
            validate_name("build_host", build_host)?;
        }
        if let Some(source_rpm) = &self.source_rpm {
            validate_name("source_rpm", source_rpm)?;
            if source_rpm.contains(['/', '\\']) {
                return Err(SchedulerError::InvalidField {
                    field: "source_rpm",
                    reason: "must be a bare file name",
                });
            }
            // The same file-name spelling judgement as the
            // package identity, with a source arch: anything
            // else names no source package.
            match RpmFileName::parse(source_rpm) {
                Some(parsed) if parsed.is_source() => {}
                _ => {
                    return Err(SchedulerError::InvalidField {
                        field: "source_rpm",
                        reason: "must spell a source rpm file name \
                                 name-version-release.src.rpm",
                    });
                }
            }
        }
        if let Some(range) = &self.header_range
            && range.start >= range.end
        {
            return Err(SchedulerError::InvalidField {
                field: "header_range",
                reason: "start must be before end",
            });
        }
        for (section, entries) in self.dependency_sections() {
            for entry in entries {
                entry.validate(section)?;
            }
        }
        for file in &self.files {
            if !file.starts_with('/') {
                return Err(SchedulerError::InvalidField {
                    field: "files",
                    reason: "must be absolute paths",
                });
            }
            validate_text("files", file, false)?;
        }
        Ok(())
    }
}

/// Everything the rpmmd writer needs beyond the publish set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpmmdInput {
    /// Repomd revision, rendered verbatim; the caller owns its
    /// meaning (conventionally a publish timestamp).
    pub revision: u64,
    /// Repomd data timestamp, seconds since the epoch.
    pub timestamp: u64,
    /// One header input per artifact in the publish set; order
    /// carries no meaning.
    pub packages: Vec<RpmmdPackage>,
}

/// Generated rpmmd metadata: the `repomd.xml` document and the
/// `primary.xml` document it indexes, with the primary checksum and
/// size the repomd carries, for callers that sign or record them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpmmdMetadata {
    /// `repomd.xml` contents.
    pub repomd_xml: String,
    /// `primary.xml` contents, uncompressed.
    pub primary_xml: String,
    /// Lowercase hex SHA-256 of `primary_xml`.
    pub primary_sha256: String,
    /// Size of `primary_xml` in bytes.
    pub primary_size_bytes: u64,
}

/// Whether a parsed rich dependency is a boolean tree over
/// plain capability leaves: macro-bearing, negated,
/// depreferred, namespace, locale, split-provides, and
/// other-provider leaves are recorded grammar this surface
/// does not judge, never boolean leaves here.
fn boolean_shape(rich: &RichDependency) -> bool {
    match rich {
        RichDependency::Capability(capability) => !capability.name.contains(':'),
        RichDependency::Group(inner) => boolean_shape(inner),
        RichDependency::And(sides) | RichDependency::Or(sides) | RichDependency::With(sides) => {
            sides.iter().all(boolean_shape)
        }
        RichDependency::Without(left, right) => boolean_shape(left) && boolean_shape(right),
        RichDependency::If {
            required,
            trigger,
            else_required,
        }
        | RichDependency::Unless {
            required,
            trigger,
            else_required,
        } => {
            boolean_shape(required)
                && boolean_shape(trigger)
                && else_required.as_deref().is_none_or(boolean_shape)
        }
        _ => false,
    }
}

/// Dependency name as it rides in an `rpm:entry` `name` attribute,
/// judged by the shared spec-model grammar; returns whether the
/// name is a boolean expression. Spaces are allowed only where rpm
/// allows boolean dependencies (requires, conflicts, and the weak
/// lists), and there the name is either a plain capability name or
/// a boolean expression in its canonical spelling, read back
/// through `RichDependency::parse`; provides, obsoletes, and
/// orderwithrequires carry plain capability names judged through
/// `Capability::parse`. A comparison bound spelled into the name
/// is refused in every list: the bound rides in the entry's
/// flags/epoch/version/release fields. The attribute-text checks
/// refuse what XML escaping cannot represent (control characters,
/// tab and newline included as attribute normalisation would
/// rewrite them, and XML-illegal noncharacters); the grammar
/// judgement itself is spec-model's.
fn validate_dependency_name(section: &'static str, value: &str) -> Result<bool, SchedulerError> {
    if value.is_empty() {
        return Err(SchedulerError::EmptyField {
            field: "dependency name",
        });
    }
    if value
        .chars()
        .any(|c| c.is_control() || c == '\u{fffe}' || c == '\u{ffff}')
    {
        return Err(SchedulerError::InvalidField {
            field: "dependency name",
            reason: "must not contain control characters or \
                     XML-illegal noncharacters",
        });
    }
    if value.chars().any(|c| c.is_whitespace() && c != ' ') {
        return Err(SchedulerError::InvalidField {
            field: "dependency name",
            reason: "must not contain whitespace other than plain spaces",
        });
    }
    let boolean_section = matches!(
        section,
        "requires" | "conflicts" | "recommends" | "suggests" | "supplements" | "enhances"
    );
    if !boolean_section {
        return match Capability::parse(value) {
            Some(capability)
                if capability.name == value
                    && capability.op.is_none()
                    && capability.evr.is_none() =>
            {
                Ok(false)
            }
            _ => Err(SchedulerError::InvalidField {
                field: "dependency name",
                reason: "must be a plain capability name in this dependency list",
            }),
        };
    }
    match RichDependency::parse(value) {
        // A plain capability leaf is a plain name only when it
        // carries no bound of its own.
        Some(RichDependency::Capability(capability))
            if capability.name == value && capability.op.is_none() && capability.evr.is_none() =>
        {
            Ok(false)
        }
        // A boolean tree is carried only in its canonical
        // spelling, so what renders is what was judged.
        Some(parsed)
            if !matches!(parsed, RichDependency::Capability(_))
                && boolean_shape(&parsed)
                && parsed.to_string() == value =>
        {
            Ok(true)
        }
        _ => Err(SchedulerError::InvalidField {
            field: "dependency name",
            reason: "must be a plain capability name or a canonical \
                     boolean dependency expression in this dependency list",
        }),
    }
}

/// The compared EVR of one dependency entry, judged whole through
/// the shared EVR grammar: the epoch, version, and release fields
/// must spell one EVR that reads back as exactly those components.
/// Epoch zero is the absent epoch and spells as absent.
fn validate_dependency_evr(
    epoch: Option<u64>,
    version: &str,
    release: Option<&str>,
) -> Result<(), SchedulerError> {
    let epoch = epoch.filter(|epoch| *epoch != 0);
    let spelling = match (epoch, release) {
        (Some(epoch), Some(release)) => format!("{epoch}:{version}-{release}"),
        (Some(epoch), None) => format!("{epoch}:{version}"),
        (None, Some(release)) => format!("{version}-{release}"),
        (None, None) => version.to_owned(),
    };
    match Evr::parse(&spelling) {
        Some(parsed)
            if parsed.epoch == epoch
                && parsed.version == version
                && parsed.release.as_deref() == release =>
        {
            Ok(())
        }
        _ => Err(SchedulerError::InvalidField {
            field: "dependency version",
            reason: "with its epoch and release must form a valid EVR",
        }),
    }
}

/// Free text that rides in an XML text node: non-empty, no control
/// characters (a multiline field may carry tab and newline), and no
/// XML-illegal noncharacters. Escaping itself is quick-xml's job at
/// render time; this refuses what escaping cannot represent.
fn validate_text(field: &'static str, value: &str, multiline: bool) -> Result<(), SchedulerError> {
    if value.is_empty() {
        return Err(SchedulerError::EmptyField { field });
    }
    validate_text_allow_empty(field, value, multiline)
}

fn validate_text_allow_empty(
    field: &'static str,
    value: &str,
    multiline: bool,
) -> Result<(), SchedulerError> {
    let illegal = value.chars().any(|c| {
        c == '\u{fffe}'
            || c == '\u{ffff}'
            || (c.is_control() && !(multiline && (c == '\n' || c == '\t')))
    });
    if illegal {
        return Err(SchedulerError::InvalidField {
            field,
            reason: "must not contain control characters",
        });
    }
    Ok(())
}

fn mismatch(file_name: &str, reason: &'static str) -> SchedulerError {
    SchedulerError::RpmmdMismatch {
        file_name: file_name.to_owned(),
        reason,
    }
}

/// Generate `repomd.xml` and `primary.xml` for one publish set.
///
/// Refuses when the header inputs and the publish set disagree:
/// an artifact without a header input, a header input naming no
/// artifact or naming one twice, a non-rpm artifact, a package
/// identity that does not spell its artifact file name as
/// `name-version-release.arch.rpm` with the epoch omitted, a
/// package arch outside the target arch and `noarch`, a header
/// range ending past its artifact, or two packages with the same
/// name/arch/epoch/version/release.
pub fn write_rpmmd(set: &PublishSet, input: &RpmmdInput) -> Result<RpmmdMetadata, SchedulerError> {
    set.validate()?;

    let artifacts: BTreeMap<&str, &Artifact> = set
        .artifacts
        .iter()
        .map(|a| (a.file_name.as_str(), a))
        .collect();

    let mut packages: BTreeMap<&str, &RpmmdPackage> = BTreeMap::new();
    let mut identities: BTreeSet<(&str, &str, u64, &str, &str)> = BTreeSet::new();
    for package in &input.packages {
        package.validate()?;
        if packages.insert(&package.file_name, package).is_some() {
            return Err(SchedulerError::DuplicateArtifact {
                file_name: package.file_name.clone(),
            });
        }
        let Some(artifact) = artifacts.get(package.file_name.as_str()) else {
            return Err(mismatch(
                &package.file_name,
                "names no artifact in the publish set",
            ));
        };
        if artifact.kind != "rpm" {
            return Err(mismatch(&package.file_name, "is not an rpm artifact"));
        }
        if package.arch != set.arch && package.arch != "noarch" {
            return Err(mismatch(
                &package.file_name,
                "arch does not match the publish target",
            ));
        }
        if let Some(range) = &package.header_range
            && range.end > artifact.size_bytes
        {
            return Err(mismatch(
                &package.file_name,
                "header range ends past the artifact size",
            ));
        }
        let identity = (
            package.name.as_str(),
            package.arch.as_str(),
            package.epoch.unwrap_or(0),
            package.version.as_str(),
            package.release.as_str(),
        );
        if !identities.insert(identity) {
            return Err(mismatch(
                &package.file_name,
                "duplicates another package name/arch/version",
            ));
        }
    }
    for artifact in &set.artifacts {
        if !packages.contains_key(artifact.file_name.as_str()) {
            return Err(mismatch(&artifact.file_name, "has no package header input"));
        }
    }

    let primary_xml = render_primary(&artifacts, &packages);
    let primary_sha256 = hex_lower(&Sha256::digest(primary_xml.as_bytes()));
    let primary_size_bytes = primary_xml.len() as u64;
    let repomd_xml = render_repomd(input, &primary_sha256, primary_size_bytes);
    Ok(RpmmdMetadata {
        repomd_xml,
        primary_xml,
        primary_sha256,
        primary_size_bytes,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn render_primary(
    artifacts: &BTreeMap<&str, &Artifact>,
    packages: &BTreeMap<&str, &RpmmdPackage>,
) -> String {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(&format!(
        "<metadata xmlns=\"http://linux.duke.edu/metadata/common\" \
         xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"{}\">\n",
        packages.len()
    ));
    for (file_name, package) in packages {
        let artifact = artifacts[file_name];
        xml.push_str("  <package type=\"rpm\">\n");
        text_element(&mut xml, 4, "name", &package.name);
        text_element(&mut xml, 4, "arch", &package.arch);
        xml.push_str(&format!(
            "    <version epoch=\"{}\" ver=\"{}\" rel=\"{}\"/>\n",
            package.epoch.unwrap_or(0),
            escape(&package.version),
            escape(&package.release)
        ));
        xml.push_str(&format!(
            "    <checksum type=\"sha256\" pkgid=\"YES\">{}</checksum>\n",
            artifact.sha256
        ));
        text_element(&mut xml, 4, "summary", &package.summary);
        text_element(&mut xml, 4, "description", &package.description);
        text_element(
            &mut xml,
            4,
            "packager",
            package.packager.as_deref().unwrap_or_default(),
        );
        text_element(
            &mut xml,
            4,
            "url",
            package.url.as_deref().unwrap_or_default(),
        );
        xml.push_str(&format!(
            "    <time file=\"{}\" build=\"{}\"/>\n",
            package.file_time, package.build_time
        ));
        xml.push_str(&format!(
            "    <size package=\"{}\" installed=\"{}\" archive=\"{}\"/>\n",
            artifact.size_bytes, package.installed_size_bytes, package.archive_size_bytes
        ));
        xml.push_str(&format!(
            "    <location href=\"{}\"/>\n",
            escape(&package.file_name)
        ));
        xml.push_str("    <format>\n");
        text_element(&mut xml, 6, "rpm:license", &package.license);
        if let Some(vendor) = &package.vendor {
            text_element(&mut xml, 6, "rpm:vendor", vendor);
        }
        if let Some(group) = &package.group {
            text_element(&mut xml, 6, "rpm:group", group);
        }
        if let Some(build_host) = &package.build_host {
            text_element(&mut xml, 6, "rpm:buildhost", build_host);
        }
        if let Some(source_rpm) = &package.source_rpm {
            text_element(&mut xml, 6, "rpm:sourcerpm", source_rpm);
        }
        if let Some(range) = &package.header_range {
            xml.push_str(&format!(
                "      <rpm:header-range start=\"{}\" end=\"{}\"/>\n",
                range.start, range.end
            ));
        }
        for (section, entries) in package.dependency_sections() {
            render_dependencies(&mut xml, section, entries);
        }
        let files: BTreeSet<&str> = package.files.iter().map(String::as_str).collect();
        for file in files {
            text_element(&mut xml, 6, "file", file);
        }
        xml.push_str("    </format>\n");
        xml.push_str("  </package>\n");
    }
    xml.push_str("</metadata>\n");
    xml
}

fn render_dependencies(xml: &mut String, section: &str, entries: &[RpmmdDependency]) {
    if entries.is_empty() {
        return;
    }
    // Epoch zero is the absent epoch: normalise it away so entries
    // differing only in that representation deduplicate and render
    // identically.
    let entries: BTreeSet<RpmmdDependency> = entries
        .iter()
        .map(|entry| RpmmdDependency {
            epoch: entry.epoch.filter(|epoch| *epoch != 0),
            ..entry.clone()
        })
        .collect();
    xml.push_str(&format!("      <rpm:{section}>\n"));
    for entry in &entries {
        xml.push_str(&format!(
            "        <rpm:entry name=\"{}\"",
            escape(&entry.name)
        ));
        if entry.pre {
            xml.push_str(" pre=\"1\"");
        }
        if let Some(flags) = entry.flags {
            xml.push_str(&format!(" flags=\"{}\"", flags.as_str()));
        }
        if let Some(epoch) = entry.epoch {
            xml.push_str(&format!(" epoch=\"{epoch}\""));
        }
        if let Some(version) = &entry.version {
            xml.push_str(&format!(" ver=\"{}\"", escape(version)));
        }
        if let Some(release) = &entry.release {
            xml.push_str(&format!(" rel=\"{}\"", escape(release)));
        }
        xml.push_str("/>\n");
    }
    xml.push_str(&format!("      </rpm:{section}>\n"));
}

fn render_repomd(input: &RpmmdInput, primary_sha256: &str, primary_size_bytes: u64) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <repomd xmlns=\"http://linux.duke.edu/metadata/repo\" \
         xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\n\
         \x20 <revision>{}</revision>\n\
         \x20 <data type=\"primary\">\n\
         \x20   <checksum type=\"sha256\">{primary_sha256}</checksum>\n\
         \x20   <open-checksum type=\"sha256\">{primary_sha256}</open-checksum>\n\
         \x20   <location href=\"repodata/primary.xml\"/>\n\
         \x20   <timestamp>{}</timestamp>\n\
         \x20   <size>{primary_size_bytes}</size>\n\
         \x20   <open-size>{primary_size_bytes}</open-size>\n\
         \x20 </data>\n\
         </repomd>\n",
        input.revision, input.timestamp
    )
}

fn text_element(xml: &mut String, indent: usize, tag: &str, text: &str) {
    xml.push_str(&" ".repeat(indent));
    xml.push_str(&format!("<{tag}>{}</{tag}>\n", escape(text)));
}
