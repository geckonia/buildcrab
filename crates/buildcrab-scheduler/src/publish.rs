//! Publisher metadata model: what a repository publish set contains,
//! and whether it changed enough to republish.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{SchedulerError, validate_name};

/// One artifact in a publish set. The kind is opaque (`rpm`, `deb`,
/// `modulemd`, …); format-specific metadata writers consume this
/// model, they do not extend it silently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// Bare file name, no directory component.
    pub file_name: String,
    /// Artifact kind, opaque to the core.
    pub kind: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 of the artifact bytes.
    pub sha256: String,
}

impl Artifact {
    fn validate(&self) -> Result<(), SchedulerError> {
        validate_name("file_name", &self.file_name)?;
        if self.file_name.contains(['/', '\\']) || self.file_name == "." || self.file_name == ".." {
            return Err(SchedulerError::InvalidField {
                field: "file_name",
                reason: "must be a bare file name",
            });
        }
        validate_name("kind", &self.kind)?;
        let checksum_ok = self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !checksum_ok {
            return Err(SchedulerError::InvalidField {
                field: "sha256",
                reason: "must be 64 lowercase hex characters",
            });
        }
        Ok(())
    }
}

/// The complete artifact set for one project/repository/arch target.
/// A publish replaces the target's set wholesale; there is no
/// partial-publish state in the model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishSet {
    /// Project name, opaque to the core.
    pub project: String,
    /// Repository name, opaque to the core.
    pub repository: String,
    /// Architecture name, opaque to the core.
    pub arch: String,
    /// Artifacts in the set; order carries no meaning.
    pub artifacts: Vec<Artifact>,
}

impl PublishSet {
    /// Check every field and refuse duplicate file names.
    pub fn validate(&self) -> Result<(), SchedulerError> {
        for (field, value) in [
            ("project", &self.project),
            ("repository", &self.repository),
            ("arch", &self.arch),
        ] {
            validate_name(field, value)?;
            if value.contains(['/', '\\']) || value == "." || value == ".." {
                return Err(SchedulerError::InvalidField {
                    field,
                    reason: "must be a single path component",
                });
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for artifact in &self.artifacts {
            artifact.validate()?;
            if !seen.insert(&artifact.file_name) {
                return Err(SchedulerError::DuplicateArtifact {
                    file_name: artifact.file_name.clone(),
                });
            }
        }
        Ok(())
    }

    fn by_name(&self) -> BTreeMap<&str, &Artifact> {
        self.artifacts
            .iter()
            .map(|a| (a.file_name.as_str(), a))
            .collect()
    }

    /// Deterministic text index of the set: target line, then one
    /// `file_name kind size_bytes sha256` line per artifact sorted
    /// by file name. Input order never changes the output, so the
    /// index is safe to hash, sign, or diff.
    pub fn canonical_index(&self) -> Result<String, SchedulerError> {
        self.validate()?;
        let mut index = format!("{}/{}/{}\n", self.project, self.repository, self.arch);
        for artifact in self.by_name().values() {
            index.push_str(&format!(
                "{} {} {} {}\n",
                artifact.file_name, artifact.kind, artifact.size_bytes, artifact.sha256
            ));
        }
        Ok(index)
    }
}

/// Difference between two publish sets for the same target. File
/// name lists are sorted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishDiff {
    /// Artifacts only in the new set.
    pub added: Vec<String>,
    /// Artifacts only in the previous set.
    pub removed: Vec<String>,
    /// Artifacts in both sets with a different kind, size, or
    /// checksum.
    pub changed: Vec<String>,
    /// Artifacts identical in both sets; a publisher does not
    /// rewrite these.
    pub unchanged: Vec<String>,
}

impl PublishDiff {
    /// True when republishing would change nothing.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// Whether a publish set needs publishing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishDecision {
    /// Publish, carrying the diff against the previous set.
    Publish(PublishDiff),
    /// The set is identical to the previous publish; do nothing.
    SkipUnchanged,
}

/// Decide whether `next` must be published over `previous`
/// (`None` for a first publish, which always publishes).
pub fn publish_decision(
    previous: Option<&PublishSet>,
    next: &PublishSet,
) -> Result<PublishDecision, SchedulerError> {
    next.validate()?;
    let Some(previous) = previous else {
        let diff = PublishDiff {
            added: next.by_name().keys().map(|n| (*n).to_owned()).collect(),
            ..PublishDiff::default()
        };
        return Ok(PublishDecision::Publish(diff));
    };
    previous.validate()?;
    if previous.project != next.project
        || previous.repository != next.repository
        || previous.arch != next.arch
    {
        return Err(SchedulerError::MismatchedPublishTarget);
    }
    let before = previous.by_name();
    let after = next.by_name();
    let mut diff = PublishDiff::default();
    for (name, artifact) in &after {
        match before.get(name) {
            None => diff.added.push((*name).to_owned()),
            Some(old) if old != artifact => diff.changed.push((*name).to_owned()),
            Some(_) => diff.unchanged.push((*name).to_owned()),
        }
    }
    for name in before.keys() {
        if !after.contains_key(name) {
            diff.removed.push((*name).to_owned());
        }
    }
    if diff.is_empty() {
        Ok(PublishDecision::SkipUnchanged)
    } else {
        Ok(PublishDecision::Publish(diff))
    }
}
